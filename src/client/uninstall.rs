use std::collections::HashSet;
use std::ffi::OsStr;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use tempfile::NamedTempFile;

use crate::client::daemon_cli::{StopDaemonOutcome, stop_daemon_at_socket};
use crate::client::update::detect_external_package_manager;
use crate::config::Config;

#[derive(Debug, Clone)]
pub struct UninstallOptions {
    pub purge: bool,
    pub yes: bool,
    pub dry_run: bool,
    pub json: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct UninstallJsonOutput {
    pub dry_run: bool,
    pub purge: bool,
    pub daemon_stopped: bool,
    pub removed_paths: Vec<String>,
    pub cleaned_rc_files: Vec<String>,
    pub package_manager_note: Option<String>,
}

struct UninstallEnv {
    home_dir: Option<PathBuf>,
    zdotdir: Option<PathBuf>,
    xdg_config_home: Option<PathBuf>,
    shim_dir: Option<PathBuf>,
    data_dir: PathBuf,
    config_dir: Option<PathBuf>,
    daemon_socket_path: Option<PathBuf>,
    current_exe: Option<PathBuf>,
}

impl UninstallEnv {
    fn from_system(cli_config_path: Option<&Path>) -> Self {
        let cfg = Config::load(cli_config_path).ok();
        let daemon_socket_path = cfg
            .as_ref()
            .and_then(|c| c.daemon_socket_path_readonly().ok())
            .map(|(p, _)| p);
        let data_dir = cfg.unwrap_or_default().resolved_data_dir();
        let config_dir = Config::resolved_config_dir_with_env(&|k| std::env::var(k).ok());
        let shim_dir = Config::default_shim_dir();
        let home_dir = std::env::var_os("HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(dirs::home_dir);
        let zdotdir = std::env::var_os("ZDOTDIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let current_exe = std::env::current_exe().ok();

        Self {
            home_dir,
            zdotdir,
            xdg_config_home,
            shim_dir,
            data_dir,
            config_dir,
            daemon_socket_path,
            current_exe,
        }
    }
}

fn format_package_manager_note(pm: &str) -> String {
    match pm {
        "Homebrew" => {
            "Binary is managed by Homebrew; run 'brew uninstall shardc' to remove it.".to_string()
        }
        "Nix" => {
            "Binary is managed by Nix; remove it via your Nix flake/channel instead.".to_string()
        }
        other => format!(
            "Binary is managed by {other}; remove it via your package manager instead."
        ),
    }
}

fn is_shardc_rc_line(line: &str) -> bool {
    line.trim_end().ends_with("# shardc") && line.contains("shardc")
}

fn strip_shardc_lines(content: &str) -> (String, bool) {
    let mut out = String::with_capacity(content.len());
    let mut changed = false;
    for raw_line in content.split_inclusive('\n') {
        if is_shardc_rc_line(raw_line) {
            changed = true;
        } else {
            out.push_str(raw_line);
        }
    }
    (out, changed)
}

fn clean_shell_rc_file(path: &Path, dry_run: bool) -> anyhow::Result<bool> {
    if !path.is_file() {
        return Ok(false);
    }
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read shell rc file {}", path.display()))?;
    let (stripped, changed) = strip_shardc_lines(&content);
    if !changed {
        return Ok(false);
    }
    if dry_run {
        return Ok(true);
    }

    let perms = std::fs::metadata(path)
        .with_context(|| format!("failed to stat shell rc file {}", path.display()))?
        .permissions();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent).with_context(|| {
        format!(
            "failed to create temp file in {} for {}",
            parent.display(),
            path.display()
        )
    })?;
    tmp.write_all(stripped.as_bytes())
        .with_context(|| format!("failed to write updated {}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("failed to sync updated {}", path.display()))?;
    std::fs::set_permissions(tmp.path(), perms)
        .with_context(|| format!("failed to preserve permissions on {}", path.display()))?;
    tmp.persist(path).map_err(|e| {
        anyhow::Error::new(e.error)
            .context(format!("failed to replace {} atomically", path.display()))
    })?;
    Ok(true)
}

fn shell_rc_candidates(env: &UninstallEnv) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(ref zdotdir) = env.zdotdir {
        candidates.push(zdotdir.join(".zshrc"));
    } else if let Some(ref home) = env.home_dir {
        candidates.push(home.join(".zshrc"));
    }
    if let Some(ref home) = env.home_dir {
        candidates.push(home.join(".bashrc"));
        candidates.push(home.join(".bash_profile"));
        candidates.push(home.join(".bash_login"));
        candidates.push(home.join(".profile"));
    }

    let mut seen = HashSet::new();
    candidates.retain(|p| seen.insert(p.clone()));
    candidates
}

fn fish_conf_candidates(env: &UninstallEnv) -> Vec<PathBuf> {
    let conf_dir = if let Some(ref xdg) = env.xdg_config_home {
        xdg.join("fish").join("conf.d")
    } else if let Some(ref home) = env.home_dir {
        home.join(".config").join("fish").join("conf.d")
    } else {
        return Vec::new();
    };
    vec![conf_dir.join("zz-shardc.fish"), conf_dir.join("shardc.fish")]
}

fn dir_would_be_empty(dir: &Path, removed_child: Option<&OsStr>) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        if Some(entry.file_name().as_os_str()) != removed_child {
            return false;
        }
    }
    true
}

fn remove_shim_and_empty_dirs(
    shim_dir: &Path,
    dry_run: bool,
    removed_paths: &mut Vec<String>,
) -> anyhow::Result<()> {
    let shim_cargo = shim_dir.join("cargo");
    let cargo_exists = shim_cargo.symlink_metadata().is_ok();
    if cargo_exists {
        if !dry_run {
            std::fs::remove_file(&shim_cargo).with_context(|| {
                format!("failed to remove cargo shim at {}", shim_cargo.display())
            })?;
        }
        removed_paths.push(shim_cargo.display().to_string());
    }

    let should_prune_shim_dir =
        cargo_exists || shim_dir.file_name() == Some(OsStr::new("shims"));
    if should_prune_shim_dir
        && shim_dir.is_dir()
        && dir_would_be_empty(
            shim_dir,
            if dry_run && cargo_exists {
                Some(OsStr::new("cargo"))
            } else {
                None
            },
        )
    {
        if !dry_run {
            std::fs::remove_dir(shim_dir).with_context(|| {
                format!("failed to remove empty shim directory {}", shim_dir.display())
            })?;
        }
        removed_paths.push(shim_dir.display().to_string());

        if let Some(parent) = shim_dir.parent()
            && parent.file_name() == Some(OsStr::new(".shardc"))
            && parent.is_dir()
            && dir_would_be_empty(parent, if dry_run { shim_dir.file_name() } else { None })
        {
            if !dry_run {
                std::fs::remove_dir(parent).with_context(|| {
                    format!("failed to remove empty directory {}", parent.display())
                })?;
            }
            removed_paths.push(parent.display().to_string());
        }
    }

    Ok(())
}

fn is_shardc_named_dir(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()) == Some("shardc")
}

fn remove_shardc_dir_if_safe(dir: &Path, dry_run: bool) -> anyhow::Result<bool> {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return Ok(false);
    };
    if !is_shardc_named_dir(dir) {
        tracing::warn!(
            path = %dir.display(),
            "refusing to remove directory not named 'shardc'"
        );
        return Ok(false);
    }
    if !dry_run {
        if meta.file_type().is_dir() {
            std::fs::remove_dir_all(dir)
                .with_context(|| format!("failed to remove directory {}", dir.display()))?;
        } else {
            std::fs::remove_file(dir)
                .with_context(|| format!("failed to remove {}", dir.display()))?;
        }
    }
    Ok(true)
}

async fn run_uninstall_with_env(
    opts: &UninstallOptions,
    env: UninstallEnv,
) -> anyhow::Result<UninstallJsonOutput> {
    let mut removed_paths = Vec::new();
    let mut cleaned_rc_files = Vec::new();
    let mut package_manager_note = None;

    // 1. Stop local daemon (force=true for uninstall; ignore if not running).
    let daemon_stopped = if opts.dry_run {
        false
    } else if let Some(ref socket_path) = env.daemon_socket_path {
        matches!(
            stop_daemon_at_socket(socket_path, true).await,
            Ok(StopDaemonOutcome::Stopped)
        )
    } else {
        false
    };

    // 2. Remove passive shim and empty ~/.shardc/shims / ~/.shardc directories.
    if let Some(ref shim_dir) = env.shim_dir {
        remove_shim_and_empty_dirs(shim_dir, opts.dry_run, &mut removed_paths)?;
    }

    // 3. Strip `# shardc` lines from shell rc files and remove Fish conf files.
    for rc_path in shell_rc_candidates(&env) {
        if clean_shell_rc_file(&rc_path, opts.dry_run)? {
            cleaned_rc_files.push(rc_path.display().to_string());
        }
    }
    for fish_path in fish_conf_candidates(&env) {
        if fish_path.is_file() {
            let content = std::fs::read_to_string(&fish_path).with_context(|| {
                format!("failed to read fish conf file {}", fish_path.display())
            })?;
            if content.contains("# shardc") {
                if !opts.dry_run {
                    std::fs::remove_file(&fish_path).with_context(|| {
                        format!("failed to remove fish conf file {}", fish_path.display())
                    })?;
                }
                removed_paths.push(fish_path.display().to_string());
            }
        }
    }

    // 4. Remove cache/data dir if named "shardc".
    if remove_shardc_dir_if_safe(&env.data_dir, opts.dry_run)? {
        removed_paths.push(env.data_dir.display().to_string());
    }

    // 5. Remove config dir (only when --purge) if named "shardc".
    if opts.purge
        && let Some(ref config_dir) = env.config_dir
        && config_dir != &env.data_dir
        && remove_shardc_dir_if_safe(config_dir, opts.dry_run)?
    {
        removed_paths.push(config_dir.display().to_string());
    }

    // 6. Remove shardc binary itself unless managed by Nix/Homebrew.
    if let Some(ref exe) = env.current_exe {
        let canonical_exe = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.clone());
        if let Some(pm) = detect_external_package_manager(&canonical_exe) {
            package_manager_note = Some(format_package_manager_note(pm));
        } else if canonical_exe.symlink_metadata().is_ok() {
            if !opts.dry_run {
                std::fs::remove_file(&canonical_exe).with_context(|| {
                    format!(
                        "failed to remove shardc binary at {}",
                        canonical_exe.display()
                    )
                })?;
            }
            removed_paths.push(canonical_exe.display().to_string());
        }
    }

    Ok(UninstallJsonOutput {
        dry_run: opts.dry_run,
        purge: opts.purge,
        daemon_stopped,
        removed_paths,
        cleaned_rc_files,
        package_manager_note,
    })
}

fn print_uninstall_output(output: &UninstallJsonOutput, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(output)?);
        return Ok(());
    }

    let action_prefix = if output.dry_run {
        "Would remove"
    } else {
        "Removed"
    };
    let rc_prefix = if output.dry_run {
        "Would clean PATH entry from"
    } else {
        "Cleaned PATH entry from"
    };

    if output.dry_run {
        println!("Dry run — no files were modified.");
    }

    if output.daemon_stopped {
        println!("Stopped local shardc daemon.");
    }
    for path in &output.removed_paths {
        println!("{action_prefix}: {path}");
    }
    for rc in &output.cleaned_rc_files {
        println!("{rc_prefix}: {rc}");
    }
    if let Some(ref note) = output.package_manager_note {
        println!("Note: {note}");
    }

    if !output.daemon_stopped
        && output.removed_paths.is_empty()
        && output.cleaned_rc_files.is_empty()
        && output.package_manager_note.is_none()
    {
        println!("Nothing to remove (shardc does not appear to be installed).");
    }

    let rc_touched = !output.cleaned_rc_files.is_empty()
        || output
            .removed_paths
            .iter()
            .any(|p| p.ends_with("shardc.fish"));
    if rc_touched && !output.dry_run {
        println!("Restart your shell to refresh PATH.");
    }

    Ok(())
}

/// Uninstalls `shardc`, removing the passive cargo shim, shell rc PATH entries,
/// cache/config directories (config only with `--purge`), local daemon, and binary.
pub async fn run_uninstall(
    cli_config_path: Option<&Path>,
    opts: UninstallOptions,
) -> anyhow::Result<()> {
    if !opts.yes && !opts.dry_run && !opts.json && std::io::stdin().is_terminal() {
        eprint!("Uninstall shardc? [y/N] ");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        let trimmed = answer.trim().to_ascii_lowercase();
        if trimmed != "y" && trimmed != "yes" {
            eprintln!("Aborted.");
            return Ok(());
        }
    }

    let env = UninstallEnv::from_system(cli_config_path);
    let output = run_uninstall_with_env(&opts, env).await?;
    print_uninstall_output(&output, opts.json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn strip_shardc_lines_preserves_other_rc_content() {
        let initial = "\
# Personal zshrc
export EDITOR=vim
export PATH=\"/home/user/.shardc/shims:/home/user/.local/bin:$PATH\" # shardc
# Keep comment mentioning shardc without marker
alias ll='ls -la'
export PATH=\"/custom/bin:$PATH\"   # shardc   
";
        let (stripped, changed) = strip_shardc_lines(initial);
        assert!(changed);
        let expected = "\
# Personal zshrc
export EDITOR=vim
# Keep comment mentioning shardc without marker
alias ll='ls -la'
";
        assert_eq!(stripped, expected);
        assert!(stripped.ends_with('\n'));

        // Idempotent: second pass makes no changes.
        let (again, changed_again) = strip_shardc_lines(&stripped);
        assert!(!changed_again);
        assert_eq!(again, expected);
    }

    #[tokio::test]
    async fn uninstall_plan_and_execution_in_temp_home() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let shim_dir = home.join(".shardc").join("shims");
        let shim_cargo = shim_dir.join("cargo");
        let cache_dir = home.join(".cache").join("shardc");
        let config_dir = home.join(".config").join("shardc");
        let fish_conf_dir = home.join(".config").join("fish").join("conf.d");
        let fish_conf = fish_conf_dir.join("zz-shardc.fish");
        let zshrc = home.join(".zshrc");
        let fake_bin = home.join(".local").join("bin").join("shardc");

        std::fs::create_dir_all(&shim_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&fish_conf_dir).unwrap();
        std::fs::create_dir_all(fake_bin.parent().unwrap()).unwrap();

        std::fs::write(&shim_cargo, "#!/bin/sh\nexec shardc cargo \"$@\"\n").unwrap();
        std::fs::write(cache_dir.join("update-check.json"), "{}").unwrap();
        std::fs::write(config_dir.join("shardc.toml"), "[client]\n").unwrap();
        std::fs::write(
            &fish_conf,
            "# shardc\nfish_add_path --prepend --path ~/.shardc/shims\n",
        )
        .unwrap();
        std::fs::write(
            &zshrc,
            "export FOO=bar\nexport PATH=\"$HOME/.shardc/shims:$PATH\" # shardc\nalias gs='git status'\n",
        )
        .unwrap();
        std::fs::set_permissions(&zshrc, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(&fake_bin, "fake-binary").unwrap();

        let make_env = || UninstallEnv {
            home_dir: Some(home.clone()),
            zdotdir: None,
            xdg_config_home: None,
            shim_dir: Some(shim_dir.clone()),
            data_dir: cache_dir.clone(),
            config_dir: Some(config_dir.clone()),
            daemon_socket_path: None,
            current_exe: Some(fake_bin.clone()),
        };

        // 1. Dry run: reports everything it would remove/clean without modifying any file.
        let dry_out = run_uninstall_with_env(
            &UninstallOptions {
                purge: false,
                yes: true,
                dry_run: true,
                json: false,
            },
            make_env(),
        )
        .await
        .unwrap();

        assert!(dry_out.dry_run);
        assert!(!dry_out.purge);
        assert!(!dry_out.daemon_stopped);
        assert_eq!(dry_out.cleaned_rc_files, vec![zshrc.display().to_string()]);
        assert!(dry_out.removed_paths.contains(&shim_cargo.display().to_string()));
        assert!(dry_out.removed_paths.contains(&shim_dir.display().to_string()));
        assert!(dry_out
            .removed_paths
            .contains(&home.join(".shardc").display().to_string()));
        assert!(dry_out.removed_paths.contains(&fish_conf.display().to_string()));
        assert!(dry_out.removed_paths.contains(&cache_dir.display().to_string()));
        assert!(dry_out.removed_paths.contains(&fake_bin.display().to_string()));
        assert!(!dry_out.removed_paths.contains(&config_dir.display().to_string()));

        // Verify nothing was modified on disk.
        assert!(shim_cargo.exists());
        assert!(fish_conf.exists());
        assert!(cache_dir.exists());
        assert!(config_dir.exists());
        assert!(fake_bin.exists());
        assert!(std::fs::read_to_string(&zshrc).unwrap().contains("# shardc"));

        // 2. Non-purge uninstall: removes shim, rc line, fish conf, cache, binary; keeps config_dir.
        let out = run_uninstall_with_env(
            &UninstallOptions {
                purge: false,
                yes: true,
                dry_run: false,
                json: false,
            },
            make_env(),
        )
        .await
        .unwrap();

        assert!(!out.dry_run);
        assert!(!out.purge);
        assert_eq!(out.cleaned_rc_files, vec![zshrc.display().to_string()]);
        assert!(!shim_cargo.exists());
        assert!(!shim_dir.exists());
        assert!(!home.join(".shardc").exists());
        assert!(!fish_conf.exists());
        assert!(!cache_dir.exists());
        assert!(!fake_bin.exists());
        assert!(config_dir.join("shardc.toml").exists());

        let updated_zshrc = std::fs::read_to_string(&zshrc).unwrap();
        assert_eq!(updated_zshrc, "export FOO=bar\nalias gs='git status'\n");
        let mode = std::fs::metadata(&zshrc).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);

        // 3. Purge uninstall: also removes config_dir.
        let purge_out = run_uninstall_with_env(
            &UninstallOptions {
                purge: true,
                yes: true,
                dry_run: false,
                json: false,
            },
            make_env(),
        )
        .await
        .unwrap();

        assert!(purge_out.purge);
        assert!(purge_out.removed_paths.contains(&config_dir.display().to_string()));
        assert!(!config_dir.exists());
    }

    #[tokio::test]
    async fn refuses_to_remove_non_shardc_named_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let custom_dir = tmp.path().join("important-user-dir");
        std::fs::create_dir_all(&custom_dir).unwrap();
        let sentinel = custom_dir.join("keep.txt");
        std::fs::write(&sentinel, "do not delete").unwrap();

        let removed = remove_shardc_dir_if_safe(&custom_dir, false).unwrap();
        assert!(!removed);
        assert!(sentinel.exists());

        let out = run_uninstall_with_env(
            &UninstallOptions {
                purge: true,
                yes: true,
                dry_run: false,
                json: false,
            },
            UninstallEnv {
                home_dir: None,
                zdotdir: None,
                xdg_config_home: None,
                shim_dir: None,
                data_dir: custom_dir.clone(),
                config_dir: Some(custom_dir.clone()),
                daemon_socket_path: None,
                current_exe: None,
            },
        )
        .await
        .unwrap();

        assert!(!out.removed_paths.contains(&custom_dir.display().to_string()));
        assert!(sentinel.exists());
    }

    #[tokio::test]
    async fn externally_managed_binary_is_preserved_with_note() {
        let tmp = tempfile::tempdir().unwrap();
        let brew_bin = tmp.path().join("opt").join("homebrew").join("bin").join("shardc");
        std::fs::create_dir_all(brew_bin.parent().unwrap()).unwrap();
        std::fs::write(&brew_bin, "brew-binary").unwrap();

        let out = run_uninstall_with_env(
            &UninstallOptions {
                purge: false,
                yes: true,
                dry_run: false,
                json: false,
            },
            UninstallEnv {
                home_dir: None,
                zdotdir: None,
                xdg_config_home: None,
                shim_dir: None,
                data_dir: tmp.path().join("nonexistent").join("shardc"),
                config_dir: None,
                daemon_socket_path: None,
                current_exe: Some(brew_bin.clone()),
            },
        )
        .await
        .unwrap();

        assert!(brew_bin.exists());
        assert!(!out.removed_paths.contains(&brew_bin.display().to_string()));
        assert_eq!(
            out.package_manager_note.as_deref(),
            Some("Binary is managed by Homebrew; run 'brew uninstall shardc' to remove it.")
        );
    }
}
