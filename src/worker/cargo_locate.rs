use std::path::{Path, PathBuf};

use anyhow::Context as _;

pub const CARGO_LOCATE_BIN_NAME: &str = "shardc-cargo-locate";

/// Atomically creates or updates `<canonical_bin_dir>/shardc-cargo-locate` -> absolutized `self_exe`.
pub fn ensure_cargo_locate_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf> {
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
            .context("failed to read current_dir for cargo-locate symlink")?
            .join(self_exe)
    } else {
        self_exe.to_path_buf()
    };

    let link_path = canonical_bin_dir.join(CARGO_LOCATE_BIN_NAME);
    if std::fs::read_link(&link_path).ok().as_deref() == Some(abs_self_exe.as_path()) {
        return Ok(link_path);
    }

    let tmp_path = canonical_bin_dir.join(format!(
        ".{CARGO_LOCATE_BIN_NAME}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::os::unix::fs::symlink(&abs_self_exe, &tmp_path).with_context(|| {
        format!(
            "failed to create temporary cargo-locate symlink {} -> {}",
            tmp_path.display(),
            abs_self_exe.display()
        )
    })?;
    if let Err(err) = std::fs::rename(&tmp_path, &link_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to install cargo-locate symlink {} -> {}",
                link_path.display(),
                abs_self_exe.display()
            )
        });
    }
    Ok(link_path)
}

fn parse_message_format(val: &str) -> Result<bool, String> {
    match val {
        "plain" => Ok(true),
        "json" => Ok(false),
        other => Err(format!(
            "{CARGO_LOCATE_BIN_NAME}: unsupported --message-format value: {other}"
        )),
    }
}

#[cfg(test)]
fn resolve_locate_project(args: &[String], cwd: &Path) -> Result<String, String> {
    resolve_locate_project_with_env(args, cwd, None)
}

fn resolve_locate_project_with_env(
    args: &[String],
    cwd: &Path,
    manifest_dir_env: Option<&Path>,
) -> Result<String, String> {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--quiet" | "-q" | "--offline" | "--frozen" | "--locked" => {
                i += 1;
            }
            s if s.starts_with("--color=") => {
                i += 1;
            }
            "--color" => {
                if i + 1 >= args.len() {
                    return Err("error: argument to '--color' is missing".to_string());
                }
                i += 2;
            }
            _ => break,
        }
    }

    let Some(subcmd) = args.get(i) else {
        return Err(format!("{CARGO_LOCATE_BIN_NAME}: missing cargo subcommand"));
    };
    if subcmd != "locate-project" {
        return Err(format!(
            "{CARGO_LOCATE_BIN_NAME}: unsupported cargo subcommand: {subcmd}"
        ));
    }
    i += 1;

    let mut workspace = false;
    let mut plain = false;
    let mut manifest_path: Option<PathBuf> = None;

    while i < args.len() {
        match args[i].as_str() {
            "--workspace" => {
                workspace = true;
                i += 1;
            }
            "--offline" | "--frozen" | "--locked" | "--quiet" | "-q" => {
                i += 1;
            }
            s if s.starts_with("--color=") => {
                i += 1;
            }
            "--color" => {
                if i + 1 >= args.len() {
                    return Err("error: argument to '--color' is missing".to_string());
                }
                i += 2;
            }
            "--message-format" => {
                if i + 1 >= args.len() {
                    return Err("error: argument to '--message-format' is missing".to_string());
                }
                plain = parse_message_format(&args[i + 1])?;
                i += 2;
            }
            s if let Some(val) = s.strip_prefix("--message-format=") => {
                plain = parse_message_format(val)?;
                i += 1;
            }
            "--manifest-path" => {
                if i + 1 >= args.len() {
                    return Err("error: argument to '--manifest-path' is missing".to_string());
                }
                manifest_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            s if let Some(val) = s.strip_prefix("--manifest-path=") => {
                manifest_path = Some(PathBuf::from(val));
                i += 1;
            }
            other => {
                return Err(format!(
                    "{CARGO_LOCATE_BIN_NAME}: unsupported argument: {other}"
                ));
            }
        }
    }

    // NEVER call `std::fs::canonicalize`: non-ns workspace layout symlinks
    // `<job_dir>/ws/<rel> -> ../../src`, so canonicalize would jump into `<job_dir>/src`
    // and miss `<job_dir>/ws/Cargo.toml`.
    let norm_cwd = crate::client::classify::lexical_normalize(cwd);
    let base_dir = if norm_cwd == Path::new(crate::action_key::CANONICAL_SRC_DIR)
        && let Some(mdir) = manifest_dir_env
        && mdir.is_absolute()
    {
        let norm_mdir = crate::client::classify::lexical_normalize(mdir);
        if !norm_mdir.starts_with(Path::new(crate::proto::CANONICAL_PREFIX)) {
            norm_mdir
        } else {
            norm_cwd
        }
    } else {
        norm_cwd
    };

    let start_dir = if let Some(p) = manifest_path {
        if p.as_os_str().is_empty() {
            return Err("error: manifest path is empty".to_string());
        }
        let resolved = if p.is_absolute() {
            p
        } else {
            base_dir.join(p)
        };
        let norm = crate::client::classify::lexical_normalize(&resolved);
        if !norm.exists() {
            return Err(format!(
                "error: manifest path `{}` does not exist",
                norm.display()
            ));
        }
        if norm.is_file() {
            norm.parent().unwrap_or(&norm).to_path_buf()
        } else {
            norm
        }
    } else {
        base_dir
    };

    let mut nearest_manifest: Option<PathBuf> = None;
    let mut workspace_manifest: Option<PathBuf> = None;
    for dir in start_dir.ancestors() {
        let candidate = dir.join("Cargo.toml");
        if !candidate.is_file() {
            continue;
        }
        if nearest_manifest.is_none() {
            nearest_manifest = Some(candidate.clone());
        }
        if !workspace {
            break;
        }
        if let Ok(contents) = std::fs::read_to_string(&candidate)
            && let Ok(val) = toml::from_str::<toml::Value>(&contents)
            && val.get("workspace").is_some_and(toml::Value::is_table)
        {
            workspace_manifest = Some(candidate);
            break;
        }
    }

    let found = if workspace {
        workspace_manifest.or(nearest_manifest)
    } else {
        nearest_manifest
    };

    let Some(found) = found else {
        return Err(format!(
            "error: could not find Cargo.toml in `{}` or any parent directory",
            start_dir.display()
        ));
    };

    if plain {
        Ok(found.display().to_string())
    } else {
        Ok(serde_json::json!({ "root": found.to_string_lossy() }).to_string())
    }
}

/// Entry point invoked synchronously from `main.rs` when `argv[0]` is `shardc-cargo-locate`.
pub fn run_cargo_locate_from_args(args: &[String]) -> i32 {
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(err) => {
            eprintln!("{CARGO_LOCATE_BIN_NAME}: failed to read current directory: {err}");
            return 101;
        }
    };
    let manifest_dir_env = std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from);
    match resolve_locate_project_with_env(args, &cwd, manifest_dir_env.as_deref()) {
        Ok(out) => {
            println!("{out}");
            0
        }
        Err(err) => {
            eprintln!("{err}");
            101
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sargs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn locate_project_workspace_plain_and_json_formats() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let member = ws.join("crates/member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/member\"]\n")
            .unwrap();
        std::fs::write(
            member.join("Cargo.toml"),
            "[package]\nname = \"member\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let expected_ws = ws.join("Cargo.toml");
        let manifest_arg = format!("--manifest-path={}", member.join("Cargo.toml").display());

        let plain = resolve_locate_project(
            &sargs(&["locate-project", "--workspace", "--message-format=plain", &manifest_arg]),
            tmp.path(),
        )
        .unwrap();
        assert_eq!(plain, expected_ws.display().to_string());

        let json = resolve_locate_project(
            &sargs(&["--quiet", "locate-project", "--workspace", "--manifest-path", &member.join("Cargo.toml").to_string_lossy()]),
            tmp.path(),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["root"], expected_ws.to_string_lossy().as_ref());
    }

    #[test]
    fn locate_project_preserves_symlinked_non_ns_workspace_layout() {
        let tmp = TempDir::new().unwrap();
        let job_dir = tmp.path().join("job");
        let src_dir = job_dir.join("src");
        let ws_dir = job_dir.join("ws");
        let crates_dir = ws_dir.join("crates");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&crates_dir).unwrap();

        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/consumer\"]\n",
        )
        .unwrap();
        std::fs::write(
            src_dir.join("Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../../src", crates_dir.join("consumer")).unwrap();

        let member_manifest = crates_dir.join("consumer/Cargo.toml");
        let plain = resolve_locate_project(
            &sargs(&[
                "locate-project",
                "--workspace",
                "--message-format=plain",
                "--manifest-path",
                member_manifest.to_str().unwrap(),
            ]),
            &ws_dir,
        )
        .unwrap();
        assert_eq!(plain, ws_dir.join("Cargo.toml").display().to_string());
    }

    #[test]
    fn locate_project_without_workspace_flag_returns_member_manifest() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let member = ws.join("crates/member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(ws.join("Cargo.toml"), "[workspace]\n").unwrap();
        let member_manifest = member.join("Cargo.toml");
        std::fs::write(&member_manifest, "[package]\nname = \"member\"\n").unwrap();

        let plain = resolve_locate_project(
            &sargs(&["locate-project", "--message-format=plain"]),
            &member,
        )
        .unwrap();
        assert_eq!(plain, member_manifest.display().to_string());
    }

    #[test]
    fn locate_project_workspace_falls_back_to_member_when_no_workspace_header() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("standalone");
        std::fs::create_dir_all(&pkg).unwrap();
        let pkg_manifest = pkg.join("Cargo.toml");
        std::fs::write(&pkg_manifest, "[package]\nname = \"standalone\"\n").unwrap();

        let plain = resolve_locate_project(
            &sargs(&["locate-project", "--workspace", "--message-format=plain"]),
            &pkg,
        )
        .unwrap();
        assert_eq!(plain, pkg_manifest.display().to_string());
    }

    #[test]
    fn locate_project_ignores_workspace_in_comments_and_rejects_unknown_subcommand_or_missing_values() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let member = ws.join("crates/member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(ws.join("Cargo.toml"), "[workspace]\n").unwrap();
        let member_manifest = member.join("Cargo.toml");
        std::fs::write(
            &member_manifest,
            "# [workspace]\n[package]\nname = \"member\"\n",
        )
        .unwrap();

        // Comment `# [workspace]` in member Cargo.toml must NOT stop the walk.
        let plain = resolve_locate_project(
            &sargs(&["locate-project", "--workspace", "--message-format=plain"]),
            &member,
        )
        .unwrap();
        assert_eq!(plain, ws.join("Cargo.toml").display().to_string());

        // Unsupported subcommand
        let err = resolve_locate_project(&sargs(&["metadata"]), tmp.path()).unwrap_err();
        assert!(err.contains("unsupported cargo subcommand: metadata"), "got: {err}");

        // Missing value for global --color
        let err = resolve_locate_project(&sargs(&["--color"]), tmp.path()).unwrap_err();
        assert!(err.contains("missing"), "got: {err}");

        // Missing value for --manifest-path
        let err = resolve_locate_project(&sargs(&["locate-project", "--manifest-path"]), tmp.path())
            .unwrap_err();
        assert!(err.contains("missing"), "got: {err}");

        // Missing value for --message-format
        let err =
            resolve_locate_project(&sargs(&["locate-project", "--message-format"]), tmp.path())
                .unwrap_err();
        assert!(err.contains("missing"), "got: {err}");

        // Unknown --message-format value
        let err = resolve_locate_project(
            &sargs(&["locate-project", "--message-format=xml"]),
            tmp.path(),
        )
        .unwrap_err();
        assert!(err.contains("unsupported --message-format"), "got: {err}");

        // Non-existent manifest path
        let missing = tmp.path().join("does-not-exist/Cargo.toml");
        let err = resolve_locate_project(
            &sargs(&[
                "locate-project",
                "--manifest-path",
                missing.to_str().unwrap(),
            ]),
            tmp.path(),
        )
        .unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn locate_project_falls_back_to_cargo_manifest_dir_when_cwd_is_canonical_src() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let member = ws.join("crates/core");
        std::fs::create_dir_all(&member).unwrap();
        let ws_manifest = ws.join("Cargo.toml");
        std::fs::write(
            &ws_manifest,
            "[workspace]\nmembers = [\"crates/core\"]\n",
        )
        .unwrap();
        std::fs::write(
            member.join("Cargo.toml"),
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let canonical_src = Path::new(crate::action_key::CANONICAL_SRC_DIR);

        // 1. Absent --manifest-path with cwd == /__shardc__/src uses CARGO_MANIFEST_DIR.
        let plain_absent = resolve_locate_project_with_env(
            &sargs(&["locate-project", "--workspace", "--message-format=plain"]),
            canonical_src,
            Some(&member),
        )
        .unwrap();
        assert_eq!(plain_absent, ws_manifest.display().to_string());

        // 2. Relative --manifest-path Cargo.toml with cwd == /__shardc__/src/ resolves relative to CARGO_MANIFEST_DIR.
        let plain_rel = resolve_locate_project_with_env(
            &sargs(&[
                "locate-project",
                "--workspace",
                "--message-format=plain",
                "--manifest-path",
                "Cargo.toml",
            ]),
            &canonical_src.join("."),
            Some(&member),
        )
        .unwrap();
        assert_eq!(plain_rel, ws_manifest.display().to_string());

        // 3. Canonical CARGO_MANIFEST_DIR (e.g. /__shardc__/ws/crates/core or /__shardc__/src) is NOT accepted as fallback.
        for canonical_mdir in [
            Path::new("/__shardc__/src"),
            Path::new("/__shardc__/ws"),
            Path::new("/__shardc__/ws/crates/core"),
            Path::new("/__shardc__/other/../ws/crates/core"),
        ] {
            let err = resolve_locate_project_with_env(
                &sargs(&["locate-project", "--workspace", "--message-format=plain"]),
                canonical_src,
                Some(canonical_mdir),
            )
            .unwrap_err();
            assert!(
                err.contains("could not find Cargo.toml"),
                "expected canonical mdir {canonical_mdir:?} not to be used, got: {err}"
            );
        }

        // 4. Relative CARGO_MANIFEST_DIR is ignored.
        let err_rel_mdir = resolve_locate_project_with_env(
            &sargs(&["locate-project", "--workspace", "--message-format=plain"]),
            canonical_src,
            Some(Path::new("crates/core")),
        )
        .unwrap_err();
        assert!(err_rel_mdir.contains("could not find Cargo.toml"));

        // 5. Non-/__shardc__/src cwd ignores CARGO_MANIFEST_DIR and resolves from cwd.
        let other_dir = tmp.path().join("other");
        std::fs::create_dir_all(&other_dir).unwrap();
        let err_other_cwd = resolve_locate_project_with_env(
            &sargs(&["locate-project", "--workspace", "--message-format=plain"]),
            &other_dir,
            Some(&member),
        )
        .unwrap_err();
        assert!(err_other_cwd.contains("could not find Cargo.toml"));
    }
}
