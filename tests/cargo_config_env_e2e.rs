#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use tempfile::TempDir;
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

struct ConfigEnvTestEnv {
    _root: TempDir,
    cargo_home: PathBuf,
    xdg_config_home: PathBuf,
    xdg_cache_home: PathBuf,
    xdg_runtime_dir: PathBuf,
    ws_dir: PathBuf,
    cfg_path: PathBuf,
}

impl Drop for ConfigEnvTestEnv {
    fn drop(&mut self) {
        let shardc_runtime = self.xdg_runtime_dir.join("shardc");
        let Ok(entries) = fs::read_dir(&shardc_runtime) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("sock") {
                send_sync_daemon_shutdown(&path);
            }
        }
    }
}

impl ConfigEnvTestEnv {
    fn new() -> Self {
        let root = TempDir::new().expect("create temp root");
        let cargo_home = root.path().join("cargo_home");
        let xdg_config_home = root.path().join("xdg_config");
        let xdg_cache_home = root.path().join("xdg_cache");
        let xdg_runtime_dir = root.path().join("xdg_runtime");
        let ws_dir = root.path().join("ws");

        for dir in [
            &cargo_home,
            &xdg_config_home,
            &xdg_cache_home,
            &xdg_runtime_dir,
            &ws_dir,
        ] {
            fs::create_dir_all(dir).expect("create test directory");
        }
        fs::set_permissions(&xdg_runtime_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 xdg_runtime_dir");

        let cfg_path = xdg_config_home.join("shardc").join("config.toml");
        if let Some(parent) = cfg_path.parent() {
            fs::create_dir_all(parent).expect("create config parent dir");
        }
        fs::write(
            &cfg_path,
            "[client]\ncoordinator_url = \"http://127.0.0.1:9\"\nthin_target = true\ndaemon_idle_timeout_secs = 2\n",
        )
        .expect("write client config.toml");

        Self {
            _root: root,
            cargo_home,
            xdg_config_home,
            xdg_cache_home,
            xdg_runtime_dir,
            ws_dir,
            cfg_path,
        }
    }

    fn expected_rustdoc_wrapper(&self) -> PathBuf {
        self.xdg_cache_home
            .join("shardc")
            .join("client")
            .join("bin")
            .join("shardc-rustdoc")
    }

    fn install_fake_cargo(&self) -> PathBuf {
        let fake_bin_dir = self._root.path().join("fake_bin");
        fs::create_dir_all(&fake_bin_dir).expect("create fake_bin dir");
        let target_dir = self.ws_dir.join("target");
        let script = format!(
            "#!/bin/sh\n\
if [ \"$1\" = \"metadata\" ]; then\n\
  printf '{{\"target_directory\":\"{}\"}}\\n'\n\
  exit 0\n\
fi\n\
printf 'REAL_CARGO_ARGS=%s\\n' \"$*\"\n\
printf 'CARGO_TARGET_DIR=%s\\n' \"${{CARGO_TARGET_DIR:-}}\"\n\
printf 'RUSTDOC=%s\\n' \"${{RUSTDOC:-}}\"\n\
printf 'SHARDC_REAL_RUSTDOC=%s\\n' \"${{SHARDC_REAL_RUSTDOC:-}}\"\n",
            target_dir.display()
        );
        let fake_cargo = fake_bin_dir.join("cargo");
        fs::write(&fake_cargo, script).expect("write fake cargo");
        fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 fake cargo");
        fake_bin_dir
    }

    /// Builds a `shardc` command with all `CARGO_*` / `SHARDC_*` / compiler env vars scrubbed,
    /// isolated XDG/CARGO_HOME dirs, and inherited `PATH` and `HOME` preserved.
    fn shardc_command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(&self.ws_dir);

        for key in [
            "RUSTDOC",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "RUSTFLAGS",
            "RUSTC",
            "RUSTUP_TOOLCHAIN",
            "ZERO_AR_DATE",
            "SOURCE_DATE_EPOCH",
        ] {
            cmd.env_remove(key);
        }
        for (key, _) in std::env::vars_os() {
            if let Some(s) = key.to_str()
                && (s.starts_with("CARGO_") || s.starts_with("SHARDC_"))
            {
                cmd.env_remove(&key);
            }
        }

        cmd.env("CARGO_HOME", &self.cargo_home)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("XDG_CACHE_HOME", &self.xdg_cache_home)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime_dir)
            .arg("--config")
            .arg(&self.cfg_path)
            .args(args);
        cmd
    }

    async fn shutdown_daemons(&self) {
        let shardc_runtime = self.xdg_runtime_dir.join("shardc");
        let Ok(entries) = fs::read_dir(&shardc_runtime) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("sock") {
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    DaemonClient::for_socket(path).shutdown(),
                )
                .await;
            }
        }
    }
}

fn send_sync_daemon_shutdown(socket_path: &Path) {
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(socket_path) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let Ok(payload) = serde_json::to_vec(&DaemonRequest::Shutdown) else {
        return;
    };
    let Ok(len) = u32::try_from(payload.len()) else {
        return;
    };
    if stream.write_all(&len.to_be_bytes()).is_err() {
        return;
    }
    if stream.write_all(&payload).is_err() {
        return;
    }
    let _ = stream.flush();
    let mut ack = [0u8; 64];
    let _ = stream.read(&mut ack);
}

async fn run_cmd(cmd: Command) -> Output {
    tokio::process::Command::from(cmd)
        .output()
        .await
        .expect("spawn command")
}

fn assert_exit_zero(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn parse_kv_stdout(out: &Output, context: &str) -> BTreeMap<String, String> {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut kv = BTreeMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.to_string(), v.to_string());
        }
    }
    assert!(
        kv.contains_key("REAL_CARGO_ARGS"),
        "{context}: fake cargo output missing REAL_CARGO_ARGS:\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stderr),
    );
    kv
}

fn path_with_prepended_dir(dir: &Path) -> std::ffi::OsString {
    let mut paths = vec![dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).expect("join PATH")
}

#[tokio::test]
async fn cargo_test_does_not_leak_cargo_target_dir_or_rustdoc_env_and_uses_thin_target_dir() {
    let env = ConfigEnvTestEnv::new();
    fs::create_dir_all(env.ws_dir.join("src")).expect("create src dir");
    fs::write(
        env.ws_dir.join("Cargo.toml"),
        "[package]\nname = \"env_hygiene_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        env.ws_dir.join("src/lib.rs"),
        r#"#[cfg(test)]
mod tests {
    #[test]
    fn no_leaked_cargo_target_dir_or_rustdoc_env() {
        assert!(
            std::env::var_os("CARGO_TARGET_DIR").is_none(),
            "CARGO_TARGET_DIR leaked into test binary: {:?}",
            std::env::var_os("CARGO_TARGET_DIR"),
        );
        assert!(
            std::env::var_os("RUSTDOC").is_none(),
            "RUSTDOC leaked into test binary: {:?}",
            std::env::var_os("RUSTDOC"),
        );
    }
}
"#,
    )
    .expect("write src/lib.rs");

    let cmd = env.shardc_command(&["cargo", "test", "--", "--nocapture"]);
    let out = run_cmd(cmd).await;
    assert_exit_zero(&out, "shardc cargo test -- --nocapture");

    let thin_target_dir = env.ws_dir.join("target").join("shardc");
    assert!(
        thin_target_dir.is_dir(),
        "expected thin ./target target dir {} to exist",
        thin_target_dir.display()
    );
    let has_artifact = WalkDir::new(&thin_target_dir)
        .into_iter()
        .filter_map(Result::ok)
        .any(|entry| entry.file_type().is_file());
    assert!(
        has_artifact,
        "expected build artifacts inside {}",
        thin_target_dir.display()
    );
    assert!(
        !env.ws_dir.join("target").join("debug").exists(),
        "did not expect default target/debug to be populated"
    );

    env.shutdown_daemons().await;
}

#[tokio::test]
async fn cargo_external_subcommand_uses_env_fallback_and_legacy_rustdoc_env_is_preserved() {
    let env = ConfigEnvTestEnv::new();
    let fake_bin_dir = env.install_fake_cargo();
    let fake_path = path_with_prepended_dir(&fake_bin_dir);
    let expected_thin_target_dir = env.ws_dir.join("target").join("shardc");
    let expected_thin_target_str = expected_thin_target_dir.to_string_lossy().into_owned();
    let expected_wrapper = env.expected_rustdoc_wrapper();
    let expected_wrapper_str = expected_wrapper.to_string_lossy().into_owned();

    // Sub-case 1: external subcommand uses env fallback and does not inject --config.
    let mut cmd1 = env.shardc_command(&["cargo", "fakeext", "--flag"]);
    cmd1.env("PATH", &fake_path);
    let out1 = run_cmd(cmd1).await;
    assert_exit_zero(&out1, "external subcommand");
    let kv1 = parse_kv_stdout(&out1, "external subcommand");
    assert_eq!(
        kv1.get("REAL_CARGO_ARGS").map(String::as_str),
        Some("fakeext --flag")
    );
    assert_eq!(
        kv1.get("CARGO_TARGET_DIR").map(String::as_str),
        Some(expected_thin_target_str.as_str())
    );
    assert!(
        kv1.get("RUSTDOC")
            .is_some_and(|v| v.ends_with("shardc-rustdoc")),
        "expected RUSTDOC ending in shardc-rustdoc in {kv1:?}"
    );

    // Sub-case 2: legacy RUSTDOC env on built-in subcommand preserves env wrapping while target-dir uses --config.
    let mut cmd2 = env.shardc_command(&["cargo", "build"]);
    cmd2.env("PATH", &fake_path).env("RUSTDOC", "/usr/bin/env");
    let out2 = run_cmd(cmd2).await;
    assert_exit_zero(&out2, "legacy RUSTDOC env");
    let kv2 = parse_kv_stdout(&out2, "legacy RUSTDOC env");
    let args2 = kv2.get("REAL_CARGO_ARGS").map(String::as_str).unwrap_or("");
    assert!(
        args2.contains("--config build.target-dir="),
        "expected --config build.target-dir= in {args2:?}"
    );
    assert!(
        !args2.contains("build.rustdoc="),
        "did not expect build.rustdoc= in {args2:?}"
    );
    assert_eq!(kv2.get("CARGO_TARGET_DIR").map(String::as_str), Some(""));
    assert_eq!(
        kv2.get("SHARDC_REAL_RUSTDOC").map(String::as_str),
        Some("/usr/bin/env")
    );
    assert!(
        kv2.get("RUSTDOC")
            .is_some_and(|v| v.ends_with("shardc-rustdoc")),
        "expected RUSTDOC ending in shardc-rustdoc in {kv2:?}"
    );

    // Sub-case 3a: Case B leading `--config build.rustdoc="..."` with RUSTDOC unset.
    let mut cmd3a = env.shardc_command(&[
        "cargo",
        "--config",
        "build.rustdoc=\"/usr/bin/env\"",
        "build",
    ]);
    cmd3a.env("PATH", &fake_path);
    let out3a = run_cmd(cmd3a).await;
    assert_exit_zero(&out3a, "leading --config build.rustdoc");
    let kv3a = parse_kv_stdout(&out3a, "leading --config build.rustdoc");
    assert_eq!(kv3a.get("RUSTDOC").map(String::as_str), Some(""));
    assert_eq!(
        kv3a.get("SHARDC_REAL_RUSTDOC").map(String::as_str),
        Some("/usr/bin/env")
    );
    let args3a = kv3a
        .get("REAL_CARGO_ARGS")
        .map(String::as_str)
        .unwrap_or("");
    let injected_rustdoc_flag = format!("--config build.rustdoc=\"{expected_wrapper_str}\"");
    let user_pos = args3a
        .find("--config build.rustdoc=\"/usr/bin/env\"")
        .expect("user --config present");
    let injected_pos = args3a
        .find(&injected_rustdoc_flag)
        .expect("injected --config build.rustdoc present");
    let build_pos = args3a.rfind(" build").expect("build subcommand present");
    assert!(
        user_pos < injected_pos && injected_pos < build_pos,
        "expected injected rustdoc config after user --config and before build in {args3a:?}"
    );

    // Sub-case 3b: Case B CARGO_BUILD_RUSTDOC with RUSTDOC unset.
    let mut cmd3b = env.shardc_command(&["cargo", "build"]);
    cmd3b
        .env("PATH", &fake_path)
        .env("CARGO_BUILD_RUSTDOC", "/usr/bin/env");
    let out3b = run_cmd(cmd3b).await;
    assert_exit_zero(&out3b, "CARGO_BUILD_RUSTDOC");
    let kv3b = parse_kv_stdout(&out3b, "CARGO_BUILD_RUSTDOC");
    assert_eq!(kv3b.get("RUSTDOC").map(String::as_str), Some(""));
    assert_eq!(
        kv3b.get("SHARDC_REAL_RUSTDOC").map(String::as_str),
        Some("/usr/bin/env")
    );
    let args3b = kv3b
        .get("REAL_CARGO_ARGS")
        .map(String::as_str)
        .unwrap_or("");
    assert!(
        args3b.contains(&injected_rustdoc_flag),
        "expected {injected_rustdoc_flag:?} in {args3b:?}"
    );

    env.shutdown_daemons().await;
}

#[tokio::test]
async fn cargo_non_project_help_skips_rustdoc_config_and_env_injection() {
    let env = ConfigEnvTestEnv::new();
    let fake_bin_dir = env.install_fake_cargo();
    let fake_path = path_with_prepended_dir(&fake_bin_dir);

    let mut cmd = env.shardc_command(&["cargo", "--help"]);
    cmd.env("PATH", &fake_path);
    let out = run_cmd(cmd).await;
    assert_exit_zero(&out, "shardc cargo --help");
    let kv = parse_kv_stdout(&out, "shardc cargo --help");
    assert_eq!(kv.get("REAL_CARGO_ARGS").map(String::as_str), Some("--help"));
    assert_eq!(kv.get("CARGO_TARGET_DIR").map(String::as_str), Some(""));
    assert_eq!(kv.get("RUSTDOC").map(String::as_str), Some(""));

    env.shutdown_daemons().await;
}

#[tokio::test]
async fn cargo_config_after_subcommand_preserves_thin_target_dir_and_rustdoc_override() {
    // (a) Real cargo build with post-subcommand `--config profile.dev.opt-level=1` still
    // writes artifacts into `target/shardc`, not `target/debug`.
    let env = ConfigEnvTestEnv::new();
    fs::create_dir_all(env.ws_dir.join("src")).expect("create src dir");
    fs::write(
        env.ws_dir.join("Cargo.toml"),
        "[package]\nname = \"post_config_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(env.ws_dir.join("src/lib.rs"), "pub fn probe() -> u32 { 42 }\n")
        .expect("write src/lib.rs");

    let cmd_a = env.shardc_command(&["cargo", "build", "--config", "profile.dev.opt-level=1"]);
    let out_a = run_cmd(cmd_a).await;
    assert_exit_zero(&out_a, "shardc cargo build --config profile.dev.opt-level=1");

    let thin_target_dir = env.ws_dir.join("target").join("shardc");
    assert!(
        thin_target_dir.is_dir(),
        "expected thin ./target/shardc dir {} to exist",
        thin_target_dir.display()
    );
    let has_artifact = WalkDir::new(&thin_target_dir)
        .into_iter()
        .filter_map(Result::ok)
        .any(|entry| entry.file_type().is_file());
    assert!(
        has_artifact,
        "expected build artifacts inside {}",
        thin_target_dir.display()
    );
    assert!(
        !env.ws_dir.join("target").join("debug").exists(),
        "did not expect default target/debug to be populated"
    );

    // (b) Fake-cargo harness verifying post-subcommand `--config build.rustdoc="/usr/bin/env"`
    // populates SHARDC_REAL_RUSTDOC and orders:
    // build.target-dir < user build.rustdoc < injected build.rustdoc < build.
    let fake_bin_dir = env.install_fake_cargo();
    let fake_path = path_with_prepended_dir(&fake_bin_dir);
    let expected_wrapper_str = env
        .expected_rustdoc_wrapper()
        .to_string_lossy()
        .into_owned();

    let mut cmd_b = env.shardc_command(&[
        "cargo",
        "build",
        "--config",
        "build.rustdoc=\"/usr/bin/env\"",
    ]);
    cmd_b.env("PATH", &fake_path);
    let out_b = run_cmd(cmd_b).await;
    assert_exit_zero(&out_b, "post-subcommand --config build.rustdoc");
    let kv_b = parse_kv_stdout(&out_b, "post-subcommand --config build.rustdoc");
    assert_eq!(kv_b.get("RUSTDOC").map(String::as_str), Some(""));
    assert_eq!(
        kv_b.get("SHARDC_REAL_RUSTDOC").map(String::as_str),
        Some("/usr/bin/env")
    );
    let args_b = kv_b
        .get("REAL_CARGO_ARGS")
        .map(String::as_str)
        .unwrap_or("");
    let target_dir_pos = args_b
        .find("--config build.target-dir=")
        .expect("injected build.target-dir present");
    let user_pos = args_b
        .find("--config build.rustdoc=\"/usr/bin/env\"")
        .expect("user --config build.rustdoc present");
    let injected_rustdoc_flag = format!("--config build.rustdoc=\"{expected_wrapper_str}\"");
    let injected_pos = args_b
        .find(&injected_rustdoc_flag)
        .expect("injected --config build.rustdoc present");
    let build_pos = args_b.rfind(" build").expect("build subcommand present");
    assert!(
        target_dir_pos < user_pos && user_pos < injected_pos && injected_pos < build_pos,
        "expected order build.target-dir < user build.rustdoc < injected build.rustdoc < build in {args_b:?}"
    );

    env.shutdown_daemons().await;
}
