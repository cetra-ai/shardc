#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use shardc::client::daemon::DaemonClient;
use tempfile::TempDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

const FAKE_CARGO_SCRIPT: &str = "\
#!/bin/sh
printf 'REAL_CARGO_ARGS=%s\\n' \"$*\"
printf 'SHIM_ACTIVE=%s\\n' \"${SHARDC_CARGO_SHIM_ACTIVE:-}\"
printf 'RUSTC_WRAPPER=%s\\n' \"${RUSTC_WRAPPER:-}\"
printf 'SHARDC_THIN_TARGET=%s\\n' \"${SHARDC_THIN_TARGET:-}\"
printf 'CARGO_INCREMENTAL=%s\\n' \"${CARGO_INCREMENTAL:-}\"
printf 'SHARDC_AUTH_TOKEN=%s\\n' \"${SHARDC_AUTH_TOKEN:-}\"
printf 'CARGO_TARGET_DIR=%s\\n' \"${CARGO_TARGET_DIR:-}\"
printf 'RUSTDOC=%s\\n' \"${RUSTDOC:-}\"
";

struct ShimTestEnv {
    _root: TempDir,
    home: PathBuf,
    cargo_home: PathBuf,
    xdg_config_home: PathBuf,
    xdg_cache_home: PathBuf,
    xdg_runtime_dir: PathBuf,
    real_bin_dir: PathBuf,
    shim_dir: PathBuf,
    work_dir: PathBuf,
}

impl ShimTestEnv {
    fn new() -> Self {
        let root = TempDir::new().expect("create temp root");
        let home = root.path().join("home");
        let cargo_home = root.path().join("cargo_home");
        let xdg_config_home = root.path().join("xdg_config");
        let xdg_cache_home = root.path().join("xdg_cache");
        let xdg_runtime_dir = root.path().join("xdg_runtime");
        let real_bin_dir = root.path().join("real_bin");
        let shim_dir = root.path().join("temp_shim");
        let work_dir = root.path().join("work");

        for dir in [
            &home,
            &cargo_home,
            &xdg_config_home,
            &xdg_cache_home,
            &xdg_runtime_dir,
            &real_bin_dir,
            &shim_dir,
            &work_dir,
        ] {
            fs::create_dir_all(dir).expect("create test directory");
        }
        fs::set_permissions(&xdg_runtime_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 xdg_runtime_dir");

        let real_cargo = real_bin_dir.join("cargo");
        fs::write(&real_cargo, FAKE_CARGO_SCRIPT).expect("write fake cargo script");
        fs::set_permissions(&real_cargo, fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 fake cargo script");

        let shim_cargo = shim_dir.join("cargo");
        symlink(SHARDC_BIN, &shim_cargo).expect("symlink temp_shim/cargo -> shardc");

        Self {
            _root: root,
            home,
            cargo_home,
            xdg_config_home,
            xdg_cache_home,
            xdg_runtime_dir,
            real_bin_dir,
            shim_dir,
            work_dir,
        }
    }

    fn config_path(&self) -> PathBuf {
        self.xdg_config_home.join("shardc").join("config.toml")
    }

    fn write_default_client_config(&self) {
        let cfg_path = self.config_path();
        if let Some(parent) = cfg_path.parent() {
            fs::create_dir_all(parent).expect("create config parent dir");
        }
        fs::write(
            &cfg_path,
            "[client]\ncoordinator_url = \"http://127.0.0.1:9\"\ndaemon_idle_timeout_secs = 2\n",
        )
        .expect("write client config.toml");
    }

    fn path_with_shim(&self, shim_dir: &Path) -> String {
        format!("{}:{}", shim_dir.display(), self.real_bin_dir.display())
    }

    fn clean_command(&self, bin: &Path) -> Command {
        let mut cmd = Command::new(bin);
        cmd.current_dir(&self.work_dir);

        for key in [
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "RUSTDOC",
            "HOST_CC",
            "HOST_CXX",
            "RUSTFLAGS",
            "RUSTUP_TOOLCHAIN",
            "RUSTC",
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

        cmd.env("HOME", &self.home)
            .env("CARGO_HOME", &self.cargo_home)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("XDG_CACHE_HOME", &self.xdg_cache_home)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime_dir)
            .env("PATH", self.path_with_shim(&self.shim_dir))
            .env("SHARDC_DISABLE_OFFLINE_FALLBACK", "1");
        cmd
    }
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

fn assert_passthrough(out: &Output, expected_args: &str, context: &str) {
    assert_exit_zero(out, context);
    let kv = parse_kv_stdout(out, context);
    assert_eq!(
        kv.get("REAL_CARGO_ARGS").map(String::as_str),
        Some(expected_args),
        "{context}: unexpected REAL_CARGO_ARGS in {kv:?}"
    );
    assert_eq!(
        kv.get("SHIM_ACTIVE").map(String::as_str),
        Some("1"),
        "{context}: expected SHIM_ACTIVE=1 in {kv:?}"
    );
    assert_eq!(
        kv.get("RUSTC_WRAPPER").map(String::as_str),
        Some(""),
        "{context}: expected empty RUSTC_WRAPPER on passthrough in {kv:?}"
    );
    assert_eq!(
        kv.get("SHARDC_AUTH_TOKEN").map(String::as_str),
        Some(""),
        "{context}: expected scrubbed SHARDC_AUTH_TOKEN in {kv:?}"
    );
}

fn assert_intercepted(
    out: &Output,
    xdg_cache_home: &Path,
    expected_args: &str,
    context: &str,
) {
    assert_exit_zero(out, context);
    let kv = parse_kv_stdout(out, context);
    let expected_real_args = format!(
        "--config build.rustdoc=\"{}\" {expected_args}",
        xdg_cache_home
            .join("shardc/client/bin/shardc-rustdoc")
            .display()
    );
    assert_eq!(
        kv.get("REAL_CARGO_ARGS").map(String::as_str),
        Some(expected_real_args.as_str()),
        "{context}: unexpected REAL_CARGO_ARGS in {kv:?}"
    );
    assert_eq!(
        kv.get("CARGO_TARGET_DIR").map(String::as_str),
        Some(""),
        "{context}: expected empty CARGO_TARGET_DIR in {kv:?}"
    );
    assert_eq!(
        kv.get("RUSTDOC").map(String::as_str),
        Some(""),
        "{context}: expected empty RUSTDOC in {kv:?}"
    );
    assert_eq!(
        kv.get("SHIM_ACTIVE").map(String::as_str),
        Some("1"),
        "{context}: expected SHIM_ACTIVE=1 in {kv:?}"
    );
    let wrapper = kv
        .get("RUSTC_WRAPPER")
        .map(String::as_str)
        .unwrap_or_default();
    assert!(
        wrapper.ends_with("shardc") && !wrapper.ends_with("/cargo"),
        "{context}: expected canonical shardc RUSTC_WRAPPER, got {wrapper:?} in {kv:?}"
    );
    assert_eq!(
        kv.get("SHARDC_THIN_TARGET").map(String::as_str),
        Some("1"),
        "{context}: expected SHARDC_THIN_TARGET=1 in {kv:?}"
    );
    assert_eq!(
        kv.get("CARGO_INCREMENTAL").map(String::as_str),
        Some("0"),
        "{context}: expected CARGO_INCREMENTAL=0 in {kv:?}"
    );
    assert_eq!(
        kv.get("SHARDC_AUTH_TOKEN").map(String::as_str),
        Some(""),
        "{context}: expected scrubbed SHARDC_AUTH_TOKEN in {kv:?}"
    );
}

async fn run_cmd(cmd: Command) -> Output {
    tokio::process::Command::from(cmd)
        .output()
        .await
        .expect("spawn command")
}

async fn shutdown_test_daemons(xdg_runtime_dir: &Path) {
    let shardc_runtime = xdg_runtime_dir.join("shardc");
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

#[test]
fn cargo_shim_passive_passthrough_when_unconfigured() {
    let env = ShimTestEnv::new();
    let shim_cargo = env.shim_dir.join("cargo");

    let mut cmd = env.clean_command(&shim_cargo);
    cmd.args(["build", "--release"])
        .env("SHARDC_AUTH_TOKEN", "secret-tok");
    let out = cmd.output().expect("run unconfigured temp_shim/cargo");

    assert_passthrough(&out, "build --release", "passive unconfigured passthrough");
}

#[tokio::test]
async fn cargo_shim_intercepts_build_when_configured_and_skips_non_build() {
    let env = ShimTestEnv::new();
    env.write_default_client_config();
    let shim_cargo = env.shim_dir.join("cargo");

    for (args, label) in [
        (&["metadata", "--no-deps"][..], "cargo metadata --no-deps"),
        (&["build", "--help"][..], "cargo build --help"),
        (&["--explain", "E0382"][..], "cargo --explain E0382"),
    ] {
        let mut cmd = env.clean_command(&shim_cargo);
        cmd.args(args);
        let out = run_cmd(cmd).await;
        assert_passthrough(&out, &args.join(" "), label);
    }

    let mut cmd = env.clean_command(&shim_cargo);
    cmd.args(["build", "--release"])
        .env("SHARDC_AUTH_TOKEN", "secret-tok");
    let out = run_cmd(cmd).await;
    assert_intercepted(
        &out,
        &env.xdg_cache_home,
        "build --release",
        "configured cargo build --release",
    );

    shutdown_test_daemons(&env.xdg_runtime_dir).await;
}

#[tokio::test]
async fn cargo_shim_enable_disable_cli_and_env_override() {
    let env = ShimTestEnv::new();
    env.write_default_client_config();
    let shim_cargo = env.shim_dir.join("cargo");

    let mut disable_cmd = env.clean_command(Path::new(SHARDC_BIN));
    disable_cmd.args(["disable", "--json"]);
    let disable_out = run_cmd(disable_cmd).await;
    assert_exit_zero(&disable_out, "shardc disable --json");
    let disable_json: serde_json::Value =
        serde_json::from_slice(&disable_out.stdout).expect("parse disable JSON");
    assert_eq!(disable_json["enabled"].as_bool(), Some(false));

    let cfg_contents = fs::read_to_string(env.config_path()).expect("read config.toml");
    assert!(
        cfg_contents.contains("coordinator_url = \"http://127.0.0.1:9\""),
        "disable unexpectedly clobbered coordinator_url in:\n{cfg_contents}"
    );

    let mut disabled_build = env.clean_command(&shim_cargo);
    disabled_build.arg("build");
    let disabled_out = run_cmd(disabled_build).await;
    assert_passthrough(&disabled_out, "build", "shim cargo build while disabled");

    let fresh_shim_dir = env._root.path().join("fresh_shim");
    let mut enable_cmd = env.clean_command(Path::new(SHARDC_BIN));
    enable_cmd
        .arg("enable")
        .arg("--shim-dir")
        .arg(&fresh_shim_dir)
        .arg("--json");
    let enable_out = run_cmd(enable_cmd).await;
    assert_exit_zero(&enable_out, "shardc enable --shim-dir --json");
    let enable_json: serde_json::Value =
        serde_json::from_slice(&enable_out.stdout).expect("parse enable JSON");
    assert_eq!(enable_json["enabled"].as_bool(), Some(true));

    let fresh_cargo = fresh_shim_dir.join("cargo");
    let symlink_target = fs::read_link(&fresh_cargo).expect("read fresh_shim/cargo symlink");
    let canonical_shardc = fs::canonicalize(SHARDC_BIN).expect("canonicalize SHARDC_BIN");
    assert_eq!(
        symlink_target, canonical_shardc,
        "fresh_shim/cargo symlink must target canonical shardc"
    );

    let fresh_path = env.path_with_shim(&fresh_shim_dir);
    let mut enabled_build = env.clean_command(&fresh_cargo);
    enabled_build.arg("build").env("PATH", &fresh_path);
    let enabled_out = run_cmd(enabled_build).await;
    assert_intercepted(
        &enabled_out,
        &env.xdg_cache_home,
        "build",
        "fresh_shim/cargo build after enable",
    );

    for (var, val) in [
        ("SHARDC_DISABLE", "1"),
        ("SHARDC_CARGO_SHIM", "0"),
        ("SHARDC_CARGO_SHIM_ACTIVE", "1"),
    ] {
        let mut override_cmd = env.clean_command(&fresh_cargo);
        override_cmd
            .arg("build")
            .env("PATH", &fresh_path)
            .env(var, val);
        let override_out = run_cmd(override_cmd).await;
        assert_passthrough(&override_out, "build", &format!("{var}={val} passthrough"));
    }

    shutdown_test_daemons(&env.xdg_runtime_dir).await;
}
