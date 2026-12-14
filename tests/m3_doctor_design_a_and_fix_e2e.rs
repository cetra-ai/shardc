#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

struct DoctorTestEnv {
    root: TempDir,
    home_dir: PathBuf,
    xdg_config_home: PathBuf,
    xdg_runtime_dir: PathBuf,
    shim_dir: PathBuf,
    data_dir: PathBuf,
    outside_dir: PathBuf,
}

impl DoctorTestEnv {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let home_dir = root.path().join("home");
        let xdg_config_home = root.path().join("xdg_config");
        let xdg_runtime_dir = root.path().join("xdg_runtime");
        let shim_dir = root.path().join("shims");
        let data_dir = root.path().join("data");
        let outside_dir = root.path().join("outside_workspace");

        for dir in [
            &home_dir,
            &xdg_config_home,
            &xdg_runtime_dir,
            &shim_dir,
            &data_dir,
            &outside_dir,
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::set_permissions(&xdg_runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();

        Self {
            root,
            home_dir,
            xdg_config_home,
            xdg_runtime_dir,
            shim_dir,
            data_dir,
            outside_dir,
        }
    }

    fn config_dir(&self) -> PathBuf {
        self.xdg_config_home.join("shardc")
    }

    fn config_path(&self) -> PathBuf {
        self.config_dir().join("config.toml")
    }

    fn token_path(&self) -> PathBuf {
        self.config_dir().join("token")
    }

    fn write_config_pointing_to_token(&self, token_path: &Path) {
        fs::create_dir_all(self.config_dir()).unwrap();
        let content = format!(
            "[client]\ncoordinator_url = \"http://127.0.0.1:9\"\nauth_token_file = \"{}\"\n",
            token_path.display()
        );
        fs::write(self.config_path(), content).unwrap();
    }

    fn write_token(&self, mode: u32) -> PathBuf {
        fs::create_dir_all(self.config_dir()).unwrap();
        let path = self.token_path();
        fs::write(&path, "shc_test_token_value\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in [
            "RUST_LOG",
            "NO_COLOR",
            "CLICOLOR",
            "CLICOLOR_FORCE",
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_TARGET_DIR",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        ] {
            cmd.env_remove(key);
        }
        for (key, _) in std::env::vars_os() {
            if let Some(s) = key.to_str()
                && (s.starts_with("SHARDC_")
                    || s.starts_with("RUSTC_WRAPPER")
                    || (s.starts_with("CARGO_TARGET_") && s.ends_with("_RUNNER")))
            {
                cmd.env_remove(&key);
            }
        }
        cmd.env("HOME", &self.home_dir)
            .env("CARGO_HOME", self.home_dir.join(".cargo"))
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime_dir)
            .env("SHARDC_SHIM_DIR", &self.shim_dir)
            .env("SHARDC_DATA_DIR", &self.data_dir)
            .env("SHARDC_COORDINATOR", "http://127.0.0.1:9");
        cmd
    }
}

fn assert_doctor_exit_code_0_or_1(out: &Output, context: &str) {
    let code = out.status.code();
    assert!(
        matches!(code, Some(0 | 1)),
        "{context} exited unexpectedly ({code:?}):\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn m3_e2e_doctor_design_a_output_color_no_color_and_verbose() {
    let env = DoctorTestEnv::new();
    let _keep_root = &env.root;
    let tok_path = env.write_token(0o644);
    env.write_config_pointing_to_token(&tok_path);

    // 1. --color never: zero ANSI bytes, Design A layout, collapsed skips, muted non-workspace, empty stderr.
    let out_never = env
        .command(&env.outside_dir, &["doctor", "--color", "never"])
        .output()
        .unwrap();
    assert_doctor_exit_code_0_or_1(&out_never, "doctor --color never");
    assert!(
        out_never.stderr.is_empty(),
        "expected empty stderr even with 0644 token file, got:\n{}",
        String::from_utf8_lossy(&out_never.stderr)
    );
    let stdout_never = String::from_utf8_lossy(&out_never.stdout);
    assert!(
        !stdout_never.contains("\x1b["),
        "expected no ANSI escapes under --color never, got:\n{stdout_never}"
    );
    assert!(
        stdout_never.contains("◆ shardc doctor"),
        "missing Design A header in:\n{stdout_never}"
    );
    assert!(
        stdout_never.contains("────"),
        "missing Design A hairline rule in:\n{stdout_never}"
    );
    for section in ["Cluster", "Workspace", "Local Daemon", "Setup"] {
        assert!(
            stdout_never.contains(section),
            "missing section '{section}' in:\n{stdout_never}"
        );
    }
    assert!(
        stdout_never.contains("Not in a Cargo workspace"),
        "expected muted outside-workspace line in:\n{stdout_never}"
    );
    assert!(
        stdout_never.contains("Skipped ("),
        "expected collapsed skips line on unreachable coordinator in:\n{stdout_never}"
    );
    assert!(
        stdout_never.contains("Next steps"),
        "expected Next steps footer in:\n{stdout_never}"
    );

    // 2. NO_COLOR=1 suppresses ANSI escapes even without --color never.
    let out_no_color = env
        .command(&env.outside_dir, &["doctor"])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_doctor_exit_code_0_or_1(&out_no_color, "doctor with NO_COLOR=1");
    assert!(
        out_no_color.stderr.is_empty(),
        "expected empty stderr with NO_COLOR=1, got:\n{}",
        String::from_utf8_lossy(&out_no_color.stderr)
    );
    let stdout_no_color = String::from_utf8_lossy(&out_no_color.stdout);
    assert!(
        !stdout_no_color.contains("\x1b["),
        "expected no ANSI escapes under NO_COLOR=1, got:\n{stdout_no_color}"
    );
    assert!(stdout_no_color.contains("◆ shardc doctor"));

    // 3. --color always emits ANSI codes.
    let out_always = env
        .command(&env.outside_dir, &["doctor", "--color", "always"])
        .output()
        .unwrap();
    assert_doctor_exit_code_0_or_1(&out_always, "doctor --color always");
    assert!(
        out_always.stderr.is_empty(),
        "expected empty stderr with --color always, got:\n{}",
        String::from_utf8_lossy(&out_always.stderr)
    );
    let stdout_always = String::from_utf8_lossy(&out_always.stdout);
    assert!(
        stdout_always.contains("\x1b["),
        "expected ANSI escapes under --color always, got:\n{stdout_always}"
    );

    // 4. --verbose expands skipped checks and raw detail lines.
    let out_verbose = env
        .command(
            &env.outside_dir,
            &["doctor", "--verbose", "--color", "never"],
        )
        .output()
        .unwrap();
    assert_doctor_exit_code_0_or_1(&out_verbose, "doctor --verbose --color never");
    assert!(
        out_verbose.stderr.is_empty(),
        "expected empty stderr with --verbose, got:\n{}",
        String::from_utf8_lossy(&out_verbose.stderr)
    );
    let stdout_verbose = String::from_utf8_lossy(&out_verbose.stdout);
    assert!(
        !stdout_verbose.contains("Skipped ("),
        "expected skipped checks to be expanded under --verbose, got:\n{stdout_verbose}"
    );
    for skipped_label in ["Account", "Fleet", "Remote CAS", "Clippy"] {
        assert!(
            stdout_verbose.contains(skipped_label),
            "expected expanded skipped check '{skipped_label}' under --verbose, got:\n{stdout_verbose}"
        );
    }
    assert!(
        stdout_verbose.contains("has permissive mode 0644"),
        "expected raw detail line for 0644 token under --verbose, got:\n{stdout_verbose}"
    );
}

#[test]
fn m3_e2e_doctor_fix_repairs_token_perms_and_cargo_shim_and_stdout_pure_json() {
    let env = DoctorTestEnv::new();
    let tok_path = env.write_token(0o644);
    env.write_config_pointing_to_token(&tok_path);

    let shim_link = env.shim_dir.join("cargo");
    assert!(!shim_link.exists(), "cargo shim should start missing");

    let out = env
        .command(&env.outside_dir, &["doctor", "--fix", "--json"])
        .output()
        .unwrap();
    assert_doctor_exit_code_0_or_1(&out, "doctor --fix --json");
    assert!(
        out.stderr.is_empty(),
        "expected empty stderr for doctor --fix --json, got:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout must be pure JSON under --fix --json ({e}):\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(report["schema_version"], 2);

    let fixes = report["fixes_applied"]
        .as_array()
        .expect("fixes_applied array");
    let find_fix = |id: &str| {
        fixes
            .iter()
            .find(|f| f["fix_id"] == id)
            .unwrap_or_else(|| panic!("missing fix_id '{id}' in {fixes:?}"))
    };
    assert_eq!(find_fix("token_permissions")["applied"], true);
    assert_eq!(find_fix("cargo_shim_repair")["applied"], true);

    let mode = fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "token file must be tightened to 0600");

    let link_meta = fs::symlink_metadata(&shim_link).unwrap();
    assert!(
        link_meta.file_type().is_symlink(),
        "cargo shim must be a symlink"
    );
    let link_target = fs::canonicalize(&shim_link).unwrap();
    let shardc_canon = fs::canonicalize(SHARDC_BIN).unwrap();
    assert_eq!(
        link_target, shardc_canon,
        "cargo shim symlink must point to shardc binary"
    );

    let token_check = report["sections"]
        .as_array()
        .expect("sections array")
        .iter()
        .flat_map(|s| s["checks"].as_array().into_iter().flatten())
        .find(|c| c["id"] == "setup.token")
        .expect("missing setup.token check");
    assert_eq!(
        token_check["status"], "pass",
        "post-fix setup.token must be pass, got {token_check:?}"
    );
}

#[test]
fn m3_e2e_doctor_fix_never_clobbers_regular_file_at_cargo_shim() {
    let env = DoctorTestEnv::new();
    let tok_path = env.write_token(0o644);
    env.write_config_pointing_to_token(&tok_path);

    let shim_file = env.shim_dir.join("cargo");
    let original_script = "#!/bin/sh\necho custom\n";
    fs::write(&shim_file, original_script).unwrap();
    fs::set_permissions(&shim_file, fs::Permissions::from_mode(0o755)).unwrap();

    let out = env
        .command(&env.outside_dir, &["doctor", "--fix", "--json"])
        .output()
        .unwrap();
    assert_doctor_exit_code_0_or_1(&out, "doctor --fix --json with regular cargo file");

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
    assert_eq!(report["schema_version"], 2);

    let meta = fs::symlink_metadata(&shim_file).unwrap();
    assert!(
        meta.file_type().is_file() && !meta.file_type().is_symlink(),
        "regular file at cargo shim must not be replaced by a symlink"
    );
    let actual_contents = fs::read_to_string(&shim_file).unwrap();
    assert_eq!(
        actual_contents, original_script,
        "regular file at cargo shim must remain completely untouched"
    );
}

#[test]
fn m3_e2e_doctor_detects_global_kache_cargo_config_and_third_party_wrapper_env() {
    let env = DoctorTestEnv::new();
    let tok_path = env.write_token(0o600);
    env.write_config_pointing_to_token(&tok_path);

    let cargo_dir = env.home_dir.join(".cargo");
    fs::create_dir_all(&cargo_dir).unwrap();
    let global_cfg_path = cargo_dir.join("config.toml");
    fs::write(
        &global_cfg_path,
        format!(
            r#"[build]
rustc-wrapper = "kache"
rustdoc = "{}/.local/lib/kache/shims/rustdoc"

[env]
HOST_CC = "kache cc"
HOST_CXX = {{ value = "kache c++", force = false }}
CC_KNOWN_WRAPPER_CUSTOM = "kache"
"#,
            env.home_dir.display()
        ),
    )
    .unwrap();

    let out = env
        .command(&env.outside_dir, &["doctor", "--json"])
        .env("RUSTC_WRAPPER", "sccache")
        .env(
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
            "kache test-runner",
        )
        .env(
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER",
            "qemu-aarch64",
        )
        .output()
        .unwrap();
    assert_doctor_exit_code_0_or_1(&out, "doctor --json with competing wrappers");
    assert!(
        out.stderr.is_empty(),
        "expected empty stderr for doctor --json, got:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout must be pure JSON ({e}):\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(report["schema_version"], 2);

    let find_check = |id: &str| -> serde_json::Value {
        report["sections"]
            .as_array()
            .expect("sections array")
            .iter()
            .flat_map(|s| s["checks"].as_array().into_iter().flatten())
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing check '{id}' in {report}"))
            .clone()
    };

    let global_cfg_check = find_check("setup.global_cargo_config");
    assert_eq!(global_cfg_check["status"], "warn");
    assert_eq!(global_cfg_check["fix_id"], "fix_global_cargo_config");
    let global_meta = global_cfg_check["meta"].as_str().unwrap_or("");
    for key in [
        "build.rustc-wrapper",
        "build.rustdoc",
        "env.HOST_CC",
        "env.HOST_CXX",
        "env.CC_KNOWN_WRAPPER_CUSTOM",
    ] {
        assert!(
            global_meta.contains(key),
            "expected {key} in setup.global_cargo_config meta: {global_meta}"
        );
    }

    let wrapper_env_check = find_check("setup.rustc_wrapper");
    assert_eq!(wrapper_env_check["status"], "warn");
    assert_eq!(wrapper_env_check["fix_id"], "unset_rustc_wrapper");
    let wrapper_primary = wrapper_env_check["primary"].as_str().unwrap_or("");
    assert!(
        wrapper_primary.contains("RUSTC_WRAPPER")
            && wrapper_primary.contains("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"),
        "expected conflicting env vars in primary: {wrapper_primary}"
    );
    assert!(
        !wrapper_primary.contains("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER"),
        "non-kache runner must not be flagged in primary: {wrapper_primary}"
    );

    let remediations = report["remediations"]
        .as_array()
        .expect("remediations array");
    let find_rem = |id: &str| -> serde_json::Value {
        remediations
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("missing remediation '{id}' in {remediations:?}"))
            .clone()
    };

    let global_rem = find_rem("fix_global_cargo_config");
    assert_eq!(global_rem["auto_fixable"], false);
    assert!(
        global_rem["command"]
            .as_str()
            .is_some_and(|c| c.contains("$EDITOR") && c.contains(&global_cfg_path.display().to_string())),
        "unexpected global_cfg remediation command: {global_rem:?}"
    );

    let unset_rem = find_rem("unset_rustc_wrapper");
    assert_eq!(unset_rem["auto_fixable"], false);
    assert_eq!(
        unset_rem["command"],
        "unset RUSTC_WRAPPER CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"
    );
}
