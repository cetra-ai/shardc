#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use shardc::client::daemon::DaemonRequest;
use shardc::proto::EMPTY_BLAKE3_HEX;
use shardc::stub::{STUB_FILE_LEN, StubArtifactKind, StubMetadata, encode_stub};
use tempfile::TempDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

const REMOVED_ENV_VARS: &[&str] = &[
    "CARGO_TARGET_DIR",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTUP_TOOLCHAIN",
    "RUSTC",
];

struct DoctorTestEnv {
    _root: TempDir,
    cache_dir: PathBuf,
    runtime_dir: PathBuf,
}

impl DoctorTestEnv {
    fn new() -> Self {
        let root = TempDir::new().expect("create temp root");
        let cache_dir = root.path().join("cache");
        let runtime_dir = root.path().join("runtime");
        fs::create_dir_all(&cache_dir).expect("create cache dir");
        fs::create_dir_all(&runtime_dir).expect("create runtime dir");
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 runtime dir");
        Self {
            _root: root,
            cache_dir,
            runtime_dir,
        }
    }

    fn path(&self) -> &Path {
        self._root.path()
    }

    fn command(&self, current_dir: &Path) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(current_dir);

        for (key, _) in std::env::vars_os() {
            if let Some(s) = key.to_str()
                && s.starts_with("SHARDC_")
            {
                cmd.env_remove(&key);
            }
        }
        for key in REMOVED_ENV_VARS {
            cmd.env_remove(key);
        }

        cmd.env("SHARDC_CONFIG", "/dev/null")
            .env("SHARDC_COORDINATOR", "http://127.0.0.1:9")
            .env("SHARDC_DATA_DIR", &self.cache_dir)
            .env("XDG_RUNTIME_DIR", &self.runtime_dir);
        cmd
    }

    fn run_shardc(&self, current_dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = self.command(current_dir);
        cmd.args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output()
            .unwrap_or_else(|e| panic!("failed to execute shardc {:?}: {e}", args))
    }
}

fn parse_json_stdout(output: &Output, context: &str) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON from {context} (exit {:?}): {e}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn find_check(report: &Value, id: &str) -> Value {
    report["sections"]
        .as_array()
        .expect("doctor report sections array")
        .iter()
        .flat_map(|s| s["checks"].as_array().into_iter().flatten())
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("missing check {id:?} in report: {report}"))
        .clone()
}

fn parse_idle_secs(meta: &str) -> u64 {
    let after_idle = meta
        .split("idle ")
        .nth(1)
        .unwrap_or_else(|| panic!("expected 'idle <N>s' in daemon.process.meta: {meta:?}"));
    let digits = after_idle
        .split('s')
        .next()
        .unwrap_or_else(|| panic!("expected trailing 's' in daemon.process.meta: {meta:?}"));
    digits
        .trim()
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("failed to parse idle seconds from {meta:?}: {e}"))
}

fn send_sync_daemon_shutdown(socket_path: &Path) {
    let Ok(mut stream) = UnixStream::connect(socket_path) else {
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

struct DaemonGuard {
    socket_path: PathBuf,
    child: Option<Child>,
}

impl DaemonGuard {
    fn spawn(env: &DoctorTestEnv, socket_path: &Path, idle_timeout_secs: u64) -> Self {
        let sock_str = socket_path.to_str().expect("UTF-8 socket path");
        let idle_str = idle_timeout_secs.to_string();
        let child = env
            .command(env.path())
            .args(["daemon", "--socket", sock_str, "--idle-timeout", &idle_str])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shardc daemon");
        Self {
            socket_path: socket_path.to_path_buf(),
            child: Some(child),
        }
    }

    fn pid(&self) -> u32 {
        self.child
            .as_ref()
            .expect("daemon child still owned")
            .id()
    }

    fn wait_ready(&mut self, env: &DoctorTestEnv, timeout: Duration) {
        let sock_str = self.socket_path.to_str().expect("UTF-8 socket path");
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(child) = self.child.as_mut()
                && let Some(status) = child
                    .try_wait()
                    .expect("poll daemon child process")
            {
                panic!("foreground daemon exited prematurely with {status}");
            }

            let out = env.run_shardc(env.path(), &["daemon", "status", "--socket", sock_str], &[]);
            if out.status.code() == Some(0) {
                return;
            }
            if Instant::now() >= deadline {
                panic!(
                    "timed out waiting for daemon at {} to become ready (last exit {:?}, stdout: {}, stderr: {})",
                    self.socket_path.display(),
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr),
                );
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.socket_path);
        if let Some(mut child) = self.child.take() {
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

#[test]
fn m2b_e2e_doctor_outside_workspace_shows_muted_skip_and_explicit_dir_fails() {
    let env = DoctorTestEnv::new();
    let empty_dir = env.path().join("empty");
    fs::create_dir_all(&empty_dir).expect("create empty dir");

    // 1. Implicit cwd outside any Cargo workspace -> workspace.project is "skip".
    let out_implicit = env.run_shardc(&empty_dir, &["doctor", "--json"], &[]);
    let json_implicit = parse_json_stdout(&out_implicit, "doctor --json outside workspace");
    let proj_implicit = find_check(&json_implicit, "workspace.project");
    assert_eq!(proj_implicit["status"], "skip");
    assert_eq!(proj_implicit["primary"], "Not in a Cargo workspace");

    // 2. Explicit --dir pointing to non-Cargo directory -> exits 1, workspace.project is "fail".
    let empty_str = empty_dir.to_str().expect("UTF-8 empty_dir");
    let out_explicit = env.run_shardc(&empty_dir, &["doctor", "--json", "--dir", empty_str], &[]);
    assert_eq!(
        out_explicit.status.code(),
        Some(1),
        "expected exit 1 for explicit non-Cargo --dir, stdout={}\nstderr={}",
        String::from_utf8_lossy(&out_explicit.stdout),
        String::from_utf8_lossy(&out_explicit.stderr),
    );
    let json_explicit = parse_json_stdout(&out_explicit, "doctor --json --dir non-cargo");
    let proj_explicit = find_check(&json_explicit, "workspace.project");
    assert_eq!(proj_explicit["status"], "fail");
}

#[test]
fn m2b_e2e_doctor_inspects_workspace_thin_target_stubs_and_cargo_config() {
    let env = DoctorTestEnv::new();
    let ws = env.path().join("ws");
    fs::create_dir_all(ws.join("src")).expect("create ws/src");
    fs::create_dir_all(ws.join(".cargo")).expect("create ws/.cargo");
    let thin_target_deps = ws.join("target").join("shardc").join("debug").join("deps");
    fs::create_dir_all(&thin_target_deps).expect("create ws/target/shardc/debug/deps");

    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"m2b-ws-e2e\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(ws.join("src").join("lib.rs"), "pub fn answer() -> u32 { 42 }\n")
        .expect("write src/lib.rs");
    fs::write(
        ws.join(".cargo").join("config.toml"),
        "[build]\nrustc-wrapper = \"sccache\"\n",
    )
    .expect("write .cargo/config.toml");

    let stub_bytes = encode_stub(&StubMetadata {
        digest: EMPTY_BLAKE3_HEX.to_string(),
        size_bytes: 50_000_000,
        is_executable: false,
        artifact_kind: StubArtifactKind::Rlib,
        linked_glibc: None,
    })
    .expect("encode MRSTUB01 stub");
    assert_eq!(stub_bytes.len(), STUB_FILE_LEN);
    fs::write(thin_target_deps.join("libfoo.rlib"), stub_bytes).expect("write stub file");

    let ws_str = ws.to_str().expect("UTF-8 ws path");
    let out = env.run_shardc(env.path(), &["doctor", "--json", "--dir", ws_str], &[]);
    let json = parse_json_stdout(&out, "doctor --json --dir workspace");

    let proj = find_check(&json, "workspace.project");
    assert_eq!(proj["status"], "pass", "proj={proj}");

    let target = find_check(&json, "workspace.target");
    assert_eq!(target["status"], "pass", "target={target}");
    assert!(
        target["primary"]
            .as_str()
            .is_some_and(|p| p.contains("thin")),
        "expected 'thin' in workspace.target.primary, got {target}"
    );
    assert!(
        target["meta"]
            .as_str()
            .is_some_and(|m| m.contains("MiB") && m.contains("saved in CAS")),
        "expected 'MiB' and 'saved in CAS' in workspace.target.meta, got {target}"
    );

    let cargo_cfg = find_check(&json, "workspace.cargo_config");
    assert_eq!(cargo_cfg["status"], "warn", "cargo_cfg={cargo_cfg}");
    assert_eq!(cargo_cfg["fix_id"], "fix_workspace_cargo_config");

    let remediations = json["remediations"]
        .as_array()
        .expect("remediations array");
    assert!(
        remediations
            .iter()
            .any(|r| r["id"] == "fix_workspace_cargo_config"),
        "expected fix_workspace_cargo_config in remediations: {remediations:?}"
    );
}

#[test]
fn m2b_e2e_doctor_reports_live_daemon_get_info_without_resetting_idle() {
    let env = DoctorTestEnv::new();
    let sock = env.runtime_dir.join("daemon.sock");
    let sock_str = sock.to_str().expect("UTF-8 socket path");

    let mut guard = DaemonGuard::spawn(&env, &sock, 600);
    guard.wait_ready(&env, Duration::from_secs(6));
    let daemon_pid = guard.pid();

    thread::sleep(Duration::from_millis(1200));

    let out1 = env.run_shardc(
        env.path(),
        &["doctor", "--json"],
        &[("SHARDC_DAEMON_SOCKET", sock_str)],
    );
    let json1 = parse_json_stdout(&out1, "first doctor --json against live daemon");

    let proc1 = find_check(&json1, "daemon.process");
    assert_eq!(proc1["status"], "pass", "proc1={proc1}");
    let proc1_primary = proc1["primary"].as_str().expect("daemon.process.primary");
    assert!(
        proc1_primary.contains("running")
            && proc1_primary.contains(&format!("pid {daemon_pid}")),
        "expected running + pid {daemon_pid} in {proc1_primary:?}"
    );
    let proc1_meta = proc1["meta"].as_str().expect("daemon.process.meta");
    let idle1 = parse_idle_secs(proc1_meta);
    assert!(idle1 >= 1, "expected idle N1 >= 1, got {idle1} ({proc1_meta:?})");

    let sock_chk = find_check(&json1, "daemon.socket");
    assert_eq!(sock_chk["status"], "pass", "sock_chk={sock_chk}");
    assert!(
        sock_chk["meta"]
            .as_str()
            .is_some_and(|m| m.contains("IPC")),
        "expected 'IPC' in daemon.socket.meta, got {sock_chk}"
    );

    let cache_chk = find_check(&json1, "daemon.cache_dir");
    assert_eq!(cache_chk["status"], "pass", "cache_chk={cache_chk}");
    assert!(
        cache_chk["meta"]
            .as_str()
            .is_some_and(|m| m.contains("GiB free")),
        "expected 'GiB free' in daemon.cache_dir.meta, got {cache_chk}"
    );

    thread::sleep(Duration::from_millis(1100));

    let out2 = env.run_shardc(
        env.path(),
        &["doctor", "--json"],
        &[("SHARDC_DAEMON_SOCKET", sock_str)],
    );
    let json2 = parse_json_stdout(&out2, "second doctor --json against live daemon");
    let proc2 = find_check(&json2, "daemon.process");
    assert_eq!(proc2["status"], "pass", "proc2={proc2}");
    let proc2_meta = proc2["meta"].as_str().expect("daemon.process.meta");
    let idle2 = parse_idle_secs(proc2_meta);
    assert!(
        idle2 > idle1,
        "expected idle N2 > N1 (doctor must not reset daemon last_activity): idle1={idle1}, idle2={idle2}, meta2={proc2_meta:?}"
    );
}

#[test]
fn m2b_e2e_doctor_redacts_secret_env_vars_in_json() {
    let env = DoctorTestEnv::new();
    let out = env.run_shardc(
        env.path(),
        &["doctor", "--json"],
        &[
            ("SHARDC_AUTH_TOKEN", "super-secret-live-token-xyz"),
            ("SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY", "aws-secret-abc"),
        ],
    );

    let raw_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !raw_stdout.contains("super-secret-live-token-xyz"),
        "raw stdout leaked SHARDC_AUTH_TOKEN: {raw_stdout}"
    );
    assert!(
        !raw_stdout.contains("aws-secret-abc"),
        "raw stdout leaked SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY: {raw_stdout}"
    );

    let json = parse_json_stdout(&out, "doctor --json secret env redaction");
    let env_chk = find_check(&json, "setup.env");
    let detail = env_chk["detail"]
        .as_str()
        .expect("setup.env.detail must be present");
    assert!(
        detail.contains("SHARDC_AUTH_TOKEN=<redacted>"),
        "expected redacted SHARDC_AUTH_TOKEN in setup.env.detail, got: {detail:?}"
    );
    assert!(
        detail.contains("SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY=<redacted>"),
        "expected redacted S3 secret in setup.env.detail, got: {detail:?}"
    );
}
