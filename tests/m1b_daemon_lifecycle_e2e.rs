use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use shardc::client::daemon::DaemonRequest;
use tempfile::TempDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

const REMOVED_ENV_VARS: &[&str] = &[
    "SHARDC_AUTH_TOKEN",
    "SHARDC_AUTH_TOKEN_FILE",
    "SHARDC_CLIENT_AUTH_TOKEN_FILE",
    "SHARDC_TLS_CA_CERT",
    "SHARDC_CLIENT_TLS_CA_CERT",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_DISABLE",
    "SHARDC_WRAPPER_MODE",
    "SHARDC_COORDINATOR",
];

fn shardc_cmd(data_dir: &Path, set_dev_null_config: bool) -> Command {
    let mut cmd = Command::new(SHARDC_BIN);
    for key in REMOVED_ENV_VARS {
        cmd.env_remove(key);
    }
    cmd.env("SHARDC_DATA_DIR", data_dir);
    if set_dev_null_config {
        cmd.env("SHARDC_CONFIG", "/dev/null");
    } else {
        cmd.env_remove("SHARDC_CONFIG");
    }
    cmd
}

fn run_shardc(data_dir: &Path, set_dev_null_config: bool, args: &[&str]) -> Output {
    shardc_cmd(data_dir, set_dev_null_config)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to execute shardc {:?}: {e}", args))
}

fn parse_json_stdout(output: &Output, context: &str) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON from {context} (exit {:?}): {e}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        )
    })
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
    fn spawn(
        data_dir: &Path,
        socket_path: &Path,
        set_dev_null_config: bool,
        args: &[&str],
    ) -> Self {
        let child = shardc_cmd(data_dir, set_dev_null_config)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn shardc daemon {:?}: {e}", args));
        Self {
            socket_path: socket_path.to_path_buf(),
            child: Some(child),
        }
    }

    fn wait_ready_json(&mut self, data_dir: &Path, timeout: Duration) -> serde_json::Value {
        let sock_str = self.socket_path.to_str().expect("UTF-8 socket path");
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(child) = self.child.as_mut()
                && let Some(status) = child
                    .try_wait()
                    .expect("failed to poll daemon child process")
            {
                panic!("foreground daemon exited prematurely with {status}");
            }

            let out = run_shardc(
                data_dir,
                true,
                &["daemon", "status", "--socket", sock_str, "--json"],
            );
            if out.status.code() == Some(0) {
                return parse_json_stdout(&out, "daemon status --json ready poll");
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

    fn wait_child_exit(&mut self, timeout: Duration) -> ExitStatus {
        let mut child = self.child.take().expect("daemon child already taken");
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child
                .try_wait()
                .expect("failed to poll daemon child process")
            {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "timed out waiting for foreground daemon at {} to exit",
                    self.socket_path.display()
                );
            }
            thread::sleep(Duration::from_millis(25));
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
fn m1b_e2e_daemon_status_stopped_then_running_json_and_idle_purity() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("cache");
    let sock = dir.path().join("daemon.sock");
    let sock_str = sock.to_str().unwrap();

    // 1. Before daemon starts: exits 1 with running == false.
    let initial = run_shardc(
        &data_dir,
        true,
        &["daemon", "status", "--socket", sock_str, "--json"],
    );
    assert_eq!(initial.status.code(), Some(1));
    let initial_json = parse_json_stdout(&initial, "initial daemon status");
    assert_eq!(initial_json["running"], serde_json::json!(false));

    // 2. Start daemon with --idle-timeout 2 and poll until ready.
    let mut guard = DaemonGuard::spawn(
        &data_dir,
        &sock,
        true,
        &["daemon", "--socket", sock_str, "--idle-timeout", "2"],
    );
    let first_json = guard.wait_ready_json(&data_dir, Duration::from_secs(6));
    assert_eq!(first_json["running"], serde_json::json!(true));
    assert!(
        first_json["pid"].as_u64().is_some_and(|p| p > 0),
        "expected pid > 0, got {first_json}"
    );
    assert_eq!(
        first_json["version"].as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    let exe_blake3 = first_json["exe_blake3"]
        .as_str()
        .expect("exe_blake3 should be a string");
    assert_eq!(exe_blake3.len(), 64, "expected 64-char hex exe_blake3");
    assert!(
        exe_blake3.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected hex exe_blake3, got {exe_blake3}"
    );
    assert_eq!(first_json["active_conns"], serde_json::json!(0));
    assert_eq!(first_json["active_builds"], serde_json::json!(0));
    assert_eq!(first_json["idle_timeout_secs"], serde_json::json!(2));

    // 3. Continue polling every 200ms up to an 8s deadline until daemon exits on idle timeout.
    let mut ok_count = 1usize;
    let mut exited_not_running = false;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(200));
        let out = run_shardc(
            &data_dir,
            true,
            &["daemon", "status", "--socket", sock_str, "--json"],
        );
        let code = out.status.code();
        let json = parse_json_stdout(&out, "idle-purity daemon status poll");
        if code == Some(0) {
            assert_eq!(json["running"], serde_json::json!(true));
            ok_count += 1;
        } else if code == Some(1) && json["protocol_mismatch"] == serde_json::json!(true) {
            // Transient shutdown-drain window after listener stops accepting GetInfo.
            continue;
        } else if code == Some(1) && json["running"] == serde_json::json!(false) {
            exited_not_running = true;
            break;
        } else {
            panic!(
                "unexpected status output during idle wait (code={code:?}): {json}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    assert!(
        exited_not_running,
        "daemon did not exit within 8s deadline (ok_count={ok_count})"
    );
    assert!(
        ok_count >= 2,
        "expected at least 2 successful status polls before idle exit, got {ok_count}"
    );

    let exit_status = guard.wait_child_exit(Duration::from_secs(3));
    assert!(
        exit_status.success(),
        "expected foreground daemon to exit cleanly on idle timeout, got {exit_status}"
    );
}

#[test]
fn m1b_e2e_daemon_stop_refuses_active_conn_and_force_overrides() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("cache");
    let sock = dir.path().join("daemon.sock");
    let sock_str = sock.to_str().unwrap();

    let mut guard = DaemonGuard::spawn(
        &data_dir,
        &sock,
        true,
        &["daemon", "--socket", sock_str, "--idle-timeout", "60"],
    );
    let _ = guard.wait_ready_json(&data_dir, Duration::from_secs(6));

    // Hold an open raw UnixStream so active_conns == 1.
    let extra_stream = UnixStream::connect(&sock).unwrap();
    let conn_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let out = run_shardc(
            &data_dir,
            true,
            &["daemon", "status", "--socket", sock_str, "--json"],
        );
        if out.status.code() == Some(0) {
            let json = parse_json_stdout(&out, "active_conns check");
            if json["active_conns"] == serde_json::json!(1) {
                break;
            }
        }
        assert!(
            Instant::now() < conn_deadline,
            "timed out waiting for daemon to observe active_conns == 1"
        );
        thread::sleep(Duration::from_millis(25));
    }

    // Without --force, stop refuses and leaves daemon alive.
    let refused = run_shardc(&data_dir, true, &["daemon", "stop", "--socket", sock_str]);
    assert_eq!(refused.status.code(), Some(1));
    let refused_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused_stderr.contains("active connection") || refused_stderr.contains("active build"),
        "expected stderr to mention active connections/builds, got:\n{refused_stderr}"
    );

    let still_alive = run_shardc(&data_dir, true, &["daemon", "status", "--socket", sock_str]);
    assert_eq!(still_alive.status.code(), Some(0));

    // With --force, stop succeeds and tears down the socket.
    let forced = run_shardc(
        &data_dir,
        true,
        &["daemon", "stop", "--socket", sock_str, "--force"],
    );
    assert_eq!(
        forced.status.code(),
        Some(0),
        "forced stop failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&forced.stdout),
        String::from_utf8_lossy(&forced.stderr)
    );
    assert!(
        !sock.exists(),
        "expected socket {} to be removed after stop --force",
        sock.display()
    );

    let after_stop = run_shardc(&data_dir, true, &["daemon", "status", "--socket", sock_str]);
    assert_eq!(after_stop.status.code(), Some(1));

    drop(extra_stream);
    let exit_status = guard.wait_child_exit(Duration::from_secs(3));
    assert!(
        exit_status.success(),
        "expected foreground daemon to exit cleanly after stop --force, got {exit_status}"
    );
}

#[test]
fn m1b_e2e_daemon_restart_replaces_pid_and_honors_idle_timeout() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("cache");
    let sock = dir.path().join("daemon.sock");
    let sock_str = sock.to_str().unwrap();

    let mut guard = DaemonGuard::spawn(
        &data_dir,
        &sock,
        true,
        &["daemon", "--socket", sock_str, "--idle-timeout", "600"],
    );
    let initial_json = guard.wait_ready_json(&data_dir, Duration::from_secs(6));
    let pid_1 = initial_json["pid"]
        .as_u64()
        .expect("initial status should contain numeric pid");
    assert_eq!(initial_json["idle_timeout_secs"], serde_json::json!(600));

    let restarted = run_shardc(
        &data_dir,
        true,
        &[
            "daemon",
            "restart",
            "--socket",
            sock_str,
            "--idle-timeout",
            "120",
        ],
    );
    assert_eq!(
        restarted.status.code(),
        Some(0),
        "daemon restart failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&restarted.stdout),
        String::from_utf8_lossy(&restarted.stderr)
    );

    // Reap original foreground child which was stopped by restart.
    let old_exit = guard.wait_child_exit(Duration::from_secs(3));
    assert!(
        old_exit.success(),
        "expected original daemon to exit cleanly during restart, got {old_exit}"
    );

    let post_restart = run_shardc(
        &data_dir,
        true,
        &["daemon", "status", "--socket", sock_str, "--json"],
    );
    assert_eq!(post_restart.status.code(), Some(0));
    let post_json = parse_json_stdout(&post_restart, "post-restart daemon status");
    let pid_2 = post_json["pid"]
        .as_u64()
        .expect("post-restart status should contain numeric pid");
    assert_ne!(pid_2, pid_1, "restart should replace daemon PID");
    assert_eq!(post_json["idle_timeout_secs"], serde_json::json!(120));

    let stopped = run_shardc(&data_dir, true, &["daemon", "stop", "--socket", sock_str]);
    assert_eq!(
        stopped.status.code(),
        Some(0),
        "daemon stop after restart failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&stopped.stdout),
        String::from_utf8_lossy(&stopped.stderr)
    );
}

#[test]
fn m1b_e2e_daemon_status_and_stop_work_with_corrupt_config_when_socket_explicit() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("cache");
    let sock = dir.path().join("daemon.sock");
    let sock_str = sock.to_str().unwrap();

    let bad_config = dir.path().join("bad.toml");
    fs::write(&bad_config, "[[[broken").unwrap();
    let bad_config_str = bad_config.to_str().unwrap();

    let mut guard = DaemonGuard::spawn(
        &data_dir,
        &sock,
        false,
        &["--config", "/dev/null", "daemon", "--socket", sock_str],
    );
    let _ = guard.wait_ready_json(&data_dir, Duration::from_secs(6));

    let status_out = run_shardc(
        &data_dir,
        false,
        &[
            "--config",
            bad_config_str,
            "daemon",
            "status",
            "--socket",
            sock_str,
        ],
    );
    assert_eq!(
        status_out.status.code(),
        Some(0),
        "daemon status with corrupt config failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&status_out.stdout),
        String::from_utf8_lossy(&status_out.stderr)
    );

    let stop_out = run_shardc(
        &data_dir,
        false,
        &[
            "--config",
            bad_config_str,
            "daemon",
            "stop",
            "--socket",
            sock_str,
        ],
    );
    assert_eq!(
        stop_out.status.code(),
        Some(0),
        "daemon stop with corrupt config failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&stop_out.stdout),
        String::from_utf8_lossy(&stop_out.stderr)
    );

    let exit_status = guard.wait_child_exit(Duration::from_secs(3));
    assert!(
        exit_status.success(),
        "expected foreground daemon to exit cleanly after stop, got {exit_status}"
    );
}
