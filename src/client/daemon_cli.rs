use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::client::daemon::{DaemonClient, DaemonGetInfoError, DaemonInfo};
use crate::config::Config;

pub const DAEMON_INFO_TIMEOUT: Duration = Duration::from_secs(2);
pub const DAEMON_POST_SPAWN_INFO_TIMEOUT: Duration = Duration::from_secs(5);
pub const DAEMON_SHUTDOWN_RPC_TIMEOUT: Duration = Duration::from_secs(12);
pub const DAEMON_TEARDOWN_POLL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, serde::Serialize)]
struct DaemonStatusRunningJson {
    running: bool,
    #[serde(flatten)]
    info: DaemonInfo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopDaemonOutcome {
    Stopped,
    NotRunning,
    RefusedActiveWork {
        active_builds: usize,
        active_conns: usize,
    },
    RefusedProtocolMismatch {
        detail: String,
    },
}

fn load_config_for_daemon_cli(
    cli_config_path: Option<&Path>,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
) -> anyhow::Result<Config> {
    let mut cfg = Config::load(cli_config_path)?;
    if let Some(ca_cert) = tls_ca_cert {
        cfg.client.tls_ca_cert = Some(ca_cert);
    }
    if let Some(token_file) = auth_token_file {
        cfg.client.auth_token_file = Some(token_file);
        cfg.client.auth_token_env = None;
    }
    Ok(cfg)
}

fn resolve_target_socket(
    cli_config_path: Option<&Path>,
    socket_override: Option<&Path>,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
) -> anyhow::Result<PathBuf> {
    if let Some(path) = socket_override {
        return Ok(path.to_path_buf());
    }
    let cfg = load_config_for_daemon_cli(cli_config_path, tls_ca_cert, auth_token_file)?;
    Ok(cfg.daemon_socket_path_readonly()?.0)
}

/// Gracefully stop the local daemon listening at `socket_path`.
///
/// Queries `GetInfo` first so active builds, active non-introspection connections,
/// and older-protocol daemons fail closed unless `force` is `true`.
pub async fn stop_daemon_at_socket(
    socket_path: &Path,
    force: bool,
) -> anyhow::Result<StopDaemonOutcome> {
    let client = DaemonClient::for_socket(socket_path);
    match client.get_info(DAEMON_INFO_TIMEOUT).await {
        Err(DaemonGetInfoError::NotRunning(_)) => return Ok(StopDaemonOutcome::NotRunning),
        Ok(info) => {
            if !force && (info.active_builds > 0 || info.active_conns > 0) {
                return Ok(StopDaemonOutcome::RefusedActiveWork {
                    active_builds: info.active_builds,
                    active_conns: info.active_conns,
                });
            }
        }
        Err(DaemonGetInfoError::ProtocolMismatch(detail)) => {
            if !force {
                return Ok(StopDaemonOutcome::RefusedProtocolMismatch { detail });
            }
        }
        Err(DaemonGetInfoError::Io(detail)) => {
            if !force {
                anyhow::bail!(
                    "failed to query daemon at {}: {detail}",
                    socket_path.display()
                );
            }
        }
    }

    if let Err(err) = client
        .shutdown_with_timeout(DAEMON_SHUTDOWN_RPC_TIMEOUT)
        .await
    {
        let not_running = err.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(crate::client::ipc::is_not_running_io_err)
        });
        if not_running {
            return Ok(StopDaemonOutcome::Stopped);
        }
        return Err(err);
    }

    let deadline = tokio::time::Instant::now() + DAEMON_TEARDOWN_POLL_TIMEOUT;
    loop {
        if !crate::client::ipc::is_windows_named_pipe_path(socket_path) && !socket_path.exists() {
            return Ok(StopDaemonOutcome::Stopped);
        }
        let still_accepting = match crate::client::ipc::IpcStream::connect(socket_path).await {
            Err(err) if crate::client::ipc::is_not_running_io_err(&err) => {
                return Ok(StopDaemonOutcome::Stopped);
            }
            // On Linux, connecting concurrently with listener close can yield ECONNRESET
            // before SocketFileGuard unlinks the socket path; keep polling so unlink completes.
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                false
            }
            Ok(_stream) => true,
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "failed while waiting for daemon socket {} to close: {err}",
                    socket_path.display()
                ));
            }
        };
        if tokio::time::Instant::now() >= deadline {
            if !still_accepting {
                return Ok(StopDaemonOutcome::Stopped);
            }
            anyhow::bail!(
                "daemon at {} did not finish shutting down within {}s",
                socket_path.display(),
                DAEMON_TEARDOWN_POLL_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Gracefully stop any running daemon for `config` and immediately spawn a fresh one.
pub async fn restart_daemon(
    config: &Config,
    force: bool,
) -> anyhow::Result<(StopDaemonOutcome, Option<DaemonInfo>)> {
    let (socket_path, _) = config.daemon_socket_path_readonly()?;
    let outcome = stop_daemon_at_socket(&socket_path, force).await?;
    if matches!(
        outcome,
        StopDaemonOutcome::RefusedActiveWork { .. }
            | StopDaemonOutcome::RefusedProtocolMismatch { .. }
    ) {
        return Ok((outcome, None));
    }

    let client = DaemonClient::connect_or_spawn(config).await?;
    let info = client
        .get_info(DAEMON_POST_SPAWN_INFO_TIMEOUT)
        .await
        .map_err(|e| anyhow::anyhow!("new daemon did not respond to GetInfo: {e}"))?;
    Ok((outcome, Some(info)))
}

fn print_refusal_message(action: &str, socket_path: &Path, outcome: &StopDaemonOutcome) {
    match outcome {
        StopDaemonOutcome::RefusedActiveWork {
            active_builds,
            active_conns,
        } => {
            eprintln!(
                "refusing to {action} daemon at {}: {active_builds} active build(s) and {active_conns} active connection(s); wait for work to finish or pass --force",
                socket_path.display()
            );
        }
        StopDaemonOutcome::RefusedProtocolMismatch { detail } => {
            eprintln!(
                "refusing to {action} daemon at {}: daemon speaks an incompatible protocol ({detail}); ensure no builds are active and run `shardc daemon {action} --force`",
                socket_path.display()
            );
        }
        StopDaemonOutcome::Stopped | StopDaemonOutcome::NotRunning => {}
    }
}

pub async fn run_daemon_status(
    cli_config_path: Option<&Path>,
    socket_override: Option<&Path>,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
    json: bool,
) -> anyhow::Result<i32> {
    let socket_path = resolve_target_socket(
        cli_config_path,
        socket_override,
        tls_ca_cert,
        auth_token_file,
    )?;

    match DaemonClient::for_socket(&socket_path)
        .get_info(DAEMON_INFO_TIMEOUT)
        .await
    {
        Ok(info) => {
            if json {
                let payload = DaemonStatusRunningJson {
                    running: true,
                    info,
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("daemon: running");
                println!("  pid:           {}", info.pid);
                println!("  version:       {}", info.version);
                println!("  uptime:        {}s", info.uptime_secs);
                println!(
                    "  idle:          {}s (timeout: {}s)",
                    info.idle_secs, info.idle_timeout_secs
                );
                println!("  active builds: {}", info.active_builds);
                println!("  active conns:  {}", info.active_conns);
                println!("  warm channels: {}", info.connected_coordinators.len());
                println!("  socket:        {}", info.socket_path.display());
                println!("  cache dir:     {}", info.data_dir.display());
                if let Some(ref cas_dir) = info.client_cas_dir {
                    println!(
                        "  local cas:     {} ({} blobs, {} bytes)",
                        cas_dir.display(),
                        info.client_cas_blobs,
                        info.client_cas_bytes
                    );
                }
                let s = &info.build_script_stats;
                if s.total_activity() > 0 {
                    println!(
                        "  build scripts: {} hits ({} local, {} remote, {} 1-RTT), {} miss, {} pub, {} bypass, {} disqual",
                        s.local_hits + s.remote_hits,
                        s.local_hits,
                        s.remote_hits,
                        s.inline_fast_path_hits,
                        s.misses,
                        s.published,
                        s.bypasses,
                        s.disqualifications,
                    );
                }
            }
            Ok(0)
        }
        Err(DaemonGetInfoError::NotRunning(_)) => {
            if json {
                let payload = serde_json::json!({
                    "running": false,
                    "socket_path": socket_path,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("daemon: not running ({})", socket_path.display());
            }
            Ok(1)
        }
        Err(DaemonGetInfoError::ProtocolMismatch(detail)) => {
            if json {
                let payload = serde_json::json!({
                    "running": true,
                    "protocol_mismatch": true,
                    "detail": detail,
                    "socket_path": socket_path,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                eprintln!(
                    "warning: daemon at {} speaks an older or incompatible protocol ({detail}); run `shardc daemon restart --force`",
                    socket_path.display()
                );
            }
            Ok(1)
        }
        Err(DaemonGetInfoError::Io(detail)) => Err(anyhow::anyhow!(
            "failed to query daemon at {}: {detail}",
            socket_path.display()
        )),
    }
}

pub async fn run_daemon_stop(
    cli_config_path: Option<&Path>,
    socket_override: Option<&Path>,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
    force: bool,
) -> anyhow::Result<i32> {
    let socket_path = resolve_target_socket(
        cli_config_path,
        socket_override,
        tls_ca_cert,
        auth_token_file,
    )?;

    let outcome = stop_daemon_at_socket(&socket_path, force).await?;
    match outcome {
        StopDaemonOutcome::Stopped => {
            println!("daemon stopped ({})", socket_path.display());
            Ok(0)
        }
        StopDaemonOutcome::NotRunning => {
            println!("daemon not running ({})", socket_path.display());
            Ok(0)
        }
        ref refused @ (StopDaemonOutcome::RefusedActiveWork { .. }
        | StopDaemonOutcome::RefusedProtocolMismatch { .. }) => {
            print_refusal_message("stop", &socket_path, refused);
            Ok(1)
        }
    }
}

pub async fn run_daemon_restart(
    cli_config_path: Option<&Path>,
    socket_override: Option<&Path>,
    idle_timeout: Option<u64>,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
    force: bool,
) -> anyhow::Result<i32> {
    let mut cfg = load_config_for_daemon_cli(cli_config_path, tls_ca_cert, auth_token_file)?;
    if let Some(socket) = socket_override {
        cfg.client.daemon_socket = Some(socket.to_path_buf());
    }
    if let Some(timeout) = idle_timeout {
        cfg.client.daemon_idle_timeout_secs = timeout;
    }

    let (socket_path, _) = cfg.daemon_socket_path_readonly()?;
    let (outcome, maybe_info) = restart_daemon(&cfg, force).await?;
    match maybe_info {
        Some(info) => {
            println!(
                "daemon restarted (pid {}, v{}, {})",
                info.pid,
                info.version,
                info.socket_path.display()
            );
            Ok(0)
        }
        None => {
            print_refusal_message("restart", &socket_path, &outcome);
            Ok(1)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::client::daemon::{DaemonRequest, DaemonResponse, run_daemon_with_shutdown};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::oneshot;

    async fn read_test_frame<R: tokio::io::AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
        reader: &mut R,
    ) -> anyhow::Result<Option<T>> {
        let mut len_buf = [0u8; 4];
        let mut read_so_far = 0usize;
        while read_so_far < 4 {
            let n = reader.read(&mut len_buf[read_so_far..]).await?;
            if n == 0 {
                if read_so_far == 0 {
                    return Ok(None);
                }
                anyhow::bail!("truncated frame length");
            }
            read_so_far += n;
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await?;
        Ok(Some(serde_json::from_slice(&payload)?))
    }

    async fn write_test_frame<W: tokio::io::AsyncWrite + Unpin, T: serde::Serialize>(
        writer: &mut W,
        msg: &T,
    ) -> anyhow::Result<()> {
        let payload = serde_json::to_vec(msg)?;
        let len = u32::try_from(payload.len())?;
        writer.write_all(&len.to_be_bytes()).await?;
        writer.write_all(&payload).await?;
        writer.flush().await?;
        Ok(())
    }

    #[tokio::test]
    async fn stop_daemon_at_socket_handles_not_running_and_refuses_active_conns() {
        let dir = tempfile::tempdir().unwrap();
        let missing_sock = dir.path().join("missing.sock");
        assert_eq!(
            stop_daemon_at_socket(&missing_sock, false).await.unwrap(),
            StopDaemonOutcome::NotRunning
        );

        let socket_path = dir.path().join("daemon.sock");
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            client: crate::config::ClientConfig {
                max_local_jobs: Some(1),
                ..Default::default()
            },
            ..Default::default()
        };
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_sock = socket_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&cfg, daemon_sock, Duration::from_secs(30), shutdown_rx).await
        });

        let client = DaemonClient::for_socket(&socket_path);
        let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            match client.get_info(Duration::from_secs(2)).await {
                Ok(_) => break,
                Err(DaemonGetInfoError::NotRunning(_))
                    if tokio::time::Instant::now() < ready_deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(err) => panic!("daemon failed to become ready: {err}"),
            }
        }

        let extra_stream = UnixStream::connect(&socket_path).await.unwrap();
        let mut saw_active = false;
        let conn_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < conn_deadline {
            let info = client.get_info(Duration::from_secs(2)).await.unwrap();
            if info.active_conns == 1 {
                saw_active = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            saw_active,
            "expected active_conns == 1 while extra UnixStream is connected"
        );

        let refused = stop_daemon_at_socket(&socket_path, false).await.unwrap();
        assert_eq!(
            refused,
            StopDaemonOutcome::RefusedActiveWork {
                active_builds: 0,
                active_conns: 1,
            }
        );

        let stopped = stop_daemon_at_socket(&socket_path, true).await.unwrap();
        assert_eq!(stopped, StopDaemonOutcome::Stopped);

        drop(extra_stream);
        tokio::time::timeout(Duration::from_secs(3), daemon_task)
            .await
            .expect("daemon task should finish after forced stop")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn stop_daemon_at_socket_refuses_protocol_mismatch_and_force_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("mismatch.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let shutdown_received = Arc::new(AtomicBool::new(false));

        let mock_sock = socket_path.clone();
        let mock_shutdown = Arc::clone(&shutdown_received);
        let mock_task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let req: Option<DaemonRequest> = read_test_frame(&mut stream).await.unwrap();
                match req {
                    Some(DaemonRequest::GetInfo) => {
                        drop(stream);
                    }
                    Some(DaemonRequest::Shutdown) => {
                        mock_shutdown.store(true, Ordering::SeqCst);
                        write_test_frame(&mut stream, &DaemonResponse::ShutdownAck)
                            .await
                            .unwrap();
                        break;
                    }
                    other => panic!("unexpected request in mock listener: {other:?}"),
                }
            }
            drop(listener);
            let _ = std::fs::remove_file(&mock_sock);
        });

        let refused = stop_daemon_at_socket(&socket_path, false).await.unwrap();
        assert!(
            matches!(refused, StopDaemonOutcome::RefusedProtocolMismatch { .. }),
            "expected RefusedProtocolMismatch, got {refused:?}"
        );
        assert!(
            !shutdown_received.load(Ordering::SeqCst),
            "Shutdown must not be sent when GetInfo fails without --force"
        );

        let stopped = stop_daemon_at_socket(&socket_path, true).await.unwrap();
        assert_eq!(stopped, StopDaemonOutcome::Stopped);
        assert!(
            shutdown_received.load(Ordering::SeqCst),
            "Shutdown should be sent when --force is true"
        );

        tokio::time::timeout(Duration::from_secs(2), mock_task)
            .await
            .expect("mock listener should exit cleanly")
            .unwrap();
    }
}
