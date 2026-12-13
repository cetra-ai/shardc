use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};

pub const DEFAULT_IMDS_BASE_URL: &str = "http://169.254.169.254";
pub const DEFAULT_IMDS_POLL_INTERVAL: Duration = Duration::from_secs(5);
const IMDS_TOKEN_TTL_SECS: u64 = 21_600;
const IMDS_TOKEN_REFRESH_AFTER: Duration = Duration::from_secs(18_000);
const IMDS_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const IMDS_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_SPOT_BODY_LOG_BYTES: usize = 256;

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut idx = max_bytes;
    while !s.is_char_boundary(idx) {
        idx -= 1;
    }
    &s[..idx]
}

async fn fetch_token(client: &reqwest::Client, base_url: &str) -> Result<String, String> {
    let url = format!("{base_url}/latest/api/token");
    let resp = client
        .put(url)
        .header(
            "X-aws-ec2-metadata-token-ttl-seconds",
            IMDS_TOKEN_TTL_SECS.to_string(),
        )
        .send()
        .await
        .map_err(|err| format!("token request failed: {err}"))?;

    let status = resp.status();
    if status != reqwest::StatusCode::OK {
        return Err(format!("token endpoint returned HTTP {status}"));
    }

    let body = resp
        .text()
        .await
        .map_err(|err| format!("failed reading token response body: {err}"))?;
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("IMDSv2 token response was empty".to_string());
    }
    if reqwest::header::HeaderValue::from_str(trimmed).is_err() {
        return Err("IMDSv2 token response contained invalid header bytes".to_string());
    }
    Ok(trimmed.to_string())
}

/// Polls EC2 IMDSv2 `/latest/meta-data/spot/instance-action` until either:
/// - HTTP 200 is received (fires `drain_tx` once and returns), or
/// - `stop_rx` becomes `true` (or its sender drops).
///
/// Builds a dedicated `reqwest::Client` with `.no_proxy()` so HTTP_PROXY env vars
/// never intercept link-local 169.254.169.254 traffic.
pub async fn run_imds_spot_monitor(
    base_url: String,
    poll_interval: Duration,
    drain_tx: mpsc::UnboundedSender<&'static str>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let base_url = base_url.trim_end_matches('/').to_string();
    let client = match reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(IMDS_CONNECT_TIMEOUT)
        .timeout(IMDS_REQUEST_TIMEOUT)
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(error = %err, "failed to build IMDSv2 HTTP client; disabling spot monitor");
            return;
        }
    };

    if *stop_rx.borrow() {
        return;
    }

    let mut cached_token: Option<(String, Instant)> = None;
    let poll_interval = poll_interval.max(Duration::from_millis(1));
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                match changed {
                    Ok(()) => {
                        if *stop_rx.borrow() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
            _ = ticker.tick() => {
                let needs_refresh = match cached_token.as_ref() {
                    None => true,
                    Some((_, issued_at)) => issued_at.elapsed() >= IMDS_TOKEN_REFRESH_AFTER,
                };
                if needs_refresh {
                    match fetch_token(&client, &base_url).await {
                        Ok(token) => {
                            cached_token = Some((token, Instant::now()));
                        }
                        Err(err) => {
                            tracing::debug!(error = %err, "IMDSv2 token fetch failed; retrying on next tick");
                            continue;
                        }
                    }
                }

                let token = match cached_token.as_ref() {
                    Some((tok, _)) => tok.as_str(),
                    None => continue,
                };

                let url = format!("{base_url}/latest/meta-data/spot/instance-action");
                match client
                    .get(url)
                    .header("X-aws-ec2-metadata-token", token)
                    .send()
                    .await
                {
                    Ok(resp) => match resp.status() {
                        reqwest::StatusCode::OK => {
                            let body = resp.text().await.unwrap_or_default();
                            let snippet = truncate_utf8(body.trim(), MAX_SPOT_BODY_LOG_BYTES);
                            tracing::warn!(
                                body = %snippet,
                                "EC2 IMDSv2 Spot interruption notice detected; initiating graceful drain"
                            );
                            let _ = drain_tx.send("imds_spot_notice");
                            return;
                        }
                        reqwest::StatusCode::NOT_FOUND => {}
                        reqwest::StatusCode::UNAUTHORIZED => {
                            tracing::debug!("IMDSv2 token rejected with 401; refreshing on next tick");
                            cached_token = None;
                        }
                        status => {
                            tracing::debug!(status = %status, "IMDSv2 spot poll returned unexpected HTTP status");
                        }
                    },
                    Err(err) => {
                        tracing::debug!(error = %err, "IMDSv2 spot poll request failed");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, HashMap<String, String>)> {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 512];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > 16 * 1024 {
                return None;
            }
        };

        let raw = std::str::from_utf8(&buf[..header_end]).ok()?;
        let mut lines = raw.split("\r\n");
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
            }
        }
        Some((method, path, headers))
    }

    async fn write_http_response(
        stream: &mut tokio::net::TcpStream,
        status_line: &str,
        body: &str,
    ) {
        let resp = format!(
            "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
    }

    #[tokio::test]
    async fn imds_spot_monitor_fetches_v2_token_handles_404_401_and_triggers_on_200() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let token_fetches = Arc::new(AtomicUsize::new(0));
        let spot_polls = Arc::new(AtomicUsize::new(0));
        let observed_tokens = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let token_fetches_srv = Arc::clone(&token_fetches);
        let spot_polls_srv = Arc::clone(&spot_polls);
        let observed_tokens_srv = Arc::clone(&observed_tokens);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let token_fetches = Arc::clone(&token_fetches_srv);
                let spot_polls = Arc::clone(&spot_polls_srv);
                let observed_tokens = Arc::clone(&observed_tokens_srv);
                tokio::spawn(async move {
                    let Some((method, path, headers)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    match (method.as_str(), path.as_str()) {
                        ("PUT", "/latest/api/token") => {
                            let ttl = headers
                                .get("x-aws-ec2-metadata-token-ttl-seconds")
                                .map(String::as_str);
                            if ttl != Some("21600") {
                                write_http_response(&mut stream, "400 Bad Request", "bad ttl").await;
                                return;
                            }
                            let n = token_fetches.fetch_add(1, Ordering::SeqCst) + 1;
                            // Include trailing newline to verify .trim() sanitization.
                            write_http_response(&mut stream, "200 OK", &format!("tok-{n}\n")).await;
                        }
                        ("GET", "/latest/meta-data/spot/instance-action") => {
                            let tok = headers
                                .get("x-aws-ec2-metadata-token")
                                .map(String::as_str)
                                .unwrap_or("");
                            let poll_idx = {
                                let mut guard = observed_tokens.lock().unwrap();
                                guard.push(tok.to_string());
                                guard.len()
                            };
                            spot_polls.store(poll_idx, Ordering::SeqCst);
                            match poll_idx {
                                1 => {
                                    write_http_response(&mut stream, "404 Not Found", "").await;
                                }
                                2 => {
                                    write_http_response(&mut stream, "401 Unauthorized", "").await;
                                }
                                3 => {
                                    write_http_response(
                                        &mut stream,
                                        "200 OK",
                                        r#"{"action":"terminate","time":"2026-12-12T00:00:00Z"}"#,
                                    )
                                    .await;
                                }
                                _ => {
                                    write_http_response(
                                        &mut stream,
                                        "500 Internal Server Error",
                                        "unexpected extra poll",
                                    )
                                    .await;
                                }
                            }
                        }
                        _ => {
                            write_http_response(&mut stream, "404 Not Found", "").await;
                        }
                    }
                });
            }
        });

        let (drain_tx, mut drain_rx) = mpsc::unbounded_channel();
        let (_stop_tx, stop_rx) = watch::channel(false);
        let monitor = tokio::spawn(run_imds_spot_monitor(
            format!("http://{addr}/"),
            Duration::from_millis(20),
            drain_tx,
            stop_rx,
        ));

        let reason = tokio::time::timeout(Duration::from_secs(5), drain_rx.recv())
            .await
            .expect("timed out waiting for IMDS spot notice")
            .expect("drain channel closed before receiving notice");
        assert_eq!(reason, "imds_spot_notice");

        tokio::time::timeout(Duration::from_secs(2), monitor)
            .await
            .expect("monitor did not exit after sending notice")
            .unwrap();

        assert_eq!(token_fetches.load(Ordering::SeqCst), 2);
        assert_eq!(spot_polls.load(Ordering::SeqCst), 3);
        assert_eq!(
            *observed_tokens.lock().unwrap(),
            vec![
                "tok-1".to_string(),
                "tok-1".to_string(),
                "tok-2".to_string()
            ]
        );
        server.abort();
    }

    #[tokio::test]
    async fn imds_spot_monitor_rejects_invalid_header_token_and_clamps_zero_interval() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let token_fetches = Arc::new(AtomicUsize::new(0));
        let observed_tokens = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let token_fetches_srv = Arc::clone(&token_fetches);
        let observed_tokens_srv = Arc::clone(&observed_tokens);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let token_fetches = Arc::clone(&token_fetches_srv);
                let observed_tokens = Arc::clone(&observed_tokens_srv);
                tokio::spawn(async move {
                    let Some((method, path, headers)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    match (method.as_str(), path.as_str()) {
                        ("PUT", "/latest/api/token") => {
                            let n = token_fetches.fetch_add(1, Ordering::SeqCst) + 1;
                            if n == 1 {
                                // Invalid HTTP header value byte (DEL 0x7f) must be rejected before caching.
                                write_http_response(&mut stream, "200 OK", "bad\x7ftok").await;
                            } else {
                                write_http_response(&mut stream, "200 OK", "good-tok").await;
                            }
                        }
                        ("GET", "/latest/meta-data/spot/instance-action") => {
                            let tok = headers
                                .get("x-aws-ec2-metadata-token")
                                .map(String::as_str)
                                .unwrap_or("");
                            observed_tokens.lock().unwrap().push(tok.to_string());
                            write_http_response(
                                &mut stream,
                                "200 OK",
                                r#"{"action":"terminate"}"#,
                            )
                            .await;
                        }
                        _ => write_http_response(&mut stream, "404 Not Found", "").await,
                    }
                });
            }
        });

        let (drain_tx, mut drain_rx) = mpsc::unbounded_channel();
        let (_stop_tx, stop_rx) = watch::channel(false);
        let monitor = tokio::spawn(run_imds_spot_monitor(
            format!("http://{addr}"),
            Duration::ZERO,
            drain_tx,
            stop_rx,
        ));

        let reason = tokio::time::timeout(Duration::from_secs(5), drain_rx.recv())
            .await
            .expect("timed out waiting for IMDS spot notice with zero interval")
            .expect("drain channel closed");
        assert_eq!(reason, "imds_spot_notice");

        tokio::time::timeout(Duration::from_secs(2), monitor)
            .await
            .expect("monitor did not exit")
            .unwrap();

        assert_eq!(token_fetches.load(Ordering::SeqCst), 2);
        assert_eq!(*observed_tokens.lock().unwrap(), vec!["good-tok".to_string()]);
        server.abort();
    }

    #[tokio::test]
    async fn imds_spot_monitor_stops_cleanly_on_cancel_and_tolerates_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let spot_polls = Arc::new(AtomicUsize::new(0));
        let spot_polls_srv = Arc::clone(&spot_polls);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let spot_polls = Arc::clone(&spot_polls_srv);
                tokio::spawn(async move {
                    let Some((method, path, _)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    match (method.as_str(), path.as_str()) {
                        ("PUT", "/latest/api/token") => {
                            write_http_response(&mut stream, "200 OK", "tok-err").await;
                        }
                        ("GET", "/latest/meta-data/spot/instance-action") => {
                            spot_polls.fetch_add(1, Ordering::SeqCst);
                            write_http_response(&mut stream, "500 Internal Server Error", "boom")
                                .await;
                        }
                        _ => write_http_response(&mut stream, "404 Not Found", "").await,
                    }
                });
            }
        });

        let (drain_tx, mut drain_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        let monitor = tokio::spawn(run_imds_spot_monitor(
            format!("http://{addr}"),
            Duration::from_millis(15),
            drain_tx,
            stop_rx,
        ));

        tokio::time::timeout(Duration::from_secs(3), async {
            while spot_polls.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("monitor did not continue polling after 500 errors");

        assert!(
            drain_rx.try_recv().is_err(),
            "500 errors must not trigger drain"
        );

        stop_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), monitor)
            .await
            .expect("monitor did not exit promptly after stop signal")
            .unwrap();
        assert!(drain_rx.try_recv().is_err());

        // Pre-cancelled watch channel exits immediately without performing any poll.
        let polls_before = spot_polls.load(Ordering::SeqCst);
        let (drain_tx2, _drain_rx2) = mpsc::unbounded_channel();
        let (stop_tx2, stop_rx2) = watch::channel(true);
        drop(stop_tx2);
        tokio::time::timeout(
            Duration::from_secs(1),
            run_imds_spot_monitor(
                format!("http://{addr}"),
                Duration::from_millis(15),
                drain_tx2,
                stop_rx2,
            ),
        )
        .await
        .expect("pre-cancelled monitor did not exit immediately");
        assert_eq!(spot_polls.load(Ordering::SeqCst), polls_before);

        server.abort();
    }
}
