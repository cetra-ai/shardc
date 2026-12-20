use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::coordinator::auth::{AuthPrincipal, now_unix_secs};
use crate::coordinator::state::CoordinatorState;
use crate::coordinator::usage::UsageCounters;
use crate::direct_fetch::constant_time_eq_32;

const MAX_CONCURRENT_METRICS_CONNECTIONS: usize = 64;
const MAX_METRICS_HEADER_BYTES: usize = 8 * 1024;
const METRICS_IO_TIMEOUT: Duration = Duration::from_secs(5);

enum AuthCheck {
    Allowed,
    Unauthorized,
    Forbidden,
}

fn escape_prom_label(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders all coordinator and per-tenant metrics in Prometheus text exposition format (`0.0.4`).
pub fn render_prometheus_metrics(state: &CoordinatorState) -> String {
    let snap = state.metrics_snapshot();
    let mut out = String::with_capacity(2048);

    let _ = writeln!(out, "# TYPE shardc_workers_connected gauge");
    let _ = writeln!(
        out,
        "shardc_workers_connected {}",
        snap.workers_connected
    );

    let _ = writeln!(out, "# TYPE shardc_workers_draining gauge");
    let _ = writeln!(out, "shardc_workers_draining {}", snap.workers_draining);

    let _ = writeln!(out, "# TYPE shardc_cluster_cores gauge");
    let _ = writeln!(out, "shardc_cluster_cores {}", snap.cluster_cores);

    let _ = writeln!(out, "# TYPE shardc_active_jobs gauge");
    let _ = writeln!(out, "shardc_active_jobs {}", snap.active_jobs);

    let _ = writeln!(out, "# TYPE shardc_wait_queue_depth gauge");
    let _ = writeln!(out, "shardc_wait_queue_depth {}", snap.wait_queue_depth);

    let _ = writeln!(out, "# TYPE shardc_cluster_idle_seconds gauge");
    let _ = writeln!(
        out,
        "shardc_cluster_idle_seconds {}",
        snap.cluster_idle_seconds
    );

    let _ = writeln!(out, "# TYPE shardc_pool_workers gauge");
    for (pool, (ready, draining)) in &snap.pool_workers {
        let escaped = escape_prom_label(pool);
        let _ = writeln!(
            out,
            "shardc_pool_workers{{pool=\"{escaped}\",state=\"ready\"}} {ready}"
        );
        let _ = writeln!(
            out,
            "shardc_pool_workers{{pool=\"{escaped}\",state=\"draining\"}} {draining}"
        );
    }

    let _ = writeln!(out, "# TYPE shardc_pool_wait_queue_depth gauge");
    for (pool, depth) in &snap.pool_wait_queue_depth {
        let _ = writeln!(
            out,
            "shardc_pool_wait_queue_depth{{pool=\"{}\"}} {depth}",
            escape_prom_label(pool)
        );
    }

    let _ = writeln!(out, "# TYPE shardc_cas_bytes gauge");
    let _ = writeln!(out, "shardc_cas_bytes {}", snap.cas_bytes);

    let _ = writeln!(out, "# TYPE shardc_cas_blobs gauge");
    let _ = writeln!(out, "shardc_cas_blobs {}", snap.cas_blobs);

    let _ = writeln!(
        out,
        "# HELP shardc_s3_cas_blobs Number of blobs indexed in the Tier-2 S3 CAS."
    );
    let _ = writeln!(out, "# TYPE shardc_s3_cas_blobs gauge");
    let _ = writeln!(out, "shardc_s3_cas_blobs {}", snap.s3_cas_blobs);

    let _ = writeln!(
        out,
        "# HELP shardc_s3_cas_bytes Total uncompressed bytes indexed in the Tier-2 S3 CAS."
    );
    let _ = writeln!(out, "# TYPE shardc_s3_cas_bytes gauge");
    let _ = writeln!(out, "shardc_s3_cas_bytes {}", snap.s3_cas_bytes);

    let active_jobs: BTreeMap<&str, usize> = snap
        .tenant_active_jobs
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let _ = writeln!(out, "# TYPE shardc_tenant_active_jobs gauge");
    for (tenant, count) in active_jobs {
        let _ = writeln!(
            out,
            "shardc_tenant_active_jobs{{tenant=\"{}\"}} {}",
            escape_prom_label(tenant),
            count
        );
    }

    let queued_jobs: BTreeMap<&str, usize> = snap
        .tenant_queued_jobs
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let _ = writeln!(out, "# TYPE shardc_tenant_queued_jobs gauge");
    for (tenant, count) in queued_jobs {
        let _ = writeln!(
            out,
            "shardc_tenant_queued_jobs{{tenant=\"{}\"}} {}",
            escape_prom_label(tenant),
            count
        );
    }

    let private_cas_bytes: BTreeMap<&str, u64> = snap
        .tenant_private_cas_bytes
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let _ = writeln!(out, "# TYPE shardc_tenant_private_cas_bytes gauge");
    for (tenant, bytes) in private_cas_bytes {
        let _ = writeln!(
            out,
            "shardc_tenant_private_cas_bytes{{tenant=\"{}\"}} {}",
            escape_prom_label(tenant),
            bytes
        );
    }

    let session_pinned_bytes: BTreeMap<&str, u64> = snap
        .tenant_session_pinned_bytes
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let _ = writeln!(out, "# TYPE shardc_tenant_session_pinned_bytes gauge");
    for (tenant, bytes) in session_pinned_bytes {
        let _ = writeln!(
            out,
            "shardc_tenant_session_pinned_bytes{{tenant=\"{}\"}} {}",
            escape_prom_label(tenant),
            bytes
        );
    }

    let dtlto_cas_bytes: BTreeMap<&str, u64> = snap
        .tenant_dtlto_cas_bytes
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let _ = writeln!(out, "# TYPE shardc_tenant_dtlto_cas_bytes gauge");
    for (tenant, bytes) in dtlto_cas_bytes {
        let _ = writeln!(
            out,
            "shardc_tenant_dtlto_cas_bytes{{tenant=\"{}\"}} {}",
            escape_prom_label(tenant),
            bytes
        );
    }

    let usage_totals: BTreeMap<&str, &UsageCounters> = snap
        .tenant_usage_totals
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();

    let _ = writeln!(out, "# TYPE shardc_tenant_jobs_total counter");
    for (&tenant, c) in &usage_totals {
        let _ = writeln!(
            out,
            "shardc_tenant_jobs_total{{tenant=\"{}\"}} {}",
            escape_prom_label(tenant),
            c.jobs_executed
        );
    }

    let _ = writeln!(out, "# TYPE shardc_tenant_remote_cpu_ms_total counter");
    for (&tenant, c) in &usage_totals {
        let _ = writeln!(
            out,
            "shardc_tenant_remote_cpu_ms_total{{tenant=\"{}\"}} {}",
            escape_prom_label(tenant),
            c.remote_cpu_ms
        );
    }

    let _ = writeln!(out, "# TYPE shardc_tenant_ac_hits_total counter");
    for (&tenant, c) in &usage_totals {
        let escaped = escape_prom_label(tenant);
        let _ = writeln!(
            out,
            "shardc_tenant_ac_hits_total{{tenant=\"{escaped}\",tier=\"private\"}} {}",
            c.private_ac_hits
        );
        let _ = writeln!(
            out,
            "shardc_tenant_ac_hits_total{{tenant=\"{escaped}\",tier=\"public\"}} {}",
            c.public_ac_hits
        );
    }

    let _ = writeln!(out, "# TYPE shardc_tenant_ac_misses_total counter");
    for (&tenant, c) in &usage_totals {
        let _ = writeln!(
            out,
            "shardc_tenant_ac_misses_total{{tenant=\"{}\"}} {}",
            escape_prom_label(tenant),
            c.ac_misses
        );
    }

    let _ = writeln!(out, "# TYPE shardc_prewarm_queue_entries gauge");
    let _ = writeln!(
        out,
        "shardc_prewarm_queue_entries{{status=\"pending\"}} {}",
        snap.prewarm_queue_counts.pending
    );
    let _ = writeln!(
        out,
        "shardc_prewarm_queue_entries{{status=\"leased\"}} {}",
        snap.prewarm_queue_counts.leased
    );
    let _ = writeln!(
        out,
        "shardc_prewarm_queue_entries{{status=\"completed\"}} {}",
        snap.prewarm_queue_counts.completed
    );
    let _ = writeln!(
        out,
        "shardc_prewarm_queue_entries{{status=\"failed\"}} {}",
        snap.prewarm_queue_counts.failed
    );

    let _ = writeln!(
        out,
        "# HELP shardc_singleflight_in_flight Number of active in-flight singleflight compilations."
    );
    let _ = writeln!(out, "# TYPE shardc_singleflight_in_flight gauge");
    let _ = writeln!(
        out,
        "shardc_singleflight_in_flight {}",
        snap.singleflight_in_flight
    );

    let _ = writeln!(
        out,
        "# HELP shardc_singleflight_waiters Number of coalesced follower requests currently waiting on in-flight compilations."
    );
    let _ = writeln!(out, "# TYPE shardc_singleflight_waiters gauge");
    let _ = writeln!(
        out,
        "shardc_singleflight_waiters {}",
        snap.singleflight_waiters
    );

    let _ = writeln!(
        out,
        "# HELP shardc_singleflight_coalesced_total Total requests coalesced onto an in-flight compilation."
    );
    let _ = writeln!(out, "# TYPE shardc_singleflight_coalesced_total counter");
    let _ = writeln!(
        out,
        "shardc_singleflight_coalesced_total {}",
        snap.singleflight_coalesced_total
    );

    let _ = writeln!(
        out,
        "# HELP shardc_dtlto_cache_hits_total Total Cloud ThinLTO object cache hits."
    );
    let _ = writeln!(out, "# TYPE shardc_dtlto_cache_hits_total counter");
    let _ = writeln!(
        out,
        "shardc_dtlto_cache_hits_total {}",
        snap.dtlto_cache_hits_total
    );

    let _ = writeln!(
        out,
        "# HELP shardc_dtlto_cache_misses_total Total Cloud ThinLTO object cache misses."
    );
    let _ = writeln!(out, "# TYPE shardc_dtlto_cache_misses_total counter");
    let _ = writeln!(
        out,
        "shardc_dtlto_cache_misses_total {}",
        snap.dtlto_cache_misses_total
    );

    out
}

/// Serves Prometheus `/metrics` over hardened HTTP/1.x on `listener`.
///
/// Auth is enforced fail-closed before any method/path routing or state snapshot.
pub async fn serve_metrics_http(
    listener: TcpListener,
    state: Arc<CoordinatorState>,
    legacy_token_sha256: Option<[u8; 32]>,
) {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_METRICS_CONNECTIONS));
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => match semaphore.clone().try_acquire_owned() {
                Ok(permit) => {
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_metrics_connection(stream, state, legacy_token_sha256).await;
                    });
                }
                Err(_) => {
                    let _ = stream.try_write(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    drop(stream);
                }
            },
            Err(err) => {
                tracing::warn!(error = %err, "metrics HTTP listener accept failed");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(pos + 4);
    }
    buf.windows(2).position(|w| w == b"\n\n").map(|pos| pos + 2)
}

enum ParsedRequest<'a> {
    Valid {
        method: &'a str,
        path: &'a str,
        bearer_token: Option<&'a str>,
        duplicate_auth: bool,
    },
    BadRequest,
}

fn parse_http_request(raw: &str) -> ParsedRequest<'_> {
    let mut lines = raw.split('\n').map(|l| l.trim_end_matches('\r'));
    let Some(req_line) = lines.next() else {
        return ParsedRequest::BadRequest;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ParsedRequest::BadRequest;
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return ParsedRequest::BadRequest;
    }
    let path = target.split('?').next().unwrap_or(target);

    let mut bearer_token: Option<&str> = None;
    let mut duplicate_auth = false;
    let mut saw_auth_header = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("authorization") {
            if saw_auth_header {
                duplicate_auth = true;
            }
            saw_auth_header = true;
            if let Some((scheme, rest)) = value.trim().split_once(' ')
                && scheme.eq_ignore_ascii_case("bearer")
            {
                let token = rest.trim();
                if !token.is_empty() {
                    bearer_token = Some(token);
                }
            }
        }
    }

    ParsedRequest::Valid {
        method,
        path,
        bearer_token,
        duplicate_auth,
    }
}

fn check_metrics_auth(
    state: &CoordinatorState,
    legacy_token_sha256: Option<[u8; 32]>,
    bearer_token: Option<&str>,
    duplicate_auth: bool,
) -> AuthCheck {
    if duplicate_auth {
        return AuthCheck::Unauthorized;
    }
    if state.is_multi_tenant() {
        let Some(token_store) = &state.auth_store else {
            return AuthCheck::Unauthorized;
        };
        let Some(token) = bearer_token else {
            return AuthCheck::Unauthorized;
        };
        match token_store.authenticate(token, now_unix_secs()) {
            None => AuthCheck::Unauthorized,
            Some(AuthPrincipal::Admin { .. }) => AuthCheck::Allowed,
            Some(_) => AuthCheck::Forbidden,
        }
    } else if let Some(expected_sha256) = legacy_token_sha256 {
        let Some(token) = bearer_token else {
            return AuthCheck::Unauthorized;
        };
        let actual: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if constant_time_eq_32(&actual, &expected_sha256) {
            AuthCheck::Allowed
        } else {
            AuthCheck::Unauthorized
        }
    } else {
        AuthCheck::Allowed
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    extra_headers: &str,
    content_type: Option<&str>,
    body: &str,
) {
    let mut resp = Vec::with_capacity(256 + body.len());
    let _ = write!(
        resp,
        "HTTP/1.1 {status_line}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        let _ = write!(resp, "Content-Type: {ct}\r\n");
    }
    resp.extend_from_slice(b"\r\n");
    resp.extend_from_slice(body.as_bytes());
    let _ = tokio::time::timeout(METRICS_IO_TIMEOUT, async {
        stream.write_all(&resp).await?;
        stream.flush().await
    })
    .await;
}

enum HeaderRead {
    Complete(usize),
    TooLarge,
    Incomplete,
}

async fn handle_metrics_connection(
    mut stream: TcpStream,
    state: Arc<CoordinatorState>,
    legacy_token_sha256: Option<[u8; 32]>,
) {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let read_res = tokio::time::timeout(METRICS_IO_TIMEOUT, async {
        loop {
            if let Some(end) = find_header_end(&buf) {
                return Ok::<HeaderRead, std::io::Error>(HeaderRead::Complete(end));
            }
            if buf.len() >= MAX_METRICS_HEADER_BYTES {
                return Ok(HeaderRead::TooLarge);
            }
            let max_read = (MAX_METRICS_HEADER_BYTES - buf.len()).min(tmp.len());
            let n = stream.read(&mut tmp[..max_read]).await?;
            if n == 0 {
                return Ok(HeaderRead::Incomplete);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await;

    let header_end = match read_res {
        Ok(Ok(HeaderRead::Complete(end))) => end,
        Ok(Ok(HeaderRead::TooLarge)) => {
            write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "",
                None,
                "",
            )
            .await;
            return;
        }
        Ok(Ok(HeaderRead::Incomplete)) => {
            if !buf.is_empty() {
                write_http_response(&mut stream, "400 Bad Request", "", None, "").await;
            }
            return;
        }
        Ok(Err(_)) | Err(_) => return,
    };

    let Ok(raw_req) = std::str::from_utf8(&buf[..header_end]) else {
        write_http_response(&mut stream, "400 Bad Request", "", None, "").await;
        return;
    };

    let ParsedRequest::Valid {
        method,
        path,
        bearer_token,
        duplicate_auth,
    } = parse_http_request(raw_req)
    else {
        write_http_response(&mut stream, "400 Bad Request", "", None, "").await;
        return;
    };

    // Fail-closed auth BEFORE method/path routing and BEFORE metrics_snapshot().
    match check_metrics_auth(&state, legacy_token_sha256, bearer_token, duplicate_auth) {
        AuthCheck::Allowed => {}
        AuthCheck::Unauthorized => {
            write_http_response(
                &mut stream,
                "401 Unauthorized",
                "WWW-Authenticate: Bearer\r\n",
                None,
                "",
            )
            .await;
            return;
        }
        AuthCheck::Forbidden => {
            write_http_response(&mut stream, "403 Forbidden", "", None, "").await;
            return;
        }
    }

    if method != "GET" {
        write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "Allow: GET\r\n",
            None,
            "",
        )
        .await;
        return;
    }

    if path != "/metrics" {
        write_http_response(&mut stream, "404 Not Found", "", None, "").await;
        return;
    }

    let body = render_prometheus_metrics(&state);
    write_http_response(
        &mut stream,
        "200 OK",
        "",
        Some("text/plain; version=0.0.4; charset=utf-8"),
        &body,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_cache::ActionCache;
    use crate::cas::{CasKeyMode, CasStore};
    use crate::config::CoordinatorConfig;
    use crate::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas, TokenStore};
    use crate::coordinator::cas_visibility::CasVisibilityStore;
    use tempfile::TempDir;

    async fn send_raw_http(addr: std::net::SocketAddr, req: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status_line = head.lines().next().unwrap();
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status_code, head.to_string(), body.to_string())
    }

    #[tokio::test]
    async fn prometheus_metrics_auth_modes_and_text_format() {
        let dir = TempDir::new().unwrap();
        let cas = CasStore::open(
            dir.path().join("cas"),
            CasKeyMode::DigestOnly,
            16 * 1024 * 1024,
        )
        .unwrap();
        let ac = Arc::new(
            ActionCache::open(&dir.path().join("ac.db"), 1000, 1024 * 1024).unwrap(),
        );
        let vis = CasVisibilityStore::open(&dir.path().join("vis.db")).unwrap();

        // 1. Multi-tenant fail-closed check when config.multi_tenant = true and auth_store = None.
        let mt_cfg = CoordinatorConfig {
            multi_tenant: true,
            ..CoordinatorConfig::default()
        };
        let fail_closed_state = CoordinatorState::with_auth_and_visibility(
            Arc::clone(&cas),
            Arc::clone(&ac),
            mt_cfg.clone(),
            None,
            None,
            Some(Arc::clone(&vis)),
        );
        let listener_fc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fc_addr = listener_fc.local_addr().unwrap();
        let fc_task = tokio::spawn(serve_metrics_http(listener_fc, fail_closed_state, None));
        let (code, _, _) =
            send_raw_http(fc_addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(code, 401);
        let (code, _, _) = send_raw_http(
            fc_addr,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer anything\r\n\r\n",
        )
        .await;
        assert_eq!(code, 401);
        fc_task.abort();

        // 2. Multi-tenant with TokenStore (Admin 200, Tenant 403, missing/wrong 401).
        let store = TokenStore::open(&dir.path().join("auth.db")).unwrap();
        let admin_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Admin,
                tenant_id: None,
                allowed_pools: Vec::new(),
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "admin".to_string(),
            })
            .unwrap()
            .plaintext_token;
        let tenant_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: Some(TenantQuotas::starter()),
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap()
            .plaintext_token;

        let mt_state = CoordinatorState::with_auth_and_visibility(
            Arc::clone(&cas),
            Arc::clone(&ac),
            mt_cfg,
            None,
            Some(store),
            Some(Arc::clone(&vis)),
        );
        // Seed usage + visibility for Prometheus output assertions.
        let blob_digest = cas.put_bytes(None, false, b"hello-prom", Duration::from_secs(60)).unwrap();
        vis.record_blob("acme", &blob_digest, 10).unwrap();
        mt_state.usage.record_job("acme", false, 420, 150);
        mt_state.usage.record_ac_hit("acme", false);
        mt_state.usage.record_ac_hit("acme", true);
        mt_state.usage.record_ac_miss("acme");
        assert_eq!(escape_prom_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");

        let listener_mt = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mt_addr = listener_mt.local_addr().unwrap();
        let mt_task = tokio::spawn(serve_metrics_http(listener_mt, Arc::clone(&mt_state), None));

        // Missing auth on POST /unknown still returns 401 (auth runs BEFORE routing).
        let (code, _, _) = send_raw_http(
            mt_addr,
            "POST /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert_eq!(code, 401);

        // Wrong token returns 401.
        let (code, _, _) = send_raw_http(
            mt_addr,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-tok\r\n\r\n",
        )
        .await;
        assert_eq!(code, 401);

        // Tenant token returns 403 even on non-/metrics paths (auth runs BEFORE routing).
        let tenant_tok_str = tenant_tok.as_str();
        let admin_tok_str = admin_tok.as_str();
        let (code, _, _) = send_raw_http(
            mt_addr,
            &format!(
                "GET /nope HTTP/1.1\r\nHost: localhost\r\nauthorization: bearer {tenant_tok_str}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(code, 403);

        // Admin token on /nope returns 404, on POST /metrics returns 405.
        let (code, _, _) = send_raw_http(
            mt_addr,
            &format!(
                "GET /nope HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_tok_str}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(code, 404);
        let (code, _, _) = send_raw_http(
            mt_addr,
            &format!(
                "POST /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_tok_str}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(code, 405);

        // Admin token with case-insensitive header, HTTP/1.0, and ?query returns 200 with valid Prometheus text.
        let (code, head, body) = send_raw_http(
            mt_addr,
            &format!(
                "GET /metrics?format=prom HTTP/1.0\r\nHost: localhost\r\nauthorization: Bearer {admin_tok_str}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(code, 200);
        assert!(head.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
        for required in [
            "# TYPE shardc_workers_connected gauge",
            "# TYPE shardc_cluster_cores gauge",
            "# TYPE shardc_active_jobs gauge",
            "# TYPE shardc_wait_queue_depth gauge",
            "# TYPE shardc_cas_bytes gauge",
            "# TYPE shardc_cas_blobs gauge",
            "# TYPE shardc_tenant_active_jobs gauge",
            "# TYPE shardc_tenant_queued_jobs gauge",
            "# TYPE shardc_tenant_private_cas_bytes gauge",
            "# TYPE shardc_tenant_session_pinned_bytes gauge",
            "# TYPE shardc_tenant_jobs_total counter",
            "# TYPE shardc_tenant_remote_cpu_ms_total counter",
            "# TYPE shardc_tenant_ac_hits_total counter",
            "# TYPE shardc_tenant_ac_misses_total counter",
            "shardc_cas_blobs 1",
            "shardc_tenant_private_cas_bytes{tenant=\"acme\"} 10",
            "shardc_tenant_jobs_total{tenant=\"acme\"} 1",
            "shardc_tenant_remote_cpu_ms_total{tenant=\"acme\"} 420",
            "shardc_tenant_ac_hits_total{tenant=\"acme\",tier=\"private\"} 1",
            "shardc_tenant_ac_hits_total{tenant=\"acme\",tier=\"public\"} 1",
            "shardc_tenant_ac_misses_total{tenant=\"acme\"} 1",
        ] {
            assert!(
                body.contains(required),
                "missing line `{required}` in Prometheus output:\n{body}"
            );
        }
        // Oversized headers (>= MAX_METRICS_HEADER_BYTES without header terminator) return 431.
        let prefix = "GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Big: ";
        let oversized = format!(
            "{prefix}{}",
            "a".repeat(MAX_METRICS_HEADER_BYTES - prefix.len())
        );
        let (code, _, _) = send_raw_http(mt_addr, &oversized).await;
        assert_eq!(code, 431);

        mt_task.abort();

        // 3. Legacy single-token mode: 401 wrong, 200 right.
        let legacy_state = CoordinatorState::with_auth_and_visibility(
            Arc::clone(&cas),
            Arc::clone(&ac),
            CoordinatorConfig::default(),
            None,
            None,
            None,
        );
        let legacy_secret = "super-secret-legacy";
        let legacy_sha: [u8; 32] = Sha256::digest(legacy_secret.as_bytes()).into();
        let listener_leg = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let leg_addr = listener_leg.local_addr().unwrap();
        let leg_task = tokio::spawn(serve_metrics_http(
            listener_leg,
            Arc::clone(&legacy_state),
            Some(legacy_sha),
        ));
        let (code, _, _) = send_raw_http(
            leg_addr,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\n\r\n",
        )
        .await;
        assert_eq!(code, 401);
        let (code, _, body) = send_raw_http(
            leg_addr,
            &format!(
                "GET /metrics HTTP/1.1\r\nHost: localhost\r\nauthorization: bearer {legacy_secret}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(code, 200);
        assert!(body.contains("shardc_cas_blobs 1"));
        leg_task.abort();
    }

    #[test]
    fn prometheus_metrics_renders_prewarm_queue_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            crate::cas::CasKeyMode::DigestOnly,
            1024 * 1024,
        )
        .unwrap();
        let ac = Arc::new(
            ActionCache::open(&tmp.path().join("ac.db"), 100, 1024 * 1024).unwrap(),
        );
        let state = CoordinatorState::new(cas, ac, CoordinatorConfig::default());

        let mk_spec = |name: &str| crate::coordinator::prewarm::PrewarmSpec {
            crate_name: name.to_string(),
            crate_version: "1.0.0".to_string(),
            rustc_release: "1.99.1".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            profile_preset: "dev".to_string(),
            features: vec![],
        };
        state.prewarm_queue.record_miss(&mk_spec("a"), 1000).unwrap();
        state.prewarm_queue.record_miss(&mk_spec("b"), 1000).unwrap();
        state.prewarm_queue.record_miss(&mk_spec("c"), 1000).unwrap();
        state.prewarm_queue.record_miss(&mk_spec("d"), 1000).unwrap();

        let leased = state
            .prewarm_queue
            .lease_specs(3, 60, "pw-1", &[], &[])
            .unwrap();
        assert_eq!(leased.len(), 3);
        state
            .prewarm_queue
            .report_result(
                &leased[0].spec_hash,
                "pw-1",
                crate::proto::PrewarmReportOutcomeProto::PrewarmOutcomeCompleted,
                "",
                900,
            )
            .unwrap();
        state
            .prewarm_queue
            .report_result(
                &leased[1].spec_hash,
                "pw-1",
                crate::proto::PrewarmReportOutcomeProto::PrewarmOutcomePermanentError,
                "boom",
                400,
            )
            .unwrap();

        let rendered = render_prometheus_metrics(&state);
        for expected in [
            "# TYPE shardc_prewarm_queue_entries gauge",
            "shardc_prewarm_queue_entries{status=\"pending\"} 1",
            "shardc_prewarm_queue_entries{status=\"leased\"} 1",
            "shardc_prewarm_queue_entries{status=\"completed\"} 1",
            "shardc_prewarm_queue_entries{status=\"failed\"} 1",
        ] {
            assert!(
                rendered.contains(expected),
                "missing `{expected}` in:\n{rendered}"
            );
        }
    }

    #[test]
    fn prometheus_metrics_renders_drain_pool_and_idle_gauges() {
        use crate::config::SANDBOX_MODE_NONE;
        use crate::coordinator::auth::{AuthPrincipal, TenantQuotas};
        use crate::proto::{ExecuteRequest, WorkerRegister};
        use tokio::sync::{mpsc, oneshot};

        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            crate::cas::CasKeyMode::DigestOnly,
            1024 * 1024,
        )
        .unwrap();
        let ac = Arc::new(
            ActionCache::open(&tmp.path().join("ac.db"), 100, 1024 * 1024).unwrap(),
        );
        let state = CoordinatorState::new(cas, ac, CoordinatorConfig::default());

        let reg_worker = |id: &str, pool: &str, max_jobs: u32| {
            let sid = state.alloc_session_id();
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state.register_worker(
                sid,
                WorkerRegister {
                    worker_id: id.to_string(),
                    cpu_cores: max_jobs,
                    max_concurrent_jobs: max_jobs,
                    tenant_pool: pool.to_string(),
                    sandbox_mode: SANDBOX_MODE_NONE.to_string(),
                    ..Default::default()
                },
                tx,
                sd_tx,
            );
            sid
        };

        let _s1 = reg_worker("w-base-1", "base", 4);
        let _s2 = reg_worker("w-base-2", "base", 4);
        let _s3 = reg_worker("w-burst-1", "burst", 48);

        assert!(state.drain_worker("w-base-2").draining);

        let tenant_access = state.dispatch_access_for_principal(&AuthPrincipal::Tenant {
            token_id: "tok".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["burst".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        });
        let waiter = state.register_queue_waiter_with_access(
            &ExecuteRequest::default(),
            None,
            tenant_access,
        );

        let busy_rendered = render_prometheus_metrics(&state);
        for expected in [
            "# TYPE shardc_workers_connected gauge",
            "shardc_workers_connected 3",
            "# TYPE shardc_workers_draining gauge",
            "shardc_workers_draining 1",
            "# TYPE shardc_cluster_cores gauge",
            "shardc_cluster_cores 52",
            "# TYPE shardc_cluster_idle_seconds gauge",
            "shardc_cluster_idle_seconds 0",
            "# TYPE shardc_pool_workers gauge",
            "shardc_pool_workers{pool=\"base\",state=\"ready\"} 1",
            "shardc_pool_workers{pool=\"base\",state=\"draining\"} 1",
            "shardc_pool_workers{pool=\"burst\",state=\"ready\"} 1",
            "shardc_pool_workers{pool=\"burst\",state=\"draining\"} 0",
            "# TYPE shardc_pool_wait_queue_depth gauge",
            "shardc_pool_wait_queue_depth{pool=\"burst\"} 1",
        ] {
            assert!(
                busy_rendered.contains(expected),
                "missing `{expected}` in:\n{busy_rendered}"
            );
        }

        drop(waiter);
        let idle_snap = state.metrics_snapshot();
        assert_eq!(idle_snap.wait_queue_depth, 0);
        assert!(idle_snap.pool_wait_queue_depth.is_empty());
        let idle_rendered = render_prometheus_metrics(&state);
        assert!(idle_rendered.contains("shardc_cluster_idle_seconds "));
        assert!(!idle_rendered.contains("shardc_pool_wait_queue_depth{"));
    }

    #[test]
    fn prometheus_metrics_renders_s3_cas_gauges() {
        use crate::s3_cas::{S3CasConfig, S3CasStore};
        use crate::transport::AuthTokenSecret;

        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestOnly,
            1024 * 1024,
        )
        .unwrap();
        let ac = Arc::new(
            ActionCache::open(&tmp.path().join("ac.db"), 100, 1024 * 1024).unwrap(),
        );
        let s3_cfg = S3CasConfig {
            bucket: "test-bucket".to_string(),
            region: "us-east-1".to_string(),
            endpoint_url: Some("http://127.0.0.1:9".to_string()),
            prefix: "cas/".to_string(),
            tier_threshold_bytes: 128 * 1024,
            presign_ttl_secs: 300,
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: AuthTokenSecret::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            )
            .unwrap(),
            session_token: None,
        };
        let s3 = S3CasStore::open(&tmp.path().join("s3_cas_index.db"), s3_cfg).unwrap();
        let d1 = blake3::hash(b"s3-blob-one").to_hex().to_string();
        let d2 = blake3::hash(b"s3-blob-two").to_hex().to_string();
        s3.record_uploaded(&d1, 1_000, 420).unwrap();
        s3.record_uploaded(&d2, 2_500, 980).unwrap();

        let state = CoordinatorState::with_s3_cas(cas, ac, CoordinatorConfig::default(), Some(s3));
        let rendered = render_prometheus_metrics(&state);
        for expected in [
            "# HELP shardc_s3_cas_blobs ",
            "# TYPE shardc_s3_cas_blobs gauge",
            "shardc_s3_cas_blobs 2",
            "# HELP shardc_s3_cas_bytes ",
            "# TYPE shardc_s3_cas_bytes gauge",
            "shardc_s3_cas_bytes 3500",
        ] {
            assert!(
                rendered.contains(expected),
                "missing `{expected}` in:\n{rendered}"
            );
        }
    }

    #[test]
    fn prometheus_metrics_renders_singleflight_gauges_and_counter() {
        use crate::coordinator::singleflight::{
            RustFlightTerminal, RustJoinOrStart, RustSingleflightKey,
        };

        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestOnly,
            1024 * 1024,
        )
        .unwrap();
        let ac = Arc::new(
            ActionCache::open(&tmp.path().join("ac.db"), 100, 1024 * 1024).unwrap(),
        );
        let state = CoordinatorState::new(cas, ac, CoordinatorConfig::default());

        let key = RustSingleflightKey {
            namespace: "acme".to_string(),
            action_key: "ak-metrics".to_string(),
            max_worker_glibc: None,
            sharding_eligible: true,
        };
        let (leader, _leader_sub) = match state.in_flight_compiles.join_or_start_rust(key.clone()) {
            RustJoinOrStart::Leader {
                leader, subscriber, ..
            } => (leader, subscriber),
            RustJoinOrStart::Follower(_) => panic!("expected leader"),
        };
        let follower = state
            .in_flight_compiles
            .try_join_rust(&key)
            .expect("expected follower");

        let active_rendered = render_prometheus_metrics(&state);
        for expected in [
            "# HELP shardc_singleflight_in_flight ",
            "# TYPE shardc_singleflight_in_flight gauge",
            "shardc_singleflight_in_flight 1",
            "# HELP shardc_singleflight_waiters ",
            "# TYPE shardc_singleflight_waiters gauge",
            "shardc_singleflight_waiters 1",
            "# HELP shardc_singleflight_coalesced_total ",
            "# TYPE shardc_singleflight_coalesced_total counter",
            "shardc_singleflight_coalesced_total 1",
        ] {
            assert!(
                active_rendered.contains(expected),
                "missing `{expected}` in:\n{active_rendered}"
            );
        }

        drop(follower);
        leader.finish(RustFlightTerminal::Fallback);
        let idle_rendered = render_prometheus_metrics(&state);
        for expected in [
            "shardc_singleflight_in_flight 0",
            "shardc_singleflight_waiters 0",
            "shardc_singleflight_coalesced_total 1",
        ] {
            assert!(
                idle_rendered.contains(expected),
                "missing `{expected}` in:\n{idle_rendered}"
            );
        }
    }

    #[test]
    fn renders_dtlto_cache_and_tenant_cas_metrics() {
        use crate::coordinator::cas_visibility::CasVisibilityStore;

        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestOnly,
            1024 * 1024,
        )
        .unwrap();
        let ac = Arc::new(
            ActionCache::open(&tmp.path().join("ac.db"), 100, 1024 * 1024).unwrap(),
        );
        let vis = CasVisibilityStore::open(&tmp.path().join("vis.db")).unwrap();
        let d_obj = blake3::hash(b"dtlto-obj-metrics").to_hex().to_string();
        vis.record_dtlto_blob("acme", &d_obj, 4096).unwrap();

        let state = CoordinatorState::with_auth_and_visibility(
            cas,
            ac,
            CoordinatorConfig::default(),
            None,
            None,
            Some(vis),
        );
        let rendered = render_prometheus_metrics(&state);
        for expected in [
            "# TYPE shardc_dtlto_cache_hits_total counter",
            "shardc_dtlto_cache_hits_total 0",
            "# TYPE shardc_dtlto_cache_misses_total counter",
            "shardc_dtlto_cache_misses_total 0",
            "# TYPE shardc_tenant_dtlto_cas_bytes gauge",
            "shardc_tenant_dtlto_cas_bytes{tenant=\"acme\"} 4096",
        ] {
            assert!(
                rendered.contains(expected),
                "missing `{expected}` in:\n{rendered}"
            );
        }
    }
}
