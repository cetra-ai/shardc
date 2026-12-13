use std::fmt::{self, Write as _};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};

use crate::direct_fetch::{current_unix_secs, hex_encode_32, hmac_sha256};
use crate::s3_cas::format_sigv4_timestamps;
use crate::transport::AuthTokenSecret;

pub const DEFAULT_IMDS_BASE_URL: &str = "http://169.254.169.254";
pub const DEFAULT_IMDS_POLL_INTERVAL: Duration = Duration::from_secs(5);
pub const SSM_FETCH_MAX_ATTEMPTS: usize = 10;
pub const SSM_FETCH_RETRY_DELAY: Duration = Duration::from_secs(1);
const IMDS_TOKEN_TTL_SECS: u64 = 21_600;
const IMDS_TOKEN_REFRESH_AFTER: Duration = Duration::from_secs(18_000);
const IMDS_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const IMDS_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const SSM_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const SSM_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SPOT_BODY_LOG_BYTES: usize = 256;
const MAX_SSM_ERR_LOG_BYTES: usize = 256;

#[derive(Clone)]
pub struct AwsTempCredentials {
    pub access_key_id: String,
    pub secret_access_key: AuthTokenSecret,
    pub session_token: Option<AuthTokenSecret>,
}

impl fmt::Debug for AwsTempCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsTempCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Validates an AWS region identifier matching `^[a-z]{2}(-[a-z]+)+-[0-9]+$` (total length <= 64).
pub fn is_valid_aws_region(region: &str) -> bool {
    if region.is_empty() || region.len() > 64 {
        return false;
    }
    let parts: Vec<&str> = region.split('-').collect();
    if parts.len() < 3 {
        return false;
    }
    let first = parts[0];
    if first.len() != 2 || !first.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    for middle in &parts[1..parts.len() - 1] {
        if middle.is_empty() || !middle.bytes().all(|b| b.is_ascii_lowercase()) {
            return false;
        }
    }
    let last = parts[parts.len() - 1];
    !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit())
}

/// Validates an IAM role name returned by IMDSv2 `/latest/meta-data/iam/security-credentials/`.
pub fn is_valid_imds_role_name(role: &str) -> bool {
    !role.is_empty()
        && role.len() <= 128
        && role != "."
        && !role.contains("..")
        && role.bytes().all(|b| {
            (0x21..=0x7E).contains(&b) && !matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%')
        })
}

fn is_valid_aws_access_key_id(akid: &str) -> bool {
    !akid.is_empty()
        && akid.len() <= 128
        && akid
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && b != b',' && b != b'/')
}

/// Signs an AWS SSM `GetParameter` HTTPS POST request using SigV4 (service = "ssm").
/// Validates `is_valid_aws_region(region)` unconditionally and validates `creds.access_key_id`.
/// Returns `(target_url, headers)` where headers include `content-type`, `x-amz-target`,
/// `x-amz-date`, optional `x-amz-security-token`, and `authorization`.
pub fn sign_ssm_get_parameter_request(
    region: &str,
    endpoint_url: Option<&str>,
    creds: &AwsTempCredentials,
    body: &str,
    now_unix_secs: u64,
) -> anyhow::Result<(String, Vec<(String, String)>)> {
    anyhow::ensure!(is_valid_aws_region(region), "invalid AWS region {region:?}");
    anyhow::ensure!(
        is_valid_aws_access_key_id(&creds.access_key_id),
        "invalid AWS access_key_id"
    );

    let (target_url, host_header, canonical_uri) = match endpoint_url {
        None => {
            let host_header = format!("ssm.{region}.amazonaws.com");
            let target_url = format!("https://{host_header}/");
            (target_url, host_header, "/".to_string())
        }
        Some(ep) => {
            let parsed = reqwest::Url::parse(ep)
                .with_context(|| format!("invalid SSM endpoint_url {ep:?}"))?;
            anyhow::ensure!(
                matches!(parsed.scheme(), "http" | "https"),
                "SSM endpoint_url {ep:?} must use http or https scheme"
            );
            let host = parsed
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("SSM endpoint_url {ep:?} missing host"))?;
            anyhow::ensure!(
                parsed.query().is_none() && parsed.fragment().is_none(),
                "SSM endpoint_url {ep:?} must not contain query or fragment"
            );
            let host_header = match parsed.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.to_string(),
            };
            let canonical_uri = if parsed.path().is_empty() {
                "/".to_string()
            } else {
                parsed.path().to_string()
            };
            (ep.to_string(), host_header, canonical_uri)
        }
    };

    let payload_sha256_hex = hex_encode_32(&Sha256::digest(body.as_bytes()).into());
    let (amz_date, date_stamp) = format_sigv4_timestamps(now_unix_secs);

    let mut canonical_headers = format!(
        "content-type:application/x-amz-json-1.1\nhost:{host_header}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = if let Some(ref tok) = creds.session_token {
        let _ = writeln!(canonical_headers, "x-amz-security-token:{}", tok.as_str());
        let _ = writeln!(canonical_headers, "x-amz-target:AmazonSSM.GetParameter");
        "content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
    } else {
        let _ = writeln!(canonical_headers, "x-amz-target:AmazonSSM.GetParameter");
        "content-type;host;x-amz-date;x-amz-target"
    };

    let canonical_request = format!(
        "POST\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let canonical_request_hash = hex_encode_32(&Sha256::digest(canonical_request.as_bytes()).into());
    let scope = format!("{date_stamp}/{region}/ssm/aws4_request");

    let k_secret = format!("AWS4{}", creds.secret_access_key.as_str());
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"ssm");
    let signing_key = hmac_sha256(&k_service, b"aws4_request");

    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_request_hash}");
    let signature = hex_encode_32(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    let mut headers = Vec::with_capacity(5);
    headers.push((
        "content-type".to_string(),
        "application/x-amz-json-1.1".to_string(),
    ));
    headers.push((
        "x-amz-target".to_string(),
        "AmazonSSM.GetParameter".to_string(),
    ));
    headers.push(("x-amz-date".to_string(), amz_date));
    if let Some(ref tok) = creds.session_token {
        headers.push((
            "x-amz-security-token".to_string(),
            tok.as_str().to_string(),
        ));
    }
    headers.push(("authorization".to_string(), authorization));

    Ok((target_url, headers))
}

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

async fn fetch_imds_text(
    client: &reqwest::Client,
    base_url: &str,
    token: &str,
    path: &str,
) -> anyhow::Result<String> {
    let url = format!("{base_url}{path}");
    let resp = client
        .get(&url)
        .header("X-aws-ec2-metadata-token", token)
        .send()
        .await
        .with_context(|| format!("IMDSv2 GET {path} failed"))?;
    let status = resp.status();
    if status != reqwest::StatusCode::OK {
        anyhow::bail!("IMDSv2 GET {path} returned HTTP {status}");
    }
    let body = resp
        .text()
        .await
        .with_context(|| format!("failed reading IMDSv2 {path} response body"))?;
    let trimmed = body.trim();
    anyhow::ensure!(!trimmed.is_empty(), "IMDSv2 GET {path} returned empty body");
    Ok(trimmed.to_string())
}

enum SsmFetchError {
    Retryable(anyhow::Error),
    Permanent(anyhow::Error),
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImdsIamCredentialsResponse {
    code: String,
    access_key_id: String,
    secret_access_key: String,
    token: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SsmGetParameterResponse {
    parameter: SsmParameterValue,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SsmParameterValue {
    value: String,
}

#[derive(serde::Deserialize)]
struct SsmErrorResponse {
    #[serde(rename = "__type")]
    error_type: Option<String>,
    message: Option<String>,
    #[serde(rename = "Message")]
    message_pascal: Option<String>,
}

async fn fetch_ssm_parameter_once(
    imds_client: &reqwest::Client,
    ssm_client: &reqwest::Client,
    imds_base_url: &str,
    ssm_endpoint_url: Option<&str>,
    param_name: &str,
) -> Result<AuthTokenSecret, SsmFetchError> {
    let imds_token = fetch_token(imds_client, imds_base_url)
        .await
        .map_err(|err| SsmFetchError::Retryable(anyhow::anyhow!("IMDSv2 {err}")))?;

    let region = fetch_imds_text(
        imds_client,
        imds_base_url,
        &imds_token,
        "/latest/meta-data/placement/region",
    )
    .await
    .map_err(SsmFetchError::Retryable)?;
    if !is_valid_aws_region(&region) {
        return Err(SsmFetchError::Retryable(anyhow::anyhow!(
            "IMDSv2 returned invalid AWS region {region:?}"
        )));
    }

    let roles_body = fetch_imds_text(
        imds_client,
        imds_base_url,
        &imds_token,
        "/latest/meta-data/iam/security-credentials/",
    )
    .await
    .map_err(SsmFetchError::Retryable)?;
    let role_name = roles_body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| {
            SsmFetchError::Retryable(anyhow::anyhow!(
                "IMDSv2 IAM security-credentials list was empty"
            ))
        })?;
    if !is_valid_imds_role_name(role_name) {
        return Err(SsmFetchError::Retryable(anyhow::anyhow!(
            "IMDSv2 returned invalid IAM role name"
        )));
    }

    let creds_path = format!("/latest/meta-data/iam/security-credentials/{role_name}");
    let creds_json = fetch_imds_text(imds_client, imds_base_url, &imds_token, &creds_path)
        .await
        .map_err(SsmFetchError::Retryable)?;
    let iam_creds: ImdsIamCredentialsResponse = serde_json::from_str(&creds_json)
        .map_err(|_| {
            SsmFetchError::Retryable(anyhow::anyhow!(
                "failed to parse IMDSv2 IAM credentials JSON"
            ))
        })?;
    if iam_creds.code != "Success" {
        return Err(SsmFetchError::Retryable(anyhow::anyhow!(
            "IMDSv2 IAM credentials status was not Success"
        )));
    }
    if iam_creds.access_key_id.is_empty() {
        return Err(SsmFetchError::Retryable(anyhow::anyhow!(
            "IMDSv2 IAM credentials had empty AccessKeyId"
        )));
    }
    let secret_access_key = AuthTokenSecret::new(iam_creds.secret_access_key).map_err(|_| {
        SsmFetchError::Retryable(anyhow::anyhow!("IMDSv2 IAM SecretAccessKey was invalid"))
    })?;
    let session_token = iam_creds
        .token
        .filter(|t| !t.trim().is_empty())
        .map(AuthTokenSecret::new)
        .transpose()
        .map_err(|_| {
            SsmFetchError::Retryable(anyhow::anyhow!("IMDSv2 IAM Token was invalid"))
        })?;

    let creds = AwsTempCredentials {
        access_key_id: iam_creds.access_key_id,
        secret_access_key,
        session_token,
    };

    let body = serde_json::json!({
        "Name": param_name,
        "WithDecryption": true,
    })
    .to_string();

    let (target_url, headers) = sign_ssm_get_parameter_request(
        &region,
        ssm_endpoint_url,
        &creds,
        &body,
        current_unix_secs(),
    )
    .map_err(SsmFetchError::Permanent)?;

    let mut req = ssm_client.post(&target_url).body(body);
    for (name, value) in headers {
        req = req.header(name, value);
    }
    let resp = req
        .send()
        .await
        .map_err(|err| SsmFetchError::Retryable(anyhow::anyhow!("SSM GetParameter request failed: {err}")))?;

    let status = resp.status();
    if status == reqwest::StatusCode::OK {
        let text = resp.text().await.map_err(|err| {
            SsmFetchError::Retryable(anyhow::anyhow!(
                "failed reading AWS SSM GetParameter response body: {err}"
            ))
        })?;
        let parsed: SsmGetParameterResponse = serde_json::from_str(&text).map_err(|_| {
            SsmFetchError::Retryable(anyhow::anyhow!(
                "failed to parse AWS SSM GetParameter response JSON"
            ))
        })?;
        let secret = AuthTokenSecret::new(parsed.parameter.value).map_err(|err| {
            SsmFetchError::Permanent(anyhow::anyhow!(
                "AWS SSM parameter {param_name:?} contains invalid auth token: {err}"
            ))
        })?;
        return Ok(secret);
    }

    let err_body = resp.text().await.unwrap_or_default();
    let parsed_err = serde_json::from_str::<SsmErrorResponse>(&err_body).ok();
    let raw_type = parsed_err
        .as_ref()
        .and_then(|e| e.error_type.as_deref())
        .unwrap_or("");
    let code = raw_type.rsplit('#').next().unwrap_or(raw_type).trim();
    let msg = parsed_err
        .as_ref()
        .and_then(|e| e.message.as_deref().or(e.message_pascal.as_deref()))
        .map(|m| truncate_utf8(m.trim(), MAX_SSM_ERR_LOG_BYTES));

    let detail = match (code.is_empty(), msg) {
        (false, Some(m)) if !m.is_empty() => format!("HTTP {status} ({code}): {m}"),
        (false, _) => format!("HTTP {status} ({code})"),
        (true, Some(m)) if !m.is_empty() => format!("HTTP {status}: {m}"),
        (true, _) => {
            let snippet = truncate_utf8(err_body.trim(), MAX_SSM_ERR_LOG_BYTES);
            if snippet.is_empty() {
                format!("HTTP {status}")
            } else {
                format!("HTTP {status}: {snippet}")
            }
        }
    };
    let err = anyhow::anyhow!("AWS SSM GetParameter for {param_name:?} failed with {detail}");
    if matches!(code, "ParameterNotFound" | "ValidationException") {
        return Err(SsmFetchError::Permanent(err));
    }
    Err(SsmFetchError::Retryable(err))
}

/// Fetches an SSM SecureString parameter (`WithDecryption: true`) using EC2 IMDSv2
/// for region + IAM role credentials and pure-Rust SigV4 over HTTPS.
/// Retries transient IMDS/network/5xx errors up to `SSM_FETCH_MAX_ATTEMPTS` times.
pub async fn fetch_ssm_parameter_via_imds(param_name: &str) -> anyhow::Result<AuthTokenSecret> {
    fetch_ssm_parameter_via_imds_with_endpoints(
        DEFAULT_IMDS_BASE_URL,
        None,
        param_name,
        SSM_FETCH_MAX_ATTEMPTS,
        SSM_FETCH_RETRY_DELAY,
    )
    .await
}

/// Testable entry point allowing custom IMDS base URL, optional SSM endpoint URL override
/// (for localhost mock HTTP servers), max attempts, and retry delay.
pub async fn fetch_ssm_parameter_via_imds_with_endpoints(
    imds_base_url: &str,
    ssm_endpoint_url: Option<&str>,
    param_name: &str,
    max_attempts: usize,
    retry_delay: Duration,
) -> anyhow::Result<AuthTokenSecret> {
    let param_name = param_name.trim();
    anyhow::ensure!(
        !param_name.is_empty(),
        "SSM parameter name must not be empty"
    );
    let imds_base_url = imds_base_url.trim_end_matches('/');

    let imds_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(IMDS_CONNECT_TIMEOUT)
        .timeout(IMDS_REQUEST_TIMEOUT)
        .build()
        .context("failed to build IMDSv2 HTTP client")?;

    let mut ssm_builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(SSM_CONNECT_TIMEOUT)
        .timeout(SSM_REQUEST_TIMEOUT);
    if ssm_endpoint_url.is_some() {
        ssm_builder = ssm_builder.no_proxy();
    }
    let ssm_client = ssm_builder
        .build()
        .context("failed to build AWS SSM HTTP client")?;

    let attempts = max_attempts.max(1);
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 1..=attempts {
        match fetch_ssm_parameter_once(
            &imds_client,
            &ssm_client,
            imds_base_url,
            ssm_endpoint_url,
            param_name,
        )
        .await
        {
            Ok(secret) => return Ok(secret),
            Err(SsmFetchError::Permanent(err)) => return Err(err),
            Err(SsmFetchError::Retryable(err)) => {
                if attempt < attempts {
                    tracing::debug!(
                        attempt,
                        max_attempts = attempts,
                        ssm_param = %param_name,
                        error = %err,
                        "transient failure fetching SSM parameter via IMDSv2; retrying"
                    );
                    if !retry_delay.is_zero() {
                        tokio::time::sleep(retry_delay).await;
                    }
                }
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("AWS SSM GetParameter fetch failed")))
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

    async fn read_http_request_with_body(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 512];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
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
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        if content_len > 1024 * 1024 {
            return None;
        }
        let body_start = header_end + 4;
        let mut body = buf[body_start..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_len);
        Some((method, path, headers, body))
    }

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, HashMap<String, String>)> {
        read_http_request_with_body(stream)
            .await
            .map(|(method, path, headers, _)| (method, path, headers))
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

    #[test]
    fn imds_validates_aws_region_and_role_name() {
        assert!(is_valid_aws_region("us-east-1"));
        assert!(is_valid_aws_region("eu-west-3"));
        assert!(is_valid_aws_region("us-gov-west-1"));

        assert!(!is_valid_aws_region(""));
        assert!(!is_valid_aws_region("us-1-1"));
        assert!(!is_valid_aws_region("us-east1-1a1"));
        assert!(!is_valid_aws_region("us-east-1.evil.com"));
        assert!(!is_valid_aws_region(&"a".repeat(65)));

        assert!(is_valid_imds_role_name("shardc-worker-role"));
        assert!(is_valid_imds_role_name("ec2_role.v1"));

        assert!(!is_valid_imds_role_name(""));
        assert!(!is_valid_imds_role_name("."));
        assert!(!is_valid_imds_role_name(".."));
        assert!(!is_valid_imds_role_name("../foo"));
        assert!(!is_valid_imds_role_name("role?x=1"));
        assert!(!is_valid_imds_role_name("role#frag"));
        assert!(!is_valid_imds_role_name("role/sub"));
        assert!(!is_valid_imds_role_name("role\\sub"));
        assert!(!is_valid_imds_role_name("role%2f"));
        assert!(!is_valid_imds_role_name("role with space"));
        assert!(!is_valid_imds_role_name(&"r".repeat(129)));
    }

    #[test]
    fn imds_sign_ssm_get_parameter_request_matches_sigv4_vector() {
        let creds_with_tok = AwsTempCredentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: AuthTokenSecret::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            )
            .unwrap(),
            session_token: Some(AuthTokenSecret::new("AQoDYXdzEJr///token==".to_string()).unwrap()),
        };

        let dbg = format!("{creds_with_tok:?}");
        assert!(dbg.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("wJalrXUtnFEMI"));
        assert!(!dbg.contains("AQoDYXdzEJr"));

        let body = r#"{"Name":"/shardc/prod/worker-token","WithDecryption":true}"#;
        // 2026-12-13T00:00:00Z = 1797120000
        let now = 1_797_120_000;
        let (url, headers) =
            sign_ssm_get_parameter_request("us-east-1", None, &creds_with_tok, body, now).unwrap();
        assert_eq!(url, "https://ssm.us-east-1.amazonaws.com/");

        let header_map: HashMap<&str, &str> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(header_map["content-type"], "application/x-amz-json-1.1");
        assert_eq!(header_map["x-amz-target"], "AmazonSSM.GetParameter");
        assert_eq!(header_map["x-amz-date"], "20261213T000000Z");
        assert_eq!(header_map["x-amz-security-token"], "AQoDYXdzEJr///token==");

        let payload_hash = hex_encode_32(&Sha256::digest(body.as_bytes()).into());
        let expected_canon = format!(
            "POST\n/\n\n\
             content-type:application/x-amz-json-1.1\n\
             host:ssm.us-east-1.amazonaws.com\n\
             x-amz-date:20261213T000000Z\n\
             x-amz-security-token:AQoDYXdzEJr///token==\n\
             x-amz-target:AmazonSSM.GetParameter\n\n\
             content-type;host;x-amz-date;x-amz-security-token;x-amz-target\n\
             {payload_hash}"
        );
        let expected_canon_hash =
            hex_encode_32(&Sha256::digest(expected_canon.as_bytes()).into());
        let expected_sts = format!(
            "AWS4-HMAC-SHA256\n20261213T000000Z\n20261213/us-east-1/ssm/aws4_request\n{expected_canon_hash}"
        );
        let k_date = hmac_sha256(
            b"AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            b"20261213",
        );
        let k_reg = hmac_sha256(&k_date, b"us-east-1");
        let k_svc = hmac_sha256(&k_reg, b"ssm");
        let k_sign = hmac_sha256(&k_svc, b"aws4_request");
        let expected_sig = hex_encode_32(&hmac_sha256(&k_sign, expected_sts.as_bytes()));
        assert_eq!(
            header_map["authorization"],
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261213/us-east-1/ssm/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature={expected_sig}"
            )
        );

        // Without session token + custom endpoint_url.
        let creds_no_tok = AwsTempCredentials {
            access_key_id: creds_with_tok.access_key_id.clone(),
            secret_access_key: creds_with_tok.secret_access_key.clone(),
            session_token: None,
        };
        let (ep_url, ep_headers) = sign_ssm_get_parameter_request(
            "eu-west-3",
            Some("http://127.0.0.1:8443/ssm-mock"),
            &creds_no_tok,
            body,
            now,
        )
        .unwrap();
        assert_eq!(ep_url, "http://127.0.0.1:8443/ssm-mock");
        let ep_map: HashMap<&str, &str> = ep_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert!(!ep_map.contains_key("x-amz-security-token"));
        assert!(
            ep_map["authorization"].contains(
                "Credential=AKIAIOSFODNN7EXAMPLE/20261213/eu-west-3/ssm/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature="
            )
        );

        // Unconditional region & access_key_id validation even with endpoint_url == Some(...).
        assert!(
            sign_ssm_get_parameter_request(
                "us-east-1.evil.com",
                Some("http://127.0.0.1:8443/"),
                &creds_no_tok,
                body,
                now,
            )
            .is_err()
        );
        let bad_akid = AwsTempCredentials {
            access_key_id: "AKIA,BAD/ID".to_string(),
            secret_access_key: creds_with_tok.secret_access_key.clone(),
            session_token: None,
        };
        assert!(
            sign_ssm_get_parameter_request(
                "us-east-1",
                Some("http://127.0.0.1:8443/"),
                &bad_akid,
                body,
                now,
            )
            .is_err()
        );
        assert!(
            sign_ssm_get_parameter_request(
                "us-east-1",
                Some("http://127.0.0.1:8443/?q=1"),
                &creds_no_tok,
                body,
                now,
            )
            .is_err()
        );
        assert!(
            sign_ssm_get_parameter_request(
                "us-east-1",
                Some("ftp://127.0.0.1:8443/"),
                &creds_no_tok,
                body,
                now,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn imds_fetch_ssm_parameter_end_to_end_with_mock_imds_and_ssm() {
        let imds_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let imds_addr = imds_listener.local_addr().unwrap();
        let ssm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssm_addr = ssm_listener.local_addr().unwrap();

        let imds_server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = imds_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let Some((method, path, headers)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    match (method.as_str(), path.as_str()) {
                        ("PUT", "/latest/api/token") => {
                            write_http_response(&mut stream, "200 OK", "imds-tok-1").await;
                        }
                        ("GET", "/latest/meta-data/placement/region") => {
                            if headers.get("x-aws-ec2-metadata-token").map(String::as_str)
                                != Some("imds-tok-1")
                            {
                                write_http_response(&mut stream, "401 Unauthorized", "").await;
                                return;
                            }
                            write_http_response(&mut stream, "200 OK", "us-east-1\n").await;
                        }
                        ("GET", "/latest/meta-data/iam/security-credentials/") => {
                            write_http_response(&mut stream, "200 OK", "shardc-worker-role\n")
                                .await;
                        }
                        ("GET", "/latest/meta-data/iam/security-credentials/shardc-worker-role") => {
                            write_http_response(
                                &mut stream,
                                "200 OK",
                                r#"{"Code":"Success","AccessKeyId":"AKIAWORKERTEST123","SecretAccessKey":"super-secret-aws-key-xyz","Token":"session-tok-abc=="}"#,
                            )
                            .await;
                        }
                        _ => write_http_response(&mut stream, "404 Not Found", "").await,
                    }
                });
            }
        });

        let observed_ssm_auth = Arc::new(std::sync::Mutex::new(None::<String>));
        let observed_ssm_sec_tok = Arc::new(std::sync::Mutex::new(None::<String>));
        let observed_ssm_target = Arc::new(std::sync::Mutex::new(None::<String>));
        let observed_ssm_body = Arc::new(std::sync::Mutex::new(None::<String>));
        let auth_srv = Arc::clone(&observed_ssm_auth);
        let sec_tok_srv = Arc::clone(&observed_ssm_sec_tok);
        let target_srv = Arc::clone(&observed_ssm_target);
        let body_srv = Arc::clone(&observed_ssm_body);

        let ssm_server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = ssm_listener.accept().await else {
                    break;
                };
                let auth_srv = Arc::clone(&auth_srv);
                let sec_tok_srv = Arc::clone(&sec_tok_srv);
                let target_srv = Arc::clone(&target_srv);
                let body_srv = Arc::clone(&body_srv);
                tokio::spawn(async move {
                    let Some((method, path, headers, body)) =
                        read_http_request_with_body(&mut stream).await
                    else {
                        return;
                    };
                    assert_eq!(method, "POST");
                    assert_eq!(path, "/");
                    *auth_srv.lock().unwrap() = headers.get("authorization").cloned();
                    *sec_tok_srv.lock().unwrap() = headers.get("x-amz-security-token").cloned();
                    *target_srv.lock().unwrap() = headers.get("x-amz-target").cloned();
                    *body_srv.lock().unwrap() = Some(String::from_utf8(body).unwrap());
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        r#"{"Parameter":{"Name":"/shardc/prod/worker-token","Value":"  worker-bearer-secret-999\n"}}"#,
                    )
                    .await;
                });
            }
        });

        let secret = fetch_ssm_parameter_via_imds_with_endpoints(
            &format!("http://{imds_addr}/"),
            Some(&format!("http://{ssm_addr}/")),
            "  /shardc/prod/worker-token ",
            3,
            Duration::from_millis(5),
        )
        .await
        .unwrap();

        assert_eq!(secret.as_str(), "worker-bearer-secret-999");
        let auth_hdr = observed_ssm_auth.lock().unwrap().clone().unwrap();
        assert!(auth_hdr.starts_with("AWS4-HMAC-SHA256 Credential=AKIAWORKERTEST123/"));
        assert!(auth_hdr.contains("/us-east-1/ssm/aws4_request"));
        assert_eq!(
            observed_ssm_sec_tok.lock().unwrap().as_deref(),
            Some("session-tok-abc==")
        );
        assert_eq!(
            observed_ssm_target.lock().unwrap().as_deref(),
            Some("AmazonSSM.GetParameter")
        );
        let parsed_req: serde_json::Value =
            serde_json::from_str(observed_ssm_body.lock().unwrap().as_deref().unwrap()).unwrap();
        assert_eq!(parsed_req["Name"], "/shardc/prod/worker-token");
        assert_eq!(parsed_req["WithDecryption"], true);

        imds_server.abort();
        ssm_server.abort();
    }

    #[tokio::test]
    async fn imds_fetch_ssm_parameter_retries_transient_error_and_stops_on_parameter_not_found() {
        let imds_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let imds_addr = imds_listener.local_addr().unwrap();
        let ssm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssm_addr = ssm_listener.local_addr().unwrap();

        let imds_server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = imds_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let Some((method, path, _)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    match (method.as_str(), path.as_str()) {
                        ("PUT", "/latest/api/token") => {
                            write_http_response(&mut stream, "200 OK", "imds-tok-retry").await;
                        }
                        ("GET", "/latest/meta-data/placement/region") => {
                            write_http_response(&mut stream, "200 OK", "us-east-1").await;
                        }
                        ("GET", "/latest/meta-data/iam/security-credentials/") => {
                            write_http_response(&mut stream, "200 OK", "shardc-worker-role").await;
                        }
                        ("GET", "/latest/meta-data/iam/security-credentials/shardc-worker-role") => {
                            write_http_response(
                                &mut stream,
                                "200 OK",
                                r#"{"Code":"Success","AccessKeyId":"AKIAWORKERTEST123","SecretAccessKey":"DO_NOT_LEAK_SECRET_KEY","Token":"DO_NOT_LEAK_SESSION_TOKEN"}"#,
                            )
                            .await;
                        }
                        _ => write_http_response(&mut stream, "404 Not Found", "").await,
                    }
                });
            }
        });

        let ssm_attempts = Arc::new(AtomicUsize::new(0));
        let fail_permanent = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ssm_attempts_srv = Arc::clone(&ssm_attempts);
        let fail_perm_srv = Arc::clone(&fail_permanent);

        let ssm_server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = ssm_listener.accept().await else {
                    break;
                };
                let ssm_attempts = Arc::clone(&ssm_attempts_srv);
                let fail_perm = Arc::clone(&fail_perm_srv);
                tokio::spawn(async move {
                    let Some((_method, _path, _headers, _body)) =
                        read_http_request_with_body(&mut stream).await
                    else {
                        return;
                    };
                    let n = ssm_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    if fail_perm.load(Ordering::SeqCst) {
                        write_http_response(
                            &mut stream,
                            "400 Bad Request",
                            r#"{"__type":"com.amazonaws.ssm#ParameterNotFound","message":"Parameter /missing not found"}"#,
                        )
                        .await;
                    } else if n == 1 {
                        write_http_response(
                            &mut stream,
                            "503 Service Unavailable",
                            r#"{"__type":"ServiceUnavailableException","message":"try again"}"#,
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            r#"{"Parameter":{"Value":"recovered-token-ok"}}"#,
                        )
                        .await;
                    }
                });
            }
        });

        // Transient 503 retries and succeeds on attempt 2.
        let secret = fetch_ssm_parameter_via_imds_with_endpoints(
            &format!("http://{imds_addr}"),
            Some(&format!("http://{ssm_addr}/")),
            "/shardc/prod/worker-token",
            4,
            Duration::from_millis(5),
        )
        .await
        .unwrap();
        assert_eq!(secret.as_str(), "recovered-token-ok");
        assert_eq!(ssm_attempts.load(Ordering::SeqCst), 2);

        // ParameterNotFound fails immediately on attempt 1 without leaking credentials.
        ssm_attempts.store(0, Ordering::SeqCst);
        fail_permanent.store(true, Ordering::SeqCst);
        let err = fetch_ssm_parameter_via_imds_with_endpoints(
            &format!("http://{imds_addr}"),
            Some(&format!("http://{ssm_addr}/")),
            "/missing",
            5,
            Duration::from_millis(5),
        )
        .await
        .unwrap_err();
        assert_eq!(ssm_attempts.load(Ordering::SeqCst), 1);
        let msg = format!("{err:#}");
        assert!(msg.contains("ParameterNotFound"), "unexpected error: {msg}");
        assert!(!msg.contains("DO_NOT_LEAK_SECRET_KEY"));
        assert!(!msg.contains("DO_NOT_LEAK_SESSION_TOKEN"));

        imds_server.abort();
        ssm_server.abort();
    }
}
