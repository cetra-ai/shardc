use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::Context;
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

use crate::cas::{CasStore, adaptive_zstd_level};
use crate::config::{
    CoordinatorConfig, MAX_S3_PRESIGN_TTL_SECS, MIN_S3_PRESIGN_TTL_SECS,
    validate_s3_endpoint_url, validate_s3_identifier,
};
use crate::direct_fetch::{current_unix_secs, hex_encode_32, hmac_sha256};
use crate::transport::AuthTokenSecret;

pub use crate::proto::MAX_PRESIGNED_RPC_ITEMS;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_PRESIGN_TTL_AWS_SECS: u64 = 7 * 24 * 3600;

#[derive(Clone)]
pub struct S3CasConfig {
    pub bucket: String,
    pub region: String,
    pub endpoint_url: Option<String>, // normalized without trailing '/'
    pub prefix: String,
    pub tier_threshold_bytes: u64,
    pub presign_ttl_secs: u64,
    pub access_key_id: String,
    pub secret_access_key: AuthTokenSecret,
    pub session_token: Option<AuthTokenSecret>,
}

impl fmt::Debug for S3CasConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3CasConfig")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint_url", &self.endpoint_url)
            .field("prefix", &self.prefix)
            .field("tier_threshold_bytes", &self.tier_threshold_bytes)
            .field("presign_ttl_secs", &self.presign_ttl_secs)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl S3CasConfig {
    pub fn from_coordinator_config(cfg: &CoordinatorConfig) -> anyhow::Result<Option<Self>> {
        let Some(raw_bucket) = cfg.s3_bucket.as_deref() else {
            return Ok(None);
        };
        let bucket = raw_bucket.trim();
        validate_s3_identifier("coordinator.s3_bucket", bucket)?;
        let region = cfg.s3_region.trim();
        validate_s3_identifier("coordinator.s3_region", region)?;

        anyhow::ensure!(
            (MIN_S3_PRESIGN_TTL_SECS..=MAX_S3_PRESIGN_TTL_SECS).contains(&cfg.s3_presign_ttl_secs),
            "coordinator.s3_presign_ttl_secs must be in {MIN_S3_PRESIGN_TTL_SECS}..={MAX_S3_PRESIGN_TTL_SECS}, got {}",
            cfg.s3_presign_ttl_secs
        );

        let endpoint_url = match cfg
            .s3_endpoint_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ep) => Some(validate_s3_endpoint_url(ep)?),
            None => None,
        };

        let access_key_id = cfg
            .s3_access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "S3 CAS enabled for bucket {bucket:?} but access key ID is missing \
                     (set SHARDC_COORDINATOR_S3_ACCESS_KEY_ID or AWS_ACCESS_KEY_ID)"
                )
            })?
            .to_string();

        let secret_access_key = cfg.s3_secret_access_key.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "S3 CAS enabled for bucket {bucket:?} but secret access key is missing \
                 (set SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY or AWS_SECRET_ACCESS_KEY)"
            )
        })?;

        Ok(Some(Self {
            bucket: bucket.to_string(),
            region: region.to_string(),
            endpoint_url,
            prefix: cfg.s3_prefix.clone(),
            tier_threshold_bytes: cfg.s3_tier_threshold_bytes,
            presign_ttl_secs: cfg.s3_presign_ttl_secs,
            access_key_id,
            secret_access_key,
            session_token: cfg.s3_session_token.clone(),
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3BlobMeta {
    pub digest: String,
    pub raw_size_bytes: u64,
    pub s3_size_bytes: u64,
    pub s3_key: String,
    pub created_at_unix_secs: u64,
    pub last_accessed_unix_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedUrl {
    pub url: String,
    pub expires_at_unix_secs: u64,
}

pub fn s3_object_key(prefix: &str, digest: &str) -> anyhow::Result<String> {
    CasStore::validate_digest(digest)?;
    let norm_prefix = prefix.trim_matches('/');
    if norm_prefix.is_empty() {
        Ok(format!(
            "blobs/{}/{}/{digest}.zst",
            &digest[0..2],
            &digest[2..4]
        ))
    } else {
        Ok(format!(
            "{norm_prefix}/blobs/{}/{}/{digest}.zst",
            &digest[0..2],
            &digest[2..4]
        ))
    }
}

fn validate_dtlto_s3_segment(label: &str, seg: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!seg.is_empty(), "dtlto S3 {label} segment must not be empty");
    anyhow::ensure!(
        seg.len() <= 128,
        "dtlto S3 {label} segment length ({}) exceeds max (128)",
        seg.len()
    );
    anyhow::ensure!(
        seg != "." && seg != "..",
        "dtlto S3 {label} segment {seg:?} is not allowed"
    );
    anyhow::ensure!(
        seg.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "dtlto S3 {label} segment {seg:?} contains disallowed characters"
    );
    Ok(())
}

/// Builds `{norm_prefix}/dtlto-transient/{ns_seg}/{batch_id}/{kind}/{item_name}` (or
/// `dtlto-transient/...` when `prefix` is empty), strictly disjoint from `{norm_prefix}/blobs/...`.
/// Maps empty legacy `namespace` to `"__legacy__"`. Validates every segment is non-empty,
/// length <= 128, not `"."` or `".."`, and contains only ASCII `[A-Za-z0-9._-]`.
pub fn dtlto_transient_s3_key(
    prefix: &str,
    namespace: &str,
    batch_id: &str,
    kind: &str,
    item_name: &str,
) -> anyhow::Result<String> {
    let ns_seg = if namespace.is_empty() {
        "__legacy__"
    } else {
        namespace
    };
    validate_dtlto_s3_segment("namespace", ns_seg)?;
    validate_dtlto_s3_segment("batch_id", batch_id)?;
    validate_dtlto_s3_segment("kind", kind)?;
    validate_dtlto_s3_segment("item_name", item_name)?;

    let norm_prefix = prefix.trim_matches('/');
    if norm_prefix.is_empty() {
        Ok(format!(
            "dtlto-transient/{ns_seg}/{batch_id}/{kind}/{item_name}"
        ))
    } else {
        Ok(format!(
            "{norm_prefix}/dtlto-transient/{ns_seg}/{batch_id}/{kind}/{item_name}"
        ))
    }
}

/// Builds `{norm_prefix}/binary-delta-transient/{ns_seg}/{job_id}/{object_id}.shdcbd`
/// (or `binary-delta-transient/{ns_seg}/{job_id}/{object_id}.shdcbd` when `prefix` is empty),
/// strictly disjoint from `{norm_prefix}/blobs/...` and `{norm_prefix}/dtlto-transient/...`.
/// Maps empty `""` to reserved `LEGACY_NAMESPACE` (`"legacy"`), NEVER `"__legacy__"`, and
/// validates `is_valid_warm_tenant_namespace(ns_seg)` plus safe ASCII segments for `job_id`
/// and `object_id`.
///
/// Recommended S3 bucket lifecycle policy: configure a 1-day expiration rule on
/// `{s3_prefix}/binary-delta-transient/` (or `binary-delta-transient/` when prefix is empty)
/// to reap coordinator crash orphans.
pub fn binary_delta_transient_s3_key(
    prefix: &str,
    namespace: &str,
    job_id: &str,
    object_id: &str,
) -> anyhow::Result<String> {
    let ns_seg = if namespace.is_empty() {
        crate::coordinator::auth::LEGACY_NAMESPACE
    } else {
        namespace
    };
    anyhow::ensure!(
        crate::coordinator::auth::is_valid_warm_tenant_namespace(ns_seg),
        "binary delta S3 namespace segment {ns_seg:?} is not valid"
    );
    validate_dtlto_s3_segment("job_id", job_id)?;
    validate_dtlto_s3_segment("object_id", object_id)?;

    let norm_prefix = prefix.trim_matches('/');
    if norm_prefix.is_empty() {
        Ok(format!(
            "binary-delta-transient/{ns_seg}/{job_id}/{object_id}.shdcbd"
        ))
    } else {
        Ok(format!(
            "{norm_prefix}/binary-delta-transient/{ns_seg}/{job_id}/{object_id}.shdcbd"
        ))
    }
}

/// Converts a Unix timestamp to `(amz_date: "YYYYMMDDTHHMMSSZ", date_stamp: "YYYYMMDD")` in UTC
/// using Howard Hinnant's `civil_from_days` algorithm.
pub fn format_sigv4_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if is_unreserved {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn resolve_s3_target(
    cfg: &S3CasConfig,
    object_key: &str,
) -> anyhow::Result<(String, String, String)> {
    let encoded_key = uri_encode(object_key.trim_start_matches('/'), false);
    if let Some(ref ep) = cfg.endpoint_url {
        let parsed = reqwest::Url::parse(ep)
            .with_context(|| format!("invalid S3 endpoint_url {ep:?}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("S3 endpoint_url {ep:?} missing host"))?;
        let host_header = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let base_url = parsed.as_str().trim_end_matches('/');
        let base_path = parsed.path().trim_end_matches('/');
        let encoded_bucket = uri_encode(&cfg.bucket, true);
        let target_url = format!("{base_url}/{encoded_bucket}/{encoded_key}");
        let canonical_uri = format!("{base_path}/{encoded_bucket}/{encoded_key}");
        Ok((target_url, host_header, canonical_uri))
    } else {
        let host_header =
            format!("{}.s3.{}.amazonaws.com", cfg.bucket, cfg.region).to_ascii_lowercase();
        let target_url = format!("https://{host_header}/{encoded_key}");
        let canonical_uri = format!("/{encoded_key}");
        Ok((target_url, host_header, canonical_uri))
    }
}

fn derive_sigv4_signing_key(secret_access_key: &str, date_stamp: &str, region: &str) -> [u8; 32] {
    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    hmac_sha256(&k_service, b"aws4_request")
}

pub fn sign_s3_headers(
    cfg: &S3CasConfig,
    method: &str,
    object_key: &str,
    payload_sha256_hex: &str,
    now_unix_secs: u64,
) -> anyhow::Result<(String, Vec<(String, String)>)> {
    sign_s3_headers_with_query(cfg, method, object_key, &[], payload_sha256_hex, now_unix_secs)
}

pub fn sign_s3_headers_with_query(
    cfg: &S3CasConfig,
    method: &str,
    object_key: &str,
    query_params: &[(&str, &str)],
    payload_sha256_hex: &str,
    now_unix_secs: u64,
) -> anyhow::Result<(String, Vec<(String, String)>)> {
    let (amz_date, date_stamp) = format_sigv4_timestamps(now_unix_secs);
    let (target_url, host_header, canonical_uri) = resolve_s3_target(cfg, object_key)?;

    let mut encoded_params: Vec<(String, String)> = query_params
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    encoded_params.sort();
    let canonical_querystring = encoded_params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut canonical_headers = format!(
        "host:{host_header}\nx-amz-content-sha256:{payload_sha256_hex}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = if let Some(ref tok) = cfg.session_token {
        let _ = writeln!(canonical_headers, "x-amz-security-token:{}", tok.as_str());
        "host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
    } else {
        "host;x-amz-content-sha256;x-amz-date"
    };

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_querystring}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let canonical_request_hash = hex_encode_32(&Sha256::digest(canonical_request.as_bytes()).into());
    let scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_request_hash}");
    let signing_key =
        derive_sigv4_signing_key(cfg.secret_access_key.as_str(), &date_stamp, &cfg.region);
    let signature = hex_encode_32(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key_id
    );

    let mut headers = Vec::with_capacity(4);
    headers.push(("x-amz-date".to_string(), amz_date));
    headers.push((
        "x-amz-content-sha256".to_string(),
        payload_sha256_hex.to_string(),
    ));
    if let Some(ref tok) = cfg.session_token {
        headers.push((
            "x-amz-security-token".to_string(),
            tok.as_str().to_string(),
        ));
    }
    headers.push(("authorization".to_string(), authorization));

    let final_url = if canonical_querystring.is_empty() {
        target_url
    } else {
        format!("{target_url}?{canonical_querystring}")
    };
    Ok((final_url, headers))
}

pub fn presign_s3_url(
    cfg: &S3CasConfig,
    method: &str,
    object_key: &str,
    ttl_secs: u64,
    now_unix_secs: u64,
) -> anyhow::Result<PresignedUrl> {
    presign_s3_url_with_content_length(cfg, method, object_key, ttl_secs, now_unix_secs, None)
}

pub fn presign_s3_url_with_content_length(
    cfg: &S3CasConfig,
    method: &str,
    object_key: &str,
    ttl_secs: u64,
    now_unix_secs: u64,
    content_length: Option<u64>,
) -> anyhow::Result<PresignedUrl> {
    presign_s3_url_with_query(
        cfg,
        method,
        object_key,
        &[],
        ttl_secs,
        now_unix_secs,
        content_length,
    )
}

pub fn presign_s3_url_with_query(
    cfg: &S3CasConfig,
    method: &str,
    object_key: &str,
    extra_query_params: &[(&str, &str)],
    ttl_secs: u64,
    now_unix_secs: u64,
    content_length: Option<u64>,
) -> anyhow::Result<PresignedUrl> {
    anyhow::ensure!(
        (1..=MAX_PRESIGN_TTL_AWS_SECS).contains(&ttl_secs),
        "S3 pre-sign TTL must be in 1..={MAX_PRESIGN_TTL_AWS_SECS}, got {ttl_secs}"
    );
    if content_length == Some(0) {
        anyhow::bail!("S3 pre-sign content_length must be > 0");
    }

    let (amz_date, date_stamp) = format_sigv4_timestamps(now_unix_secs);
    let (target_url, host_header, canonical_uri) = resolve_s3_target(cfg, object_key)?;
    let scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let credential = format!("{}/{scope}", cfg.access_key_id);

    let (signed_headers, canonical_headers) = match content_length {
        Some(len) => (
            "content-length;host",
            format!("content-length:{len}\nhost:{host_header}\n"),
        ),
        None => ("host", format!("host:{host_header}\n")),
    };

    let mut params: Vec<(String, String)> = extra_query_params
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    params.push((
        "X-Amz-Algorithm".to_string(),
        "AWS4-HMAC-SHA256".to_string(),
    ));
    params.push(("X-Amz-Credential".to_string(), uri_encode(&credential, true)));
    params.push(("X-Amz-Date".to_string(), amz_date.clone()));
    params.push(("X-Amz-Expires".to_string(), ttl_secs.to_string()));
    params.push((
        "X-Amz-SignedHeaders".to_string(),
        uri_encode(signed_headers, true),
    ));
    if let Some(ref tok) = cfg.session_token {
        params.push((
            "X-Amz-Security-Token".to_string(),
            uri_encode(tok.as_str(), true),
        ));
    }
    params.sort();

    let canonical_querystring = params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_querystring}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
    );
    let canonical_request_hash = hex_encode_32(&Sha256::digest(canonical_request.as_bytes()).into());
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_request_hash}");
    let signing_key =
        derive_sigv4_signing_key(cfg.secret_access_key.as_str(), &date_stamp, &cfg.region);
    let signature = hex_encode_32(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    let url = format!("{target_url}?{canonical_querystring}&X-Amz-Signature={signature}");
    Ok(PresignedUrl {
        url,
        expires_at_unix_secs: now_unix_secs.saturating_add(ttl_secs),
    })
}

fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_upload_id_from_xml(body: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        !body.contains("<Error>"),
        "S3 CreateMultipartUpload XML returned <Error>: {body}"
    );
    let start_tag = "<UploadId>";
    let end_tag = "</UploadId>";
    let start = body
        .find(start_tag)
        .ok_or_else(|| anyhow::anyhow!("S3 CreateMultipartUpload response missing <UploadId>"))?
        + start_tag.len();
    let rest = &body[start..];
    let end = rest
        .find(end_tag)
        .ok_or_else(|| anyhow::anyhow!("S3 CreateMultipartUpload response missing </UploadId>"))?;
    let upload_id = rest[..end].trim();
    anyhow::ensure!(
        !upload_id.is_empty(),
        "S3 CreateMultipartUpload returned empty <UploadId>"
    );
    Ok(upload_id.to_string())
}

fn u64_to_sql_i64(val: u64, field: &str) -> anyhow::Result<i64> {
    i64::try_from(val).map_err(|_| anyhow::anyhow!("s3_cas {field} ({val}) exceeds i64::MAX"))
}

fn sql_i64_to_u64(val: i64, field: &str) -> anyhow::Result<u64> {
    u64::try_from(val).map_err(|_| anyhow::anyhow!("negative {field} ({val}) in s3_cas index"))
}

struct HashingWriter<W: std::io::Write> {
    inner: W,
    hasher: Sha256,
    bytes_written: u64,
}

impl<W: std::io::Write> std::io::Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes_written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub struct S3CasStore {
    config: S3CasConfig,
    db_path: PathBuf,
    temp_dir: PathBuf,
    // Lock ordering: ALWAYS lock `db` before `cache` (never acquire `db` while holding `cache`).
    db: Mutex<Connection>,
    cache: RwLock<HashMap<String, S3BlobMeta>>,
    client: reqwest::Client,
}

impl fmt::Debug for S3CasStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cached_blobs = self.cache.read().map(|c| c.len()).unwrap_or(0);
        f.debug_struct("S3CasStore")
            .field("config", &self.config)
            .field("db_path", &self.db_path)
            .field("temp_dir", &self.temp_dir)
            .field("cached_blobs", &cached_blobs)
            .finish()
    }
}

impl S3CasStore {
    pub fn open(db_path: &Path, config: S3CasConfig) -> anyhow::Result<Arc<Self>> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create s3_cas index db directory {}",
                    parent.display()
                )
            })?;
        }

        let temp_dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("s3_tmp"))
            .unwrap_or_else(|| PathBuf::from("s3_tmp"));
        std::fs::create_dir_all(&temp_dir).with_context(|| {
            format!(
                "failed to create s3_cas temp directory {}",
                temp_dir.display()
            )
        })?;
        if let Ok(entries) = std::fs::read_dir(&temp_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    let _ = std::fs::remove_dir_all(&path);
                } else {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(db_path)
                .with_context(|| {
                    format!(
                        "failed to create s3_cas index db file {} with mode 0600",
                        db_path.display()
                    )
                })?;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }

        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open s3_cas index db {}", db_path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA wal_autocheckpoint = 0;

             CREATE TABLE IF NOT EXISTS s3_blobs (
                 digest TEXT PRIMARY KEY,
                 raw_size_bytes INTEGER NOT NULL,
                 s3_size_bytes INTEGER NOT NULL,
                 s3_key TEXT NOT NULL,
                 created_at_unix_secs INTEGER NOT NULL,
                 last_accessed_unix_secs INTEGER NOT NULL
             );",
        )
        .with_context(|| format!("failed to initialize s3_blobs schema in {}", db_path.display()))?;

        let mut cache = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT digest, raw_size_bytes, s3_size_bytes, s3_key, created_at_unix_secs, last_accessed_unix_secs FROM s3_blobs",
            )?;
            let rows = stmt.query_map([], |row| {
                let digest: String = row.get(0)?;
                let raw_size: i64 = row.get(1)?;
                let s3_size: i64 = row.get(2)?;
                let s3_key: String = row.get(3)?;
                let created_at: i64 = row.get(4)?;
                let last_accessed: i64 = row.get(5)?;
                Ok((
                    digest,
                    raw_size,
                    s3_size,
                    s3_key,
                    created_at,
                    last_accessed,
                ))
            })?;
            for row in rows {
                let (digest, raw_size, s3_size, s3_key, created_at, last_accessed) = row?;
                let meta = S3BlobMeta {
                    digest: digest.clone(),
                    raw_size_bytes: sql_i64_to_u64(raw_size, "raw_size_bytes")?,
                    s3_size_bytes: sql_i64_to_u64(s3_size, "s3_size_bytes")?,
                    s3_key,
                    created_at_unix_secs: sql_i64_to_u64(created_at, "created_at_unix_secs")?,
                    last_accessed_unix_secs: sql_i64_to_u64(
                        last_accessed,
                        "last_accessed_unix_secs",
                    )?,
                };
                cache.insert(digest, meta);
            }
        }

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .context("failed to build S3 HTTP client")?;

        Ok(Arc::new(Self {
            config,
            db_path: db_path.to_path_buf(),
            temp_dir,
            db: Mutex::new(conn),
            cache: RwLock::new(cache),
            client,
        }))
    }

    pub fn prefix(&self) -> &str {
        &self.config.prefix
    }

    pub fn tier_threshold_bytes(&self) -> u64 {
        self.config.tier_threshold_bytes
    }

    pub fn presign_ttl_secs(&self) -> u64 {
        self.config.presign_ttl_secs
    }

    pub fn contains(&self, digest: &str) -> bool {
        self.cache
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(digest)
    }

    pub fn get_meta(&self, digest: &str) -> Option<S3BlobMeta> {
        self.cache
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(digest)
            .cloned()
    }

    pub fn all_digests(&self) -> HashSet<String> {
        self.cache
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    pub fn stats(&self) -> (u64, u64) {
        let guard = self.cache.read().unwrap_or_else(|p| p.into_inner());
        let count = guard.len() as u64;
        let total_raw_bytes = guard
            .values()
            .fold(0u64, |acc, m| acc.saturating_add(m.raw_size_bytes));
        (count, total_raw_bytes)
    }

    pub fn checkpoint_passive(&self) -> anyhow::Result<()> {
        let db_guard = self.db.lock().unwrap_or_else(|p| p.into_inner());
        db_guard
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .context("s3_cas wal_checkpoint(PASSIVE) failed")?;
        Ok(())
    }

    pub fn record_uploaded_batch(&self, items: &[(String, u64, u64)]) -> anyhow::Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let now = current_unix_secs();
        let now_sql = u64_to_sql_i64(now, "timestamp")?;
        let mut prepared_rows = Vec::with_capacity(items.len());
        for (digest, raw_size_bytes, s3_size_bytes) in items {
            let s3_key = s3_object_key(&self.config.prefix, digest)?;
            let raw_sql = u64_to_sql_i64(*raw_size_bytes, "raw_size_bytes")?;
            let s3_sql = u64_to_sql_i64(*s3_size_bytes, "s3_size_bytes")?;
            prepared_rows.push((
                digest.as_str(),
                *raw_size_bytes,
                *s3_size_bytes,
                raw_sql,
                s3_sql,
                s3_key,
            ));
        }

        let mut db_guard = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let tx = db_guard.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO s3_blobs (
                     digest, raw_size_bytes, s3_size_bytes, s3_key, created_at_unix_secs, last_accessed_unix_secs
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(digest) DO UPDATE SET
                     raw_size_bytes = excluded.raw_size_bytes,
                     s3_size_bytes = excluded.s3_size_bytes,
                     s3_key = excluded.s3_key,
                     last_accessed_unix_secs = excluded.last_accessed_unix_secs",
            )?;
            for (digest, _, _, raw_sql, s3_sql, s3_key) in &prepared_rows {
                stmt.execute(params![digest, raw_sql, s3_sql, s3_key, now_sql, now_sql])?;
            }
        }
        tx.commit()?;

        let mut cache_guard = self.cache.write().unwrap_or_else(|p| p.into_inner());
        for (digest, raw_size_bytes, s3_size_bytes, _, _, s3_key) in prepared_rows {
            let created_at = cache_guard
                .get(digest)
                .map_or(now, |existing| existing.created_at_unix_secs);
            cache_guard.insert(
                digest.to_string(),
                S3BlobMeta {
                    digest: digest.to_string(),
                    raw_size_bytes,
                    s3_size_bytes,
                    s3_key,
                    created_at_unix_secs: created_at,
                    last_accessed_unix_secs: now,
                },
            );
        }
        drop(cache_guard);
        drop(db_guard);
        Ok(())
    }

    pub fn record_uploaded(
        &self,
        digest: &str,
        raw_size_bytes: u64,
        s3_size_bytes: u64,
    ) -> anyhow::Result<()> {
        let s3_key = s3_object_key(&self.config.prefix, digest)?;
        let now = current_unix_secs();
        let raw_sql = u64_to_sql_i64(raw_size_bytes, "raw_size_bytes")?;
        let s3_sql = u64_to_sql_i64(s3_size_bytes, "s3_size_bytes")?;
        let now_sql = u64_to_sql_i64(now, "timestamp")?;

        let db_guard = self.db.lock().unwrap_or_else(|p| p.into_inner());
        db_guard.execute(
            "INSERT INTO s3_blobs (
                 digest, raw_size_bytes, s3_size_bytes, s3_key, created_at_unix_secs, last_accessed_unix_secs
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(digest) DO UPDATE SET
                 raw_size_bytes = excluded.raw_size_bytes,
                 s3_size_bytes = excluded.s3_size_bytes,
                 s3_key = excluded.s3_key,
                 last_accessed_unix_secs = excluded.last_accessed_unix_secs",
            params![digest, raw_sql, s3_sql, &s3_key, now_sql, now_sql],
        )?;

        let mut cache_guard = self.cache.write().unwrap_or_else(|p| p.into_inner());
        let created_at = cache_guard
            .get(digest)
            .map_or(now, |existing| existing.created_at_unix_secs);
        cache_guard.insert(
            digest.to_string(),
            S3BlobMeta {
                digest: digest.to_string(),
                raw_size_bytes,
                s3_size_bytes,
                s3_key,
                created_at_unix_secs: created_at,
                last_accessed_unix_secs: now,
            },
        );
        Ok(())
    }

    pub fn remove_digest(&self, digest: &str) -> anyhow::Result<()> {
        let db_guard = self.db.lock().unwrap_or_else(|p| p.into_inner());
        db_guard.execute("DELETE FROM s3_blobs WHERE digest = ?1", params![digest])?;
        let mut cache_guard = self.cache.write().unwrap_or_else(|p| p.into_inner());
        cache_guard.remove(digest);
        Ok(())
    }

    pub fn presign_get(&self, digest: &str) -> anyhow::Result<PresignedUrl> {
        let key = s3_object_key(&self.config.prefix, digest)?;
        self.presign_get_key(&key)
    }

    pub fn presign_put(&self, digest: &str) -> anyhow::Result<PresignedUrl> {
        let key = s3_object_key(&self.config.prefix, digest)?;
        self.presign_put_key(&key)
    }

    pub fn presign_get_key(&self, key: &str) -> anyhow::Result<PresignedUrl> {
        anyhow::ensure!(
            !key.trim_matches('/').is_empty(),
            "S3 object key must not be empty"
        );
        presign_s3_url(
            &self.config,
            "GET",
            key,
            self.config.presign_ttl_secs,
            current_unix_secs(),
        )
    }

    pub fn presign_put_key(&self, key: &str) -> anyhow::Result<PresignedUrl> {
        anyhow::ensure!(
            !key.trim_matches('/').is_empty(),
            "S3 object key must not be empty"
        );
        presign_s3_url(
            &self.config,
            "PUT",
            key,
            self.config.presign_ttl_secs,
            current_unix_secs(),
        )
    }

    pub fn presign_put_key_with_content_length(
        &self,
        key: &str,
        content_length: u64,
    ) -> anyhow::Result<PresignedUrl> {
        anyhow::ensure!(
            !key.trim_matches('/').is_empty(),
            "S3 object key must not be empty"
        );
        presign_s3_url_with_content_length(
            &self.config,
            "PUT",
            key,
            self.config.presign_ttl_secs,
            current_unix_secs(),
            Some(content_length),
        )
    }

    pub async fn create_multipart_upload(&self, digest: &str) -> anyhow::Result<String> {
        let key = s3_object_key(&self.config.prefix, digest)?;
        let (url, headers) = sign_s3_headers_with_query(
            &self.config,
            "POST",
            &key,
            &[("uploads", "")],
            EMPTY_SHA256,
            current_unix_secs(),
        )?;
        let mut req = self
            .client
            .post(&url)
            .timeout(Duration::from_secs(15))
            .header(reqwest::header::CONTENT_LENGTH, 0);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req
            .body(Vec::new())
            .send()
            .await
            .context("S3 CreateMultipartUpload request failed")?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .context("failed reading S3 CreateMultipartUpload response")?;
        anyhow::ensure!(
            status.is_success(),
            "S3 CreateMultipartUpload {url} failed with status {status}: {body}"
        );
        parse_upload_id_from_xml(&body)
    }

    pub fn presign_upload_part(
        &self,
        digest: &str,
        upload_id: &str,
        part_number: u32,
        content_length: Option<u64>,
    ) -> anyhow::Result<PresignedUrl> {
        anyhow::ensure!(!upload_id.is_empty(), "S3 upload_id must not be empty");
        anyhow::ensure!(
            (1..=10_000).contains(&part_number),
            "S3 multipart part_number ({part_number}) must be in 1..=10000"
        );
        let key = s3_object_key(&self.config.prefix, digest)?;
        let part_num_str = part_number.to_string();
        presign_s3_url_with_query(
            &self.config,
            "PUT",
            &key,
            &[("partNumber", &part_num_str), ("uploadId", upload_id)],
            self.config.presign_ttl_secs,
            current_unix_secs(),
            content_length,
        )
    }

    pub async fn complete_multipart_upload(
        &self,
        digest: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> anyhow::Result<()> {
        anyhow::ensure!(!upload_id.is_empty(), "S3 upload_id must not be empty");
        anyhow::ensure!(
            !parts.is_empty(),
            "S3 CompleteMultipartUpload requires at least one part"
        );
        let mut seen = HashSet::with_capacity(parts.len());
        let mut sorted: Vec<(u32, &str)> = Vec::with_capacity(parts.len());
        for (part_number, etag) in parts {
            anyhow::ensure!(
                (1..=10_000).contains(part_number),
                "S3 multipart part_number ({part_number}) must be in 1..=10000"
            );
            anyhow::ensure!(
                seen.insert(*part_number),
                "duplicate S3 multipart part_number {part_number}"
            );
            let trimmed_etag = etag.trim();
            anyhow::ensure!(
                !trimmed_etag.is_empty() && trimmed_etag.is_ascii(),
                "invalid S3 multipart ETag for part {part_number}"
            );
            sorted.push((*part_number, trimmed_etag));
        }
        sorted.sort_by_key(|(part_number, _)| *part_number);

        let mut xml = String::from("<CompleteMultipartUpload>");
        for (part_number, etag) in sorted {
            let escaped = escape_xml_text(etag);
            let _ = write!(
                xml,
                "<Part><PartNumber>{part_number}</PartNumber><ETag>{escaped}</ETag></Part>"
            );
        }
        xml.push_str("</CompleteMultipartUpload>");

        let payload_sha256_hex = hex_encode_32(&Sha256::digest(xml.as_bytes()).into());
        let key = s3_object_key(&self.config.prefix, digest)?;
        let (url, headers) = sign_s3_headers_with_query(
            &self.config,
            "POST",
            &key,
            &[("uploadId", upload_id)],
            &payload_sha256_hex,
            current_unix_secs(),
        )?;
        let xml_len = xml.len();
        let mut req = self
            .client
            .post(&url)
            .timeout(Duration::from_secs(60))
            .header(reqwest::header::CONTENT_TYPE, "application/xml")
            .header(reqwest::header::CONTENT_LENGTH, xml_len);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req
            .body(xml.into_bytes())
            .send()
            .await
            .context("S3 CompleteMultipartUpload request failed")?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .context("failed reading S3 CompleteMultipartUpload response")?;
        anyhow::ensure!(
            status.is_success() && !body.contains("<Error>"),
            "S3 CompleteMultipartUpload {url} failed with status {status}: {body}"
        );
        Ok(())
    }

    pub async fn abort_multipart_upload(&self, digest: &str, upload_id: &str) -> anyhow::Result<()> {
        anyhow::ensure!(!upload_id.is_empty(), "S3 upload_id must not be empty");
        let key = s3_object_key(&self.config.prefix, digest)?;
        let (url, headers) = sign_s3_headers_with_query(
            &self.config,
            "DELETE",
            &key,
            &[("uploadId", upload_id)],
            EMPTY_SHA256,
            current_unix_secs(),
        )?;
        let mut req = self.client.delete(&url).timeout(Duration::from_secs(15));
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req
            .send()
            .await
            .context("S3 AbortMultipartUpload request failed")?;
        anyhow::ensure!(
            resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND,
            "S3 AbortMultipartUpload {url} failed with status {}",
            resp.status()
        );
        Ok(())
    }

    pub async fn head_object(&self, digest: &str) -> anyhow::Result<Option<u64>> {
        let key = s3_object_key(&self.config.prefix, digest)?;
        self.head_key(&key).await
    }

    pub async fn head_key(&self, key: &str) -> anyhow::Result<Option<u64>> {
        anyhow::ensure!(
            !key.trim_matches('/').is_empty(),
            "S3 object key must not be empty"
        );
        let (url, headers) = sign_s3_headers(
            &self.config,
            "HEAD",
            key,
            EMPTY_SHA256,
            current_unix_secs(),
        )?;
        let mut req = self.client.head(&url).timeout(Duration::from_secs(15));
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req.send().await.context("S3 HEAD request failed")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        anyhow::ensure!(
            resp.status() == reqwest::StatusCode::OK,
            "S3 HEAD {url} failed with status {}",
            resp.status()
        );
        // Always read Content-Length directly from headers (never resp.content_length(),
        // which hyper sets to Some(0) for HEAD responses per RFC 9110).
        let cl_header = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .ok_or_else(|| anyhow::anyhow!("S3 HEAD {url} missing Content-Length header"))?;
        let cl_str = cl_header
            .to_str()
            .context("S3 HEAD Content-Length header is not valid ASCII")?;
        let content_length = cl_str
            .trim()
            .parse::<u64>()
            .with_context(|| format!("invalid S3 HEAD Content-Length header {cl_str:?}"))?;
        Ok(Some(content_length))
    }

    pub async fn put_zstd_from_file(
        self: &Arc<Self>,
        digest: &str,
        local_path: &Path,
        raw_size_bytes: u64,
    ) -> anyhow::Result<u64> {
        let key = s3_object_key(&self.config.prefix, digest)?;
        let local_path = local_path.to_path_buf();
        let temp_dir = self.temp_dir.clone();
        let (temp_path, s3_size_bytes, sha256_hex) = tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&temp_dir).with_context(|| {
                format!(
                    "failed to ensure s3_cas temp directory {}",
                    temp_dir.display()
                )
            })?;
            let tmp = tempfile::NamedTempFile::new_in(&temp_dir)
                .context("failed to create temp file for S3 zstd upload")?;
            let hashing = HashingWriter {
                inner: std::io::BufWriter::with_capacity(crate::cas::LARGE_IO_BUF_BYTES, tmp),
                hasher: Sha256::new(),
                bytes_written: 0,
            };
            let level = adaptive_zstd_level(raw_size_bytes);
            let mut encoder = zstd::stream::write::Encoder::new(hashing, level)
                .context("failed to initialize zstd encoder for S3 upload")?;
            crate::cas::configure_zstd_encoder_for_size(&mut encoder, raw_size_bytes)
                .context("failed to configure zstd multithread encoder for S3 upload")?;
            let mut src = std::io::BufReader::with_capacity(
                crate::cas::LARGE_IO_BUF_BYTES,
                std::fs::File::open(&local_path).with_context(|| {
                    format!("failed to open local CAS blob {}", local_path.display())
                })?,
            );
            std::io::copy(&mut src, &mut encoder).with_context(|| {
                format!("failed to zstd-compress {} for S3 upload", local_path.display())
            })?;
            let mut hashing = encoder
                .finish()
                .context("failed to finish zstd stream for S3 upload")?;
            hashing.flush()?;
            let s3_size_bytes = hashing.bytes_written;
            let sha256_arr: [u8; 32] = hashing.hasher.finalize().into();
            let sha256_hex = hex_encode_32(&sha256_arr);
            let tmp = hashing
                .inner
                .into_inner()
                .map_err(|e| anyhow::anyhow!("failed to flush temp file buffer: {}", e.error()))?;
            let temp_path = tmp.into_temp_path();
            Ok::<_, anyhow::Error>((temp_path, s3_size_bytes, sha256_hex))
        })
        .await
        .context("S3 zstd compression task panicked")??;

        let (url, headers) = sign_s3_headers(
            &self.config,
            "PUT",
            &key,
            &sha256_hex,
            current_unix_secs(),
        )?;
        let file = tokio::fs::File::open(&temp_path)
            .await
            .context("failed to open compressed temp file for S3 PUT")?;
        let mut req = self
            .client
            .put(&url)
            .timeout(Duration::from_secs(120))
            .header(reqwest::header::CONTENT_LENGTH, s3_size_bytes);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req
            .body(reqwest::Body::from(file))
            .send()
            .await
            .context("S3 PUT request failed")?;
        drop(temp_path);

        anyhow::ensure!(
            resp.status().is_success(),
            "S3 PUT {url} failed with status {}",
            resp.status()
        );
        let s3_c = Arc::clone(self);
        let digest_owned = digest.to_string();
        tokio::task::spawn_blocking(move || {
            s3_c.record_uploaded(&digest_owned, raw_size_bytes, s3_size_bytes)
        })
        .await
        .context("s3_cas record_uploaded task panicked")??;
        Ok(s3_size_bytes)
    }

    pub async fn get_zstd_response(
        &self,
        digest: &str,
    ) -> anyhow::Result<Option<reqwest::Response>> {
        let key = s3_object_key(&self.config.prefix, digest)?;
        let (url, headers) = sign_s3_headers(
            &self.config,
            "GET",
            &key,
            EMPTY_SHA256,
            current_unix_secs(),
        )?;
        let mut req = self.client.get(&url);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req.send().await.context("S3 GET request failed")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        anyhow::ensure!(
            resp.status() == reqwest::StatusCode::OK,
            "S3 GET {url} failed with status {}",
            resp.status()
        );
        Ok(Some(resp))
    }

    pub async fn delete_object(&self, digest: &str) -> anyhow::Result<()> {
        let key = s3_object_key(&self.config.prefix, digest)?;
        self.delete_key(&key).await?;
        self.remove_digest(digest)?;
        Ok(())
    }

    pub async fn delete_key(&self, key: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            !key.trim_matches('/').is_empty(),
            "S3 object key must not be empty"
        );
        let (url, headers) = sign_s3_headers(
            &self.config,
            "DELETE",
            key,
            EMPTY_SHA256,
            current_unix_secs(),
        )?;
        let mut req = self.client.delete(&url).timeout(Duration::from_secs(15));
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req.send().await.context("S3 DELETE request failed")?;
        anyhow::ensure!(
            matches!(
                resp.status(),
                reqwest::StatusCode::OK
                    | reqwest::StatusCode::NO_CONTENT
                    | reqwest::StatusCode::NOT_FOUND
            ),
            "S3 DELETE {url} failed with status {}",
            resp.status()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_s3_config(endpoint_url: Option<String>, session_token: Option<&str>) -> S3CasConfig {
        S3CasConfig {
            bucket: "test-bucket".to_string(),
            region: "us-east-1".to_string(),
            endpoint_url,
            prefix: "cas//".to_string(),
            tier_threshold_bytes: 128 * 1024,
            presign_ttl_secs: 300,
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: AuthTokenSecret::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            )
            .unwrap(),
            session_token: session_token.map(|t| AuthTokenSecret::new(t.to_string()).unwrap()),
        }
    }

    #[test]
    fn sigv4_timestamps_and_aws_test_vector() {
        assert_eq!(
            format_sigv4_timestamps(0),
            ("19700101T000000Z".to_string(), "19700101".to_string())
        );
        // Leap day 2024-02-29T23:59:59Z
        assert_eq!(
            format_sigv4_timestamps(1_709_251_199),
            ("20240229T235959Z".to_string(), "20240229".to_string())
        );
        // Non-leap century 2100-03-01T00:00:00Z
        assert_eq!(
            format_sigv4_timestamps(4_107_542_400),
            ("21000301T000000Z".to_string(), "21000301".to_string())
        );
        // 2026-12-13T00:00:00Z
        assert_eq!(
            format_sigv4_timestamps(1_797_120_000),
            ("20261213T000000Z".to_string(), "20261213".to_string())
        );

        // RFC 3986 encoding rules
        assert_eq!(
            uri_encode("aZ09-_.~ /+=", true),
            "aZ09-_.~%20%2F%2B%3D"
        );
        assert_eq!(
            uri_encode("cas/blobs/ab/cd/file name.zst", false),
            "cas/blobs/ab/cd/file%20name.zst"
        );

        // s3_object_key trims repeated slashes
        let digest = blake3::hash(b"hello world").to_hex().to_string();
        let key = s3_object_key("/cas//", &digest).unwrap();
        assert_eq!(
            key,
            format!("cas/blobs/{}/{}/{digest}.zst", &digest[0..2], &digest[2..4])
        );
        assert!(!key.contains("//"));
        assert!(s3_object_key("cas/", "not-a-digest").is_err());

        // Official AWS S3 SigV4 GET Object test vector (us-east-1, examplebucket, test.txt,
        // 2013-05-24T00:00:00Z = 1369353600).
        // See AWS S3 REST API SigV4 docs ("Example: GET Object"):
        // Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request
        // SignedHeaders=host;x-amz-content-sha256;x-amz-date
        let aws_vec_cfg = S3CasConfig {
            bucket: "examplebucket".to_string(),
            region: "us-east-1".to_string(),
            endpoint_url: None,
            prefix: String::new(),
            tier_threshold_bytes: 128 * 1024,
            presign_ttl_secs: 300,
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: AuthTokenSecret::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            )
            .unwrap(),
            session_token: None,
        };
        let (url, headers) = sign_s3_headers(
            &aws_vec_cfg,
            "GET",
            "test.txt",
            EMPTY_SHA256,
            1_369_353_600,
        )
        .unwrap();
        assert_eq!(url, "https://examplebucket.s3.us-east-1.amazonaws.com/test.txt");
        let auth = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1
            .clone();
        // Verify deterministic signature against independent canonical request calculation.
        let expected_canon = format!(
            "GET\n/test.txt\n\nhost:examplebucket.s3.us-east-1.amazonaws.com\n\
             x-amz-content-sha256:{EMPTY_SHA256}\n\
             x-amz-date:20130524T000000Z\n\n\
             host;x-amz-content-sha256;x-amz-date\n{EMPTY_SHA256}"
        );
        let expected_canon_hash = hex_encode_32(&Sha256::digest(expected_canon.as_bytes()).into());
        let expected_sts = format!(
            "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n{expected_canon_hash}"
        );
        let k_date = hmac_sha256(
            b"AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            b"20130524",
        );
        let k_reg = hmac_sha256(&k_date, b"us-east-1");
        let k_svc = hmac_sha256(&k_reg, b"s3");
        let k_sign = hmac_sha256(&k_svc, b"aws4_request");
        let expected_sig = hex_encode_32(&hmac_sha256(&k_sign, expected_sts.as_bytes()));
        assert_eq!(
            auth,
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
                 SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={expected_sig}"
            )
        );

        // Hardcoded known-answer assertion for regional virtual-hosted presign_s3_url
        // (host: examplebucket.s3.us-east-1.amazonaws.com, ttl = 86400, 2013-05-24T00:00:00Z).
        let presigned_aws_vec =
            presign_s3_url(&aws_vec_cfg, "GET", "test.txt", 86_400, 1_369_353_600).unwrap();
        assert_eq!(
            presigned_aws_vec.url,
            "https://examplebucket.s3.us-east-1.amazonaws.com/test.txt?\
             X-Amz-Algorithm=AWS4-HMAC-SHA256&\
             X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&\
             X-Amz-Date=20130524T000000Z&\
             X-Amz-Expires=86400&\
             X-Amz-SignedHeaders=host&\
             X-Amz-Signature=762f4fcbacec730d460b0e337f554e569e4fe98643baefad7af1276fe3084e7f"
        );

        // Hardcoded known-answer assertion against AWS's official S3 SigV4 pre-signed GET
        // docs vector (which uses the legacy unregionalized host:examplebucket.s3.amazonaws.com).
        let legacy_canon = "\
            GET\n\
            /test.txt\n\
            X-Amz-Algorithm=AWS4-HMAC-SHA256&\
            X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&\
            X-Amz-Date=20130524T000000Z&\
            X-Amz-Expires=86400&\
            X-Amz-SignedHeaders=host\n\
            host:examplebucket.s3.amazonaws.com\n\n\
            host\n\
            UNSIGNED-PAYLOAD";
        let legacy_canon_hash = hex_encode_32(&Sha256::digest(legacy_canon.as_bytes()).into());
        let legacy_sts = format!(
            "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n{legacy_canon_hash}"
        );
        let legacy_signing_key = derive_sigv4_signing_key(
            aws_vec_cfg.secret_access_key.as_str(),
            "20130524",
            "us-east-1",
        );
        let legacy_sig = hex_encode_32(&hmac_sha256(&legacy_signing_key, legacy_sts.as_bytes()));
        assert_eq!(
            legacy_sig,
            "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );

        // Virtual-hosted host_header is lowercased even if bucket/region contain uppercase.
        let mut upper_cfg = aws_vec_cfg.clone();
        upper_cfg.bucket = "ExampleBucket".to_string();
        upper_cfg.region = "US-EAST-1".to_string();
        let (upper_url, upper_headers) =
            sign_s3_headers(&upper_cfg, "GET", "test.txt", EMPTY_SHA256, 1_369_353_600).unwrap();
        assert!(upper_url.starts_with("https://examplebucket.s3.us-east-1.amazonaws.com/"));
        assert!(!upper_headers.is_empty());

        // Pre-signed URL query param ordering with session_token:
        // X-Amz-Security-Token MUST strictly precede X-Amz-SignedHeaders.
        let cfg_with_tok = test_s3_config(
            Some("http://127.0.0.1:9000".to_string()),
            Some("tok/with+special=chars"),
        );
        let presigned = presign_s3_url(&cfg_with_tok, "GET", &key, 300, 1_797_120_000).unwrap();
        assert_eq!(presigned.expires_at_unix_secs, 1_797_120_300);
        let query = presigned.url.split_once('?').unwrap().1;
        let query_keys: Vec<&str> = query
            .split('&')
            .map(|kv| kv.split_once('=').unwrap().0)
            .collect();
        assert_eq!(
            query_keys,
            vec![
                "X-Amz-Algorithm",
                "X-Amz-Credential",
                "X-Amz-Date",
                "X-Amz-Expires",
                "X-Amz-Security-Token",
                "X-Amz-SignedHeaders",
                "X-Amz-Signature",
            ]
        );
        assert!(query.contains("X-Amz-Security-Token=tok%2Fwith%2Bspecial%3Dchars"));
        assert!(query.contains("X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261213%2Fus-east-1%2Fs3%2Faws4_request"));

        // Redacted Debug formatting
        let dbg = format!("{cfg_with_tok:?}");
        assert!(!dbg.contains("wJalrXUtnFEMI"));
        assert!(!dbg.contains("tok/with+special=chars"));
        assert!(dbg.contains("<redacted>"));
    }

    async fn spawn_mock_s3_http_server() -> (
        std::net::SocketAddr,
        Arc<Mutex<HashMap<String, Vec<u8>>>>,
        Arc<Mutex<Vec<(String, String)>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicU64, Ordering};

        fn parse_query_param(query: &str, name: &str) -> Option<String> {
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                if k == name {
                    return Some(v.to_string());
                }
            }
            None
        }

        fn parse_complete_xml_parts(xml: &str) -> Option<Vec<(u32, String)>> {
            let mut out = Vec::new();
            let mut rest = xml;
            while let Some(part_start) = rest.find("<Part>") {
                let after_part = &rest[part_start + "<Part>".len()..];
                let part_end = after_part.find("</Part>")?;
                let part_xml = &after_part[..part_end];
                let pn_start = part_xml.find("<PartNumber>")? + "<PartNumber>".len();
                let pn_end = part_xml[pn_start..].find("</PartNumber>")? + pn_start;
                let part_num: u32 = part_xml[pn_start..pn_end].trim().parse().ok()?;
                let etag_start = part_xml.find("<ETag>")? + "<ETag>".len();
                let etag_end = part_xml[etag_start..].find("</ETag>")? + etag_start;
                let raw_etag = part_xml[etag_start..etag_end].trim();
                let etag = raw_etag
                    .replace("&quot;", "\"")
                    .replace("&apos;", "'")
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&amp;", "&");
                out.push((part_num, etag));
                rest = &after_part[part_end + "</Part>".len()..];
            }
            Some(out)
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let observed_put_headers: Arc<Mutex<Vec<(String, String)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let multipart_uploads: Arc<Mutex<HashMap<String, (String, HashMap<u32, (String, Vec<u8>)>)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let next_upload_id = Arc::new(AtomicU64::new(1));

        let objects_srv = Arc::clone(&objects);
        let put_headers_srv = Arc::clone(&observed_put_headers);
        let uploads_srv = Arc::clone(&multipart_uploads);
        let next_id_srv = Arc::clone(&next_upload_id);
        let srv_handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let objects = Arc::clone(&objects_srv);
                let put_headers = Arc::clone(&put_headers_srv);
                let uploads = Arc::clone(&uploads_srv);
                let next_id = Arc::clone(&next_id_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };

                    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = header_text.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let (base_path, query) = path.split_once('?').unwrap_or((path, ""));

                    let mut headers = Vec::new();
                    let mut content_length = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim().to_string();
                            if kl == "content-length" {
                                content_length = vt.parse().unwrap_or(0);
                            }
                            headers.push((kl, vt));
                        }
                    }

                    while buf.len() < header_end + content_length {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..header_end + content_length].to_vec();

                    match method {
                        "POST" => {
                            if parse_query_param(query, "uploads").is_some() {
                                let upload_id =
                                    format!("mock-upload-{}", next_id.fetch_add(1, Ordering::SeqCst));
                                uploads
                                    .lock()
                                    .unwrap()
                                    .insert(upload_id.clone(), (base_path.to_string(), HashMap::new()));
                                let xml = format!(
                                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
                                );
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    xml.len(),
                                    xml
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            } else if let Some(upload_id) = parse_query_param(query, "uploadId") {
                                let xml_text = String::from_utf8_lossy(&body);
                                let parsed = parse_complete_xml_parts(&xml_text);
                                let complete_ok = {
                                    let mut uploads_guard = uploads.lock().unwrap();
                                    match (uploads_guard.get(&upload_id), parsed) {
                                        (Some((up_path, stored_parts)), Some(req_parts))
                                            if up_path == base_path
                                                && !req_parts.is_empty()
                                                && req_parts.len() == stored_parts.len() =>
                                        {
                                            let mut assembled = Vec::new();
                                            let mut prev_num = 0u32;
                                            let mut valid = true;
                                            for (pn, etag) in &req_parts {
                                                if *pn <= prev_num {
                                                    valid = false;
                                                    break;
                                                }
                                                prev_num = *pn;
                                                if let Some((stored_etag, part_bytes)) =
                                                    stored_parts.get(pn)
                                                    && stored_etag == etag
                                                {
                                                    assembled.extend_from_slice(part_bytes);
                                                } else {
                                                    valid = false;
                                                    break;
                                                }
                                            }
                                            if valid {
                                                objects
                                                    .lock()
                                                    .unwrap()
                                                    .insert(base_path.to_string(), assembled);
                                                uploads_guard.remove(&upload_id);
                                                true
                                            } else {
                                                false
                                            }
                                        }
                                        _ => false,
                                    }
                                };
                                if complete_ok {
                                    let xml = "<CompleteMultipartUploadResult/>";
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        xml.len(),
                                        xml
                                    );
                                    let _ = sock.write_all(resp.as_bytes()).await;
                                } else {
                                    let _ = sock
                                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                        .await;
                                }
                            } else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        "PUT" => {
                            *put_headers.lock().unwrap() = headers;
                            if let (Some(part_num_str), Some(upload_id)) = (
                                parse_query_param(query, "partNumber"),
                                parse_query_param(query, "uploadId"),
                            ) {
                                let part_num: u32 = part_num_str.parse().unwrap_or(0);
                                let etag = {
                                    let mut uploads_guard = uploads.lock().unwrap();
                                    if part_num > 0
                                        && let Some((up_path, stored_parts)) =
                                            uploads_guard.get_mut(&upload_id)
                                        && up_path == base_path
                                    {
                                        let etag = format!("\"part-{part_num}\"");
                                        stored_parts.insert(part_num, (etag.clone(), body));
                                        Some(etag)
                                    } else {
                                        None
                                    }
                                };
                                if let Some(etag) = etag {
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    );
                                    let _ = sock.write_all(resp.as_bytes()).await;
                                } else {
                                    let _ = sock
                                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                        .await;
                                }
                            } else {
                                objects.lock().unwrap().insert(base_path.to_string(), body);
                                let _ = sock
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        "HEAD" => {
                            let len = objects.lock().unwrap().get(base_path).map(|v| v.len());
                            if let Some(len) = len {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            } else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        "GET" => {
                            let data = objects.lock().unwrap().get(base_path).cloned();
                            if let Some(data) = data {
                                let resp_hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = sock.write_all(resp_hdr.as_bytes()).await;
                                let _ = sock.write_all(&data).await;
                            } else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        "DELETE" => {
                            if let Some(upload_id) = parse_query_param(query, "uploadId") {
                                let removed = uploads.lock().unwrap().remove(&upload_id).is_some();
                                if removed {
                                    let _ = sock
                                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                        .await;
                                } else {
                                    let _ = sock
                                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                        .await;
                                }
                            } else {
                                objects.lock().unwrap().remove(base_path);
                                let _ = sock
                                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        _ => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        (addr, objects, observed_put_headers, srv_handle)
    }

    #[tokio::test]
    async fn s3_cas_store_put_head_get_delete_and_sqlite_reload_against_mock_http() {
        let (addr, objects, observed_put_headers, srv_handle) = spawn_mock_s3_http_server().await;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("s3_cas_index.db");
        let raw_payload = vec![b'R'; 200 * 1024];
        let digest = blake3::hash(&raw_payload).to_hex().to_string();
        let raw_file = dir.path().join("blob.raw");
        std::fs::write(&raw_file, &raw_payload).unwrap();

        let cfg = test_s3_config(Some(format!("http://{addr}")), None);
        let store = S3CasStore::open(&db_path, cfg.clone()).unwrap();

        assert!(!store.contains(&digest));
        assert_eq!(store.head_object(&digest).await.unwrap(), None);

        let s3_size = store
            .put_zstd_from_file(&digest, &raw_file, raw_payload.len() as u64)
            .await
            .unwrap();
        assert!(s3_size > 0);
        assert!(store.contains(&digest));
        assert_eq!(store.stats(), (1, raw_payload.len() as u64));

        // Verify SigV4 + explicit Content-Length + exact payload SHA-256 on PUT.
        let expected_key = s3_object_key(&cfg.prefix, &digest).unwrap();
        let expected_path = format!("/{}/{}", cfg.bucket, expected_key);
        let stored_zst = objects.lock().unwrap().get(&expected_path).unwrap().clone();
        assert_eq!(stored_zst.len() as u64, s3_size);
        let expected_sha = hex_encode_32(&Sha256::digest(&stored_zst).into());
        let hdrs = observed_put_headers.lock().unwrap().clone();
        assert!(
            hdrs.iter()
                .any(|(k, v)| k == "authorization" && v.starts_with("AWS4-HMAC-SHA256 "))
        );
        assert!(
            hdrs.iter()
                .any(|(k, v)| k == "content-length" && v == &s3_size.to_string())
        );
        assert!(
            hdrs.iter()
                .any(|(k, v)| k == "x-amz-content-sha256" && v == &expected_sha)
        );

        // Decompress stored PUT object and compare with raw payload.
        let decoded = zstd::bulk::decompress(&stored_zst, raw_payload.len() + 1024).unwrap();
        assert_eq!(decoded, raw_payload);

        // HEAD returns compressed object length parsed directly from Content-Length header.
        assert_eq!(store.head_object(&digest).await.unwrap(), Some(s3_size));

        // GET returns 200 response with exact zstd bytes.
        let resp = store.get_zstd_response(&digest).await.unwrap().unwrap();
        let fetched_bytes = resp.bytes().await.unwrap();
        assert_eq!(fetched_bytes.as_ref(), stored_zst.as_slice());

        // Reload S3CasStore from SQLite and verify metadata persisted.
        drop(store);
        let reloaded = S3CasStore::open(&db_path, cfg).unwrap();
        assert!(reloaded.contains(&digest));
        let meta = reloaded.get_meta(&digest).unwrap();
        assert_eq!(meta.raw_size_bytes, raw_payload.len() as u64);
        assert_eq!(meta.s3_size_bytes, s3_size);
        assert_eq!(reloaded.stats(), (1, raw_payload.len() as u64));

        // DELETE removes from S3 and SQLite.
        reloaded.delete_object(&digest).await.unwrap();
        assert!(!reloaded.contains(&digest));
        assert_eq!(reloaded.head_object(&digest).await.unwrap(), None);
        assert_eq!(reloaded.stats(), (0, 0));

        srv_handle.abort();
    }

    #[tokio::test]
    async fn put_zstd_from_file_uses_data_dir_temp_and_cleans_up() {
        let (addr, objects, _observed_put_headers, srv_handle) = spawn_mock_s3_http_server().await;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("s3_cas_index.db");
        let s3_tmp = dir.path().join("s3_tmp");
        std::fs::create_dir_all(s3_tmp.join("stale_dir")).unwrap();
        std::fs::write(s3_tmp.join("stale_file"), b"leftover").unwrap();
        std::fs::write(s3_tmp.join("stale_dir/nested"), b"nested").unwrap();

        let cfg = test_s3_config(Some(format!("http://{addr}")), None);
        let store = S3CasStore::open(&db_path, cfg.clone()).unwrap();
        assert!(s3_tmp.is_dir());
        assert_eq!(
            std::fs::read_dir(&s3_tmp).unwrap().count(),
            0,
            "S3CasStore::open must sweep stale files and subdirectories in s3_tmp"
        );

        let raw_payload: Vec<u8> = (0..(512 * 1024))
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect();
        let digest = blake3::hash(&raw_payload).to_hex().to_string();
        let raw_file = dir.path().join("blob.raw");
        std::fs::write(&raw_file, &raw_payload).unwrap();

        let s3_size = store
            .put_zstd_from_file(&digest, &raw_file, raw_payload.len() as u64)
            .await
            .unwrap();
        assert!(s3_size > 0);
        assert_eq!(
            std::fs::read_dir(&s3_tmp).unwrap().count(),
            0,
            "s3_tmp must contain zero leftover temp files after upload"
        );

        let expected_key = s3_object_key(&cfg.prefix, &digest).unwrap();
        let expected_path = format!("/{}/{}", cfg.bucket, expected_key);
        let stored_zst = objects.lock().unwrap().get(&expected_path).unwrap().clone();
        let decoded = zstd::stream::decode_all(stored_zst.as_slice()).unwrap();
        assert_eq!(decoded, raw_payload);

        srv_handle.abort();
    }

    #[test]
    fn dtlto_transient_key_is_disjoint_from_blobs_and_rejects_traversal() {
        let k_legacy = dtlto_transient_s3_key("", "", "batch-1", "pack", "p0.dtpack.zst").unwrap();
        assert_eq!(k_legacy, "dtlto-transient/__legacy__/batch-1/pack/p0.dtpack.zst");
        assert!(!k_legacy.starts_with("blobs/"));

        let k_prefixed =
            dtlto_transient_s3_key("/cas//", "acme_1", "batch-2", "out", "0-task_1.zst").unwrap();
        assert_eq!(
            k_prefixed,
            "cas/dtlto-transient/acme_1/batch-2/out/0-task_1.zst"
        );
        assert!(!k_prefixed.starts_with("cas/blobs/"));
        assert!(!k_prefixed.contains("//"));

        let digest = blake3::hash(b"x").to_hex().to_string();
        assert_ne!(k_prefixed, s3_object_key("/cas//", &digest).unwrap());

        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a:b",
            "a b",
            "a\0b",
            &"x".repeat(129),
        ] {
            assert!(
                dtlto_transient_s3_key("cas", "acme", bad, "pack", "p0.dtpack.zst").is_err(),
                "expected rejection for batch_id {bad:?}"
            );
            if !bad.is_empty() {
                assert!(
                    dtlto_transient_s3_key("cas", bad, "batch-1", "pack", "p0.dtpack.zst").is_err(),
                    "expected rejection for namespace {bad:?}"
                );
            }
            assert!(
                dtlto_transient_s3_key("cas", "acme", "batch-1", bad, "p0.dtpack.zst").is_err(),
                "expected rejection for kind {bad:?}"
            );
            assert!(
                dtlto_transient_s3_key("cas", "acme", "batch-1", "pack", bad).is_err(),
                "expected rejection for item_name {bad:?}"
            );
        }
    }

    #[test]
    fn presign_put_with_content_length_signs_sorted_headers() {
        let cfg = test_s3_config(Some("http://127.0.0.1:9000".to_string()), None);
        let key = "dtlto-transient/acme/batch-1/pack/p0.dtpack.zst";

        let err = presign_s3_url_with_content_length(&cfg, "PUT", key, 300, 1_797_120_000, Some(0))
            .unwrap_err();
        assert!(
            err.to_string().contains("content_length must be > 0"),
            "unexpected error: {err}"
        );

        let unsigned_len =
            presign_s3_url_with_content_length(&cfg, "PUT", key, 300, 1_797_120_000, None).unwrap();
        assert_eq!(
            unsigned_len,
            presign_s3_url(&cfg, "PUT", key, 300, 1_797_120_000).unwrap()
        );

        let signed_100 =
            presign_s3_url_with_content_length(&cfg, "PUT", key, 300, 1_797_120_000, Some(100))
                .unwrap();
        let signed_100_again =
            presign_s3_url_with_content_length(&cfg, "PUT", key, 300, 1_797_120_000, Some(100))
                .unwrap();
        let signed_101 =
            presign_s3_url_with_content_length(&cfg, "PUT", key, 300, 1_797_120_000, Some(101))
                .unwrap();

        assert_eq!(signed_100, signed_100_again);
        assert!(signed_100.url.contains("X-Amz-SignedHeaders=content-length%3Bhost"));
        assert_ne!(signed_100.url, unsigned_len.url);
        assert_ne!(signed_100.url, signed_101.url);

        // Also check deterministic signature against canonical request calculation.
        let (_, query) = signed_100.url.split_once('?').unwrap();
        let (query_without_sig, sig_part) = query.rsplit_once("&X-Amz-Signature=").unwrap();
        let canon = format!(
            "PUT\n/test-bucket/{key}\n{query_without_sig}\ncontent-length:100\nhost:127.0.0.1:9000\n\ncontent-length;host\nUNSIGNED-PAYLOAD"
        );
        let canon_hash = hex_encode_32(&Sha256::digest(canon.as_bytes()).into());
        let sts = format!(
            "AWS4-HMAC-SHA256\n20261213T000000Z\n20261213/us-east-1/s3/aws4_request\n{canon_hash}"
        );
        let signing_key =
            derive_sigv4_signing_key(cfg.secret_access_key.as_str(), "20261213", "us-east-1");
        let expected_sig = hex_encode_32(&hmac_sha256(&signing_key, sts.as_bytes()));
        assert_eq!(sig_part, expected_sig);
    }

    #[test]
    fn binary_delta_transient_s3_key_formats_and_validates() {
        let k_empty_prefix_legacy =
            binary_delta_transient_s3_key("", "", "job-1", "obj_1").unwrap();
        assert_eq!(
            k_empty_prefix_legacy,
            "binary-delta-transient/legacy/job-1/obj_1.shdcbd"
        );
        assert!(!k_empty_prefix_legacy.starts_with('/'));

        let k_explicit_legacy =
            binary_delta_transient_s3_key("", "legacy", "job-1", "obj_1").unwrap();
        assert_eq!(k_explicit_legacy, k_empty_prefix_legacy);

        let k_dunder_legacy =
            binary_delta_transient_s3_key("", "__legacy__", "job-1", "obj_1").unwrap();
        assert_eq!(
            k_dunder_legacy,
            "binary-delta-transient/__legacy__/job-1/obj_1.shdcbd"
        );
        assert_ne!(k_dunder_legacy, k_empty_prefix_legacy);

        let k_default_tenant =
            binary_delta_transient_s3_key("", "default", "job-1", "obj_1").unwrap();
        assert_eq!(
            k_default_tenant,
            "binary-delta-transient/default/job-1/obj_1.shdcbd"
        );
        assert_ne!(k_default_tenant, k_empty_prefix_legacy);

        let k_public = binary_delta_transient_s3_key("", "public", "job-1", "obj_1").unwrap();
        assert_eq!(k_public, "binary-delta-transient/public/job-1/obj_1.shdcbd");

        let k_prefixed =
            binary_delta_transient_s3_key("/cas//", "ten_abc", "job-2", "uuid-123").unwrap();
        assert_eq!(
            k_prefixed,
            "cas/binary-delta-transient/ten_abc/job-2/uuid-123.shdcbd"
        );
        assert!(!k_prefixed.starts_with("cas/blobs/"));
        assert!(!k_prefixed.starts_with("cas/dtlto-transient/"));
        assert!(!k_prefixed.contains("//"));

        for bad_ns in ["LEGACY", "PUBLIC", "../escape", "a/b", "a.b", "a b"] {
            assert!(
                binary_delta_transient_s3_key("cas", bad_ns, "job-1", "obj-1").is_err(),
                "expected rejection for namespace {bad_ns:?}"
            );
        }

        for bad_seg in [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "a:b",
            "a b",
            "a\0b",
            &"x".repeat(129),
        ] {
            assert!(
                binary_delta_transient_s3_key("cas", "ten_abc", bad_seg, "obj-1").is_err(),
                "expected rejection for job_id {bad_seg:?}"
            );
            assert!(
                binary_delta_transient_s3_key("cas", "ten_abc", "job-1", bad_seg).is_err(),
                "expected rejection for object_id {bad_seg:?}"
            );
        }
    }

    #[test]
    fn record_uploaded_batch_commits_atomically_and_updates_cache_and_checkpoint_passive() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("s3_cas.db");
        let store = S3CasStore::open(&db_path, test_s3_config(None, None)).unwrap();

        {
            let db = store.db.lock().unwrap();
            let autocheckpoint: i64 = db
                .query_row("PRAGMA wal_autocheckpoint;", [], |row| row.get(0))
                .unwrap();
            assert_eq!(autocheckpoint, 0);
        }

        // Empty batch is a clean no-op.
        store.record_uploaded_batch(&[]).unwrap();
        assert_eq!(store.stats(), (0, 0));

        let d1 = blake3::hash(b"blob-one").to_hex().to_string();
        let d2 = blake3::hash(b"blob-two").to_hex().to_string();
        let d3 = blake3::hash(b"blob-three").to_hex().to_string();

        // Validation failure leaves neither SQLite nor cache partially updated.
        assert!(
            store
                .record_uploaded_batch(&[(d3.clone(), 300, 120), ("not-a-digest".to_string(), 10, 5)])
                .is_err()
        );
        assert!(store.get_meta(&d3).is_none());

        store
            .record_uploaded_batch(&[(d1.clone(), 1000, 450), (d2.clone(), 2000, 900)])
            .unwrap();
        let m1 = store.get_meta(&d1).unwrap();
        let m2 = store.get_meta(&d2).unwrap();
        assert_eq!(m1.raw_size_bytes, 1000);
        assert_eq!(m1.s3_size_bytes, 450);
        assert_eq!(m2.raw_size_bytes, 2000);
        assert_eq!(m2.s3_size_bytes, 900);

        // Backdate d1 in both SQLite and in-memory cache to verify created_at_unix_secs is preserved on conflict.
        let backdated: i64 = 1_000_000;
        {
            let db = store.db.lock().unwrap();
            db.execute(
                "UPDATE s3_blobs SET created_at_unix_secs = ?1, last_accessed_unix_secs = ?1 WHERE digest = ?2",
                params![backdated, &d1],
            )
            .unwrap();
            let mut cache = store.cache.write().unwrap();
            let entry = cache.get_mut(&d1).unwrap();
            entry.created_at_unix_secs = backdated as u64;
            entry.last_accessed_unix_secs = backdated as u64;
        }

        store
            .record_uploaded_batch(&[(d1.clone(), 1500, 650)])
            .unwrap();
        let updated = store.get_meta(&d1).unwrap();
        assert_eq!(updated.raw_size_bytes, 1500);
        assert_eq!(updated.s3_size_bytes, 650);
        assert_eq!(updated.created_at_unix_secs, backdated as u64);
        assert!(updated.last_accessed_unix_secs > backdated as u64);

        {
            let db = store.db.lock().unwrap();
            let (raw_sz, s3_sz, created_at, last_accessed): (i64, i64, i64, i64) = db
                .query_row(
                    "SELECT raw_size_bytes, s3_size_bytes, created_at_unix_secs, last_accessed_unix_secs
                     FROM s3_blobs WHERE digest = ?1",
                    params![&d1],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap();
            assert_eq!(raw_sz, 1500);
            assert_eq!(s3_sz, 650);
            assert_eq!(created_at, backdated);
            assert!(last_accessed > backdated);
        }

        store.checkpoint_passive().unwrap();
    }

    #[test]
    fn presign_s3_url_with_query_sorts_canonical_query_params() {
        let cfg = test_s3_config(Some("http://127.0.0.1:9000".to_string()), None);
        let digest = blake3::hash(b"multipart-query-sort").to_hex().to_string();
        let key = s3_object_key(&cfg.prefix, &digest).unwrap();

        let signed = presign_s3_url_with_query(
            &cfg,
            "PUT",
            &key,
            &[("uploadId", "up/1+2=3"), ("partNumber", "7")],
            300,
            1_797_120_000,
            Some(1024),
        )
        .unwrap();

        let (_, query) = signed.url.split_once('?').unwrap();
        let (query_without_sig, sig_part) = query.rsplit_once("&X-Amz-Signature=").unwrap();
        let keys: Vec<&str> = query_without_sig
            .split('&')
            .map(|kv| kv.split_once('=').unwrap().0)
            .collect();
        // ASCII sort order: uppercase 'X' (0x58) precedes lowercase 'p' (0x70) and 'u' (0x75).
        assert_eq!(
            keys,
            vec![
                "X-Amz-Algorithm",
                "X-Amz-Credential",
                "X-Amz-Date",
                "X-Amz-Expires",
                "X-Amz-SignedHeaders",
                "partNumber",
                "uploadId",
            ]
        );
        assert!(query_without_sig.contains("partNumber=7"));
        assert!(query_without_sig.contains("uploadId=up%2F1%2B2%3D3"));

        let canon = format!(
            "PUT\n/test-bucket/{key}\n{query_without_sig}\ncontent-length:1024\nhost:127.0.0.1:9000\n\ncontent-length;host\nUNSIGNED-PAYLOAD"
        );
        let canon_hash = hex_encode_32(&Sha256::digest(canon.as_bytes()).into());
        let sts = format!(
            "AWS4-HMAC-SHA256\n20261213T000000Z\n20261213/us-east-1/s3/aws4_request\n{canon_hash}"
        );
        let signing_key =
            derive_sigv4_signing_key(cfg.secret_access_key.as_str(), "20261213", "us-east-1");
        let expected_sig = hex_encode_32(&hmac_sha256(&signing_key, sts.as_bytes()));
        assert_eq!(sig_part, expected_sig);
    }

    #[tokio::test]
    async fn s3_cas_multipart_upload_flow_and_abort_against_mock_http() {
        let (addr, objects, _observed_put_headers, srv_handle) = spawn_mock_s3_http_server().await;
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("s3_cas_multipart.db");
        let cfg = test_s3_config(Some(format!("http://{addr}")), None);
        let store = S3CasStore::open(&db_path, cfg.clone()).unwrap();

        let part1 = vec![b'A'; 4096];
        let part2 = vec![b'B'; 4096];
        let part3 = vec![b'C'; 1024];
        let mut combined = Vec::new();
        combined.extend_from_slice(&part1);
        combined.extend_from_slice(&part2);
        combined.extend_from_slice(&part3);
        let digest = blake3::hash(&combined).to_hex().to_string();

        let upload_id = store.create_multipart_upload(&digest).await.unwrap();
        assert!(!upload_id.is_empty());

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut completed = Vec::new();
        // Upload out of order (3, 1, 2) to verify complete_multipart_upload sorts parts.
        for (part_num, data) in [(3u32, &part3), (1u32, &part1), (2u32, &part2)] {
            let presigned = store
                .presign_upload_part(&digest, &upload_id, part_num, Some(data.len() as u64))
                .unwrap();
            let resp = http
                .put(&presigned.url)
                .header(reqwest::header::CONTENT_LENGTH, data.len())
                .body(data.clone())
                .send()
                .await
                .unwrap();
            assert!(resp.status().is_success());
            let etag = resp
                .headers()
                .get(reqwest::header::ETAG)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            completed.push((part_num, etag));
        }

        store
            .complete_multipart_upload(&digest, &upload_id, &completed)
            .await
            .unwrap();

        let expected_key = s3_object_key(&cfg.prefix, &digest).unwrap();
        let expected_path = format!("/{}/{}", cfg.bucket, expected_key);
        let stored = objects.lock().unwrap().get(&expected_path).unwrap().clone();
        assert_eq!(stored, combined);

        // Abort flow: create upload, upload 1 part, abort, verify object absent and complete fails.
        let abort_digest = blake3::hash(b"abort-multipart-blob").to_hex().to_string();
        let abort_id = store.create_multipart_upload(&abort_digest).await.unwrap();
        let p1_url = store
            .presign_upload_part(&abort_digest, &abort_id, 1, Some(16))
            .unwrap();
        let p1_resp = http
            .put(&p1_url.url)
            .header(reqwest::header::CONTENT_LENGTH, 16)
            .body(vec![0x5Au8; 16])
            .send()
            .await
            .unwrap();
        assert!(p1_resp.status().is_success());
        let p1_etag = p1_resp
            .headers()
            .get(reqwest::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        store
            .abort_multipart_upload(&abort_digest, &abort_id)
            .await
            .unwrap();
        // Idempotent second abort also succeeds (404 accepted).
        store
            .abort_multipart_upload(&abort_digest, &abort_id)
            .await
            .unwrap();
        assert_eq!(store.head_object(&abort_digest).await.unwrap(), None);
        assert!(
            store
                .complete_multipart_upload(&abort_digest, &abort_id, &[(1, p1_etag)])
                .await
                .is_err()
        );

        srv_handle.abort();
    }
}
