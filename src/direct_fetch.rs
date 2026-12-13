use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use sha2::{Digest, Sha256};
use tonic::transport::Uri;
use uuid::Uuid;

pub const DIRECT_FETCH_SECRET_LEN: usize = 32;
pub const DIRECT_FETCH_TOKEN_TTL_SECS: u64 = 120;
pub const DIRECT_FETCH_MAX_CLOCK_SKEW_SECS: u64 = 300;
pub const DIRECT_FETCH_WORKER_CAS_GRACE_SECS: u64 = 60;
pub const DEFAULT_DIRECT_FETCH_CONNECT_TIMEOUT_MS: u64 = 200;

/// Per-session 32-byte HMAC-SHA256 secret shared between Coordinator and Worker.
///
/// Implements a redacted `Debug` formatter so logging `WorkerSessionEntry` or
/// `CoordinatorState` never leaks key material.
#[derive(Clone)]
pub struct DirectFetchSecret([u8; DIRECT_FETCH_SECRET_LEN]);

impl DirectFetchSecret {
    pub fn new(bytes: [u8; DIRECT_FETCH_SECRET_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; DIRECT_FETCH_SECRET_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for DirectFetchSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DirectFetchSecret(<redacted>)")
    }
}

/// Generates a fresh 32-byte session secret by hashing two UUIDv4 CSPRNG outputs with SHA-256.
pub fn generate_session_secret() -> DirectFetchSecret {
    let mut hasher = Sha256::new();
    hasher.update(Uuid::new_v4().into_bytes());
    hasher.update(Uuid::new_v4().into_bytes());
    let digest: [u8; DIRECT_FETCH_SECRET_LEN] = hasher.finalize().into();
    DirectFetchSecret(digest)
}

/// Validates and canonicalizes a direct worker CAS URL (`http(s)://host:port`), rejecting
/// userinfo, non-root paths, query strings, fragments, missing/zero ports, and whitespace/control chars.
pub fn validate_direct_cas_url(raw: &str) -> anyhow::Result<String> {
    anyhow::ensure!(!raw.is_empty(), "direct CAS URL must not be empty");
    anyhow::ensure!(
        !raw.chars().any(|c| c.is_whitespace() || c.is_control()),
        "direct CAS URL must not contain whitespace or control characters"
    );
    anyhow::ensure!(
        !raw.contains('#'),
        "direct CAS URL must not contain a fragment"
    );

    let uri: Uri = raw
        .parse()
        .with_context(|| format!("invalid direct CAS URL {raw:?}"))?;

    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow::anyhow!("direct CAS URL missing scheme"))?;
    anyhow::ensure!(
        matches!(scheme, "http" | "https"),
        "direct CAS URL scheme must be http or https, got {scheme:?}"
    );

    let authority = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("direct CAS URL missing authority"))?;
    anyhow::ensure!(
        !authority.as_str().contains('@'),
        "direct CAS URL must not contain userinfo"
    );

    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("direct CAS URL missing host"))?;
    anyhow::ensure!(
        !host.is_empty() && host != "[]" && !host.contains('%'),
        "direct CAS URL has invalid host {host:?}"
    );

    let port = uri
        .port_u16()
        .ok_or_else(|| anyhow::anyhow!("direct CAS URL must specify an explicit port"))?;
    anyhow::ensure!(port != 0, "direct CAS URL port must be non-zero");

    anyhow::ensure!(
        matches!(uri.path(), "" | "/"),
        "direct CAS URL must not contain a non-root path, got {:?}",
        uri.path()
    );
    anyhow::ensure!(
        uri.query().is_none(),
        "direct CAS URL must not contain a query string"
    );

    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };

    Ok(format!("{scheme}://{formatted_host}:{port}"))
}

/// Validates paired worker direct-CAS configuration (`--cas-listen` and `--cas-advertise`).
///
/// Both must be unset (`Ok(None)`) or both set together (`Ok(Some((listen_addr, canonical_url)))`).
pub fn validate_worker_direct_cas_config(
    cas_listen: &Option<String>,
    cas_advertise: &Option<String>,
) -> anyhow::Result<Option<(SocketAddr, String)>> {
    match (cas_listen, cas_advertise) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("worker.cas_listen and worker.cas_advertise must both be set together")
        }
        (Some(listen), Some(advertise)) => {
            let addr: SocketAddr = listen
                .parse()
                .with_context(|| format!("invalid worker.cas_listen socket address {listen:?}"))?;
            let canonical_url = validate_direct_cas_url(advertise)?;
            Ok(Some((addr, canonical_url)))
        }
    }
}

/// Computes RFC 2104 HMAC-SHA256 over `msg` using `key`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Constant-time comparison for 32-byte MACs.
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

pub(crate) fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            _ => return None,
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            _ => return None,
        };
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// Mints a bearer token `<expires_at_unix_secs>.<hmac_hex>` scoped to `(worker_id, digest, expires_at)`.
pub fn mint_direct_fetch_token(
    secret: &[u8; 32],
    worker_id: &str,
    digest: &str,
    expires_at_unix_secs: u64,
) -> String {
    let payload = format!("shardc-direct-fetch-v1\0{digest}\0{expires_at_unix_secs}\0{worker_id}");
    let mac = hmac_sha256(secret, payload.as_bytes());
    format!("{expires_at_unix_secs}.{}", hex_encode_32(&mac))
}

/// Verifies a direct-fetch bearer token against `(secret, worker_id, digest, now_unix_secs)`.
pub fn verify_direct_fetch_token(
    secret: &[u8; 32],
    worker_id: &str,
    digest: &str,
    token: &str,
    now_unix_secs: u64,
) -> bool {
    let Some((exp_str, hex_mac)) = token.split_once('.') else {
        return false;
    };
    if exp_str.is_empty() || !exp_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(expires_at) = exp_str.parse::<u64>() else {
        return false;
    };
    if expires_at < now_unix_secs
        || expires_at > now_unix_secs.saturating_add(DIRECT_FETCH_MAX_CLOCK_SKEW_SECS)
    {
        return false;
    }
    let Some(provided_mac) = hex_decode_32(hex_mac) else {
        return false;
    };
    let payload = format!("shardc-direct-fetch-v1\0{digest}\0{expires_at}\0{worker_id}");
    let expected_mac = hmac_sha256(secret, payload.as_bytes());
    constant_time_eq_32(&expected_mac, &provided_mac)
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_fetch_url_validation_rejects_ssrf_and_accepts_valid_http_https() {
        assert_eq!(
            validate_direct_cas_url("http://192.168.1.42:9900").unwrap(),
            "http://192.168.1.42:9900"
        );
        assert_eq!(
            validate_direct_cas_url("https://worker-01.lan:8443/").unwrap(),
            "https://worker-01.lan:8443"
        );
        assert_eq!(
            validate_direct_cas_url("http://[::1]:9900").unwrap(),
            "http://[::1]:9900"
        );
        assert_eq!(
            validate_direct_cas_url("https://[fd00::10]:443/").unwrap(),
            "https://[fd00::10]:443"
        );

        let bad_urls = [
            "",
            "   ",
            "http://127.0.0.1:9900\n",
            "http://user:pass@127.0.0.1:9900",
            "http://user@127.0.0.1:9900",
            "http://127.0.0.1:9900/cas",
            "http://127.0.0.1:9900?a=1",
            "http://127.0.0.1:9900#frag",
            "http://127.0.0.1:9900/#frag",
            "http://127.0.0.1",
            "https://worker-01.lan",
            "http://127.0.0.1:0",
            "file:///etc/passwd",
            "ftp://127.0.0.1:21",
            "http://[fe80::1%25eth0]:9900",
            "http://[]:9900",
        ];
        for bad in bad_urls {
            assert!(
                validate_direct_cas_url(bad).is_err(),
                "expected URL {bad:?} to be rejected"
            );
        }

        // Paired worker config validation.
        assert!(validate_worker_direct_cas_config(&None, &None).unwrap().is_none());
        assert!(
            validate_worker_direct_cas_config(&Some("0.0.0.0:9900".to_string()), &None).is_err()
        );
        assert!(
            validate_worker_direct_cas_config(&None, &Some("http://10.0.0.2:9900".to_string()))
                .is_err()
        );
        assert!(
            validate_worker_direct_cas_config(
                &Some("not-an-addr".to_string()),
                &Some("http://10.0.0.2:9900".to_string()),
            )
            .is_err()
        );
        let (addr, url) = validate_worker_direct_cas_config(
            &Some("0.0.0.0:9900".to_string()),
            &Some("http://10.0.0.2:9900/".to_string()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(addr, "0.0.0.0:9900".parse::<SocketAddr>().unwrap());
        assert_eq!(url, "http://10.0.0.2:9900");
    }

    #[test]
    fn direct_fetch_hmac_rfc2104_vector_and_token_verification() {
        // RFC 4231 Test Case 2
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode_32(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let secret = DirectFetchSecret::new([0x42u8; 32]);
        assert_eq!(format!("{secret:?}"), "DirectFetchSecret(<redacted>)");
        let generated_a = generate_session_secret();
        let generated_b = generate_session_secret();
        assert_ne!(generated_a.as_bytes(), generated_b.as_bytes());

        let worker_id = "worker-alpha";
        let digest = "a".repeat(64);
        let now = 1_700_000_000u64;
        let expires = now + DIRECT_FETCH_TOKEN_TTL_SECS;

        let token = mint_direct_fetch_token(secret.as_bytes(), worker_id, &digest, expires);
        assert!(verify_direct_fetch_token(
            secret.as_bytes(),
            worker_id,
            &digest,
            &token,
            now
        ));
        assert!(verify_direct_fetch_token(
            secret.as_bytes(),
            worker_id,
            &digest,
            &token,
            expires
        ));

        // Expired token rejected.
        assert!(!verify_direct_fetch_token(
            secret.as_bytes(),
            worker_id,
            &digest,
            &token,
            expires + 1
        ));

        // Excessive future skew rejected.
        let far_future = now + DIRECT_FETCH_MAX_CLOCK_SKEW_SECS + 1;
        let far_token =
            mint_direct_fetch_token(secret.as_bytes(), worker_id, &digest, far_future);
        assert!(!verify_direct_fetch_token(
            secret.as_bytes(),
            worker_id,
            &digest,
            &far_token,
            now
        ));

        // Wrong worker_id or digest rejected.
        assert!(!verify_direct_fetch_token(
            secret.as_bytes(),
            "worker-beta",
            &digest,
            &token,
            now
        ));
        let other_digest = "b".repeat(64);
        assert!(!verify_direct_fetch_token(
            secret.as_bytes(),
            worker_id,
            &other_digest,
            &token,
            now
        ));

        // Tampered MAC or malformed prefix rejected.
        let (exp_part, mac_part) = token.split_once('.').unwrap();
        let mut flipped = mac_part.as_bytes().to_vec();
        flipped[0] = if flipped[0] == b'0' { b'1' } else { b'0' };
        let tampered = format!("{exp_part}.{}", String::from_utf8(flipped).unwrap());
        assert!(!verify_direct_fetch_token(
            secret.as_bytes(),
            worker_id,
            &digest,
            &tampered,
            now
        ));

        let plus_prefixed = format!("+{token}");
        assert!(!verify_direct_fetch_token(
            secret.as_bytes(),
            worker_id,
            &digest,
            &plus_prefixed,
            now
        ));
        let uppercase_mac = format!("{exp_part}.{}", mac_part.to_ascii_uppercase());
        assert!(!verify_direct_fetch_token(
            secret.as_bytes(),
            worker_id,
            &digest,
            &uppercase_mac,
            now
        ));
    }
}
