use std::fmt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::Context;
use sha2::{Digest, Sha256};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{
    Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig, Uri,
};
use tonic::{Request, Status};

use crate::config::{ClientConfig, CoordinatorConfig, WorkerConfig};
use crate::direct_fetch::constant_time_eq_32;

/// Redacted secret wrapper so `Config` / `Debug` formatting never leaks cluster tokens.
#[derive(Clone, Eq)]
pub struct AuthTokenSecret(String);

impl PartialEq for AuthTokenSecret {
    fn eq(&self, other: &Self) -> bool {
        let a: [u8; 32] = Sha256::digest(self.0.as_bytes()).into();
        let b: [u8; 32] = Sha256::digest(other.0.as_bytes()).into();
        constant_time_eq_32(&a, &b)
    }
}

impl AuthTokenSecret {
    pub fn new(token: String) -> anyhow::Result<Self> {
        let trimmed = token.trim();
        anyhow::ensure!(!trimmed.is_empty(), "auth token must not be empty");
        anyhow::ensure!(
            trimmed.is_ascii() && !trimmed.bytes().any(|b| b < 0x21 || b == 0x7f),
            "auth token must contain only printable non-whitespace ASCII characters"
        );
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AuthTokenSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthTokenSecret(<redacted>)")
    }
}

/// Compile-time-distinct Coordinator gRPC channel type carrying optional bearer auth.
/// `DirectCasPool` uses bare `tonic::transport::Channel`, making accidental token leakage
/// to direct LAN worker connections a compile-time error.
pub type CoordinatorChannel = InterceptedService<Channel, BearerAuthInterceptor>;

#[derive(Clone, Default)]
pub struct BearerAuthInterceptor {
    header_value: Option<MetadataValue<Ascii>>,
}

impl BearerAuthInterceptor {
    pub fn none() -> Self {
        Self { header_value: None }
    }

    pub fn from_optional_token(token: Option<&AuthTokenSecret>) -> anyhow::Result<Self> {
        match token {
            None => Ok(Self::none()),
            Some(secret) => {
                let raw = format!("Bearer {}", secret.as_str());
                let mut val = MetadataValue::try_from(raw)
                    .context("auth token is not a valid ASCII HTTP/2 metadata value")?;
                val.set_sensitive(true);
                Ok(Self {
                    header_value: Some(val),
                })
            }
        }
    }
}

impl Interceptor for BearerAuthInterceptor {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        if let Some(ref val) = self.header_value {
            req.metadata_mut().insert("authorization", val.clone());
        }
        Ok(req)
    }
}

pub fn wrap_unauthenticated_channel(channel: Channel) -> CoordinatorChannel {
    InterceptedService::new(channel, BearerAuthInterceptor::none())
}

#[derive(Clone, Default)]
pub struct ServerBearerAuthInterceptor {
    expected_sha256: Option<[u8; 32]>,
}

impl ServerBearerAuthInterceptor {
    pub fn none() -> Self {
        Self {
            expected_sha256: None,
        }
    }

    pub fn from_token(secret: &AuthTokenSecret) -> Self {
        let digest: [u8; 32] = Sha256::digest(secret.as_str().as_bytes()).into();
        Self {
            expected_sha256: Some(digest),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.expected_sha256.is_some()
    }
}

impl Interceptor for ServerBearerAuthInterceptor {
    fn call(&mut self, req: Request<()>) -> Result<Request<()>, Status> {
        let Some(expected) = self.expected_sha256 else {
            return Ok(req);
        };
        let mut headers = req.metadata().get_all("authorization").iter();
        let Some(raw_header) = headers.next() else {
            return Err(Status::unauthenticated("missing authorization header"));
        };
        if headers.next().is_some() {
            return Err(Status::unauthenticated("duplicate authorization headers"));
        }
        let header_str = raw_header
            .to_str()
            .map_err(|_| Status::unauthenticated("invalid authorization header encoding"))?;
        let Some(presented) = header_str.strip_prefix("Bearer ") else {
            return Err(Status::unauthenticated("invalid authorization scheme"));
        };
        if presented.is_empty() {
            return Err(Status::unauthenticated("empty bearer token"));
        }
        let actual: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        if !constant_time_eq_32(&expected, &actual) {
            return Err(Status::unauthenticated("invalid bearer token"));
        }
        Ok(req)
    }
}

fn compute_transport_fingerprint(
    ca_cert_pem: Option<&[u8]>,
    auth_token: Option<&AuthTokenSecret>,
    allow_insecure_http_token: bool,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"many-rusts-transport-v1\0");
    match ca_cert_pem {
        Some(pem) => {
            hasher.update(&[1]);
            hasher.update(&(pem.len() as u64).to_le_bytes());
            hasher.update(pem);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match auth_token {
        Some(secret) => {
            hasher.update(&[1]);
            let token_hash: [u8; 32] = Sha256::digest(secret.as_str().as_bytes()).into();
            hasher.update(&token_hash);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hasher.update(&[u8::from(allow_insecure_http_token)]);
    hasher.finalize().to_hex().to_string()
}

#[derive(Clone)]
pub struct CoordinatorClientTransport {
    ca_cert_pem: Option<Vec<u8>>,
    auth_token: Option<AuthTokenSecret>,
    allow_insecure_http_token: bool,
    fingerprint: String,
}

impl Default for CoordinatorClientTransport {
    fn default() -> Self {
        Self {
            ca_cert_pem: None,
            auth_token: None,
            allow_insecure_http_token: false,
            fingerprint: compute_transport_fingerprint(None, None, false),
        }
    }
}

impl fmt::Debug for CoordinatorClientTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordinatorClientTransport")
            .field("has_ca_cert", &self.ca_cert_pem.is_some())
            .field("has_auth_token", &self.auth_token.is_some())
            .field("allow_insecure_http_token", &self.allow_insecure_http_token)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

pub struct CoordinatorServerTransport {
    pub tls_config: Option<ServerTlsConfig>,
    pub auth_interceptor: ServerBearerAuthInterceptor,
}

pub fn is_https_url(url: &str) -> bool {
    url.parse::<Uri>()
        .ok()
        .and_then(|uri| uri.scheme_str().map(|s| s.eq_ignore_ascii_case("https")))
        .unwrap_or(false)
}

pub fn load_auth_token_file(path: &Path) -> anyhow::Result<AuthTokenSecret> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("failed to inspect auth token file {}", path.display()))?;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        tracing::warn!(
            path = %path.display(),
            mode = format!("{:04o}", mode & 0o7777),
            "auth token file is readable by group/others; recommend chmod 0600"
        );
    }
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read auth token file {}", path.display()))?;
    AuthTokenSecret::new(contents)
        .with_context(|| format!("invalid auth token in {}", path.display()))
}

impl CoordinatorClientTransport {
    pub fn new(
        ca_cert_path: Option<&Path>,
        auth_token_file: Option<&Path>,
        auth_token_env: Option<&AuthTokenSecret>,
        allow_insecure_http_token: bool,
    ) -> anyhow::Result<Self> {
        let ca_cert_pem = match ca_cert_path {
            Some(path) => {
                let pem = std::fs::read(path).with_context(|| {
                    format!("failed to read TLS CA certificate {}", path.display())
                })?;
                anyhow::ensure!(
                    !pem.is_empty(),
                    "TLS CA certificate file {} is empty",
                    path.display()
                );
                anyhow::ensure!(
                    std::str::from_utf8(&pem)
                        .is_ok_and(|s| s.contains("-----BEGIN CERTIFICATE-----")),
                    "TLS CA certificate file {} does not contain a PEM certificate",
                    path.display()
                );
                Endpoint::from_static("https://localhost")
                    .tls_config(ClientTlsConfig::new().ca_certificate(Certificate::from_pem(pem.clone())))
                    .with_context(|| {
                        format!("invalid TLS CA certificate PEM in {}", path.display())
                    })?;
                Some(pem)
            }
            None => None,
        };

        let auth_token = match auth_token_env {
            Some(secret) => Some(secret.clone()),
            None => match auth_token_file {
                Some(path) => Some(load_auth_token_file(path)?),
                None => None,
            },
        };

        let fingerprint = compute_transport_fingerprint(
            ca_cert_pem.as_deref(),
            auth_token.as_ref(),
            allow_insecure_http_token,
        );

        Ok(Self {
            ca_cert_pem,
            auth_token,
            allow_insecure_http_token,
            fingerprint,
        })
    }

    pub fn from_client_config(cfg: &ClientConfig) -> anyhow::Result<Self> {
        Self::new(
            cfg.tls_ca_cert.as_deref(),
            cfg.auth_token_file.as_deref(),
            cfg.auth_token_env.as_ref(),
            cfg.allow_insecure_http_token,
        )
    }

    pub fn from_worker_config(cfg: &WorkerConfig) -> anyhow::Result<Self> {
        Self::new(
            cfg.tls_ca_cert.as_deref(),
            cfg.auth_token_file.as_deref(),
            cfg.auth_token_env.as_ref(),
            cfg.allow_insecure_http_token,
        )
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn has_auth_token(&self) -> bool {
        self.auth_token.is_some()
    }

    pub fn ca_cert_pem(&self) -> Option<&[u8]> {
        self.ca_cert_pem.as_deref()
    }

    pub fn build_endpoint(
        &self,
        coordinator_url: &str,
        connect_timeout: Duration,
        http2_windows: Option<(u32, u32)>,
    ) -> anyhow::Result<(Endpoint, BearerAuthInterceptor)> {
        let uri: Uri = coordinator_url
            .parse()
            .with_context(|| format!("invalid coordinator URL {coordinator_url:?}"))?;
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| anyhow::anyhow!("coordinator URL {coordinator_url:?} is missing a scheme"))?;
        let is_https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            anyhow::bail!(
                "unsupported coordinator URL scheme {scheme:?} in {coordinator_url:?}; expected http or https"
            );
        };
        let host = uri
            .host()
            .ok_or_else(|| anyhow::anyhow!("coordinator URL {coordinator_url:?} is missing a host"))?;
        anyhow::ensure!(
            !host.is_empty(),
            "coordinator URL {coordinator_url:?} has an empty host"
        );

        if !is_https && self.auth_token.is_some() && !self.allow_insecure_http_token {
            anyhow::bail!(
                "refusing to send bearer auth token over plaintext http:// coordinator URL {coordinator_url:?}; use https:// or set allow_insecure_http_token = true (MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN=1)"
            );
        }

        let mut endpoint = Endpoint::from_shared(coordinator_url.to_string())
            .with_context(|| format!("invalid coordinator endpoint {coordinator_url:?}"))?
            .connect_timeout(connect_timeout)
            .tcp_nodelay(true);
        if let Some((stream_win, conn_win)) = http2_windows {
            endpoint = endpoint
                .initial_stream_window_size(stream_win)
                .initial_connection_window_size(conn_win);
        }
        if is_https {
            let mut tls = ClientTlsConfig::new()
                .with_webpki_roots()
                .timeout(connect_timeout);
            if let Some(ref pem) = self.ca_cert_pem {
                tls = tls.ca_certificate(Certificate::from_pem(pem.clone()));
            }
            endpoint = endpoint
                .tls_config(tls)
                .context("failed to configure coordinator client TLS")?;
        }

        let interceptor = BearerAuthInterceptor::from_optional_token(self.auth_token.as_ref())?;
        Ok((endpoint, interceptor))
    }

    pub async fn connect_channel(
        &self,
        coordinator_url: &str,
        connect_timeout: Duration,
        http2_windows: Option<(u32, u32)>,
    ) -> anyhow::Result<CoordinatorChannel> {
        let (endpoint, interceptor) =
            self.build_endpoint(coordinator_url, connect_timeout, http2_windows)?;
        let channel = endpoint
            .connect()
            .await
            .with_context(|| format!("failed to connect to coordinator at {coordinator_url}"))?;
        Ok(InterceptedService::new(channel, interceptor))
    }
}

impl CoordinatorServerTransport {
    pub fn from_coordinator_config(cfg: &CoordinatorConfig) -> anyhow::Result<Self> {
        anyhow::ensure!(
            cfg.tls_cert.is_some() == cfg.tls_key.is_some(),
            "both coordinator.tls_cert and coordinator.tls_key must be set together"
        );

        let tls_config = match (&cfg.tls_cert, &cfg.tls_key) {
            (Some(cert_path), Some(key_path)) => {
                let cert_pem = std::fs::read(cert_path).with_context(|| {
                    format!("failed to read coordinator TLS cert {}", cert_path.display())
                })?;
                #[cfg(unix)]
                {
                    let meta = std::fs::metadata(key_path).with_context(|| {
                        format!("failed to inspect coordinator TLS key {}", key_path.display())
                    })?;
                    let mode = meta.permissions().mode();
                    if mode & 0o077 != 0 {
                        tracing::warn!(
                            path = %key_path.display(),
                            mode = format!("{:04o}", mode & 0o7777),
                            "coordinator TLS private key file is readable by group/others; recommend chmod 0600"
                        );
                    }
                }
                let key_pem = std::fs::read(key_path).with_context(|| {
                    format!("failed to read coordinator TLS key {}", key_path.display())
                })?;
                let tls_cfg = ServerTlsConfig::new()
                    .identity(Identity::from_pem(cert_pem, key_pem))
                    .timeout(Duration::from_secs(10));
                tonic::transport::Server::builder()
                    .tls_config(tls_cfg.clone())
                    .context("invalid coordinator TLS certificate or private key PEM")?;
                Some(tls_cfg)
            }
            (None, None) => None,
            _ => unreachable!("checked tls_cert.is_some() == tls_key.is_some()"),
        };

        let auth_interceptor = match &cfg.auth_token_file {
            Some(path) => ServerBearerAuthInterceptor::from_token(&load_auth_token_file(path)?),
            None => ServerBearerAuthInterceptor::none(),
        };

        Ok(Self {
            tls_config,
            auth_interceptor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tonic::Code;

    fn generate_test_cert_and_key(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
            ])
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .args(["-days", "1", "-subj", "/CN=localhost"])
            .status()
            .expect("openssl should be available on test host");
        assert!(status.success(), "openssl req -x509 failed");
        (cert_path, key_path)
    }

    #[test]
    fn auth_token_secret_redacts_debug_and_rejects_empty_or_whitespace() {
        for bad in [
            "",
            "   \n\t ",
            "token with space",
            "token\nnewline",
            "token\ttab",
            "token\x7fdel",
            "non-ascii-é",
        ] {
            assert!(
                AuthTokenSecret::new(bad.to_string()).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        let secret = AuthTokenSecret::new("  super-secret-cluster-token\n".to_string()).unwrap();
        assert_eq!(secret.as_str(), "super-secret-cluster-token");
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "AuthTokenSecret(<redacted>)");
        assert!(!dbg.contains("super-secret-cluster-token"));
    }

    #[test]
    fn server_bearer_interceptor_accepts_exact_and_rejects_missing_duplicate_wrong_scheme_or_mismatch()
    {
        let mut unauth = ServerBearerAuthInterceptor::none();
        assert!(!unauth.is_enabled());
        assert!(unauth.call(Request::new(())).is_ok());

        let secret = AuthTokenSecret::new("my-secret-token-123".to_string()).unwrap();
        let mut server = ServerBearerAuthInterceptor::from_token(&secret);
        assert!(server.is_enabled());

        // Matching BearerAuthInterceptor attaches sensitive header and succeeds.
        let mut client_interceptor =
            BearerAuthInterceptor::from_optional_token(Some(&secret)).unwrap();
        let authed_req = client_interceptor.call(Request::new(())).unwrap();
        let attached = authed_req.metadata().get("authorization").unwrap();
        assert!(attached.is_sensitive());
        assert!(server.call(authed_req).is_ok());

        // Missing header -> Unauthenticated.
        let err_missing = server.call(Request::new(())).unwrap_err();
        assert_eq!(err_missing.code(), Code::Unauthenticated);

        // Duplicate authorization headers -> Unauthenticated.
        let mut dup_req = Request::new(());
        let valid_val = MetadataValue::try_from("Bearer my-secret-token-123").unwrap();
        dup_req.metadata_mut().append("authorization", valid_val.clone());
        dup_req.metadata_mut().append("authorization", valid_val);
        let err_dup = server.call(dup_req).unwrap_err();
        assert_eq!(err_dup.code(), Code::Unauthenticated);
        assert!(err_dup.message().contains("duplicate"));

        // Wrong scheme -> Unauthenticated.
        let mut wrong_scheme = Request::new(());
        wrong_scheme.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from("Basic bXktc2VjcmV0").unwrap(),
        );
        assert_eq!(
            server.call(wrong_scheme).unwrap_err().code(),
            Code::Unauthenticated
        );

        // Empty bearer token -> Unauthenticated.
        let mut empty_bearer = Request::new(());
        empty_bearer
            .metadata_mut()
            .insert("authorization", MetadataValue::try_from("Bearer ").unwrap());
        assert_eq!(
            server.call(empty_bearer).unwrap_err().code(),
            Code::Unauthenticated
        );

        // Wrong token -> Unauthenticated.
        let mut wrong_tok = Request::new(());
        wrong_tok.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from("Bearer wrong-secret-token").unwrap(),
        );
        assert_eq!(
            server.call(wrong_tok).unwrap_err().code(),
            Code::Unauthenticated
        );
    }

    #[test]
    fn client_transport_default_matches_new_none_fingerprint_and_changes_with_ca_cert_or_token() {
        let default_t = CoordinatorClientTransport::default();
        let none_t = CoordinatorClientTransport::new(None, None, None, false).unwrap();
        assert_eq!(default_t.fingerprint(), none_t.fingerprint());
        assert!(!default_t.has_auth_token());
        assert!(default_t.ca_cert_pem().is_none());

        let dbg = format!("{default_t:?}");
        assert!(dbg.contains("CoordinatorClientTransport"));

        let secret = AuthTokenSecret::new("cluster-token-abc".to_string()).unwrap();
        let with_tok =
            CoordinatorClientTransport::new(None, None, Some(&secret), false).unwrap();
        assert_ne!(with_tok.fingerprint(), default_t.fingerprint());
        assert!(with_tok.has_auth_token());
        assert!(!format!("{with_tok:?}").contains("cluster-token-abc"));

        let dir = tempfile::tempdir().unwrap();
        let (cert_path, _key_path) = generate_test_cert_and_key(dir.path());
        let with_ca =
            CoordinatorClientTransport::new(Some(&cert_path), None, None, false).unwrap();
        assert_ne!(with_ca.fingerprint(), default_t.fingerprint());
        assert_ne!(with_ca.fingerprint(), with_tok.fingerprint());
        assert!(with_ca.ca_cert_pem().is_some());

        let with_override =
            CoordinatorClientTransport::new(None, None, Some(&secret), true).unwrap();
        assert_ne!(with_override.fingerprint(), with_tok.fingerprint());
    }

    #[test]
    fn client_transport_refuses_token_over_http_unless_override_enabled() {
        let secret = AuthTokenSecret::new("secret-token".to_string()).unwrap();
        let strict = CoordinatorClientTransport::new(None, None, Some(&secret), false).unwrap();
        let err = strict
            .build_endpoint("http://127.0.0.1:9876", Duration::from_secs(2), None)
            .err()
            .expect("http:// with auth token should fail without override");
        assert!(
            err.to_string()
                .contains("refusing to send bearer auth token over plaintext http://"),
            "unexpected error: {err:#}"
        );

        // https:// succeeds with the token.
        assert!(
            strict
                .build_endpoint("https://127.0.0.1:9876", Duration::from_secs(2), None)
                .is_ok()
        );

        // Plaintext http:// without a token succeeds.
        let unauth = CoordinatorClientTransport::default();
        assert!(
            unauth
                .build_endpoint("http://127.0.0.1:9876", Duration::from_secs(2), None)
                .is_ok()
        );

        // Override enables token over http://.
        let permissive =
            CoordinatorClientTransport::new(None, None, Some(&secret), true).unwrap();
        assert!(
            permissive
                .build_endpoint("http://127.0.0.1:9876", Duration::from_secs(2), None)
                .is_ok()
        );
    }

    #[test]
    fn client_transport_rejects_corrupt_ca_cert_file() {
        let dir = tempfile::tempdir().unwrap();

        let empty_ca = dir.path().join("empty.pem");
        std::fs::write(&empty_ca, b"").unwrap();
        assert!(CoordinatorClientTransport::new(Some(&empty_ca), None, None, false).is_err());

        let garbage_ca = dir.path().join("garbage.pem");
        std::fs::write(&garbage_ca, b"not a pem certificate at all").unwrap();
        assert!(CoordinatorClientTransport::new(Some(&garbage_ca), None, None, false).is_err());

        let bad_base64_ca = dir.path().join("bad-base64.pem");
        std::fs::write(
            &bad_base64_ca,
            b"-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(
            CoordinatorClientTransport::new(Some(&bad_base64_ca), None, None, false).is_err()
        );
    }

    #[test]
    fn server_transport_rejects_half_configured_tls_and_corrupt_pem() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = generate_test_cert_and_key(dir.path());

        let only_cert = CoordinatorConfig {
            tls_cert: Some(cert_path.clone()),
            ..Default::default()
        };
        let err = CoordinatorServerTransport::from_coordinator_config(&only_cert)
            .err()
            .expect("half-configured cert only should fail");
        assert!(
            err.to_string()
                .contains("both coordinator.tls_cert and coordinator.tls_key must be set together"),
            "unexpected error: {err:#}"
        );

        let only_key = CoordinatorConfig {
            tls_key: Some(key_path.clone()),
            ..Default::default()
        };
        assert!(CoordinatorServerTransport::from_coordinator_config(&only_key).is_err());

        let bad_cert = dir.path().join("bad-cert.pem");
        let bad_key = dir.path().join("bad-key.pem");
        std::fs::write(&bad_cert, b"corrupt cert bytes").unwrap();
        std::fs::write(&bad_key, b"corrupt key bytes").unwrap();
        let corrupt = CoordinatorConfig {
            tls_cert: Some(bad_cert),
            tls_key: Some(bad_key),
            ..Default::default()
        };
        assert!(CoordinatorServerTransport::from_coordinator_config(&corrupt).is_err());

        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "server-secret-token\n").unwrap();
        let mut perms = std::fs::metadata(&token_file).unwrap().permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&token_file, perms).unwrap();

        let valid = CoordinatorConfig {
            tls_cert: Some(cert_path),
            tls_key: Some(key_path),
            auth_token_file: Some(token_file),
            ..Default::default()
        };
        let server = CoordinatorServerTransport::from_coordinator_config(&valid).unwrap();
        assert!(server.tls_config.is_some());
        assert!(server.auth_interceptor.is_enabled());
    }
}
