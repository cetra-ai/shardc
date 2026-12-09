use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::config::{DEFAULT_TENANT_POOL, validate_pool_name};
use crate::direct_fetch::constant_time_eq_32;
use crate::transport::AuthTokenSecret;

pub const STARTER_FAIR_SHARE_WEIGHT: u32 = 1;
pub const STARTER_MAX_CONCURRENT_JOBS: u32 = 32;
pub const STARTER_MAX_PRIVATE_CAS_BYTES: u64 = 20 * 1024 * 1024 * 1024;
pub const STARTER_MAX_SESSION_PIN_BYTES: u64 = 4 * 1024 * 1024 * 1024;

pub const PRO_FAIR_SHARE_WEIGHT: u32 = 4;
pub const PRO_MAX_CONCURRENT_JOBS: u32 = 128;
pub const PRO_MAX_PRIVATE_CAS_BYTES: u64 = 100 * 1024 * 1024 * 1024;
pub const PRO_MAX_SESSION_PIN_BYTES: u64 = 8 * 1024 * 1024 * 1024;

const MAX_TENANT_ID_BYTES: usize = 64;
const MAX_WORKER_PREFIX_BYTES: usize = 64;
const MAX_LABEL_BYTES: usize = 128;

/// Role assigned to an authenticated caller or stored bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthRole {
    Legacy,
    Tenant,
    Prewarmer,
    Worker,
    Admin,
}

impl AuthRole {
    /// Returns the canonical lowercase string representation of this role.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Tenant => "tenant",
            Self::Prewarmer => "prewarmer",
            Self::Worker => "worker",
            Self::Admin => "admin",
        }
    }

    /// Trims and ASCII-lowercases input; accepts "legacy" | "tenant" | "prewarmer" | "worker" | "admin".
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "legacy" => Ok(Self::Legacy),
            "tenant" => Ok(Self::Tenant),
            "prewarmer" => Ok(Self::Prewarmer),
            "worker" => Ok(Self::Worker),
            "admin" => Ok(Self::Admin),
            _ => anyhow::bail!(
                "unknown auth role {s:?}; expected legacy, tenant, prewarmer, worker, or admin"
            ),
        }
    }

    /// Returns the bearer token prefix for persistent roles, or `None` for `Legacy`.
    pub fn token_prefix(self) -> Option<&'static str> {
        match self {
            Self::Tenant => Some("sc_live_"),
            Self::Worker => Some("sc_wrk_"),
            Self::Prewarmer => Some("sc_pw_"),
            Self::Admin => Some("sc_adm_"),
            Self::Legacy => None,
        }
    }

    /// Converts this role to the protobuf `TokenRole` enum.
    pub fn to_proto(self) -> crate::proto::TokenRole {
        match self {
            Self::Legacy => crate::proto::TokenRole::Legacy,
            Self::Tenant => crate::proto::TokenRole::Tenant,
            Self::Prewarmer => crate::proto::TokenRole::Prewarmer,
            Self::Worker => crate::proto::TokenRole::Worker,
            Self::Admin => crate::proto::TokenRole::Admin,
        }
    }

    /// Maps all 5 valid `AuthRole` variants (`Legacy | Tenant | Prewarmer | Worker | Admin`)
    /// and rejects ONLY `TokenRole::Unspecified` (so `WhoAmI` works cleanly on Legacy LAN Coordinators,
    /// while `TokenStore::create_token`, `TokenStore::list_tokens`, and `TokenRecord::from_proto`
    /// explicitly reject `AuthRole::Legacy` for stored tokens).
    pub fn from_proto(role: crate::proto::TokenRole) -> anyhow::Result<Self> {
        match role {
            crate::proto::TokenRole::Unspecified => {
                anyhow::bail!("token role must not be unspecified")
            }
            crate::proto::TokenRole::Legacy => Ok(Self::Legacy),
            crate::proto::TokenRole::Tenant => Ok(Self::Tenant),
            crate::proto::TokenRole::Prewarmer => Ok(Self::Prewarmer),
            crate::proto::TokenRole::Worker => Ok(Self::Worker),
            crate::proto::TokenRole::Admin => Ok(Self::Admin),
        }
    }
}

/// Per-tenant scheduling and storage quotas attached to `Tenant` tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantQuotas {
    pub fair_share_weight: u32,
    pub max_concurrent_jobs: u32,
    pub max_private_cas_bytes: u64,
    pub max_session_pin_bytes: u64,
}

impl Default for TenantQuotas {
    fn default() -> Self {
        Self::starter()
    }
}

impl TenantQuotas {
    /// Returns the default Starter plan quotas.
    pub const fn starter() -> Self {
        Self {
            fair_share_weight: STARTER_FAIR_SHARE_WEIGHT,
            max_concurrent_jobs: STARTER_MAX_CONCURRENT_JOBS,
            max_private_cas_bytes: STARTER_MAX_PRIVATE_CAS_BYTES,
            max_session_pin_bytes: STARTER_MAX_SESSION_PIN_BYTES,
        }
    }

    /// Returns the default Pro plan quotas.
    pub const fn pro() -> Self {
        Self {
            fair_share_weight: PRO_FAIR_SHARE_WEIGHT,
            max_concurrent_jobs: PRO_MAX_CONCURRENT_JOBS,
            max_private_cas_bytes: PRO_MAX_PRIVATE_CAS_BYTES,
            max_session_pin_bytes: PRO_MAX_SESSION_PIN_BYTES,
        }
    }

    /// Validates `fair_share_weight >= 1`, `max_concurrent_jobs >= 1`,
    /// and `max_private_cas_bytes <= i64::MAX as u64`, `max_session_pin_bytes <= i64::MAX as u64`
    /// (SQLite INTEGER compatibility).
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.fair_share_weight >= 1,
            "quotas.fair_share_weight must be >= 1"
        );
        anyhow::ensure!(
            self.max_concurrent_jobs >= 1,
            "quotas.max_concurrent_jobs must be >= 1"
        );
        anyhow::ensure!(
            self.max_private_cas_bytes <= i64::MAX as u64,
            "quotas.max_private_cas_bytes must be <= i64::MAX"
        );
        anyhow::ensure!(
            self.max_session_pin_bytes <= i64::MAX as u64,
            "quotas.max_session_pin_bytes must be <= i64::MAX"
        );
        Ok(())
    }

    /// Converts these quotas to their protobuf representation.
    pub fn to_proto(&self) -> crate::proto::TenantQuotasProto {
        crate::proto::TenantQuotasProto {
            fair_share_weight: self.fair_share_weight,
            max_concurrent_jobs: self.max_concurrent_jobs,
            max_private_cas_bytes: self.max_private_cas_bytes,
            max_session_pin_bytes: self.max_session_pin_bytes,
        }
    }

    /// Parses and validates quotas from their protobuf representation.
    pub fn from_proto(p: &crate::proto::TenantQuotasProto) -> anyhow::Result<Self> {
        let q = Self {
            fair_share_weight: p.fair_share_weight,
            max_concurrent_jobs: p.max_concurrent_jobs,
            max_private_cas_bytes: p.max_private_cas_bytes,
            max_session_pin_bytes: p.max_session_pin_bytes,
        };
        q.validate()?;
        Ok(q)
    }
}

/// Authenticated caller identity attached to incoming gRPC `tonic::Request` extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPrincipal {
    Legacy,
    Tenant {
        tenant_id: String,
        token_id: String,
        allowed_pools: Vec<String>,
        quotas: TenantQuotas,
    },
    Prewarmer {
        token_id: String,
        allowed_pools: Vec<String>,
    },
    Worker {
        token_id: String,
        allowed_pools: Vec<String>,
        worker_id_prefix: Option<String>,
    },
    Admin {
        token_id: String,
    },
}

impl AuthPrincipal {
    /// Returns the principal's role.
    pub fn role(&self) -> AuthRole {
        match self {
            Self::Legacy => AuthRole::Legacy,
            Self::Tenant { .. } => AuthRole::Tenant,
            Self::Prewarmer { .. } => AuthRole::Prewarmer,
            Self::Worker { .. } => AuthRole::Worker,
            Self::Admin { .. } => AuthRole::Admin,
        }
    }

    /// Returns the token ID for multi-tenant principals, or `None` for `Legacy`.
    pub fn token_id(&self) -> Option<&str> {
        match self {
            Self::Legacy => None,
            Self::Tenant { token_id, .. }
            | Self::Prewarmer { token_id, .. }
            | Self::Worker { token_id, .. }
            | Self::Admin { token_id } => Some(token_id.as_str()),
        }
    }

    /// Returns the tenant ID for `Tenant` principals, or `None` otherwise.
    pub fn tenant_id(&self) -> Option<&str> {
        match self {
            Self::Tenant { tenant_id, .. } => Some(tenant_id.as_str()),
            _ => None,
        }
    }

    /// Returns the allowed worker pools for `Tenant`, `Prewarmer`, or `Worker` principals.
    pub fn allowed_pools(&self) -> &[String] {
        match self {
            Self::Tenant { allowed_pools, .. }
            | Self::Prewarmer { allowed_pools, .. }
            | Self::Worker { allowed_pools, .. } => allowed_pools.as_slice(),
            Self::Legacy | Self::Admin { .. } => &[],
        }
    }

    /// Returns the tenant quotas for `Tenant` principals, or `None` otherwise.
    pub fn quotas(&self) -> Option<TenantQuotas> {
        match self {
            Self::Tenant { quotas, .. } => Some(*quotas),
            _ => None,
        }
    }
}

/// Persistent metadata record for a token stored in `TokenStore` (never includes the secret).
#[derive(Debug, Clone)]
pub struct TokenRecord {
    pub token_id: String,
    pub role: AuthRole,
    pub tenant_id: Option<String>,
    pub allowed_pools: Vec<String>,
    pub worker_id_prefix: Option<String>,
    pub quotas: Option<TenantQuotas>,
    pub created_at_unix_secs: u64,
    pub expires_at_unix_secs: Option<u64>,
    pub revoked_at_unix_secs: Option<u64>,
    pub label: String,
}

impl TokenRecord {
    /// Converts this record to its protobuf representation.
    pub fn to_proto(&self) -> crate::proto::TokenRecordProto {
        crate::proto::TokenRecordProto {
            token_id: self.token_id.clone(),
            role: self.role.to_proto() as i32,
            tenant_id: self.tenant_id.clone().unwrap_or_default(),
            allowed_pools: self.allowed_pools.clone(),
            worker_id_prefix: self.worker_id_prefix.clone(),
            quotas: self.quotas.as_ref().map(TenantQuotas::to_proto),
            created_at_unix_secs: self.created_at_unix_secs,
            expires_at_unix_secs: self.expires_at_unix_secs,
            revoked_at_unix_secs: self.revoked_at_unix_secs,
            label: self.label.clone(),
            token_hint: String::new(),
            last_used_unix_secs: None,
        }
    }

    /// Converts a protobuf `TokenRecordProto` into a `TokenRecord`.
    /// Rejects `AuthRole::Legacy` / `TokenRole::Unspecified` (stored tokens never have role `Legacy`).
    pub fn from_proto(proto: &crate::proto::TokenRecordProto) -> anyhow::Result<Self> {
        let proto_role = crate::proto::TokenRole::try_from(proto.role)
            .map_err(|_| anyhow::anyhow!("unknown token role discriminant {}", proto.role))?;
        let role = AuthRole::from_proto(proto_role)?;
        anyhow::ensure!(
            role != AuthRole::Legacy,
            "stored token record cannot have role legacy"
        );
        let tenant_id = (!proto.tenant_id.is_empty()).then(|| proto.tenant_id.clone());
        let quotas = proto
            .quotas
            .as_ref()
            .map(TenantQuotas::from_proto)
            .transpose()?;
        Ok(Self {
            token_id: proto.token_id.clone(),
            role,
            tenant_id,
            allowed_pools: proto.allowed_pools.clone(),
            worker_id_prefix: proto.worker_id_prefix.clone(),
            quotas,
            created_at_unix_secs: proto.created_at_unix_secs,
            expires_at_unix_secs: proto.expires_at_unix_secs,
            revoked_at_unix_secs: proto.revoked_at_unix_secs,
            label: proto.label.clone(),
        })
    }

    fn to_principal(&self) -> Result<AuthPrincipal, TokenStoreError> {
        match self.role {
            AuthRole::Tenant => {
                let tenant_id = self.tenant_id.clone().ok_or_else(|| {
                    TokenStoreError::Internal(anyhow::anyhow!(
                        "tenant token {} is missing tenant_id",
                        self.token_id
                    ))
                })?;
                let quotas = self.quotas.ok_or_else(|| {
                    TokenStoreError::Internal(anyhow::anyhow!(
                        "tenant token {} is missing quotas",
                        self.token_id
                    ))
                })?;
                Ok(AuthPrincipal::Tenant {
                    tenant_id,
                    token_id: self.token_id.clone(),
                    allowed_pools: self.allowed_pools.clone(),
                    quotas,
                })
            }
            AuthRole::Prewarmer => Ok(AuthPrincipal::Prewarmer {
                token_id: self.token_id.clone(),
                allowed_pools: self.allowed_pools.clone(),
            }),
            AuthRole::Worker => Ok(AuthPrincipal::Worker {
                token_id: self.token_id.clone(),
                allowed_pools: self.allowed_pools.clone(),
                worker_id_prefix: self.worker_id_prefix.clone(),
            }),
            AuthRole::Admin => Ok(AuthPrincipal::Admin {
                token_id: self.token_id.clone(),
            }),
            AuthRole::Legacy => Err(TokenStoreError::Internal(anyhow::anyhow!(
                "stored token {} has invalid legacy role",
                self.token_id
            ))),
        }
    }
}

/// Parameters for minting a new persistent token in [`TokenStore`].
#[derive(Debug, Clone)]
pub struct CreateTokenParams {
    pub role: AuthRole,
    pub tenant_id: Option<String>,
    pub allowed_pools: Vec<String>,
    pub worker_id_prefix: Option<String>,
    pub quotas: Option<TenantQuotas>,
    pub expires_at_unix_secs: Option<u64>,
    pub label: String,
}

/// Result of creating or rotating a token, containing the record and one-time plaintext secret.
#[derive(Debug)]
pub struct CreatedToken {
    pub record: TokenRecord,
    /// Returned ONCE on create/rotate; NEVER stored in SQLite or logged.
    pub plaintext_token: AuthTokenSecret,
}

/// Typed errors returned by [`TokenStore`] operations.
#[derive(Debug, thiserror::Error)]
pub enum TokenStoreError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    AlreadyRevoked(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl TokenStoreError {
    /// Maps this error to the corresponding gRPC [`tonic::Status`].
    pub fn into_status(self) -> tonic::Status {
        match self {
            Self::InvalidArgument(msg) => tonic::Status::invalid_argument(msg),
            Self::NotFound(msg) => tonic::Status::not_found(msg),
            Self::AlreadyRevoked(msg) => tonic::Status::failed_precondition(msg),
            Self::Internal(err) => tonic::Status::internal(format!("{err:#}")),
        }
    }
}

#[derive(Clone)]
struct CachedToken {
    token_sha256: [u8; 32],
    expires_at_unix_secs: Option<u64>,
    revoked_at_unix_secs: Option<u64>,
    principal: AuthPrincipal,
}

/// Durable SQLite-backed hashed bearer token registry with an in-memory `RwLock` lookup cache.
pub struct TokenStore {
    db: Mutex<Connection>,
    cache: RwLock<HashMap<[u8; 32], CachedToken>>,
}

impl fmt::Debug for TokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cached_tokens = self.cache.read().map(|c| c.len()).unwrap_or(0);
        f.debug_struct("TokenStore")
            .field("cached_tokens", &cached_tokens)
            .finish()
    }
}

/// Returns current UNIX epoch seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn validate_tenant_id(id: &str) -> Result<(), TokenStoreError> {
    if id.is_empty() || id.len() > MAX_TENANT_ID_BYTES {
        return Err(TokenStoreError::InvalidArgument(format!(
            "tenant_id must be 1..={MAX_TENANT_ID_BYTES} bytes"
        )));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(TokenStoreError::InvalidArgument(format!(
            "tenant_id {id:?} must contain only ASCII [A-Za-z0-9_-]"
        )));
    }
    if id.eq_ignore_ascii_case("public") || id.eq_ignore_ascii_case("legacy") {
        return Err(TokenStoreError::InvalidArgument(format!(
            "tenant_id {id:?} is reserved and cannot be used"
        )));
    }
    Ok(())
}

fn validate_worker_id_prefix(prefix: &str) -> Result<(), TokenStoreError> {
    if prefix.is_empty() || prefix.len() > MAX_WORKER_PREFIX_BYTES {
        return Err(TokenStoreError::InvalidArgument(format!(
            "worker_id_prefix must be 1..={MAX_WORKER_PREFIX_BYTES} bytes"
        )));
    }
    if !prefix.is_ascii() || prefix.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(TokenStoreError::InvalidArgument(
            "worker_id_prefix must contain only printable non-whitespace ASCII characters"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_and_dedup_pools(
    role: AuthRole,
    pools: Vec<String>,
) -> Result<Vec<String>, TokenStoreError> {
    if role == AuthRole::Admin {
        if !pools.is_empty() {
            return Err(TokenStoreError::InvalidArgument(
                "admin tokens must not specify allowed_pools".to_string(),
            ));
        }
        return Ok(Vec::new());
    }
    if pools.is_empty() {
        return Ok(vec![DEFAULT_TENANT_POOL.to_string()]);
    }
    let mut seen = HashSet::with_capacity(pools.len());
    let mut out = Vec::with_capacity(pools.len());
    for pool in pools {
        validate_pool_name(&pool)
            .map_err(|err| TokenStoreError::InvalidArgument(err.to_string()))?;
        if seen.insert(pool.clone()) {
            out.push(pool);
        }
    }
    Ok(out)
}

fn validate_expires_at(expires_at_unix_secs: Option<u64>) -> Result<(), TokenStoreError> {
    if let Some(exp) = expires_at_unix_secs
        && exp > i64::MAX as u64
    {
        return Err(TokenStoreError::InvalidArgument(
            "expires_at_unix_secs exceeds i64::MAX".to_string(),
        ));
    }
    Ok(())
}

struct ValidatedCreateParams {
    role: AuthRole,
    tenant_id: Option<String>,
    allowed_pools: Vec<String>,
    worker_id_prefix: Option<String>,
    quotas: Option<TenantQuotas>,
    expires_at_unix_secs: Option<u64>,
    label: String,
}

fn validate_create_params(params: CreateTokenParams) -> Result<ValidatedCreateParams, TokenStoreError> {
    if params.role == AuthRole::Legacy {
        return Err(TokenStoreError::InvalidArgument(
            "cannot create persistent token with role 'legacy'".to_string(),
        ));
    }

    let tenant_id = match params.role {
        AuthRole::Tenant => {
            let tid = params
                .tenant_id
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    TokenStoreError::InvalidArgument(
                        "tenant_id is required for tenant tokens".to_string(),
                    )
                })?;
            validate_tenant_id(&tid)?;
            Some(tid)
        }
        _ => {
            if params.tenant_id.as_deref().is_some_and(|s| !s.is_empty()) {
                return Err(TokenStoreError::InvalidArgument(format!(
                    "tenant_id is only allowed for tenant tokens, not '{}'",
                    params.role.as_str()
                )));
            }
            None
        }
    };

    let allowed_pools = validate_and_dedup_pools(params.role, params.allowed_pools)?;

    let worker_id_prefix = match (params.role, params.worker_id_prefix) {
        (AuthRole::Worker, Some(prefix)) => {
            validate_worker_id_prefix(&prefix)?;
            Some(prefix)
        }
        (AuthRole::Worker, None) => None,
        (_, Some(_)) => {
            return Err(TokenStoreError::InvalidArgument(format!(
                "worker_id_prefix is only allowed for worker tokens, not '{}'",
                params.role.as_str()
            )));
        }
        (_, None) => None,
    };

    let quotas = match (params.role, params.quotas) {
        (AuthRole::Tenant, Some(q)) => {
            q.validate()
                .map_err(|err| TokenStoreError::InvalidArgument(err.to_string()))?;
            Some(q)
        }
        (AuthRole::Tenant, None) => Some(TenantQuotas::starter()),
        (_, Some(_)) => {
            return Err(TokenStoreError::InvalidArgument(format!(
                "quotas are only allowed for tenant tokens, not '{}'",
                params.role.as_str()
            )));
        }
        (_, None) => None,
    };

    validate_expires_at(params.expires_at_unix_secs)?;

    if params.label.len() > MAX_LABEL_BYTES {
        return Err(TokenStoreError::InvalidArgument(format!(
            "label exceeds maximum length of {MAX_LABEL_BYTES} bytes"
        )));
    }
    if params.label.chars().any(char::is_control) {
        return Err(TokenStoreError::InvalidArgument(
            "label must not contain control characters".to_string(),
        ));
    }

    Ok(ValidatedCreateParams {
        role: params.role,
        tenant_id,
        allowed_pools,
        worker_id_prefix,
        quotas,
        expires_at_unix_secs: params.expires_at_unix_secs,
        label: params.label,
    })
}

struct GeneratedSecret {
    token_id: String,
    plaintext_token: AuthTokenSecret,
    token_sha256: [u8; 32],
}

fn generate_token_secret(role: AuthRole) -> Result<GeneratedSecret, TokenStoreError> {
    let prefix = role.token_prefix().ok_or_else(|| {
        TokenStoreError::InvalidArgument("legacy role does not support persistent tokens".into())
    })?;
    let token_id = format!("tok_{}", uuid::Uuid::new_v4().simple());
    let mut hasher = blake3::Hasher::new();
    for _ in 0..3 {
        hasher.update(uuid::Uuid::new_v4().as_bytes());
    }
    let hex = hasher.finalize().to_hex();
    let plaintext = format!("{prefix}{hex}");
    let plaintext_token = AuthTokenSecret::new(plaintext).map_err(TokenStoreError::Internal)?;
    let token_sha256: [u8; 32] = Sha256::digest(plaintext_token.as_str().as_bytes()).into();
    Ok(GeneratedSecret {
        token_id,
        plaintext_token,
        token_sha256,
    })
}

fn u64_to_sql_i64(val: u64, field: &str) -> Result<i64, TokenStoreError> {
    i64::try_from(val)
        .map_err(|_| TokenStoreError::InvalidArgument(format!("{field} exceeds i64::MAX")))
}

fn opt_u64_to_sql_i64(val: Option<u64>, field: &str) -> Result<Option<i64>, TokenStoreError> {
    val.map(|v| u64_to_sql_i64(v, field)).transpose()
}

fn sql_i64_to_u64(val: i64, field: &str) -> anyhow::Result<u64> {
    u64::try_from(val).with_context(|| format!("negative {field} value {val} in auth_tokens"))
}

fn sql_i64_to_u32(val: i64, field: &str) -> anyhow::Result<u32> {
    u32::try_from(val).with_context(|| format!("invalid {field} value {val} in auth_tokens"))
}

const SELECT_TOKEN_COLUMNS: &str = "token_id, token_sha256, role, tenant_id, allowed_pools_json, \
    worker_id_prefix, fair_share_weight, max_concurrent_jobs, max_private_cas_bytes, \
    max_session_pin_bytes, created_at_unix_secs, expires_at_unix_secs, revoked_at_unix_secs, label";

fn decode_token_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<([u8; 32], TokenRecord)> {
    let token_id: String = row.get(0)?;
    let sha_blob: Vec<u8> = row.get(1)?;
    let role_str: String = row.get(2)?;
    let tenant_id: Option<String> = row.get(3)?;
    let allowed_pools_json: String = row.get(4)?;
    let worker_id_prefix: Option<String> = row.get(5)?;
    let fair_share_weight: Option<i64> = row.get(6)?;
    let max_concurrent_jobs: Option<i64> = row.get(7)?;
    let max_private_cas_bytes: Option<i64> = row.get(8)?;
    let max_session_pin_bytes: Option<i64> = row.get(9)?;
    let created_at_raw: i64 = row.get(10)?;
    let expires_at_raw: Option<i64> = row.get(11)?;
    let revoked_at_raw: Option<i64> = row.get(12)?;
    let label: String = row.get(13)?;

    let to_sql_err = |msg: String| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, msg.into())
    };

    let token_sha256: [u8; 32] = sha_blob
        .try_into()
        .map_err(|_| to_sql_err(format!("invalid token_sha256 length for {token_id}")))?;
    let role = AuthRole::parse(&role_str).map_err(|e| to_sql_err(format!("{e:#}")))?;
    if role == AuthRole::Legacy {
        return Err(to_sql_err(format!(
            "stored token {token_id} has invalid role 'legacy'"
        )));
    }
    let allowed_pools: Vec<String> =
        serde_json::from_str(&allowed_pools_json).map_err(|e| to_sql_err(e.to_string()))?;

    let quotas = match (
        fair_share_weight,
        max_concurrent_jobs,
        max_private_cas_bytes,
        max_session_pin_bytes,
    ) {
        (Some(w), Some(j), Some(c), Some(p)) => Some(TenantQuotas {
            fair_share_weight: sql_i64_to_u32(w, "fair_share_weight")
                .map_err(|e| to_sql_err(format!("{e:#}")))?,
            max_concurrent_jobs: sql_i64_to_u32(j, "max_concurrent_jobs")
                .map_err(|e| to_sql_err(format!("{e:#}")))?,
            max_private_cas_bytes: sql_i64_to_u64(c, "max_private_cas_bytes")
                .map_err(|e| to_sql_err(format!("{e:#}")))?,
            max_session_pin_bytes: sql_i64_to_u64(p, "max_session_pin_bytes")
                .map_err(|e| to_sql_err(format!("{e:#}")))?,
        }),
        (None, None, None, None) => None,
        _ => {
            return Err(to_sql_err(format!(
                "inconsistent quota columns for token {token_id}"
            )));
        }
    };

    let created_at_unix_secs = sql_i64_to_u64(created_at_raw, "created_at_unix_secs")
        .map_err(|e| to_sql_err(format!("{e:#}")))?;
    let expires_at_unix_secs = expires_at_raw
        .map(|v| sql_i64_to_u64(v, "expires_at_unix_secs"))
        .transpose()
        .map_err(|e| to_sql_err(format!("{e:#}")))?;
    let revoked_at_unix_secs = revoked_at_raw
        .map(|v| sql_i64_to_u64(v, "revoked_at_unix_secs"))
        .transpose()
        .map_err(|e| to_sql_err(format!("{e:#}")))?;

    Ok((
        token_sha256,
        TokenRecord {
            token_id,
            role,
            tenant_id,
            allowed_pools,
            worker_id_prefix,
            quotas,
            created_at_unix_secs,
            expires_at_unix_secs,
            revoked_at_unix_secs,
            label,
        },
    ))
}

fn insert_token_row(
    conn: &Connection,
    token_sha256: &[u8; 32],
    record: &TokenRecord,
) -> Result<(), TokenStoreError> {
    let allowed_pools_json = serde_json::to_string(&record.allowed_pools)
        .map_err(|e| TokenStoreError::Internal(e.into()))?;
    let created_at = u64_to_sql_i64(record.created_at_unix_secs, "created_at_unix_secs")?;
    let expires_at = opt_u64_to_sql_i64(record.expires_at_unix_secs, "expires_at_unix_secs")?;
    let revoked_at = opt_u64_to_sql_i64(record.revoked_at_unix_secs, "revoked_at_unix_secs")?;

    let (w, j, c, p) = match record.quotas {
        Some(q) => (
            Some(i64::from(q.fair_share_weight)),
            Some(i64::from(q.max_concurrent_jobs)),
            Some(u64_to_sql_i64(
                q.max_private_cas_bytes,
                "quotas.max_private_cas_bytes",
            )?),
            Some(u64_to_sql_i64(
                q.max_session_pin_bytes,
                "quotas.max_session_pin_bytes",
            )?),
        ),
        None => (None, None, None, None),
    };

    conn.execute(
        "INSERT INTO auth_tokens (
            token_id, token_sha256, role, tenant_id, allowed_pools_json, worker_id_prefix,
            fair_share_weight, max_concurrent_jobs, max_private_cas_bytes, max_session_pin_bytes,
            created_at_unix_secs, expires_at_unix_secs, revoked_at_unix_secs, label
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            record.token_id,
            token_sha256.as_slice(),
            record.role.as_str(),
            record.tenant_id,
            allowed_pools_json,
            record.worker_id_prefix,
            w,
            j,
            c,
            p,
            created_at,
            expires_at,
            revoked_at,
            record.label,
        ],
    )
    .map_err(|e| TokenStoreError::Internal(e.into()))?;
    Ok(())
}

impl TokenStore {
    /// Opens (or initializes) the SQLite token store at `path` with `0o600` permissions on Unix
    /// and preloads all non-revoked tokens into the in-memory lookup cache.
    pub fn open(path: &Path) -> anyhow::Result<Arc<Self>> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create auth db directory {}", parent.display())
            })?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let _ = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .with_context(|| {
                    format!("failed to create auth db file {} with mode 0600", path.display())
                })?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(|| {
                format!("failed to enforce 0600 permissions on {}", path.display())
            })?;
        }

        let conn = Connection::open(path)
            .with_context(|| format!("failed to open auth db {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;

             CREATE TABLE IF NOT EXISTS auth_tokens (
                 token_id TEXT PRIMARY KEY,
                 token_sha256 BLOB NOT NULL UNIQUE,
                 role TEXT NOT NULL,
                 tenant_id TEXT,
                 allowed_pools_json TEXT NOT NULL,
                 worker_id_prefix TEXT,
                 fair_share_weight INTEGER,
                 max_concurrent_jobs INTEGER,
                 max_private_cas_bytes INTEGER,
                 max_session_pin_bytes INTEGER,
                 created_at_unix_secs INTEGER NOT NULL,
                 expires_at_unix_secs INTEGER,
                 revoked_at_unix_secs INTEGER,
                 label TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_auth_tokens_role ON auth_tokens(role);
             CREATE INDEX IF NOT EXISTS idx_auth_tokens_tenant ON auth_tokens(tenant_id);",
        )
        .with_context(|| format!("failed to initialize auth_tokens schema in {}", path.display()))?;

        let sql = format!(
            "SELECT {SELECT_TOKEN_COLUMNS} FROM auth_tokens WHERE revoked_at_unix_secs IS NULL"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], decode_token_row)?;
        let mut cache = HashMap::new();
        for row in rows {
            let (sha, record) = row?;
            let principal = record.to_principal()?;
            cache.insert(
                sha,
                CachedToken {
                    token_sha256: sha,
                    expires_at_unix_secs: record.expires_at_unix_secs,
                    revoked_at_unix_secs: record.revoked_at_unix_secs,
                    principal,
                },
            );
        }
        drop(stmt);

        Ok(Arc::new(Self {
            db: Mutex::new(conn),
            cache: RwLock::new(cache),
        }))
    }

    /// Synchronously verifies a presented plaintext bearer token against the in-memory cache.
    pub fn authenticate(&self, presented_token: &str, now_unix_secs: u64) -> Option<AuthPrincipal> {
        let actual: [u8; 32] = Sha256::digest(presented_token.as_bytes()).into();
        let cache = self.cache.read().ok()?;
        let entry = cache.get(&actual)?;
        if !constant_time_eq_32(&entry.token_sha256, &actual) {
            return None;
        }
        if entry.revoked_at_unix_secs.is_some()
            || entry
                .expires_at_unix_secs
                .is_some_and(|exp| now_unix_secs >= exp)
        {
            return None;
        }
        Some(entry.principal.clone())
    }

    /// Mints and persists a new hashed bearer token, updating the lookup cache synchronously.
    pub fn create_token(&self, params: CreateTokenParams) -> Result<CreatedToken, TokenStoreError> {
        let validated = validate_create_params(params)?;
        let secret = generate_token_secret(validated.role)?;
        let created_at_unix_secs = now_unix_secs();

        let record = TokenRecord {
            token_id: secret.token_id,
            role: validated.role,
            tenant_id: validated.tenant_id,
            allowed_pools: validated.allowed_pools,
            worker_id_prefix: validated.worker_id_prefix,
            quotas: validated.quotas,
            created_at_unix_secs,
            expires_at_unix_secs: validated.expires_at_unix_secs,
            revoked_at_unix_secs: None,
            label: validated.label,
        };
        let principal = record.to_principal()?;

        let db = self
            .db
            .lock()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth db mutex poisoned")))?;
        insert_token_row(&db, &secret.token_sha256, &record)?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth cache lock poisoned")))?;
        cache.insert(
            secret.token_sha256,
            CachedToken {
                token_sha256: secret.token_sha256,
                expires_at_unix_secs: record.expires_at_unix_secs,
                revoked_at_unix_secs: None,
                principal,
            },
        );

        Ok(CreatedToken {
            record,
            plaintext_token: secret.plaintext_token,
        })
    }

    /// Lists stored token metadata records filtered by revocation status, tenant ID, and role.
    pub fn list_tokens(
        &self,
        include_revoked: bool,
        tenant_id: Option<&str>,
        role: Option<AuthRole>,
    ) -> Result<Vec<TokenRecord>, TokenStoreError> {
        if role == Some(AuthRole::Legacy) {
            return Err(TokenStoreError::InvalidArgument(
                "legacy role is not valid for stored tokens".to_string(),
            ));
        }
        let db = self
            .db
            .lock()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth db mutex poisoned")))?;

        let sql = format!(
            "SELECT {SELECT_TOKEN_COLUMNS} FROM auth_tokens
             WHERE (?1 = 1 OR revoked_at_unix_secs IS NULL)
               AND (?2 IS NULL OR tenant_id = ?2)
               AND (?3 IS NULL OR role = ?3)
             ORDER BY created_at_unix_secs ASC, token_id ASC"
        );
        let mut stmt = db
            .prepare(&sql)
            .map_err(|e| TokenStoreError::Internal(e.into()))?;
        let role_str = role.map(AuthRole::as_str);
        let rows = stmt
            .query_map(
                params![i32::from(include_revoked), tenant_id, role_str],
                decode_token_row,
            )
            .map_err(|e| TokenStoreError::Internal(e.into()))?;

        let mut records = Vec::new();
        for row in rows {
            let (_sha, record) = row.map_err(|e| TokenStoreError::Internal(e.into()))?;
            records.push(record);
        }
        Ok(records)
    }

    /// Marks `token_id` revoked in SQLite and evicts it from the in-memory lookup cache.
    pub fn revoke_token(&self, token_id: &str) -> Result<bool, TokenStoreError> {
        if token_id.is_empty() {
            return Err(TokenStoreError::InvalidArgument(
                "token_id must not be empty".to_string(),
            ));
        }
        let now = u64_to_sql_i64(now_unix_secs(), "revoked_at_unix_secs")?;

        let db = self
            .db
            .lock()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth db mutex poisoned")))?;

        let existing: Option<(Vec<u8>, Option<i64>)> = db
            .query_row(
                "SELECT token_sha256, revoked_at_unix_secs FROM auth_tokens WHERE token_id = ?1",
                params![token_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| TokenStoreError::Internal(e.into()))?;

        let Some((sha_blob, revoked_at)) = existing else {
            return Ok(false);
        };
        if revoked_at.is_some() {
            return Ok(false);
        }

        let updated = db
            .execute(
                "UPDATE auth_tokens SET revoked_at_unix_secs = ?1
                 WHERE token_id = ?2 AND revoked_at_unix_secs IS NULL",
                params![now, token_id],
            )
            .map_err(|e| TokenStoreError::Internal(e.into()))?;

        if let Ok(sha) = <[u8; 32]>::try_from(sha_blob) {
            let mut cache = self.cache.write().map_err(|_| {
                TokenStoreError::Internal(anyhow::anyhow!("auth cache lock poisoned"))
            })?;
            cache.remove(&sha);
        }

        Ok(updated > 0)
    }

    /// Atomically revokes `token_id` and mints a replacement token inheriting its role, tenant,
    /// pools, prefix, quotas, and label (with `expires_at_unix_secs: None` meaning non-expiring).
    pub fn rotate_token(
        &self,
        token_id: &str,
        expires_at_unix_secs: Option<u64>,
    ) -> Result<CreatedToken, TokenStoreError> {
        if token_id.is_empty() {
            return Err(TokenStoreError::InvalidArgument(
                "token_id must not be empty".to_string(),
            ));
        }
        validate_expires_at(expires_at_unix_secs)?;

        let mut db = self
            .db
            .lock()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth db mutex poisoned")))?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| TokenStoreError::Internal(e.into()))?;

        let select_sql =
            format!("SELECT {SELECT_TOKEN_COLUMNS} FROM auth_tokens WHERE token_id = ?1");
        let existing = tx
            .query_row(&select_sql, params![token_id], decode_token_row)
            .optional()
            .map_err(|e| TokenStoreError::Internal(e.into()))?;

        let Some((old_sha256, old_record)) = existing else {
            return Err(TokenStoreError::NotFound(format!(
                "token {token_id:?} not found"
            )));
        };
        if old_record.revoked_at_unix_secs.is_some() {
            return Err(TokenStoreError::AlreadyRevoked(format!(
                "token {token_id:?} is already revoked"
            )));
        }

        let secret = generate_token_secret(old_record.role)?;
        let now = now_unix_secs();
        let now_sql = u64_to_sql_i64(now, "revoked_at_unix_secs")?;

        let updated = tx
            .execute(
                "UPDATE auth_tokens SET revoked_at_unix_secs = ?1
             WHERE token_id = ?2 AND revoked_at_unix_secs IS NULL",
                params![now_sql, token_id],
            )
            .map_err(|e| TokenStoreError::Internal(e.into()))?;
        if updated == 0 {
            return Err(TokenStoreError::AlreadyRevoked(format!(
                "token {token_id:?} is already revoked"
            )));
        }

        let new_record = TokenRecord {
            token_id: secret.token_id,
            role: old_record.role,
            tenant_id: old_record.tenant_id,
            allowed_pools: old_record.allowed_pools,
            worker_id_prefix: old_record.worker_id_prefix,
            quotas: old_record.quotas,
            created_at_unix_secs: now,
            expires_at_unix_secs,
            revoked_at_unix_secs: None,
            label: old_record.label,
        };
        let new_principal = new_record.to_principal()?;
        insert_token_row(&tx, &secret.token_sha256, &new_record)?;
        tx.commit().map_err(|e| TokenStoreError::Internal(e.into()))?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth cache lock poisoned")))?;
        cache.remove(&old_sha256);
        cache.insert(
            secret.token_sha256,
            CachedToken {
                token_sha256: secret.token_sha256,
                expires_at_unix_secs: new_record.expires_at_unix_secs,
                revoked_at_unix_secs: None,
                principal: new_principal,
            },
        );

        Ok(CreatedToken {
            record: new_record,
            plaintext_token: secret.plaintext_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn token_store_create_authenticate_list_revoke_rotate_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("nested/auth.db");
        let store = TokenStore::open(&db_path).unwrap();

        // File mode must be 0600 on Unix.
        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Redacted Debug never prints secrets or hashes.
        let dbg = format!("{store:?}");
        assert_eq!(dbg, "TokenStore { cached_tokens: 0 }");

        // Create all 4 persistent roles.
        let tenant = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string(), "gpu-a".to_string(), "default".to_string()],
                worker_id_prefix: None,
                quotas: Some(TenantQuotas::pro()),
                expires_at_unix_secs: None,
                label: "acme-ci".to_string(),
            })
            .unwrap();
        assert!(tenant.plaintext_token.as_str().starts_with("sc_live_"));
        assert_eq!(tenant.plaintext_token.as_str().len(), "sc_live_".len() + 64);
        assert_eq!(tenant.record.allowed_pools, vec!["default", "gpu-a"]);

        let worker = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec![],
                worker_id_prefix: Some("wrk-".to_string()),
                quotas: None,
                expires_at_unix_secs: None,
                label: "worker-pool".to_string(),
            })
            .unwrap();
        assert!(worker.plaintext_token.as_str().starts_with("sc_wrk_"));
        assert_eq!(worker.record.allowed_pools, vec!["default"]);

        let prewarmer = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: Some(2000),
                label: "pw".to_string(),
            })
            .unwrap();
        assert!(prewarmer.plaintext_token.as_str().starts_with("sc_pw_"));

        let admin = store
            .create_token(CreateTokenParams {
                role: AuthRole::Admin,
                tenant_id: None,
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "ops".to_string(),
            })
            .unwrap();
        assert!(admin.plaintext_token.as_str().starts_with("sc_adm_"));

        // Raw auth.db bytes must NOT contain any plaintext token.
        let db_bytes = fs::read(&db_path).unwrap();
        for tok in [
            tenant.plaintext_token.as_str(),
            worker.plaintext_token.as_str(),
            prewarmer.plaintext_token.as_str(),
            admin.plaintext_token.as_str(),
        ] {
            assert!(
                !db_bytes.windows(tok.len()).any(|w| w == tok.as_bytes()),
                "auth.db must not contain plaintext token"
            );
        }

        // Authenticate all 4 roles.
        assert_eq!(
            store.authenticate(tenant.plaintext_token.as_str(), 1000),
            Some(AuthPrincipal::Tenant {
                tenant_id: "acme".to_string(),
                token_id: tenant.record.token_id.clone(),
                allowed_pools: vec!["default".to_string(), "gpu-a".to_string()],
                quotas: TenantQuotas::pro(),
            })
        );
        assert_eq!(
            store.authenticate(worker.plaintext_token.as_str(), 1000),
            Some(AuthPrincipal::Worker {
                token_id: worker.record.token_id.clone(),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: Some("wrk-".to_string()),
            })
        );
        assert_eq!(
            store.authenticate(admin.plaintext_token.as_str(), 1000),
            Some(AuthPrincipal::Admin {
                token_id: admin.record.token_id.clone(),
            })
        );

        // Expiry rejection: prewarmer expires at 2000.
        assert!(
            store
                .authenticate(prewarmer.plaintext_token.as_str(), 1999)
                .is_some()
        );
        assert!(
            store
                .authenticate(prewarmer.plaintext_token.as_str(), 2000)
                .is_none()
        );

        // Rotate even an expired (non-revoked) token is allowed, inheriting role/pools/label.
        let rotated_pw = store
            .rotate_token(&prewarmer.record.token_id, None)
            .unwrap();
        assert_ne!(
            rotated_pw.record.token_id,
            prewarmer.record.token_id
        );
        assert!(
            store
                .authenticate(prewarmer.plaintext_token.as_str(), 1999)
                .is_none()
        );
        assert_eq!(
            store.authenticate(rotated_pw.plaintext_token.as_str(), 5000),
            Some(AuthPrincipal::Prewarmer {
                token_id: rotated_pw.record.token_id.clone(),
                allowed_pools: vec!["default".to_string()],
            })
        );

        // Rotating an already-revoked token returns AlreadyRevoked.
        assert!(matches!(
            store.rotate_token(&prewarmer.record.token_id, None),
            Err(TokenStoreError::AlreadyRevoked(_))
        ));
        // Rotating a missing token returns NotFound.
        assert!(matches!(
            store.rotate_token("tok_does_not_exist", None),
            Err(TokenStoreError::NotFound(_))
        ));

        // Rotate tenant token: inherits tenant_id, pools, quotas, label.
        let rotated_tenant = store.rotate_token(&tenant.record.token_id, None).unwrap();
        assert!(
            store
                .authenticate(tenant.plaintext_token.as_str(), 1000)
                .is_none()
        );
        assert_eq!(
            store.authenticate(rotated_tenant.plaintext_token.as_str(), 1000),
            Some(AuthPrincipal::Tenant {
                tenant_id: "acme".to_string(),
                token_id: rotated_tenant.record.token_id.clone(),
                allowed_pools: vec!["default".to_string(), "gpu-a".to_string()],
                quotas: TenantQuotas::pro(),
            })
        );

        // Instant revocation.
        assert!(store.revoke_token(&rotated_pw.record.token_id).unwrap());
        assert!(!store.revoke_token(&rotated_pw.record.token_id).unwrap());
        assert!(!store.revoke_token("tok_missing").unwrap());
        assert!(
            store
                .authenticate(rotated_pw.plaintext_token.as_str(), 5000)
                .is_none()
        );

        // List tokens filtering.
        let active_all = store.list_tokens(false, None, None).unwrap();
        assert_eq!(active_all.len(), 3); // rotated_tenant, worker, admin
        let all_incl_revoked = store.list_tokens(true, None, None).unwrap();
        assert_eq!(all_incl_revoked.len(), 6);
        let acme_only = store.list_tokens(false, Some("acme"), None).unwrap();
        assert_eq!(acme_only.len(), 1);
        assert_eq!(acme_only[0].token_id, rotated_tenant.record.token_id);
        assert!(matches!(
            store.list_tokens(false, None, Some(AuthRole::Legacy)),
            Err(TokenStoreError::InvalidArgument(_))
        ));

        // Reload from SQLite and verify persistence.
        drop(store);
        let reloaded = TokenStore::open(&db_path).unwrap();
        assert!(
            reloaded
                .authenticate(tenant.plaintext_token.as_str(), 1000)
                .is_none()
        );
        assert!(
            reloaded
                .authenticate(rotated_pw.plaintext_token.as_str(), 1000)
                .is_none()
        );
        assert_eq!(
            reloaded.authenticate(rotated_tenant.plaintext_token.as_str(), 1000),
            Some(AuthPrincipal::Tenant {
                tenant_id: "acme".to_string(),
                token_id: rotated_tenant.record.token_id.clone(),
                allowed_pools: vec!["default".to_string(), "gpu-a".to_string()],
                quotas: TenantQuotas::pro(),
            })
        );

        // Validation rejections.
        // 1. Legacy role rejected.
        assert!(matches!(
            reloaded.create_token(CreateTokenParams {
                role: AuthRole::Legacy,
                tenant_id: None,
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: String::new(),
            }),
            Err(TokenStoreError::InvalidArgument(_))
        ));
        // 2. Tenant without tenant_id or with "public".
        for bad_tid in [None, Some(String::new()), Some("public".to_string()), Some("PUBLIC".to_string()), Some("bad id".to_string())] {
            assert!(matches!(
                reloaded.create_token(CreateTokenParams {
                    role: AuthRole::Tenant,
                    tenant_id: bad_tid,
                    allowed_pools: vec![],
                    worker_id_prefix: None,
                    quotas: None,
                    expires_at_unix_secs: None,
                    label: String::new(),
                }),
                Err(TokenStoreError::InvalidArgument(_))
            ));
        }
        // 3. tenant_id on non-Tenant rejected.
        assert!(matches!(
            reloaded.create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: String::new(),
            }),
            Err(TokenStoreError::InvalidArgument(_))
        ));
        // 4. worker_id_prefix on non-Worker or empty Some("") on Worker rejected.
        assert!(matches!(
            reloaded.create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec![],
                worker_id_prefix: Some("wrk-".to_string()),
                quotas: None,
                expires_at_unix_secs: None,
                label: String::new(),
            }),
            Err(TokenStoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            reloaded.create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec![],
                worker_id_prefix: Some(String::new()),
                quotas: None,
                expires_at_unix_secs: None,
                label: String::new(),
            }),
            Err(TokenStoreError::InvalidArgument(_))
        ));
        // 5. quotas on non-Tenant rejected.
        assert!(matches!(
            reloaded.create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: Some(TenantQuotas::starter()),
                expires_at_unix_secs: None,
                label: String::new(),
            }),
            Err(TokenStoreError::InvalidArgument(_))
        ));
        // 6. allowed_pools on Admin rejected.
        assert!(matches!(
            reloaded.create_token(CreateTokenParams {
                role: AuthRole::Admin,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: String::new(),
            }),
            Err(TokenStoreError::InvalidArgument(_))
        ));

        // Proto round-trip & Legacy rejection in TokenRecord::from_proto.
        let proto_rec = rotated_tenant.record.to_proto();
        let roundtrip = TokenRecord::from_proto(&proto_rec).unwrap();
        assert_eq!(roundtrip.token_id, rotated_tenant.record.token_id);
        assert_eq!(roundtrip.role, AuthRole::Tenant);
        assert_eq!(roundtrip.quotas, Some(TenantQuotas::pro()));

        let mut legacy_proto = proto_rec.clone();
        legacy_proto.role = crate::proto::TokenRole::Legacy as i32;
        assert!(TokenRecord::from_proto(&legacy_proto).is_err());

        let mut unspec_proto = proto_rec;
        unspec_proto.role = crate::proto::TokenRole::Unspecified as i32;
        assert!(TokenRecord::from_proto(&unspec_proto).is_err());

        // AuthRole::from_proto accepts Legacy (for WhoAmI) and rejects Unspecified.
        assert_eq!(
            AuthRole::from_proto(crate::proto::TokenRole::Legacy).unwrap(),
            AuthRole::Legacy
        );
        assert!(AuthRole::from_proto(crate::proto::TokenRole::Unspecified).is_err());
        assert_eq!(AuthRole::parse("  ADMIN ").unwrap(), AuthRole::Admin);
    }

    #[test]
    fn validate_tenant_id_rejects_reserved_legacy_and_public() {
        for reserved in ["public", "PUBLIC", "Public", "legacy", "LEGACY", "Legacy"] {
            assert!(
                matches!(
                    validate_tenant_id(reserved),
                    Err(TokenStoreError::InvalidArgument(_))
                ),
                "expected reserved tenant_id {reserved:?} to be rejected"
            );
        }
        assert!(validate_tenant_id("acme").is_ok());
        assert!(validate_tenant_id("legacy-team").is_ok());
        assert!(validate_tenant_id("public_2").is_ok());
    }
}
