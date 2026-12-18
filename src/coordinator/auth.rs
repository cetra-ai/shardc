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

pub const LEGACY_NAMESPACE: &str = "legacy";
pub const PUBLIC_NAMESPACE: &str = "public";

pub const STARTER_FAIR_SHARE_WEIGHT: u32 = 1;
pub const STARTER_MAX_CONCURRENT_JOBS: u32 = 32;
pub const STARTER_MAX_PRIVATE_CAS_BYTES: u64 = 20 * 1024 * 1024 * 1024;
pub const STARTER_MAX_SESSION_PIN_BYTES: u64 = 4 * 1024 * 1024 * 1024;

pub const PRO_FAIR_SHARE_WEIGHT: u32 = 4;
pub const PRO_MAX_CONCURRENT_JOBS: u32 = 128;
pub const PRO_MAX_PRIVATE_CAS_BYTES: u64 = 100 * 1024 * 1024 * 1024;
pub const PRO_MAX_SESSION_PIN_BYTES: u64 = 8 * 1024 * 1024 * 1024;

pub const SCALE_FAIR_SHARE_WEIGHT: u32 = 16;
pub const SCALE_MAX_CONCURRENT_JOBS: u32 = 512;
pub const SCALE_MAX_PRIVATE_CAS_BYTES: u64 = 500 * 1024 * 1024 * 1024;
pub const SCALE_MAX_SESSION_PIN_BYTES: u64 = 16 * 1024 * 1024 * 1024;

pub const LAST_USED_DEBOUNCE_SECS: u64 = 60;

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
    pub max_active_compile_ms: Option<u64>,
    pub trial_expires_at_unix_secs: Option<u64>,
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
            max_active_compile_ms: None,
            trial_expires_at_unix_secs: None,
        }
    }

    /// Returns the default Pro plan quotas.
    pub const fn pro() -> Self {
        Self {
            fair_share_weight: PRO_FAIR_SHARE_WEIGHT,
            max_concurrent_jobs: PRO_MAX_CONCURRENT_JOBS,
            max_private_cas_bytes: PRO_MAX_PRIVATE_CAS_BYTES,
            max_session_pin_bytes: PRO_MAX_SESSION_PIN_BYTES,
            max_active_compile_ms: None,
            trial_expires_at_unix_secs: None,
        }
    }

    /// Returns the default Scale plan quotas.
    pub const fn scale() -> Self {
        Self {
            fair_share_weight: SCALE_FAIR_SHARE_WEIGHT,
            max_concurrent_jobs: SCALE_MAX_CONCURRENT_JOBS,
            max_private_cas_bytes: SCALE_MAX_PRIVATE_CAS_BYTES,
            max_session_pin_bytes: SCALE_MAX_SESSION_PIN_BYTES,
            max_active_compile_ms: None,
            trial_expires_at_unix_secs: None,
        }
    }

    /// Validates `fair_share_weight >= 1`, `max_concurrent_jobs >= 1`,
    /// `max_private_cas_bytes <= i64::MAX as u64`, `max_session_pin_bytes <= i64::MAX as u64`,
    /// and any trial cap fields (`Some(v)` must satisfy `1 <= v <= i64::MAX as u64`)
    /// for SQLite INTEGER compatibility.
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
        if let Some(ms) = self.max_active_compile_ms {
            anyhow::ensure!(ms >= 1, "quotas.max_active_compile_ms must be >= 1");
            anyhow::ensure!(
                ms <= i64::MAX as u64,
                "quotas.max_active_compile_ms must be <= i64::MAX"
            );
        }
        if let Some(exp) = self.trial_expires_at_unix_secs {
            anyhow::ensure!(
                exp >= 1,
                "quotas.trial_expires_at_unix_secs must be >= 1"
            );
            anyhow::ensure!(
                exp <= i64::MAX as u64,
                "quotas.trial_expires_at_unix_secs must be <= i64::MAX"
            );
        }
        Ok(())
    }

    /// Converts these quotas to their protobuf representation.
    pub fn to_proto(&self) -> crate::proto::TenantQuotasProto {
        crate::proto::TenantQuotasProto {
            fair_share_weight: self.fair_share_weight,
            max_concurrent_jobs: self.max_concurrent_jobs,
            max_private_cas_bytes: self.max_private_cas_bytes,
            max_session_pin_bytes: self.max_session_pin_bytes,
            max_active_compile_ms: self.max_active_compile_ms,
            trial_expires_at_unix_secs: self.trial_expires_at_unix_secs,
        }
    }

    /// Parses and validates quotas from their protobuf representation.
    /// Normalizes `Some(0) | None => None` for `max_active_compile_ms` and
    /// `trial_expires_at_unix_secs`.
    pub fn from_proto(p: &crate::proto::TenantQuotasProto) -> anyhow::Result<Self> {
        let q = Self {
            fair_share_weight: p.fair_share_weight,
            max_concurrent_jobs: p.max_concurrent_jobs,
            max_private_cas_bytes: p.max_private_cas_bytes,
            max_session_pin_bytes: p.max_session_pin_bytes,
            max_active_compile_ms: p.max_active_compile_ms.filter(|&v| v > 0),
            trial_expires_at_unix_secs: p.trial_expires_at_unix_secs.filter(|&v| v > 0),
        };
        q.validate()?;
        Ok(q)
    }
}

/// Durable per-tenant scheduling, storage, trial, and suspension policy stored in `tenant_policies`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantPolicy {
    pub tenant_id: String,
    pub quotas: TenantQuotas,
    pub suspended: bool,
    pub trial_active_compile_ms: u64,
    pub updated_at_unix_secs: u64,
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
        suspended: bool,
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

    /// Returns `true` if this principal is a suspended `Tenant`.
    pub fn is_suspended(&self) -> bool {
        matches!(self, Self::Tenant { suspended: true, .. })
    }
}

/// Formats a non-secret display hint from a plaintext bearer token (e.g. `sc_live_8f3a••••9c12`).
pub fn format_token_hint(plaintext: &str) -> String {
    if plaintext.is_ascii() && plaintext.len() >= 16 {
        format!("{}••••{}", &plaintext[..12], &plaintext[plaintext.len() - 4..])
    } else {
        String::new()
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
    pub token_hint: String,
    pub last_used_unix_secs: Option<u64>,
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
            token_hint: self.token_hint.clone(),
            last_used_unix_secs: self.last_used_unix_secs,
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
            token_hint: proto.token_hint.clone(),
            last_used_unix_secs: proto.last_used_unix_secs,
        })
    }

    fn to_principal(&self, suspended: bool) -> Result<AuthPrincipal, TokenStoreError> {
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
                    suspended,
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

#[derive(Default)]
struct LastUsedState {
    recorded: HashMap<String, u64>,
    pending: HashMap<String, u64>,
}

/// Durable SQLite-backed hashed bearer token registry with an in-memory `RwLock` lookup cache.
/// Strict lock order across held locks: `db` -> `policies` -> `pending_trial_compile_ms` -> `cache`
/// (and `db` -> `last_used_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrialLimitViolation {
    Expired {
        expires_at_unix_secs: u64,
    },
    CompileCap {
        used_ms: u64,
        max_ms: u64,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiveTrialStatus {
    pub active_compile_ms: u64,
    pub max_active_compile_ms: u64,
    pub expires_at_unix_secs: u64,
    pub limit_reached: bool,
}

fn evaluate_trial_limit(
    policy: &TenantPolicy,
    live_in_flight_ms: u64,
    now_unix_secs: u64,
) -> Result<(), TrialLimitViolation> {
    let q = &policy.quotas;
    if q.max_active_compile_ms.is_none() && q.trial_expires_at_unix_secs.is_none() {
        return Ok(());
    }
    if let Some(exp) = q.trial_expires_at_unix_secs
        && now_unix_secs >= exp
    {
        return Err(TrialLimitViolation::Expired {
            expires_at_unix_secs: exp,
        });
    }
    if let Some(max) = q.max_active_compile_ms {
        let used = policy.trial_active_compile_ms.saturating_add(live_in_flight_ms);
        if used >= max {
            return Err(TrialLimitViolation::CompileCap {
                used_ms: used,
                max_ms: max,
            });
        }
    }
    Ok(())
}

fn flush_pending_trial_ms_locked(
    conn: &mut Connection,
    pending: &Mutex<HashMap<String, u64>>,
) -> anyhow::Result<usize> {
    let drained = {
        let mut guard = pending
            .lock()
            .map_err(|_| anyhow::anyhow!("auth pending_trial_compile_ms mutex poisoned"))?;
        if guard.is_empty() {
            return Ok(0);
        }
        std::mem::take(&mut *guard)
    };
    let count = drained.len();
    let res: anyhow::Result<()> = (|| {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare(
                "UPDATE tenant_policies
                 SET trial_active_compile_ms = CASE
                     WHEN trial_active_compile_ms > 9223372036854775807 - ?1 THEN 9223372036854775807
                     ELSE trial_active_compile_ms + ?1
                 END
                 WHERE tenant_id = ?2",
            )?;
            for (tenant_id, delta) in &drained {
                let delta_i64 = i64::try_from(*delta).unwrap_or(i64::MAX);
                stmt.execute(params![delta_i64, tenant_id])?;
            }
        }
        tx.commit()?;
        Ok(())
    })();
    if let Err(err) = res {
        if let Ok(mut guard) = pending.lock() {
            for (tenant_id, delta) in drained {
                guard
                    .entry(tenant_id)
                    .and_modify(|cur| *cur = cur.saturating_add(delta))
                    .or_insert(delta);
            }
        }
        return Err(err);
    }
    Ok(count)
}

pub struct TokenStore {
    db: Mutex<Connection>,
    policies: RwLock<HashMap<String, TenantPolicy>>,
    pending_trial_compile_ms: Mutex<HashMap<String, u64>>,
    cache: RwLock<HashMap<[u8; 32], CachedToken>>,
    last_used_state: Mutex<LastUsedState>,
}

impl Drop for TokenStore {
    fn drop(&mut self) {
        let _ = self.flush_trial_active_compile_ms();
        let _ = self.flush_last_used();
    }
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

/// Returns true if `ns` is a valid warm-tenant namespace reported by a worker heartbeat:
/// either a reserved system namespace (`"legacy"`, `"public"`) or a valid customer `tenant_id`.
pub fn is_valid_warm_tenant_namespace(ns: &str) -> bool {
    ns == LEGACY_NAMESPACE || ns == PUBLIC_NAMESPACE || validate_tenant_id(ns).is_ok()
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
        (AuthRole::Tenant, None) => None,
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
    max_session_pin_bytes, created_at_unix_secs, expires_at_unix_secs, revoked_at_unix_secs, \
    label, token_hint, last_used_unix_secs, max_active_compile_ms, trial_expires_at_unix_secs";

const SELECT_TENANT_POLICY_COLUMNS: &str = "tenant_id, suspended, fair_share_weight, \
    max_concurrent_jobs, max_private_cas_bytes, max_session_pin_bytes, \
    max_active_compile_ms, trial_expires_at_unix_secs, trial_active_compile_ms, \
    updated_at_unix_secs";

fn to_sql_err(msg: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, msg.into())
}

fn decode_quotas_from_i64(
    fair_share_weight: i64,
    max_concurrent_jobs: i64,
    max_private_cas_bytes: i64,
    max_session_pin_bytes: i64,
    max_active_compile_ms: Option<i64>,
    trial_expires_at_unix_secs: Option<i64>,
) -> rusqlite::Result<TenantQuotas> {
    let max_active_compile_ms = max_active_compile_ms
        .map(|v| sql_i64_to_u64(v, "max_active_compile_ms"))
        .transpose()
        .map_err(|e| to_sql_err(format!("{e:#}")))?
        .filter(|&v| v > 0);
    let trial_expires_at_unix_secs = trial_expires_at_unix_secs
        .map(|v| sql_i64_to_u64(v, "trial_expires_at_unix_secs"))
        .transpose()
        .map_err(|e| to_sql_err(format!("{e:#}")))?
        .filter(|&v| v > 0);
    Ok(TenantQuotas {
        fair_share_weight: sql_i64_to_u32(fair_share_weight, "fair_share_weight")
            .map_err(|e| to_sql_err(format!("{e:#}")))?,
        max_concurrent_jobs: sql_i64_to_u32(max_concurrent_jobs, "max_concurrent_jobs")
            .map_err(|e| to_sql_err(format!("{e:#}")))?,
        max_private_cas_bytes: sql_i64_to_u64(max_private_cas_bytes, "max_private_cas_bytes")
            .map_err(|e| to_sql_err(format!("{e:#}")))?,
        max_session_pin_bytes: sql_i64_to_u64(max_session_pin_bytes, "max_session_pin_bytes")
            .map_err(|e| to_sql_err(format!("{e:#}")))?,
        max_active_compile_ms,
        trial_expires_at_unix_secs,
    })
}

fn decode_tenant_policy_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TenantPolicy> {
    let tenant_id: String = row.get(0)?;
    let suspended_raw: i64 = row.get(1)?;
    let quotas = decode_quotas_from_i64(
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
    )?;
    let trial_active_raw: i64 = row.get(8)?;
    let trial_active_compile_ms = sql_i64_to_u64(trial_active_raw, "trial_active_compile_ms")
        .map_err(|e| to_sql_err(format!("{e:#}")))?;
    let updated_at_raw: i64 = row.get(9)?;
    let updated_at_unix_secs = sql_i64_to_u64(updated_at_raw, "updated_at_unix_secs")
        .map_err(|e| to_sql_err(format!("{e:#}")))?;
    Ok(TenantPolicy {
        tenant_id,
        quotas,
        suspended: suspended_raw != 0,
        trial_active_compile_ms,
        updated_at_unix_secs,
    })
}

fn read_tenant_policy_row(
    conn: &Connection,
    tenant_id: &str,
) -> Result<Option<TenantPolicy>, TokenStoreError> {
    let sql = format!(
        "SELECT {SELECT_TENANT_POLICY_COLUMNS} FROM tenant_policies WHERE tenant_id = ?1"
    );
    conn.query_row(&sql, params![tenant_id], decode_tenant_policy_row)
        .optional()
        .map_err(|e| TokenStoreError::Internal(e.into()))
}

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
    let token_hint: String = row.get(14)?;
    let last_used_raw: Option<i64> = row.get(15)?;
    let max_active_compile_ms: Option<i64> = row.get(16)?;
    let trial_expires_at_unix_secs: Option<i64> = row.get(17)?;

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
        max_active_compile_ms,
        trial_expires_at_unix_secs,
    ) {
        (Some(w), Some(j), Some(c), Some(p), mac, tea) => {
            Some(decode_quotas_from_i64(w, j, c, p, mac, tea)?)
        }
        (None, None, None, None, None, None) => None,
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
    let last_used_unix_secs = last_used_raw
        .map(|v| sql_i64_to_u64(v, "last_used_unix_secs"))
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
            token_hint,
            last_used_unix_secs,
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
    let last_used = opt_u64_to_sql_i64(record.last_used_unix_secs, "last_used_unix_secs")?;

    let (w, j, c, p, mac, tea) = match record.quotas {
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
            opt_u64_to_sql_i64(q.max_active_compile_ms, "quotas.max_active_compile_ms")?,
            opt_u64_to_sql_i64(
                q.trial_expires_at_unix_secs,
                "quotas.trial_expires_at_unix_secs",
            )?,
        ),
        None => (None, None, None, None, None, None),
    };

    conn.execute(
        "INSERT INTO auth_tokens (
            token_id, token_sha256, role, tenant_id, allowed_pools_json, worker_id_prefix,
            fair_share_weight, max_concurrent_jobs, max_private_cas_bytes, max_session_pin_bytes,
            max_active_compile_ms, trial_expires_at_unix_secs,
            created_at_unix_secs, expires_at_unix_secs, revoked_at_unix_secs, label,
            token_hint, last_used_unix_secs
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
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
            mac,
            tea,
            created_at,
            expires_at,
            revoked_at,
            record.label,
            record.token_hint,
            last_used,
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
                 max_active_compile_ms INTEGER,
                 trial_expires_at_unix_secs INTEGER,
                 created_at_unix_secs INTEGER NOT NULL,
                 expires_at_unix_secs INTEGER,
                 revoked_at_unix_secs INTEGER,
                 label TEXT NOT NULL,
                 token_hint TEXT NOT NULL DEFAULT '',
                 last_used_unix_secs INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_auth_tokens_role ON auth_tokens(role);
             CREATE INDEX IF NOT EXISTS idx_auth_tokens_tenant ON auth_tokens(tenant_id);

             CREATE TABLE IF NOT EXISTS tenant_policies (
                 tenant_id TEXT PRIMARY KEY,
                 suspended INTEGER NOT NULL DEFAULT 0,
                 fair_share_weight INTEGER NOT NULL,
                 max_concurrent_jobs INTEGER NOT NULL,
                 max_private_cas_bytes INTEGER NOT NULL,
                 max_session_pin_bytes INTEGER NOT NULL,
                 max_active_compile_ms INTEGER,
                 trial_expires_at_unix_secs INTEGER,
                 trial_active_compile_ms INTEGER NOT NULL DEFAULT 0,
                 updated_at_unix_secs INTEGER NOT NULL
             );",
        )
        .with_context(|| format!("failed to initialize auth_tokens schema in {}", path.display()))?;

        // Migrate pre-M10a/pre-trial auth_tokens schemas before querying SELECT_TOKEN_COLUMNS.
        {
            let mut pragma_stmt = conn.prepare("PRAGMA table_info(auth_tokens)")?;
            let existing_cols: HashSet<String> = pragma_stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<HashSet<_>, _>>()?;
            if !existing_cols.contains("token_hint") {
                conn.execute(
                    "ALTER TABLE auth_tokens ADD COLUMN token_hint TEXT NOT NULL DEFAULT ''",
                    [],
                )?;
            }
            if !existing_cols.contains("last_used_unix_secs") {
                conn.execute(
                    "ALTER TABLE auth_tokens ADD COLUMN last_used_unix_secs INTEGER",
                    [],
                )?;
            }
            if !existing_cols.contains("max_active_compile_ms") {
                conn.execute(
                    "ALTER TABLE auth_tokens ADD COLUMN max_active_compile_ms INTEGER",
                    [],
                )?;
            }
            if !existing_cols.contains("trial_expires_at_unix_secs") {
                conn.execute(
                    "ALTER TABLE auth_tokens ADD COLUMN trial_expires_at_unix_secs INTEGER",
                    [],
                )?;
            }
        }

        // Migrate pre-trial tenant_policies schemas before querying SELECT_TENANT_POLICY_COLUMNS.
        {
            let mut pragma_stmt = conn.prepare("PRAGMA table_info(tenant_policies)")?;
            let existing_cols: HashSet<String> = pragma_stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<HashSet<_>, _>>()?;
            if !existing_cols.contains("max_active_compile_ms") {
                conn.execute(
                    "ALTER TABLE tenant_policies ADD COLUMN max_active_compile_ms INTEGER",
                    [],
                )?;
            }
            if !existing_cols.contains("trial_expires_at_unix_secs") {
                conn.execute(
                    "ALTER TABLE tenant_policies ADD COLUMN trial_expires_at_unix_secs INTEGER",
                    [],
                )?;
            }
            if !existing_cols.contains("trial_active_compile_ms") {
                conn.execute(
                    "ALTER TABLE tenant_policies ADD COLUMN trial_active_compile_ms INTEGER NOT NULL DEFAULT 0",
                    [],
                )?;
            }
        }

        let mut policies_map = HashMap::new();
        {
            let pol_sql = format!("SELECT {SELECT_TENANT_POLICY_COLUMNS} FROM tenant_policies");
            let mut pol_stmt = conn.prepare(&pol_sql)?;
            let pol_rows = pol_stmt.query_map([], decode_tenant_policy_row)?;
            for row in pol_rows {
                let policy = row?;
                policies_map.insert(policy.tenant_id.clone(), policy);
            }
        }

        let sql = format!(
            "SELECT {SELECT_TOKEN_COLUMNS} FROM auth_tokens WHERE revoked_at_unix_secs IS NULL"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], decode_token_row)?;
        let mut cache = HashMap::new();
        let mut recorded_last_used = HashMap::new();
        for row in rows {
            let (sha, record) = row?;
            let suspended = record
                .tenant_id
                .as_deref()
                .and_then(|tid| policies_map.get(tid))
                .is_some_and(|p| p.suspended);
            let principal = record.to_principal(suspended)?;
            if let Some(ts) = record.last_used_unix_secs {
                recorded_last_used.insert(record.token_id.clone(), ts);
            }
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
            policies: RwLock::new(policies_map),
            pending_trial_compile_ms: Mutex::new(HashMap::new()),
            cache: RwLock::new(cache),
            last_used_state: Mutex::new(LastUsedState {
                recorded: recorded_last_used,
                pending: HashMap::new(),
            }),
        }))
    }

    /// Synchronously verifies a presented plaintext bearer token against the in-memory cache
    /// and records debounced `last_used_unix_secs` updates.
    pub fn authenticate(&self, presented_token: &str, now_unix_secs: u64) -> Option<AuthPrincipal> {
        let actual: [u8; 32] = Sha256::digest(presented_token.as_bytes()).into();
        let principal = {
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
            entry.principal.clone()
        };
        if let Some(token_id) = principal.token_id()
            && let Ok(mut state) = self.last_used_state.lock()
        {
            let should_record = match state.recorded.get(token_id) {
                None => true,
                Some(&prev) => now_unix_secs >= prev.saturating_add(LAST_USED_DEBOUNCE_SECS),
            };
            if should_record {
                state.recorded.insert(token_id.to_string(), now_unix_secs);
                state.pending.insert(token_id.to_string(), now_unix_secs);
            }
        }
        Some(principal)
    }

    /// Flushes debounced `last_used_unix_secs` updates to SQLite in a single `IMMEDIATE` transaction.
    pub fn flush_last_used(&self) -> anyhow::Result<usize> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("auth db mutex poisoned"))?;
        let drained = {
            let mut state = self
                .last_used_state
                .lock()
                .map_err(|_| anyhow::anyhow!("auth last_used_state mutex poisoned"))?;
            if state.pending.is_empty() {
                return Ok(0);
            }
            std::mem::take(&mut state.pending)
        };
        let count = drained.len();
        let res: anyhow::Result<()> = (|| {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            {
                let mut stmt = tx.prepare(
                    "UPDATE auth_tokens
                     SET last_used_unix_secs = MAX(COALESCE(last_used_unix_secs, 0), ?1)
                     WHERE token_id = ?2",
                )?;
                for (token_id, ts) in &drained {
                    let ts_sql = i64::try_from(*ts).unwrap_or(i64::MAX);
                    stmt.execute(params![ts_sql, token_id])?;
                }
            }
            tx.commit()?;
            Ok(())
        })();
        if let Err(err) = res {
            if let Ok(mut state) = self.last_used_state.lock() {
                for (token_id, ts) in drained {
                    state
                        .pending
                        .entry(token_id)
                        .and_modify(|cur| *cur = (*cur).max(ts))
                        .or_insert(ts);
                }
            }
            return Err(err);
        }
        Ok(count)
    }

    /// Mints and persists a new hashed bearer token, updating the lookup cache synchronously.
    pub fn create_token(&self, params: CreateTokenParams) -> Result<CreatedToken, TokenStoreError> {
        let validated = validate_create_params(params)?;
        let secret = generate_token_secret(validated.role)?;
        let created_at_unix_secs = now_unix_secs();
        let token_hint = format_token_hint(secret.plaintext_token.as_str());

        let mut db = self
            .db
            .lock()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth db mutex poisoned")))?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| TokenStoreError::Internal(e.into()))?;

        let (quotas, suspended) = if validated.role == AuthRole::Tenant {
            let tid = validated.tenant_id.as_deref().ok_or_else(|| {
                TokenStoreError::Internal(anyhow::anyhow!("validated tenant token missing tenant_id"))
            })?;
            let policy = read_tenant_policy_row(&tx, tid)?;
            let suspended = policy.as_ref().is_some_and(|p| p.suspended);
            let quotas = match (validated.quotas, &policy) {
                (Some(q), _) => q,
                (None, Some(p)) => p.quotas,
                (None, None) => TenantQuotas::starter(),
            };
            (Some(quotas), suspended)
        } else {
            (validated.quotas, false)
        };

        let record = TokenRecord {
            token_id: secret.token_id,
            role: validated.role,
            tenant_id: validated.tenant_id,
            allowed_pools: validated.allowed_pools,
            worker_id_prefix: validated.worker_id_prefix,
            quotas,
            created_at_unix_secs,
            expires_at_unix_secs: validated.expires_at_unix_secs,
            revoked_at_unix_secs: None,
            label: validated.label,
            token_hint,
            last_used_unix_secs: None,
        };
        let principal = record.to_principal(suspended)?;
        insert_token_row(&tx, &secret.token_sha256, &record)?;
        tx.commit().map_err(|e| TokenStoreError::Internal(e.into()))?;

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
        if let Ok(state) = self.last_used_state.lock() {
            for rec in &mut records {
                if let Some(&pending_ts) = state.pending.get(&rec.token_id) {
                    rec.last_used_unix_secs = Some(
                        rec.last_used_unix_secs
                            .map_or(pending_ts, |db_ts| db_ts.max(pending_ts)),
                    );
                }
            }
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

        let token_hint = format_token_hint(secret.plaintext_token.as_str());
        let (quotas, suspended) = if old_record.role == AuthRole::Tenant {
            let tid = old_record.tenant_id.as_deref().ok_or_else(|| {
                TokenStoreError::Internal(anyhow::anyhow!(
                    "tenant token {} is missing tenant_id",
                    old_record.token_id
                ))
            })?;
            let policy = read_tenant_policy_row(&tx, tid)?;
            let quotas = policy.as_ref().map(|p| p.quotas).or(old_record.quotas);
            let suspended = policy.as_ref().is_some_and(|p| p.suspended);
            (quotas, suspended)
        } else {
            (old_record.quotas, false)
        };

        let new_record = TokenRecord {
            token_id: secret.token_id,
            role: old_record.role,
            tenant_id: old_record.tenant_id,
            allowed_pools: old_record.allowed_pools,
            worker_id_prefix: old_record.worker_id_prefix,
            quotas,
            created_at_unix_secs: now,
            expires_at_unix_secs,
            revoked_at_unix_secs: None,
            label: old_record.label,
            token_hint,
            last_used_unix_secs: None,
        };
        let new_principal = new_record.to_principal(suspended)?;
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

    /// Durably updates a tenant's policy quotas and propagates them to all active `Tenant` tokens
    /// (works even when the tenant has 0 active tokens).
    pub fn update_tenant_quotas(
        &self,
        tenant_id: &str,
        quotas: TenantQuotas,
    ) -> Result<(TenantPolicy, u64), TokenStoreError> {
        validate_tenant_id(tenant_id)?;
        quotas
            .validate()
            .map_err(|e| TokenStoreError::InvalidArgument(e.to_string()))?;

        let updated_at_unix_secs = now_unix_secs();
        let updated_at_sql = u64_to_sql_i64(updated_at_unix_secs, "updated_at_unix_secs")?;
        let w = i64::from(quotas.fair_share_weight);
        let j = i64::from(quotas.max_concurrent_jobs);
        let c = u64_to_sql_i64(quotas.max_private_cas_bytes, "quotas.max_private_cas_bytes")?;
        let p = u64_to_sql_i64(quotas.max_session_pin_bytes, "quotas.max_session_pin_bytes")?;
        let mac = opt_u64_to_sql_i64(
            quotas.max_active_compile_ms,
            "quotas.max_active_compile_ms",
        )?;
        let tea = opt_u64_to_sql_i64(
            quotas.trial_expires_at_unix_secs,
            "quotas.trial_expires_at_unix_secs",
        )?;

        let mut db = self
            .db
            .lock()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth db mutex poisoned")))?;
        flush_pending_trial_ms_locked(&mut db, &self.pending_trial_compile_ms)
            .map_err(TokenStoreError::Internal)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| TokenStoreError::Internal(e.into()))?;

        tx.execute(
            "INSERT INTO tenant_policies (
                tenant_id, suspended, fair_share_weight, max_concurrent_jobs,
                max_private_cas_bytes, max_session_pin_bytes,
                max_active_compile_ms, trial_expires_at_unix_secs,
                trial_active_compile_ms, updated_at_unix_secs
            ) VALUES (?1, 0, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)
            ON CONFLICT(tenant_id) DO UPDATE SET
                fair_share_weight = excluded.fair_share_weight,
                max_concurrent_jobs = excluded.max_concurrent_jobs,
                max_private_cas_bytes = excluded.max_private_cas_bytes,
                max_session_pin_bytes = excluded.max_session_pin_bytes,
                max_active_compile_ms = excluded.max_active_compile_ms,
                trial_expires_at_unix_secs = excluded.trial_expires_at_unix_secs,
                updated_at_unix_secs = excluded.updated_at_unix_secs",
            params![tenant_id, w, j, c, p, mac, tea, updated_at_sql],
        )
        .map_err(|e| TokenStoreError::Internal(e.into()))?;

        let (suspended_raw, trial_active_raw): (i64, i64) = tx
            .query_row(
                "SELECT suspended, trial_active_compile_ms FROM tenant_policies WHERE tenant_id = ?1",
                params![tenant_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|e| TokenStoreError::Internal(e.into()))?;
        let suspended = suspended_raw != 0;
        let trial_active_compile_ms = sql_i64_to_u64(trial_active_raw, "trial_active_compile_ms")
            .map_err(TokenStoreError::Internal)?;

        let updated_active_tokens = tx
            .execute(
                "UPDATE auth_tokens
                 SET fair_share_weight = ?1,
                     max_concurrent_jobs = ?2,
                     max_private_cas_bytes = ?3,
                     max_session_pin_bytes = ?4,
                     max_active_compile_ms = ?5,
                     trial_expires_at_unix_secs = ?6
                 WHERE tenant_id = ?7
                   AND role = 'tenant'
                   AND revoked_at_unix_secs IS NULL",
                params![w, j, c, p, mac, tea, tenant_id],
            )
            .map_err(|e| TokenStoreError::Internal(e.into()))? as u64;

        tx.commit().map_err(|e| TokenStoreError::Internal(e.into()))?;

        let mut policy = TenantPolicy {
            tenant_id: tenant_id.to_string(),
            quotas,
            suspended,
            trial_active_compile_ms,
            updated_at_unix_secs,
        };

        // Strict lock order: db -> policies -> pending_trial_compile_ms -> cache.
        {
            let mut policies = self.policies.write().map_err(|_| {
                TokenStoreError::Internal(anyhow::anyhow!("auth policies lock poisoned"))
            })?;
            let pending = self.pending_trial_compile_ms.lock().map_err(|_| {
                TokenStoreError::Internal(anyhow::anyhow!(
                    "auth pending_trial_compile_ms lock poisoned"
                ))
            })?;
            policy.trial_active_compile_ms =
                trial_active_compile_ms.saturating_add(pending.get(tenant_id).copied().unwrap_or(0));
            policies.insert(tenant_id.to_string(), policy.clone());
        }

        let mut cache = self
            .cache
            .write()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth cache lock poisoned")))?;
        for entry in cache.values_mut() {
            if let AuthPrincipal::Tenant {
                tenant_id: ref tid,
                quotas: ref mut q,
                ..
            } = entry.principal
                && tid == tenant_id
            {
                *q = quotas;
            }
        }

        Ok((policy, updated_active_tokens))
    }

    /// Durably sets or clears a tenant's suspension flag and updates all cached `Tenant` principals.
    pub fn set_tenant_suspended(
        &self,
        tenant_id: &str,
        suspended: bool,
    ) -> Result<TenantPolicy, TokenStoreError> {
        validate_tenant_id(tenant_id)?;
        let updated_at_unix_secs = now_unix_secs();
        let updated_at_sql = u64_to_sql_i64(updated_at_unix_secs, "updated_at_unix_secs")?;
        let suspended_sql = i64::from(suspended);

        let mut db = self
            .db
            .lock()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth db mutex poisoned")))?;
        flush_pending_trial_ms_locked(&mut db, &self.pending_trial_compile_ms)
            .map_err(TokenStoreError::Internal)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| TokenStoreError::Internal(e.into()))?;

        let mut policy = if let Some(mut existing) = read_tenant_policy_row(&tx, tenant_id)? {
            tx.execute(
                "UPDATE tenant_policies
                 SET suspended = ?1, updated_at_unix_secs = ?2
                 WHERE tenant_id = ?3",
                params![suspended_sql, updated_at_sql, tenant_id],
            )
            .map_err(|e| TokenStoreError::Internal(e.into()))?;
            existing.suspended = suspended;
            existing.updated_at_unix_secs = updated_at_unix_secs;
            existing
        } else {
            let token_quotas: Option<TenantQuotas> = tx
                .query_row(
                    "SELECT fair_share_weight, max_concurrent_jobs,
                            max_private_cas_bytes, max_session_pin_bytes,
                            max_active_compile_ms, trial_expires_at_unix_secs
                     FROM auth_tokens
                     WHERE tenant_id = ?1
                       AND role = 'tenant'
                       AND revoked_at_unix_secs IS NULL
                       AND (expires_at_unix_secs IS NULL OR expires_at_unix_secs > ?2)
                     ORDER BY created_at_unix_secs DESC
                     LIMIT 1",
                    params![tenant_id, updated_at_sql],
                    |row| {
                        decode_quotas_from_i64(
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        )
                    },
                )
                .optional()
                .map_err(|e| TokenStoreError::Internal(e.into()))?;
            let quotas = token_quotas.unwrap_or_else(TenantQuotas::starter);
            let w = i64::from(quotas.fair_share_weight);
            let j = i64::from(quotas.max_concurrent_jobs);
            let c = u64_to_sql_i64(quotas.max_private_cas_bytes, "quotas.max_private_cas_bytes")?;
            let p = u64_to_sql_i64(quotas.max_session_pin_bytes, "quotas.max_session_pin_bytes")?;
            let mac = opt_u64_to_sql_i64(
                quotas.max_active_compile_ms,
                "quotas.max_active_compile_ms",
            )?;
            let tea = opt_u64_to_sql_i64(
                quotas.trial_expires_at_unix_secs,
                "quotas.trial_expires_at_unix_secs",
            )?;

            tx.execute(
                "INSERT INTO tenant_policies (
                    tenant_id, suspended, fair_share_weight, max_concurrent_jobs,
                    max_private_cas_bytes, max_session_pin_bytes,
                    max_active_compile_ms, trial_expires_at_unix_secs,
                    trial_active_compile_ms, updated_at_unix_secs
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
                params![tenant_id, suspended_sql, w, j, c, p, mac, tea, updated_at_sql],
            )
            .map_err(|e| TokenStoreError::Internal(e.into()))?;
            TenantPolicy {
                tenant_id: tenant_id.to_string(),
                quotas,
                suspended,
                trial_active_compile_ms: 0,
                updated_at_unix_secs,
            }
        };

        tx.commit().map_err(|e| TokenStoreError::Internal(e.into()))?;
        let sql_trial_ms = policy.trial_active_compile_ms;

        // Strict lock order: db -> policies -> pending_trial_compile_ms -> cache.
        {
            let mut policies = self.policies.write().map_err(|_| {
                TokenStoreError::Internal(anyhow::anyhow!("auth policies lock poisoned"))
            })?;
            let pending = self.pending_trial_compile_ms.lock().map_err(|_| {
                TokenStoreError::Internal(anyhow::anyhow!(
                    "auth pending_trial_compile_ms lock poisoned"
                ))
            })?;
            policy.trial_active_compile_ms =
                sql_trial_ms.saturating_add(pending.get(tenant_id).copied().unwrap_or(0));
            policies.insert(tenant_id.to_string(), policy.clone());
        }

        let mut cache = self
            .cache
            .write()
            .map_err(|_| TokenStoreError::Internal(anyhow::anyhow!("auth cache lock poisoned")))?;
        for entry in cache.values_mut() {
            if let AuthPrincipal::Tenant {
                tenant_id: ref tid,
                suspended: ref mut s,
                ..
            } = entry.principal
                && tid == tenant_id
            {
                *s = suspended;
            }
        }

        Ok(policy)
    }

    /// Returns the durable policy for `tenant_id`, if one has been configured.
    pub fn get_tenant_policy(&self, tenant_id: &str) -> Option<TenantPolicy> {
        self.policies.read().ok()?.get(tenant_id).cloned()
    }

    /// Returns `true` if `tenant_id` currently has `suspended = true` in `tenant_policies`.
    pub fn is_tenant_suspended(&self, tenant_id: &str) -> bool {
        self.policies
            .read()
            .ok()
            .and_then(|p| p.get(tenant_id).map(|pol| pol.suspended))
            .unwrap_or(false)
    }

    /// Returns a snapshot of all configured durable tenant policies.
    pub fn all_tenant_policies(&self) -> Vec<TenantPolicy> {
        self.policies
            .read()
            .map(|p| p.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Credits active cloud compile milliseconds to `tenant_id` in memory (zero I/O).
    pub fn record_trial_active_compile_ms(&self, tenant_id: &str, delta_ms: u64) {
        if tenant_id.is_empty() || delta_ms == 0 {
            return;
        }
        let Ok(mut policies) = self.policies.write() else {
            return;
        };
        let Some(policy) = policies.get_mut(tenant_id) else {
            return;
        };
        if policy.quotas.max_active_compile_ms.is_none()
            && policy.quotas.trial_expires_at_unix_secs.is_none()
        {
            return;
        }
        policy.trial_active_compile_ms = policy.trial_active_compile_ms.saturating_add(delta_ms);
        if let Ok(mut pending) = self.pending_trial_compile_ms.lock() {
            pending
                .entry(tenant_id.to_string())
                .and_modify(|cur| *cur = cur.saturating_add(delta_ms))
                .or_insert(delta_ms);
        }
    }

    /// Flushes pending `trial_active_compile_ms` increments to SQLite in a single `IMMEDIATE` transaction.
    pub fn flush_trial_active_compile_ms(&self) -> anyhow::Result<usize> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("auth db mutex poisoned"))?;
        flush_pending_trial_ms_locked(&mut db, &self.pending_trial_compile_ms)
    }

    /// Returns live trial telemetry for `tenant_id` under a single read guard on `policies`.
    pub fn live_trial_status(
        &self,
        tenant_id: &str,
        live_in_flight_ms: u64,
        now_unix_secs: u64,
    ) -> LiveTrialStatus {
        let Ok(policies) = self.policies.read() else {
            return LiveTrialStatus::default();
        };
        let Some(policy) = policies.get(tenant_id) else {
            return LiveTrialStatus::default();
        };
        let has_trial_cap = policy.quotas.max_active_compile_ms.is_some()
            || policy.quotas.trial_expires_at_unix_secs.is_some();
        let active_compile_ms = if has_trial_cap {
            policy
                .trial_active_compile_ms
                .saturating_add(live_in_flight_ms)
        } else {
            policy.trial_active_compile_ms
        };
        LiveTrialStatus {
            active_compile_ms,
            max_active_compile_ms: policy.quotas.max_active_compile_ms.unwrap_or(0),
            expires_at_unix_secs: policy.quotas.trial_expires_at_unix_secs.unwrap_or(0),
            limit_reached: evaluate_trial_limit(policy, live_in_flight_ms, now_unix_secs).is_err(),
        }
    }

    /// Evaluates whether `tenant_id` is currently within its trial expiry and compile cap.
    pub fn check_trial_limit(
        &self,
        tenant_id: &str,
        live_in_flight_ms: u64,
        now_unix_secs: u64,
    ) -> Result<(), TrialLimitViolation> {
        let Ok(policies) = self.policies.read() else {
            return Ok(());
        };
        let Some(policy) = policies.get(tenant_id) else {
            return Ok(());
        };
        evaluate_trial_limit(policy, live_in_flight_ms, now_unix_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn token_store_create_authenticate_list_revoke_rotate_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("nested/auth.db");
        let store = TokenStore::open(&db_path).unwrap();

        // File mode must be 0600 on Unix.
        #[cfg(unix)]
        {
            let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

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
                suspended: false,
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
                suspended: false,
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
                suspended: false,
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

    #[test]
    fn tenant_policies_zero_tokens_quota_upgrade_suspension_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("auth.db");
        let store = TokenStore::open(&db_path).unwrap();

        assert!(store.get_tenant_policy("acme").is_none());
        assert!(!store.is_tenant_suspended("acme"));
        assert!(store.all_tenant_policies().is_empty());

        // Invalid tenant_id and invalid quotas map to InvalidArgument (never Internal).
        assert!(matches!(
            store.update_tenant_quotas("public", TenantQuotas::pro()),
            Err(TokenStoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            store.update_tenant_quotas(
                "acme",
                TenantQuotas {
                    fair_share_weight: 0,
                    ..TenantQuotas::starter()
                }
            ),
            Err(TokenStoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            store.update_tenant_quotas(
                "acme",
                TenantQuotas {
                    max_private_cas_bytes: (i64::MAX as u64) + 1,
                    ..TenantQuotas::starter()
                }
            ),
            Err(TokenStoreError::InvalidArgument(_))
        ));

        // 0 active tokens: update_tenant_quotas persists policy and returns updated_active_tokens = 0.
        let (policy, updated) = store
            .update_tenant_quotas("acme", TenantQuotas::pro())
            .unwrap();
        assert_eq!(updated, 0);
        assert_eq!(policy.tenant_id, "acme");
        assert_eq!(policy.quotas, TenantQuotas::pro());
        assert!(!policy.suspended);
        assert_eq!(store.get_tenant_policy("acme"), Some(policy.clone()));
        assert_eq!(store.all_tenant_policies(), vec![policy]);

        // Creating a token with quotas = None inherits the stored tenant_policies quotas.
        let t1 = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "t1".to_string(),
            })
            .unwrap();
        assert_eq!(t1.record.quotas, Some(TenantQuotas::pro()));
        let p1 = store.authenticate(t1.plaintext_token.as_str(), 1000).unwrap();
        assert_eq!(p1.quotas(), Some(TenantQuotas::pro()));
        assert!(!p1.is_suspended());

        // Suspending updates cached principals immediately and applies to new & rotated tokens.
        let susp = store.set_tenant_suspended("acme", true).unwrap();
        assert!(susp.suspended);
        assert_eq!(susp.quotas, TenantQuotas::pro());
        assert!(store.is_tenant_suspended("acme"));
        assert!(
            store
                .authenticate(t1.plaintext_token.as_str(), 1001)
                .unwrap()
                .is_suspended()
        );

        let t2 = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "t2".to_string(),
            })
            .unwrap();
        assert!(
            store
                .authenticate(t2.plaintext_token.as_str(), 1002)
                .unwrap()
                .is_suspended()
        );

        let t1_rot = store.rotate_token(&t1.record.token_id, None).unwrap();
        assert_eq!(t1_rot.record.quotas, Some(TenantQuotas::pro()));
        assert!(
            store
                .authenticate(t1_rot.plaintext_token.as_str(), 1003)
                .unwrap()
                .is_suspended()
        );

        // Updating quotas while suspended preserves suspended = true and updates all active tokens.
        let custom = TenantQuotas {
            fair_share_weight: 7,
            max_concurrent_jobs: 42,
            max_private_cas_bytes: 65_536,
            max_session_pin_bytes: 16_384,
            max_active_compile_ms: None,
            trial_expires_at_unix_secs: None,
        };
        let (policy2, updated2) = store.update_tenant_quotas("acme", custom).unwrap();
        assert_eq!(updated2, 2);
        assert!(policy2.suspended);
        assert_eq!(policy2.quotas, custom);
        let p_rot = store
            .authenticate(t1_rot.plaintext_token.as_str(), 1004)
            .unwrap();
        assert!(p_rot.is_suspended());
        assert_eq!(p_rot.quotas(), Some(custom));

        // Fallback when suspending a tenant without a tenant_policies row:
        // skips expired tokens and falls back to Starter; uses non-expired active token when present.
        store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("beta-expired".to_string()),
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: Some(TenantQuotas::pro()),
                expires_at_unix_secs: Some(1),
                label: "expired".to_string(),
            })
            .unwrap();
        let beta_pol = store.set_tenant_suspended("beta-expired", true).unwrap();
        assert!(beta_pol.suspended);
        assert_eq!(beta_pol.quotas, TenantQuotas::starter());

        store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("gamma-active".to_string()),
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: Some(TenantQuotas::pro()),
                expires_at_unix_secs: None,
                label: "active".to_string(),
            })
            .unwrap();
        let gamma_pol = store.set_tenant_suspended("gamma-active", true).unwrap();
        assert!(gamma_pol.suspended);
        assert_eq!(gamma_pol.quotas, TenantQuotas::pro());

        // Reload from disk and verify durable policies + suspension + resumption.
        drop(store);
        let reloaded = TokenStore::open(&db_path).unwrap();
        assert!(reloaded.is_tenant_suspended("acme"));
        let reloaded_pol = reloaded.get_tenant_policy("acme").unwrap();
        assert_eq!(reloaded_pol.quotas, custom);
        assert!(reloaded_pol.suspended);
        let p_reloaded = reloaded
            .authenticate(t1_rot.plaintext_token.as_str(), 1005)
            .unwrap();
        assert!(p_reloaded.is_suspended());
        assert_eq!(p_reloaded.quotas(), Some(custom));

        let resumed = reloaded.set_tenant_suspended("acme", false).unwrap();
        assert!(!resumed.suspended);
        assert!(!reloaded.is_tenant_suspended("acme"));
        assert!(
            !reloaded
                .authenticate(t1_rot.plaintext_token.as_str(), 1006)
                .unwrap()
                .is_suspended()
        );
    }

    #[test]
    fn token_hint_debounced_last_used_and_legacy_auth_db_migration() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Legacy auth.db without token_hint, last_used_unix_secs, or tenant_policies.
        let legacy_path = dir.path().join("legacy-auth.db");
        let legacy_plaintext = format!("sc_live_{}", "a".repeat(64));
        let legacy_sha: [u8; 32] = Sha256::digest(legacy_plaintext.as_bytes()).into();
        {
            let conn = Connection::open(&legacy_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE auth_tokens (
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
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO auth_tokens (
                     token_id, token_sha256, role, tenant_id, allowed_pools_json,
                     worker_id_prefix, fair_share_weight, max_concurrent_jobs,
                     max_private_cas_bytes, max_session_pin_bytes,
                     created_at_unix_secs, expires_at_unix_secs, revoked_at_unix_secs, label
                 ) VALUES (
                     'tok_legacy', ?1, 'tenant', 'legacy-co', '[\"default\"]',
                     NULL, 1, 32, 1024, 512, 100, NULL, NULL, 'migrated'
                 )",
                params![legacy_sha.as_slice()],
            )
            .unwrap();
        }

        let migrated = TokenStore::open(&legacy_path).unwrap();
        let legacy_recs = migrated.list_tokens(false, None, None).unwrap();
        assert_eq!(legacy_recs.len(), 1);
        assert_eq!(legacy_recs[0].token_id, "tok_legacy");
        assert_eq!(legacy_recs[0].token_hint, "");
        assert_eq!(legacy_recs[0].last_used_unix_secs, None);
        assert_eq!(
            migrated.authenticate(&legacy_plaintext, 500),
            Some(AuthPrincipal::Tenant {
                tenant_id: "legacy-co".to_string(),
                token_id: "tok_legacy".to_string(),
                allowed_pools: vec!["default".to_string()],
                quotas: TenantQuotas {
                    fair_share_weight: 1,
                    max_concurrent_jobs: 32,
                    max_private_cas_bytes: 1024,
                    max_session_pin_bytes: 512,
                    max_active_compile_ms: None,
                    trial_expires_at_unix_secs: None,
                },
                suspended: false,
            })
        );
        let after_legacy_auth = migrated.list_tokens(false, None, None).unwrap();
        assert_eq!(after_legacy_auth[0].last_used_unix_secs, Some(500));
        drop(migrated);

        // 2. format_token_hint, debounced last_used_unix_secs, list_tokens merge, and Drop flush.
        assert_eq!(format_token_hint("short"), "");
        assert_eq!(
            format_token_hint("sc_live_1234567890abcd"),
            "sc_live_1234••••abcd"
        );

        let db_path = dir.path().join("auth.db");
        let store = TokenStore::open(&db_path).unwrap();
        let created = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "ci".to_string(),
            })
            .unwrap();
        assert!(created.record.token_hint.starts_with("sc_live_"));
        assert!(created.record.token_hint.contains("••••"));
        assert_eq!(
            created.record.token_hint,
            format_token_hint(created.plaintext_token.as_str())
        );
        assert_eq!(created.record.last_used_unix_secs, None);

        // First use ALWAYS records, even at timestamp 0 or before flush.
        assert!(store.authenticate(created.plaintext_token.as_str(), 1000).is_some());
        let listed = store.list_tokens(false, Some("acme"), None).unwrap();
        assert_eq!(listed[0].last_used_unix_secs, Some(1000));

        // Within LAST_USED_DEBOUNCE_SECS (60s): debounced, stays 1000.
        assert!(
            store
                .authenticate(created.plaintext_token.as_str(), 1000 + LAST_USED_DEBOUNCE_SECS - 1)
                .is_some()
        );
        let listed2 = store.list_tokens(false, Some("acme"), None).unwrap();
        assert_eq!(listed2[0].last_used_unix_secs, Some(1000));

        // At +LAST_USED_DEBOUNCE_SECS: updates to 1060.
        let t_next = 1000 + LAST_USED_DEBOUNCE_SECS;
        assert!(store.authenticate(created.plaintext_token.as_str(), t_next).is_some());
        let listed3 = store.list_tokens(false, Some("acme"), None).unwrap();
        assert_eq!(listed3[0].last_used_unix_secs, Some(t_next));
        assert_eq!(store.flush_last_used().unwrap(), 1);
        assert_eq!(store.flush_last_used().unwrap(), 0);

        // Rotate produces fresh hint and resets last_used_unix_secs to None; Drop flushes pending.
        let rotated = store.rotate_token(&created.record.token_id, None).unwrap();
        assert_ne!(rotated.record.token_hint, created.record.token_hint);
        assert_eq!(rotated.record.last_used_unix_secs, None);
        assert!(store.authenticate(rotated.plaintext_token.as_str(), 2000).is_some());
        // Drop without calling flush_last_used() manually.
        drop(store);

        let reopened = TokenStore::open(&db_path).unwrap();
        let active = reopened.list_tokens(false, Some("acme"), None).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].token_id, rotated.record.token_id);
        assert_eq!(active[0].token_hint, rotated.record.token_hint);
        assert_eq!(active[0].last_used_unix_secs, Some(2000));
        // Proto round-trip preserves token_hint and last_used_unix_secs.
        let roundtrip = TokenRecord::from_proto(&active[0].to_proto()).unwrap();
        assert_eq!(roundtrip.token_hint, rotated.record.token_hint);
        assert_eq!(roundtrip.last_used_unix_secs, Some(2000));

        // Reopened store seeded `recorded`, so auth within 60s of 2000 is debounced.
        assert!(reopened.authenticate(rotated.plaintext_token.as_str(), 2010).is_some());
        assert_eq!(reopened.flush_last_used().unwrap(), 0);
        assert!(
            reopened
                .authenticate(rotated.plaintext_token.as_str(), 2000 + LAST_USED_DEBOUNCE_SECS)
                .is_some()
        );
        assert_eq!(reopened.flush_last_used().unwrap(), 1);
    }

    #[test]
    fn tenant_policy_migration_adds_trial_columns_and_preserves_existing_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy-policy-auth.db");
        let plaintext = format!("sc_live_{}", "b".repeat(64));
        let sha: [u8; 32] = Sha256::digest(plaintext.as_bytes()).into();

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE auth_tokens (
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
                     label TEXT NOT NULL,
                     token_hint TEXT NOT NULL DEFAULT '',
                     last_used_unix_secs INTEGER
                 );
                 CREATE TABLE tenant_policies (
                     tenant_id TEXT PRIMARY KEY,
                     suspended INTEGER NOT NULL DEFAULT 0,
                     fair_share_weight INTEGER NOT NULL,
                     max_concurrent_jobs INTEGER NOT NULL,
                     max_private_cas_bytes INTEGER NOT NULL,
                     max_session_pin_bytes INTEGER NOT NULL,
                     updated_at_unix_secs INTEGER NOT NULL
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO tenant_policies (
                     tenant_id, suspended, fair_share_weight, max_concurrent_jobs,
                     max_private_cas_bytes, max_session_pin_bytes, updated_at_unix_secs
                 ) VALUES ('legacy-trial-co', 0, 2, 16, 4096, 2048, 500)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO auth_tokens (
                     token_id, token_sha256, role, tenant_id, allowed_pools_json,
                     worker_id_prefix, fair_share_weight, max_concurrent_jobs,
                     max_private_cas_bytes, max_session_pin_bytes,
                     created_at_unix_secs, expires_at_unix_secs, revoked_at_unix_secs,
                     label, token_hint, last_used_unix_secs
                 ) VALUES (
                     'tok_legacy_pol', ?1, 'tenant', 'legacy-trial-co', '[\"default\"]',
                     NULL, 2, 16, 4096, 2048, 500, NULL, NULL, 'legacy', '', NULL
                 )",
                params![sha.as_slice()],
            )
            .unwrap();
        }

        let store = TokenStore::open(&db_path).unwrap();
        let pol = store.get_tenant_policy("legacy-trial-co").unwrap();
        assert_eq!(pol.tenant_id, "legacy-trial-co");
        assert!(!pol.suspended);
        assert_eq!(pol.trial_active_compile_ms, 0);
        assert_eq!(pol.updated_at_unix_secs, 500);
        assert_eq!(
            pol.quotas,
            TenantQuotas {
                fair_share_weight: 2,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 4096,
                max_session_pin_bytes: 2048,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            }
        );

        let principal = store.authenticate(&plaintext, 600).unwrap();
        assert_eq!(principal.quotas(), Some(pol.quotas));

        let recs = store.list_tokens(false, Some("legacy-trial-co"), None).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].quotas, Some(pol.quotas));

        // Reopen again to confirm migration is idempotent.
        drop(store);
        let reopened = TokenStore::open(&db_path).unwrap();
        assert_eq!(reopened.get_tenant_policy("legacy-trial-co"), Some(pol));
    }

    #[test]
    fn update_tenant_quotas_preserves_trial_active_compile_ms_monotonically() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("trial-monotonic-auth.db");
        let store = TokenStore::open(&db_path).unwrap();

        let trial_quotas = TenantQuotas {
            max_active_compile_ms: Some(3_600_000),
            trial_expires_at_unix_secs: Some(1_800_000_000),
            ..TenantQuotas::starter()
        };
        let created = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("trial-co".to_string()),
                allowed_pools: vec![],
                worker_id_prefix: None,
                quotas: Some(trial_quotas),
                expires_at_unix_secs: None,
                label: "trial".to_string(),
            })
            .unwrap();
        assert_eq!(created.record.quotas, Some(trial_quotas));

        let (pol0, updated0) = store.update_tenant_quotas("trial-co", trial_quotas).unwrap();
        assert_eq!(updated0, 1);
        assert_eq!(pol0.trial_active_compile_ms, 0);

        // Simulate accumulated trial_active_compile_ms directly in SQLite.
        {
            let db = store.db.lock().unwrap();
            db.execute(
                "UPDATE tenant_policies SET trial_active_compile_ms = 123456 WHERE tenant_id = 'trial-co'",
                [],
            )
            .unwrap();
        }

        // First quota update with trial fields changed -> trial_active_compile_ms must stay 123456.
        let updated_trial = TenantQuotas {
            max_active_compile_ms: Some(7_200_000),
            trial_expires_at_unix_secs: Some(1_900_000_000),
            ..TenantQuotas::pro()
        };
        let (pol1, updated1) = store
            .update_tenant_quotas("trial-co", updated_trial)
            .unwrap();
        assert_eq!(updated1, 1);
        assert_eq!(pol1.trial_active_compile_ms, 123_456);
        assert_eq!(pol1.quotas, updated_trial);
        assert_eq!(
            store.get_tenant_policy("trial-co").unwrap().trial_active_compile_ms,
            123_456
        );
        assert_eq!(
            store
                .authenticate(created.plaintext_token.as_str(), 1000)
                .unwrap()
                .quotas(),
            Some(updated_trial)
        );

        // Second quota update clearing trial caps with None -> trial_active_compile_ms STILL preserved.
        let (pol2, updated2) = store
            .update_tenant_quotas("trial-co", TenantQuotas::pro())
            .unwrap();
        assert_eq!(updated2, 1);
        assert_eq!(pol2.trial_active_compile_ms, 123_456);
        assert_eq!(pol2.quotas, TenantQuotas::pro());
        assert_eq!(
            store.get_tenant_policy("trial-co").unwrap().trial_active_compile_ms,
            123_456
        );

        // Reload from SQLite and verify durability.
        drop(store);
        let reopened = TokenStore::open(&db_path).unwrap();
        let reloaded = reopened.get_tenant_policy("trial-co").unwrap();
        assert_eq!(reloaded.trial_active_compile_ms, 123_456);
        assert_eq!(reloaded.quotas, TenantQuotas::pro());
    }

    #[test]
    fn from_proto_normalizes_zero_trial_fields_to_none() {
        let mut proto = TenantQuotas::starter().to_proto();
        proto.max_active_compile_ms = Some(0);
        proto.trial_expires_at_unix_secs = Some(0);
        let parsed = TenantQuotas::from_proto(&proto).unwrap();
        assert_eq!(parsed.max_active_compile_ms, None);
        assert_eq!(parsed.trial_expires_at_unix_secs, None);

        proto.max_active_compile_ms = None;
        proto.trial_expires_at_unix_secs = None;
        let parsed_none = TenantQuotas::from_proto(&proto).unwrap();
        assert_eq!(parsed_none.max_active_compile_ms, None);
        assert_eq!(parsed_none.trial_expires_at_unix_secs, None);

        proto.max_active_compile_ms = Some(60_000);
        proto.trial_expires_at_unix_secs = Some(1_750_000_000);
        let parsed_set = TenantQuotas::from_proto(&proto).unwrap();
        assert_eq!(parsed_set.max_active_compile_ms, Some(60_000));
        assert_eq!(parsed_set.trial_expires_at_unix_secs, Some(1_750_000_000));

        // validate() directly rejects Some(0) and > i64::MAX.
        let zero_ms = TenantQuotas {
            max_active_compile_ms: Some(0),
            ..TenantQuotas::starter()
        };
        assert!(zero_ms.validate().is_err());

        let zero_exp = TenantQuotas {
            trial_expires_at_unix_secs: Some(0),
            ..TenantQuotas::starter()
        };
        assert!(zero_exp.validate().is_err());

        let too_big = TenantQuotas {
            max_active_compile_ms: Some((i64::MAX as u64) + 1),
            ..TenantQuotas::starter()
        };
        assert!(too_big.validate().is_err());
    }

    #[test]
    fn check_trial_limit_enforces_expiry_and_compile_cap() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("trial-limit-auth.db");
        let store = TokenStore::open(&db_path).unwrap();

        let trial_quotas = TenantQuotas {
            max_active_compile_ms: Some(10_000),
            trial_expires_at_unix_secs: Some(2_000),
            ..TenantQuotas::starter()
        };
        store.update_tenant_quotas("t1", trial_quotas).unwrap();

        // Within both deadlines.
        assert_eq!(store.check_trial_limit("t1", 5_000, 1_500), Ok(()));
        assert_eq!(
            store.live_trial_status("t1", 5_000, 1_500),
            LiveTrialStatus {
                active_compile_ms: 5_000,
                max_active_compile_ms: 10_000,
                expires_at_unix_secs: 2_000,
                limit_reached: false,
            }
        );

        // Compile cap reached via live in-flight ms.
        assert_eq!(
            store.check_trial_limit("t1", 10_000, 1_500),
            Err(TrialLimitViolation::CompileCap {
                used_ms: 10_000,
                max_ms: 10_000,
            })
        );
        assert!(store.live_trial_status("t1", 10_000, 1_500).limit_reached);

        // Expiry checked before compile cap.
        assert_eq!(
            store.check_trial_limit("t1", 10_000, 2_000),
            Err(TrialLimitViolation::Expired {
                expires_at_unix_secs: 2_000,
            })
        );
        assert!(store.live_trial_status("t1", 0, 2_000).limit_reached);

        // Upgrading to a paid plan (caps cleared) lifts limits and stops adding live_in_flight_ms.
        store.record_trial_active_compile_ms("t1", 400);
        store.update_tenant_quotas("t1", TenantQuotas::pro()).unwrap();
        assert_eq!(store.check_trial_limit("t1", 50_000, 3_000), Ok(()));
        assert_eq!(
            store.live_trial_status("t1", 50_000, 3_000),
            LiveTrialStatus {
                active_compile_ms: 400,
                max_active_compile_ms: 0,
                expires_at_unix_secs: 0,
                limit_reached: false,
            }
        );
    }

    #[test]
    fn flush_trial_active_compile_ms_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("trial-flush-auth.db");
        let store = TokenStore::open(&db_path).unwrap();

        let trial_quotas = TenantQuotas {
            max_active_compile_ms: Some(10_000),
            trial_expires_at_unix_secs: Some(2_000_000_000),
            ..TenantQuotas::starter()
        };
        store.update_tenant_quotas("t1", trial_quotas).unwrap();

        store.record_trial_active_compile_ms("t1", 250);
        store.record_trial_active_compile_ms("t1", 150);
        assert_eq!(
            store.live_trial_status("t1", 50, 1_000_000_000),
            LiveTrialStatus {
                active_compile_ms: 450,
                max_active_compile_ms: 10_000,
                expires_at_unix_secs: 2_000_000_000,
                limit_reached: false,
            }
        );

        assert_eq!(store.flush_trial_active_compile_ms().unwrap(), 1);
        store.record_trial_active_compile_ms("t1", 100);

        // update_tenant_quotas flushes pending before SQLite tx and preserves monotonic sum.
        let (pol, _) = store
            .update_tenant_quotas(
                "t1",
                TenantQuotas {
                    max_active_compile_ms: Some(20_000),
                    ..trial_quotas
                },
            )
            .unwrap();
        assert_eq!(pol.trial_active_compile_ms, 500);

        // Record another increment and rely on Drop (or reopen) to persist.
        store.record_trial_active_compile_ms("t1", 75);
        drop(store);

        let reopened = TokenStore::open(&db_path).unwrap();
        assert_eq!(
            reopened.get_tenant_policy("t1").unwrap().trial_active_compile_ms,
            575
        );
    }

    #[test]
    fn warm_tenant_namespace_validation() {
        for valid in ["legacy", "public", "org-123", "tenant_a"] {
            assert!(
                is_valid_warm_tenant_namespace(valid),
                "expected {valid:?} to be valid"
            );
        }
        let too_long = "a".repeat(MAX_TENANT_ID_BYTES + 1);
        for invalid in [
            "",
            "PUBLIC",
            "Legacy",
            "bad/slash",
            "bad space",
            too_long.as_str(),
        ] {
            assert!(
                !is_valid_warm_tenant_namespace(invalid),
                "expected {invalid:?} to be invalid"
            );
        }
    }

    #[test]
    fn tenant_quotas_scale_defaults_and_validate() {
        let q = TenantQuotas::scale();
        assert_eq!(q.fair_share_weight, 16);
        assert_eq!(q.max_concurrent_jobs, 512);
        assert_eq!(q.max_private_cas_bytes, 500 * 1024 * 1024 * 1024);
        assert_eq!(q.max_session_pin_bytes, 16 * 1024 * 1024 * 1024);
        assert_eq!(q.max_active_compile_ms, None);
        assert_eq!(q.trial_expires_at_unix_secs, None);
        assert!(q.validate().is_ok());

        let proto = q.to_proto();
        let roundtrip = TenantQuotas::from_proto(&proto).unwrap();
        assert_eq!(roundtrip, q);
    }
}
