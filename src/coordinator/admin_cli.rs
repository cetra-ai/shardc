use std::path::PathBuf;
use std::time::Duration;

use crate::cli::{TenantCommand, TokenCommand};
use crate::config::{ClientConfig, Config};
use crate::coordinator::auth::{
    AuthRole, CreateTokenParams, TenantQuotas, TokenRecord, TokenStore, now_unix_secs,
};
use crate::proto::admin_service_client::AdminServiceClient;
use crate::proto::identity_service_client::IdentityServiceClient;
use crate::proto::usage_service_client::UsageServiceClient;
use crate::proto::{
    CreateTokenRequest, GetUsageRequest, GetUsageResponse, HTTP2_CONN_WINDOW_BYTES,
    HTTP2_STREAM_WINDOW_BYTES, ListTokensRequest, MAX_GRPC_MESSAGE_BYTES,
    PurgeTenantCacheRequest, RevokeTokenRequest, RotateTokenRequest, SetTenantSuspendedRequest,
    TenantQuotasProto, TokenRole, UpdateTenantQuotasRequest, UsageBucketProto, WhoAmIRequest,
    WhoAmIResponse,
};
use crate::transport::{CoordinatorChannel, CoordinatorClientTransport, is_https_url};

const SECONDS_PER_DAY: u64 = 86_400;

/// Resolves plan defaults and per-field quota overrides for a new token.
pub fn resolve_plan_quotas(
    role: AuthRole,
    plan: Option<&str>,
    fair_share_weight: Option<u32>,
    max_concurrent_jobs: Option<u32>,
    max_private_cas_bytes: Option<u64>,
    max_session_pin_bytes: Option<u64>,
) -> anyhow::Result<Option<TenantQuotas>> {
    if role != AuthRole::Tenant {
        anyhow::ensure!(
            plan.is_none()
                && fair_share_weight.is_none()
                && max_concurrent_jobs.is_none()
                && max_private_cas_bytes.is_none()
                && max_session_pin_bytes.is_none(),
            "--plan and quota override flags are only valid for role 'tenant', not '{}'",
            role.as_str()
        );
        return Ok(None);
    }

    let mut quotas = match plan.map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("starter") => TenantQuotas::starter(),
        Some("pro") => TenantQuotas::pro(),
        Some("scale") => TenantQuotas::scale(),
        Some(other) => anyhow::bail!("unknown plan {other:?}; expected starter, pro, or scale"),
    };
    if let Some(w) = fair_share_weight {
        quotas.fair_share_weight = w;
    }
    if let Some(j) = max_concurrent_jobs {
        quotas.max_concurrent_jobs = j;
    }
    if let Some(c) = max_private_cas_bytes {
        quotas.max_private_cas_bytes = c;
    }
    if let Some(p) = max_session_pin_bytes {
        quotas.max_session_pin_bytes = p;
    }
    quotas.validate()?;
    Ok(Some(quotas))
}

fn resolve_expires_at_from(now: u64, expires_in_days: Option<u64>) -> anyhow::Result<Option<u64>> {
    let Some(days) = expires_in_days else {
        return Ok(None);
    };
    anyhow::ensure!(days >= 1, "--expires-in-days must be >= 1");
    let secs = days
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| anyhow::anyhow!("--expires-in-days overflows u64"))?;
    let exp = now
        .checked_add(secs)
        .ok_or_else(|| anyhow::anyhow!("--expires-in-days overflows UNIX timestamp"))?;
    anyhow::ensure!(
        exp <= i64::MAX as u64,
        "--expires-in-days exceeds maximum supported timestamp (i64::MAX)"
    );
    Ok(Some(exp))
}

fn resolve_expires_at_unix_secs(expires_in_days: Option<u64>) -> anyhow::Result<Option<u64>> {
    resolve_expires_at_from(now_unix_secs(), expires_in_days)
}

pub async fn connect_coordinator_channel(client_cfg: &ClientConfig) -> anyhow::Result<CoordinatorChannel> {
    let transport = CoordinatorClientTransport::from_client_config(client_cfg)?;
    let connect_timeout = if is_https_url(&client_cfg.coordinator_url) {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(5)
    };
    transport
        .connect_channel(
            &client_cfg.coordinator_url,
            connect_timeout,
            Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)),
        )
        .await
}

enum TokenBackend {
    Local {
        auth_db_path: PathBuf,
    },
    Remote {
        client: AdminServiceClient<CoordinatorChannel>,
    },
}

fn build_remote_client_config(
    config: &Config,
    coordinator: String,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
) -> ClientConfig {
    let mut cfg = config.client.clone();
    cfg.coordinator_url = coordinator;
    if let Some(ca) = tls_ca_cert {
        cfg.tls_ca_cert = Some(ca);
    }
    if let Some(tf) = auth_token_file {
        // Explicit --auth-token-file must override SHARDC_AUTH_TOKEN from env.
        cfg.auth_token_file = Some(tf);
        cfg.auth_token_env = None;
    }
    cfg
}

async fn resolve_token_backend(
    config: &Config,
    auth_db: Option<PathBuf>,
    coordinator: Option<String>,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
) -> anyhow::Result<TokenBackend> {
    anyhow::ensure!(
        !(coordinator.is_some() && auth_db.is_some()),
        "--coordinator and --auth-db are mutually exclusive"
    );
    match coordinator {
        Some(coord_url) => {
            let client_cfg =
                build_remote_client_config(config, coord_url, tls_ca_cert, auth_token_file);
            let channel = connect_coordinator_channel(&client_cfg).await?;
            let client = AdminServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
            Ok(TokenBackend::Remote { client })
        }
        None => Ok(TokenBackend::Local {
            auth_db_path: auth_db.unwrap_or_else(|| config.coordinator_auth_db_path()),
        }),
    }
}

async fn connect_remote_admin_client(
    config: &Config,
    coordinator: Option<String>,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
) -> anyhow::Result<AdminServiceClient<CoordinatorChannel>> {
    let coord_url = coordinator.unwrap_or_else(|| config.client.coordinator_url.clone());
    let client_cfg = build_remote_client_config(config, coord_url, tls_ca_cert, auth_token_file);
    let channel = connect_coordinator_channel(&client_cfg).await?;
    Ok(AdminServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES))
}

#[derive(Debug, serde::Serialize)]
struct PurgeTenantCacheJson {
    tenant_id: String,
    rust_action_entries_deleted: u64,
    c_action_entries_deleted: u64,
    dtlto_object_entries_deleted: u64,
    cas_visibility_entries_removed: u64,
    cas_bytes_reclaimed: u64,
    local_cas_blobs_deleted: u64,
    s3_blobs_queued: u64,
    skipped_pinned_blobs: u64,
}

#[derive(Debug, serde::Serialize)]
struct TenantQuotasJson {
    fair_share_weight: u32,
    max_concurrent_jobs: u32,
    max_private_cas_bytes: u64,
    max_session_pin_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_active_compile_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trial_expires_at_unix_secs: Option<u64>,
}

impl From<&TenantQuotas> for TenantQuotasJson {
    fn from(q: &TenantQuotas) -> Self {
        Self {
            fair_share_weight: q.fair_share_weight,
            max_concurrent_jobs: q.max_concurrent_jobs,
            max_private_cas_bytes: q.max_private_cas_bytes,
            max_session_pin_bytes: q.max_session_pin_bytes,
            max_active_compile_ms: q.max_active_compile_ms,
            trial_expires_at_unix_secs: q.trial_expires_at_unix_secs,
        }
    }
}

impl From<&TenantQuotasProto> for TenantQuotasJson {
    fn from(q: &TenantQuotasProto) -> Self {
        Self {
            fair_share_weight: q.fair_share_weight,
            max_concurrent_jobs: q.max_concurrent_jobs,
            max_private_cas_bytes: q.max_private_cas_bytes,
            max_session_pin_bytes: q.max_session_pin_bytes,
            max_active_compile_ms: q.max_active_compile_ms.filter(|&v| v > 0),
            trial_expires_at_unix_secs: q.trial_expires_at_unix_secs.filter(|&v| v > 0),
        }
    }
}

#[derive(serde::Serialize)]
struct UsageBucketJson {
    bucket_start_unix_secs: u64,
    jobs_executed: u64,
    jobs_failed: u64,
    remote_cpu_ms: u64,
    remote_wall_ms: u64,
    private_ac_hits: u64,
    public_ac_hits: u64,
    ac_misses: u64,
    c_ac_hits: u64,
    c_ac_misses: u64,
    cas_upload_bytes: u64,
    cas_download_bytes: u64,
    peak_private_cas_bytes: u64,
    active_compile_ms: u64,
}

impl From<&UsageBucketProto> for UsageBucketJson {
    fn from(b: &UsageBucketProto) -> Self {
        Self {
            bucket_start_unix_secs: b.bucket_start_unix_secs,
            jobs_executed: b.jobs_executed,
            jobs_failed: b.jobs_failed,
            remote_cpu_ms: b.remote_cpu_ms,
            remote_wall_ms: b.remote_wall_ms,
            private_ac_hits: b.private_ac_hits,
            public_ac_hits: b.public_ac_hits,
            ac_misses: b.ac_misses,
            c_ac_hits: b.c_ac_hits,
            c_ac_misses: b.c_ac_misses,
            cas_upload_bytes: b.cas_upload_bytes,
            cas_download_bytes: b.cas_download_bytes,
            peak_private_cas_bytes: b.peak_private_cas_bytes,
            active_compile_ms: b.active_compile_ms,
        }
    }
}

#[derive(serde::Serialize)]
struct UsageResponseJson {
    tenant_id: String,
    totals: UsageBucketJson,
    buckets: Vec<UsageBucketJson>,
    current_private_cas_bytes: u64,
    current_private_cas_blobs: u64,
    current_session_pinned_bytes: u64,
    current_active_jobs: u32,
    quotas: Option<TenantQuotasJson>,
    trial_active_compile_ms: u64,
    trial_max_active_compile_ms: u64,
    trial_expires_at_unix_secs: u64,
    trial_limit_reached: bool,
}

#[derive(Debug, serde::Serialize)]
struct TokenRecordJson {
    token_id: String,
    role: String,
    tenant_id: Option<String>,
    allowed_pools: Vec<String>,
    worker_id_prefix: Option<String>,
    quotas: Option<TenantQuotasJson>,
    created_at_unix_secs: u64,
    expires_at_unix_secs: Option<u64>,
    revoked_at_unix_secs: Option<u64>,
    label: String,
    token_hint: String,
    last_used_unix_secs: Option<u64>,
}

impl From<&TokenRecord> for TokenRecordJson {
    fn from(r: &TokenRecord) -> Self {
        Self {
            token_id: r.token_id.clone(),
            role: r.role.as_str().to_string(),
            tenant_id: r.tenant_id.clone(),
            allowed_pools: r.allowed_pools.clone(),
            worker_id_prefix: r.worker_id_prefix.clone(),
            quotas: r.quotas.as_ref().map(TenantQuotasJson::from),
            created_at_unix_secs: r.created_at_unix_secs,
            expires_at_unix_secs: r.expires_at_unix_secs,
            revoked_at_unix_secs: r.revoked_at_unix_secs,
            label: r.label.clone(),
            token_hint: r.token_hint.clone(),
            last_used_unix_secs: r.last_used_unix_secs,
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct UpdateTenantQuotasJson {
    tenant_id: String,
    quotas: TenantQuotasJson,
    updated_active_tokens: u64,
    suspended: bool,
}

#[derive(Debug, serde::Serialize)]
struct SetTenantSuspendedJson {
    tenant_id: String,
    suspended: bool,
    canceled_waiters: u64,
    released_session_leases: u64,
}

#[derive(serde::Serialize)]
struct CreatedTokenJson {
    record: TokenRecordJson,
    plaintext_token: String,
}

#[derive(Debug, serde::Serialize)]
struct ListTokensJson {
    tokens: Vec<TokenRecordJson>,
}

#[derive(Debug, serde::Serialize)]
struct RevokeTokenJson {
    token_id: String,
    revoked: bool,
}

fn format_created_token(record: &TokenRecord, plaintext_token: &str) -> String {
    use std::fmt::Write;
    let tenant_id = record.tenant_id.as_deref().unwrap_or("(none)");
    let pools = if record.allowed_pools.is_empty() {
        "(none)".to_string()
    } else {
        record.allowed_pools.join(", ")
    };
    let label = if record.label.is_empty() {
        "(none)"
    } else {
        record.label.as_str()
    };

    let mut out = String::new();
    let _ = writeln!(out, "Token ID: {}", record.token_id);
    let _ = writeln!(out, "Role: {}", record.role.as_str());
    let _ = writeln!(out, "Tenant ID: {tenant_id}");
    let _ = writeln!(out, "Allowed pools: {pools}");
    if let Some(prefix) = &record.worker_id_prefix {
        let _ = writeln!(out, "Worker ID prefix: {prefix}");
    }
    if let Some(q) = &record.quotas {
        let _ = writeln!(out, "Max concurrent jobs: {}", q.max_concurrent_jobs);
        let _ = writeln!(out, "Fair-share weight: {}", q.fair_share_weight);
    }
    let _ = writeln!(out, "Label: {label}");
    let _ = writeln!(out, "Plaintext token: {plaintext_token}");
    out
}

fn format_token_list(tokens: &[TokenRecord]) -> String {
    use std::fmt::Write;
    if tokens.is_empty() {
        return "No tokens found.\n".to_string();
    }
    let now = now_unix_secs();
    let mut out = String::new();
    for t in tokens {
        let status = if t.revoked_at_unix_secs.is_some() {
            "revoked"
        } else if t.expires_at_unix_secs.is_some_and(|exp| now >= exp) {
            "expired"
        } else {
            "active"
        };
        let tenant = t.tenant_id.as_deref().unwrap_or("-");
        let pools = if t.allowed_pools.is_empty() {
            "-".to_string()
        } else {
            t.allowed_pools.join(",")
        };
        let label = if t.label.is_empty() { "-" } else { t.label.as_str() };
        let _ = writeln!(
            out,
            "{}  role={}  status={}  tenant={}  pools={}  label={}",
            t.token_id,
            t.role.as_str(),
            status,
            tenant,
            pools,
            label
        );
    }
    out
}

fn print_created_or_rotated(
    record: &TokenRecord,
    plaintext_token: &str,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        let payload = CreatedTokenJson {
            record: TokenRecordJson::from(record),
            plaintext_token: plaintext_token.to_string(),
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        print!("{}", format_created_token(record, plaintext_token));
    }
    Ok(())
}

/// Executes `shardc token <create|list|revoke|rotate>` against either a local `auth.db`
/// or a live remote Coordinator `AdminService`.
pub async fn run_token_command(config: &Config, action: TokenCommand) -> anyhow::Result<()> {
    match action {
        TokenCommand::Create {
            role,
            tenant_id,
            pools,
            worker_id_prefix,
            plan,
            fair_share_weight,
            max_concurrent_jobs,
            max_private_cas_bytes,
            max_session_pin_bytes,
            expires_in_days,
            label,
            auth_db,
            coordinator,
            tls_ca_cert,
            auth_token_file,
            json,
        } => {
            let role = AuthRole::parse(&role)?;
            anyhow::ensure!(
                role != AuthRole::Legacy,
                "cannot create persistent token with role 'legacy'"
            );
            let quotas = if role == AuthRole::Tenant
                && plan.is_none()
                && fair_share_weight.is_none()
                && max_concurrent_jobs.is_none()
                && max_private_cas_bytes.is_none()
                && max_session_pin_bytes.is_none()
            {
                None
            } else {
                resolve_plan_quotas(
                    role,
                    plan.as_deref(),
                    fair_share_weight,
                    max_concurrent_jobs,
                    max_private_cas_bytes,
                    max_session_pin_bytes,
                )?
            };
            let expires_at_unix_secs = resolve_expires_at_unix_secs(expires_in_days)?;

            let backend = resolve_token_backend(
                config,
                auth_db,
                coordinator,
                tls_ca_cert,
                auth_token_file,
            )
            .await?;

            let (record, plaintext_token) = match backend {
                TokenBackend::Local { auth_db_path } => {
                    tokio::task::spawn_blocking(move || -> anyhow::Result<(TokenRecord, String)> {
                        let store = TokenStore::open(&auth_db_path)?;
                        let created = store.create_token(CreateTokenParams {
                            role,
                            tenant_id,
                            allowed_pools: pools,
                            worker_id_prefix,
                            quotas,
                            expires_at_unix_secs,
                            label,
                        })?;
                        Ok((
                            created.record,
                            created.plaintext_token.as_str().to_string(),
                        ))
                    })
                    .await??
                }
                TokenBackend::Remote { mut client } => {
                    let resp = client
                        .create_token(CreateTokenRequest {
                            role: role.to_proto() as i32,
                            tenant_id: tenant_id.unwrap_or_default(),
                            allowed_pools: pools,
                            worker_id_prefix,
                            quotas: quotas.as_ref().map(TenantQuotas::to_proto),
                            expires_at_unix_secs,
                            label,
                        })
                        .await?
                        .into_inner();
                    let record_proto = resp.record.ok_or_else(|| {
                        anyhow::anyhow!("coordinator CreateToken response missing record")
                    })?;
                    (TokenRecord::from_proto(&record_proto)?, resp.plaintext_token)
                }
            };
            print_created_or_rotated(&record, &plaintext_token, json)?;
        }
        TokenCommand::List {
            include_revoked,
            tenant_id,
            role,
            auth_db,
            coordinator,
            tls_ca_cert,
            auth_token_file,
            json,
        } => {
            let role_filter = role.as_deref().map(AuthRole::parse).transpose()?;
            anyhow::ensure!(
                role_filter != Some(AuthRole::Legacy),
                "legacy role is not valid for stored tokens"
            );

            let backend = resolve_token_backend(
                config,
                auth_db,
                coordinator,
                tls_ca_cert,
                auth_token_file,
            )
            .await?;

            let tokens = match backend {
                TokenBackend::Local { auth_db_path } => {
                    tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<TokenRecord>> {
                        let store = TokenStore::open(&auth_db_path)?;
                        Ok(store.list_tokens(
                            include_revoked,
                            tenant_id.as_deref(),
                            role_filter,
                        )?)
                    })
                    .await??
                }
                TokenBackend::Remote { mut client } => {
                    let resp = client
                        .list_tokens(ListTokensRequest {
                            include_revoked,
                            tenant_id,
                            role: role_filter.map(|r| r.to_proto() as i32),
                        })
                        .await?
                        .into_inner();
                    resp.tokens
                        .iter()
                        .map(TokenRecord::from_proto)
                        .collect::<anyhow::Result<Vec<_>>>()?
                }
            };

            if json {
                let payload = ListTokensJson {
                    tokens: tokens.iter().map(TokenRecordJson::from).collect(),
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                print!("{}", format_token_list(&tokens));
            }
        }
        TokenCommand::Revoke {
            token_id,
            auth_db,
            coordinator,
            tls_ca_cert,
            auth_token_file,
            json,
        } => {
            anyhow::ensure!(!token_id.is_empty(), "token_id must not be empty");
            let backend = resolve_token_backend(
                config,
                auth_db,
                coordinator,
                tls_ca_cert,
                auth_token_file,
            )
            .await?;

            let revoked = match backend {
                TokenBackend::Local { auth_db_path } => {
                    let id = token_id.clone();
                    tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
                        let store = TokenStore::open(&auth_db_path)?;
                        Ok(store.revoke_token(&id)?)
                    })
                    .await??
                }
                TokenBackend::Remote { mut client } => {
                    client
                        .revoke_token(RevokeTokenRequest {
                            token_id: token_id.clone(),
                        })
                        .await?
                        .into_inner()
                        .revoked
                }
            };

            if json {
                let payload = RevokeTokenJson { token_id, revoked };
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if revoked {
                println!("Revoked token {token_id}");
            } else {
                println!("Token {token_id} was not found or already revoked");
            }
        }
        TokenCommand::Rotate {
            token_id,
            expires_in_days,
            auth_db,
            coordinator,
            tls_ca_cert,
            auth_token_file,
            json,
        } => {
            anyhow::ensure!(!token_id.is_empty(), "token_id must not be empty");
            let expires_at_unix_secs = resolve_expires_at_unix_secs(expires_in_days)?;
            let backend = resolve_token_backend(
                config,
                auth_db,
                coordinator,
                tls_ca_cert,
                auth_token_file,
            )
            .await?;

            let (record, plaintext_token) = match backend {
                TokenBackend::Local { auth_db_path } => {
                    tokio::task::spawn_blocking(move || -> anyhow::Result<(TokenRecord, String)> {
                        let store = TokenStore::open(&auth_db_path)?;
                        let rotated = store.rotate_token(&token_id, expires_at_unix_secs)?;
                        Ok((
                            rotated.record,
                            rotated.plaintext_token.as_str().to_string(),
                        ))
                    })
                    .await??
                }
                TokenBackend::Remote { mut client } => {
                    let resp = client
                        .rotate_token(RotateTokenRequest {
                            token_id,
                            expires_at_unix_secs,
                        })
                        .await?
                        .into_inner();
                    let record_proto = resp.record.ok_or_else(|| {
                        anyhow::anyhow!("coordinator RotateToken response missing record")
                    })?;
                    (TokenRecord::from_proto(&record_proto)?, resp.plaintext_token)
                }
            };
            print_created_or_rotated(&record, &plaintext_token, json)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_tenant_suspended_command(
    config: &Config,
    tenant_id: String,
    suspended: bool,
    auth_db: Option<PathBuf>,
    coordinator: Option<String>,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
    json: bool,
) -> anyhow::Result<()> {
    let backend = resolve_token_backend(
        config,
        auth_db,
        coordinator,
        tls_ca_cert,
        auth_token_file,
    )
    .await?;

    let payload = match backend {
        TokenBackend::Local { auth_db_path } => {
            tokio::task::spawn_blocking(move || -> anyhow::Result<SetTenantSuspendedJson> {
                let store = TokenStore::open(&auth_db_path)?;
                let policy = store.set_tenant_suspended(&tenant_id, suspended)?;
                Ok(SetTenantSuspendedJson {
                    tenant_id: policy.tenant_id,
                    suspended: policy.suspended,
                    canceled_waiters: 0,
                    released_session_leases: 0,
                })
            })
            .await??
        }
        TokenBackend::Remote { mut client } => {
            let resp = client
                .set_tenant_suspended(SetTenantSuspendedRequest {
                    tenant_id,
                    suspended,
                })
                .await?
                .into_inner();
            SetTenantSuspendedJson {
                tenant_id: resp.tenant_id,
                suspended: resp.suspended,
                canceled_waiters: resp.canceled_waiters,
                released_session_leases: resp.released_session_leases,
            }
        }
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "Tenant {}: suspended={}, canceled_waiters={}, released_session_leases={}",
            payload.tenant_id,
            payload.suspended,
            payload.canceled_waiters,
            payload.released_session_leases
        );
    }
    Ok(())
}

/// Executes `shardc tenant <set-quotas|suspend|resume>` against either a local `auth.db`
/// or a live remote Coordinator `AdminService`.
pub async fn run_tenant_command(config: &Config, action: TenantCommand) -> anyhow::Result<()> {
    match action {
        TenantCommand::SetQuotas {
            tenant_id,
            plan,
            fair_share_weight,
            max_concurrent_jobs,
            max_private_cas_bytes,
            max_session_pin_bytes,
            auth_db,
            coordinator,
            tls_ca_cert,
            auth_token_file,
            json,
        } => {
            let quotas = resolve_plan_quotas(
                AuthRole::Tenant,
                plan.as_deref(),
                fair_share_weight,
                max_concurrent_jobs,
                max_private_cas_bytes,
                max_session_pin_bytes,
            )?
            .ok_or_else(|| anyhow::anyhow!("failed to resolve tenant quotas"))?;

            let backend = resolve_token_backend(
                config,
                auth_db,
                coordinator,
                tls_ca_cert,
                auth_token_file,
            )
            .await?;

            let payload = match backend {
                TokenBackend::Local { auth_db_path } => {
                    tokio::task::spawn_blocking(move || -> anyhow::Result<UpdateTenantQuotasJson> {
                        let store = TokenStore::open(&auth_db_path)?;
                        let (policy, updated_active_tokens) =
                            store.update_tenant_quotas(&tenant_id, quotas)?;
                        Ok(UpdateTenantQuotasJson {
                            tenant_id: policy.tenant_id,
                            quotas: TenantQuotasJson::from(&policy.quotas),
                            updated_active_tokens,
                            suspended: policy.suspended,
                        })
                    })
                    .await??
                }
                TokenBackend::Remote { mut client } => {
                    let resp = client
                        .update_tenant_quotas(UpdateTenantQuotasRequest {
                            tenant_id,
                            quotas: Some(quotas.to_proto()),
                        })
                        .await?
                        .into_inner();
                    let quotas_proto = resp.quotas.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("coordinator UpdateTenantQuotas response missing quotas")
                    })?;
                    UpdateTenantQuotasJson {
                        tenant_id: resp.tenant_id,
                        quotas: TenantQuotasJson::from(quotas_proto),
                        updated_active_tokens: resp.updated_active_tokens,
                        suspended: resp.suspended,
                    }
                }
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "Updated quotas for tenant {}: weight={}, max_jobs={}, max_private_cas_bytes={}, max_session_pin_bytes={}, updated_active_tokens={}, suspended={}",
                    payload.tenant_id,
                    payload.quotas.fair_share_weight,
                    payload.quotas.max_concurrent_jobs,
                    payload.quotas.max_private_cas_bytes,
                    payload.quotas.max_session_pin_bytes,
                    payload.updated_active_tokens,
                    payload.suspended
                );
            }
            Ok(())
        }
        TenantCommand::Suspend {
            tenant_id,
            auth_db,
            coordinator,
            tls_ca_cert,
            auth_token_file,
            json,
        } => {
            run_tenant_suspended_command(
                config,
                tenant_id,
                true,
                auth_db,
                coordinator,
                tls_ca_cert,
                auth_token_file,
                json,
            )
            .await
        }
        TenantCommand::Resume {
            tenant_id,
            auth_db,
            coordinator,
            tls_ca_cert,
            auth_token_file,
            json,
        } => {
            run_tenant_suspended_command(
                config,
                tenant_id,
                false,
                auth_db,
                coordinator,
                tls_ca_cert,
                auth_token_file,
                json,
            )
            .await
        }
        TenantCommand::PurgeCache {
            tenant_id,
            coordinator,
            tls_ca_cert,
            auth_token_file,
            json,
        } => {
            let tid = tenant_id.trim();
            anyhow::ensure!(!tid.is_empty(), "--tenant-id must not be empty");
            let mut client = connect_remote_admin_client(
                config,
                coordinator,
                tls_ca_cert,
                auth_token_file,
            )
            .await?;
            let resp = client
                .purge_tenant_cache(PurgeTenantCacheRequest {
                    tenant_id: tid.to_string(),
                })
                .await?
                .into_inner();
            let payload = PurgeTenantCacheJson {
                tenant_id: resp.tenant_id,
                rust_action_entries_deleted: resp.rust_action_entries_deleted,
                c_action_entries_deleted: resp.c_action_entries_deleted,
                dtlto_object_entries_deleted: resp.dtlto_object_entries_deleted,
                cas_visibility_entries_removed: resp.cas_visibility_entries_removed,
                cas_bytes_reclaimed: resp.cas_bytes_reclaimed,
                local_cas_blobs_deleted: resp.local_cas_blobs_deleted,
                s3_blobs_queued: resp.s3_blobs_queued,
                skipped_pinned_blobs: resp.skipped_pinned_blobs,
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "Purged cache for tenant {}: rust_ac={}, c_ac={}, dtlto_ac={}, cas_visibility={}, cas_bytes_reclaimed={}, local_cas_blobs={}, s3_blobs_queued={}, skipped_pinned={}",
                    payload.tenant_id,
                    payload.rust_action_entries_deleted,
                    payload.c_action_entries_deleted,
                    payload.dtlto_object_entries_deleted,
                    payload.cas_visibility_entries_removed,
                    payload.cas_bytes_reclaimed,
                    payload.local_cas_blobs_deleted,
                    payload.s3_blobs_queued,
                    payload.skipped_pinned_blobs
                );
            }
            Ok(())
        }
    }
}

/// Formats a `WhoAmIResponse` into deterministic human-readable lines.
pub fn format_whoami_response(resp: &WhoAmIResponse) -> String {
    use std::fmt::Write;
    let role_str = TokenRole::try_from(resp.role)
        .ok()
        .and_then(|r| AuthRole::from_proto(r).ok())
        .map(AuthRole::as_str)
        .unwrap_or("unknown");
    let token_id = if resp.token_id.is_empty() {
        "(none)"
    } else {
        resp.token_id.as_str()
    };
    let tenant_id = if resp.tenant_id.is_empty() {
        "(none)"
    } else {
        resp.tenant_id.as_str()
    };
    let pools = if resp.allowed_pools.is_empty() {
        "(none)".to_string()
    } else {
        resp.allowed_pools.join(", ")
    };

    let mut out = String::new();
    let _ = writeln!(out, "Role: {role_str}");
    let _ = writeln!(out, "Token ID: {token_id}");
    let _ = writeln!(out, "Tenant ID: {tenant_id}");
    let _ = writeln!(out, "Allowed pools: {pools}");
    if let Some(quotas) = &resp.quotas {
        let _ = writeln!(out, "Max concurrent jobs: {}", quotas.max_concurrent_jobs);
        let _ = writeln!(out, "Fair-share weight: {}", quotas.fair_share_weight);
    }
    let _ = writeln!(out, "Multi-tenant: {}", resp.multi_tenant);
    let _ = writeln!(out, "ActionKey version: {}", resp.action_key_version);
    if resp.trial_max_active_compile_ms > 0
        || resp.trial_expires_at_unix_secs > 0
        || resp.trial_limit_reached
    {
        let _ = writeln!(
            out,
            "Trial: active_compile_ms={}, max_active_compile_ms={}, expires_at_unix_secs={}, limit_reached={}",
            resp.trial_active_compile_ms,
            resp.trial_max_active_compile_ms,
            resp.trial_expires_at_unix_secs,
            resp.trial_limit_reached
        );
    }
    if resp.suspended {
        let _ = writeln!(out, "Suspended: true");
    }
    out
}

/// Queries `IdentityService::WhoAmI` on the configured Coordinator and prints caller identity details.
pub async fn run_whoami(config: &Config) -> anyhow::Result<()> {
    let channel = connect_coordinator_channel(&config.client).await?;
    let mut client = IdentityServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let resp = client.who_am_i(WhoAmIRequest {}).await?.into_inner();
    print!("{}", format_whoami_response(&resp));
    Ok(())
}

fn resolve_usage_query_params(
    now: u64,
    days: Option<u64>,
) -> anyhow::Result<(Option<u64>, Option<u64>, u32)> {
    let days = days.unwrap_or(7);
    anyhow::ensure!(
        (1..=90).contains(&days),
        "--days must be between 1 and 90, got {days}"
    );
    let from_unix_secs = Some(now.saturating_sub(days * SECONDS_PER_DAY));
    let limit_buckets = (days * 24) as u32;
    Ok((from_unix_secs, None, limit_buckets))
}

/// Formats a `GetUsageResponse` into deterministic human-readable lines.
pub fn format_usage_response(resp: &GetUsageResponse) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let tenant_id = if resp.tenant_id.is_empty() {
        "(none)"
    } else {
        resp.tenant_id.as_str()
    };
    let _ = writeln!(out, "Tenant ID: {tenant_id}");
    let _ = writeln!(out, "Current active jobs: {}", resp.current_active_jobs);
    let _ = writeln!(
        out,
        "Current private CAS: {} bytes ({} blobs)",
        resp.current_private_cas_bytes, resp.current_private_cas_blobs
    );
    let _ = writeln!(
        out,
        "Current session pinned: {} bytes",
        resp.current_session_pinned_bytes
    );
    if let Some(q) = &resp.quotas {
        let _ = writeln!(
            out,
            "Quotas: weight={}, max_jobs={}, max_private_cas_bytes={}, max_session_pin_bytes={}",
            q.fair_share_weight,
            q.max_concurrent_jobs,
            q.max_private_cas_bytes,
            q.max_session_pin_bytes
        );
    }
    if resp.trial_max_active_compile_ms > 0
        || resp.trial_expires_at_unix_secs > 0
        || resp.trial_limit_reached
    {
        let _ = writeln!(
            out,
            "Trial: active_compile_ms={}, max_active_compile_ms={}, expires_at_unix_secs={}, limit_reached={}",
            resp.trial_active_compile_ms,
            resp.trial_max_active_compile_ms,
            resp.trial_expires_at_unix_secs,
            resp.trial_limit_reached
        );
    }
    if let Some(t) = &resp.totals {
        let _ = writeln!(
            out,
            "Jobs executed: {} (failed: {})",
            t.jobs_executed, t.jobs_failed
        );
        let _ = writeln!(
            out,
            "Remote CPU: {} ms (wall: {} ms)",
            t.remote_cpu_ms, t.remote_wall_ms
        );
        if t.active_compile_ms > 0 {
            let _ = writeln!(out, "Active compile: {} ms", t.active_compile_ms);
        }
        let _ = writeln!(
            out,
            "Action cache: {} private hits, {} public hits, {} misses, C-AC: {} hits / {} misses",
            t.private_ac_hits, t.public_ac_hits, t.ac_misses, t.c_ac_hits, t.c_ac_misses
        );
        let _ = writeln!(
            out,
            "CAS transfer: {} uploaded bytes, {} downloaded bytes",
            t.cas_upload_bytes, t.cas_download_bytes
        );
        let _ = writeln!(out, "Peak private CAS: {} bytes", t.peak_private_cas_bytes);
    }
    let _ = writeln!(out, "Hourly buckets: {}", resp.buckets.len());
    for b in &resp.buckets {
        let _ = writeln!(
            out,
            "  bucket={}  jobs={}  failed={}  cpu_ms={}  wall_ms={}  ac_priv={}  ac_pub={}  ac_miss={}  c_ac_hits={} c_ac_misses={}  up_bytes={}  down_bytes={}  peak_cas={}",
            b.bucket_start_unix_secs,
            b.jobs_executed,
            b.jobs_failed,
            b.remote_cpu_ms,
            b.remote_wall_ms,
            b.private_ac_hits,
            b.public_ac_hits,
            b.ac_misses,
            b.c_ac_hits,
            b.c_ac_misses,
            b.cas_upload_bytes,
            b.cas_download_bytes,
            b.peak_private_cas_bytes,
        );
    }
    out
}

fn usage_response_to_json(resp: &GetUsageResponse) -> UsageResponseJson {
    let totals = resp
        .totals
        .as_ref()
        .map(UsageBucketJson::from)
        .unwrap_or_else(|| UsageBucketJson::from(&UsageBucketProto::default()));
    UsageResponseJson {
        tenant_id: resp.tenant_id.clone(),
        totals,
        buckets: resp.buckets.iter().map(UsageBucketJson::from).collect(),
        current_private_cas_bytes: resp.current_private_cas_bytes,
        current_private_cas_blobs: resp.current_private_cas_blobs,
        current_session_pinned_bytes: resp.current_session_pinned_bytes,
        current_active_jobs: resp.current_active_jobs,
        quotas: resp.quotas.as_ref().map(TenantQuotasJson::from),
        trial_active_compile_ms: resp.trial_active_compile_ms,
        trial_max_active_compile_ms: resp.trial_max_active_compile_ms,
        trial_expires_at_unix_secs: resp.trial_expires_at_unix_secs,
        trial_limit_reached: resp.trial_limit_reached,
    }
}

/// Queries `UsageService::GetUsage` on the configured Coordinator and prints usage rollups.
pub async fn run_usage(
    config: &Config,
    tenant_id: Option<String>,
    days: Option<u64>,
    json: bool,
) -> anyhow::Result<()> {
    let (from_unix_secs, to_unix_secs, limit_buckets) =
        resolve_usage_query_params(now_unix_secs(), days)?;
    let channel = connect_coordinator_channel(&config.client).await?;
    let mut client = UsageServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let resp = client
        .get_usage(GetUsageRequest {
            tenant_id,
            from_unix_secs,
            to_unix_secs,
            limit_buckets,
        })
        .await?
        .into_inner();

    if json {
        let payload = usage_response_to_json(&resp);
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        print!("{}", format_usage_response(&resp));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::auth::{
        PRO_FAIR_SHARE_WEIGHT, PRO_MAX_CONCURRENT_JOBS, PRO_MAX_PRIVATE_CAS_BYTES,
        PRO_MAX_SESSION_PIN_BYTES, SCALE_FAIR_SHARE_WEIGHT, SCALE_MAX_CONCURRENT_JOBS,
        SCALE_MAX_PRIVATE_CAS_BYTES, SCALE_MAX_SESSION_PIN_BYTES, STARTER_FAIR_SHARE_WEIGHT,
        STARTER_MAX_CONCURRENT_JOBS, STARTER_MAX_PRIVATE_CAS_BYTES, STARTER_MAX_SESSION_PIN_BYTES,
    };
    use crate::transport::AuthTokenSecret;

    #[test]
    fn resolve_plan_quotas_applies_starter_pro_and_overrides() {
        let starter_default =
            resolve_plan_quotas(AuthRole::Tenant, None, None, None, None, None)
                .unwrap()
                .unwrap();
        assert_eq!(starter_default.fair_share_weight, STARTER_FAIR_SHARE_WEIGHT);
        assert_eq!(
            starter_default.max_concurrent_jobs,
            STARTER_MAX_CONCURRENT_JOBS
        );
        assert_eq!(
            starter_default.max_private_cas_bytes,
            STARTER_MAX_PRIVATE_CAS_BYTES
        );
        assert_eq!(
            starter_default.max_session_pin_bytes,
            STARTER_MAX_SESSION_PIN_BYTES
        );

        let starter_explicit =
            resolve_plan_quotas(AuthRole::Tenant, Some("Starter"), None, None, None, None)
                .unwrap()
                .unwrap();
        assert_eq!(starter_explicit, starter_default);

        let pro = resolve_plan_quotas(AuthRole::Tenant, Some("pro"), None, None, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(pro.fair_share_weight, PRO_FAIR_SHARE_WEIGHT);
        assert_eq!(pro.max_concurrent_jobs, PRO_MAX_CONCURRENT_JOBS);
        assert_eq!(pro.max_private_cas_bytes, PRO_MAX_PRIVATE_CAS_BYTES);
        assert_eq!(pro.max_session_pin_bytes, PRO_MAX_SESSION_PIN_BYTES);

        let scale = resolve_plan_quotas(AuthRole::Tenant, Some("scale"), None, None, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(scale.fair_share_weight, SCALE_FAIR_SHARE_WEIGHT);
        assert_eq!(scale.max_concurrent_jobs, SCALE_MAX_CONCURRENT_JOBS);
        assert_eq!(scale.max_private_cas_bytes, SCALE_MAX_PRIVATE_CAS_BYTES);
        assert_eq!(scale.max_session_pin_bytes, SCALE_MAX_SESSION_PIN_BYTES);

        let scale_title =
            resolve_plan_quotas(AuthRole::Tenant, Some("Scale"), None, None, None, None)
                .unwrap()
                .unwrap();
        assert_eq!(scale_title, scale);

        let overridden = resolve_plan_quotas(
            AuthRole::Tenant,
            Some("pro"),
            Some(8),
            Some(64),
            Some(50 * 1024 * 1024 * 1024),
            Some(1024 * 1024 * 1024),
        )
        .unwrap()
        .unwrap();
        assert_eq!(overridden.fair_share_weight, 8);
        assert_eq!(overridden.max_concurrent_jobs, 64);
        assert_eq!(overridden.max_private_cas_bytes, 50 * 1024 * 1024 * 1024);
        assert_eq!(overridden.max_session_pin_bytes, 1024 * 1024 * 1024);

        let scale_overridden = resolve_plan_quotas(
            AuthRole::Tenant,
            Some("scale"),
            Some(32),
            Some(256),
            Some(250 * 1024 * 1024 * 1024),
            Some(8 * 1024 * 1024 * 1024),
        )
        .unwrap()
        .unwrap();
        assert_eq!(scale_overridden.fair_share_weight, 32);
        assert_eq!(scale_overridden.max_concurrent_jobs, 256);
        assert_eq!(
            scale_overridden.max_private_cas_bytes,
            250 * 1024 * 1024 * 1024
        );
        assert_eq!(
            scale_overridden.max_session_pin_bytes,
            8 * 1024 * 1024 * 1024
        );

        // Invalid plan name is rejected with expected plan list.
        let bad_plan_err = resolve_plan_quotas(
            AuthRole::Tenant,
            Some("enterprise"),
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(
            bad_plan_err
                .to_string()
                .contains("expected starter, pro, or scale")
        );
        // Quota validation errors (e.g. max_concurrent_jobs == 0) are rejected.
        assert!(resolve_plan_quotas(AuthRole::Tenant, Some("starter"), None, Some(0), None, None).is_err());

        // Non-tenant roles get None when no quota/plan flags are given, and error if given.
        assert_eq!(
            resolve_plan_quotas(AuthRole::Worker, None, None, None, None, None).unwrap(),
            None
        );
        assert!(resolve_plan_quotas(AuthRole::Worker, Some("pro"), None, None, None, None).is_err());
        assert!(resolve_plan_quotas(AuthRole::Admin, None, Some(2), None, None, None).is_err());
    }

    #[test]
    fn resolve_expires_at_validates_bounds() {
        assert_eq!(resolve_expires_at_from(1_700_000_000, None).unwrap(), None);
        assert_eq!(
            resolve_expires_at_from(1_700_000_000, Some(7)).unwrap(),
            Some(1_700_000_000 + 7 * 86_400)
        );
        assert!(resolve_expires_at_from(1_700_000_000, Some(0)).is_err());
        assert!(resolve_expires_at_from(1_700_000_000, Some(u64::MAX)).is_err());
        // Exceeds i64::MAX
        assert!(resolve_expires_at_from(i64::MAX as u64, Some(1)).is_err());
    }

    #[test]
    fn remote_client_config_clears_auth_token_env_on_explicit_file() {
        let mut cfg = Config::default();
        cfg.client.auth_token_env = Some(AuthTokenSecret::new("env_secret".to_string()).unwrap());
        let resolved = build_remote_client_config(
            &cfg,
            "https://coord.example:9443".to_string(),
            Some(PathBuf::from("/etc/mr/ca.pem")),
            Some(PathBuf::from("/etc/mr/override.tok")),
        );
        assert_eq!(resolved.coordinator_url, "https://coord.example:9443");
        assert_eq!(resolved.tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
        assert_eq!(
            resolved.auth_token_file,
            Some(PathBuf::from("/etc/mr/override.tok"))
        );
        assert!(resolved.auth_token_env.is_none());
    }

    #[tokio::test]
    async fn run_token_command_rejects_coordinator_and_auth_db_together_and_runs_local_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("auth.db");
        let cfg = Config::default();

        let err = run_token_command(
            &cfg,
            TokenCommand::List {
                include_revoked: false,
                tenant_id: None,
                role: None,
                auth_db: Some(db_path.clone()),
                coordinator: Some("https://127.0.0.1:9443".to_string()),
                tls_ca_cert: None,
                auth_token_file: None,
                json: false,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--coordinator and --auth-db are mutually exclusive")
        );

        run_token_command(
            &cfg,
            TokenCommand::Create {
                role: "tenant".to_string(),
                tenant_id: Some("acme".to_string()),
                pools: vec!["org-a".to_string()],
                worker_id_prefix: None,
                plan: Some("pro".to_string()),
                fair_share_weight: None,
                max_concurrent_jobs: None,
                max_private_cas_bytes: None,
                max_session_pin_bytes: None,
                expires_in_days: Some(30),
                label: "ci".to_string(),
                auth_db: Some(db_path.clone()),
                coordinator: None,
                tls_ca_cert: None,
                auth_token_file: None,
                json: true,
            },
        )
        .await
        .unwrap();

        let store = TokenStore::open(&db_path).unwrap();
        let listed = store.list_tokens(false, Some("acme"), Some(AuthRole::Tenant)).unwrap();
        assert_eq!(listed.len(), 1);
        let tok_id = listed[0].token_id.clone();

        // Check JSON schema shapes directly.
        let created_json: serde_json::Value = serde_json::to_value(CreatedTokenJson {
            record: TokenRecordJson::from(&listed[0]),
            plaintext_token: "sc_live_dummy".to_string(),
        })
        .unwrap();
        assert_eq!(created_json["record"]["role"], "tenant");
        assert_eq!(created_json["record"]["tenant_id"], "acme");
        assert_eq!(created_json["record"]["quotas"]["max_concurrent_jobs"], 128);
        assert_eq!(created_json["plaintext_token"], "sc_live_dummy");

        run_token_command(
            &cfg,
            TokenCommand::Rotate {
                token_id: tok_id.clone(),
                expires_in_days: None,
                auth_db: Some(db_path.clone()),
                coordinator: None,
                tls_ca_cert: None,
                auth_token_file: None,
                json: true,
            },
        )
        .await
        .unwrap();

        let active_after_rotate = store.list_tokens(false, None, None).unwrap();
        assert_eq!(active_after_rotate.len(), 1);
        let new_id = active_after_rotate[0].token_id.clone();
        assert_ne!(new_id, tok_id);

        run_token_command(
            &cfg,
            TokenCommand::Revoke {
                token_id: new_id,
                auth_db: Some(db_path),
                coordinator: None,
                tls_ca_cert: None,
                auth_token_file: None,
                json: true,
            },
        )
        .await
        .unwrap();
        assert!(store.list_tokens(false, None, None).unwrap().is_empty());
    }

    #[test]
    fn format_whoami_response_prints_expected_lines() {
        let tenant_resp = WhoAmIResponse {
            role: TokenRole::Tenant as i32,
            token_id: "tok_123".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["default".to_string(), "org-a".to_string()],
            quotas: Some(TenantQuotasProto {
                fair_share_weight: 4,
                max_concurrent_jobs: 128,
                max_private_cas_bytes: PRO_MAX_PRIVATE_CAS_BYTES,
                max_session_pin_bytes: PRO_MAX_SESSION_PIN_BYTES,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            }),
            multi_tenant: true,
            action_key_version: 2,
            supports_crates_io_fetch: true,
            suspended: false,
            trial_active_compile_ms: 0,
            trial_max_active_compile_ms: 0,
            trial_expires_at_unix_secs: 0,
            trial_limit_reached: false,
            coordinator_version: None,
            latest_client_version: None,
            min_client_version: None,
        };
        let rendered = format_whoami_response(&tenant_resp);
        assert_eq!(
            rendered,
            "\
Role: tenant
Token ID: tok_123
Tenant ID: acme
Allowed pools: default, org-a
Max concurrent jobs: 128
Fair-share weight: 4
Multi-tenant: true
ActionKey version: 2
"
        );

        let legacy_resp = WhoAmIResponse {
            role: TokenRole::Legacy as i32,
            token_id: String::new(),
            tenant_id: String::new(),
            allowed_pools: Vec::new(),
            quotas: None,
            multi_tenant: false,
            action_key_version: 2,
            supports_crates_io_fetch: false,
            suspended: false,
            trial_active_compile_ms: 0,
            trial_max_active_compile_ms: 0,
            trial_expires_at_unix_secs: 0,
            trial_limit_reached: false,
            coordinator_version: None,
            latest_client_version: None,
            min_client_version: None,
        };
        let rendered_legacy = format_whoami_response(&legacy_resp);
        assert_eq!(
            rendered_legacy,
            "\
Role: legacy
Token ID: (none)
Tenant ID: (none)
Allowed pools: (none)
Multi-tenant: false
ActionKey version: 2
"
        );
    }

    #[test]
    fn resolve_usage_query_params_and_format_json() {
        let now = 1_700_000_000u64;
        assert_eq!(
            resolve_usage_query_params(now, None).unwrap(),
            (Some(now - 7 * 86_400), None, 168)
        );
        assert_eq!(
            resolve_usage_query_params(now, Some(1)).unwrap(),
            (Some(now - 86_400), None, 24)
        );
        assert_eq!(
            resolve_usage_query_params(now, Some(90)).unwrap(),
            (Some(now - 90 * 86_400), None, 2160)
        );
        assert!(resolve_usage_query_params(now, Some(0)).is_err());
        assert!(resolve_usage_query_params(now, Some(91)).is_err());

        let resp = GetUsageResponse {
            tenant_id: "acme".to_string(),
            totals: Some(UsageBucketProto {
                bucket_start_unix_secs: 0,
                jobs_executed: 5,
                jobs_failed: 1,
                remote_cpu_ms: 4200,
                remote_wall_ms: 1500,
                private_ac_hits: 2,
                public_ac_hits: 1,
                ac_misses: 3,
                c_ac_hits: 4,
                c_ac_misses: 0,
                cas_upload_bytes: 1024,
                cas_download_bytes: 2048,
                peak_private_cas_bytes: 4096,
                active_compile_ms: 0,
            }),
            buckets: vec![UsageBucketProto {
                bucket_start_unix_secs: 1_700_000_400,
                jobs_executed: 5,
                jobs_failed: 1,
                remote_cpu_ms: 4200,
                remote_wall_ms: 1500,
                private_ac_hits: 2,
                public_ac_hits: 1,
                ac_misses: 3,
                c_ac_hits: 4,
                c_ac_misses: 0,
                cas_upload_bytes: 1024,
                cas_download_bytes: 2048,
                peak_private_cas_bytes: 4096,
                active_compile_ms: 0,
            }],
            current_private_cas_bytes: 2048,
            current_private_cas_blobs: 3,
            current_session_pinned_bytes: 512,
            current_active_jobs: 1,
            quotas: Some(TenantQuotasProto {
                fair_share_weight: 4,
                max_concurrent_jobs: 128,
                max_private_cas_bytes: PRO_MAX_PRIVATE_CAS_BYTES,
                max_session_pin_bytes: PRO_MAX_SESSION_PIN_BYTES,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            }),
            trial_active_compile_ms: 0,
            trial_max_active_compile_ms: 0,
            trial_expires_at_unix_secs: 0,
            trial_limit_reached: false,
        };
        let text = format_usage_response(&resp);
        assert!(text.contains("Tenant ID: acme"));
        assert!(text.contains("Remote CPU: 4200 ms (wall: 1500 ms)"));
        assert!(text.contains("Hourly buckets: 1"));

        let json_val: serde_json::Value =
            serde_json::to_value(usage_response_to_json(&resp)).unwrap();
        assert_eq!(json_val["tenant_id"], "acme");
        assert_eq!(json_val["totals"]["remote_cpu_ms"], 4200);
        assert_eq!(json_val["buckets"][0]["bucket_start_unix_secs"], 1_700_000_400);
        assert_eq!(json_val["current_private_cas_bytes"], 2048);
        assert_eq!(json_val["current_active_jobs"], 1);
        assert_eq!(json_val["quotas"]["fair_share_weight"], 4);
    }

    #[tokio::test]
    async fn format_whoami_suspended_and_usage_c_ac_misses() {
        let active_resp = WhoAmIResponse {
            role: TokenRole::Tenant as i32,
            token_id: "tok_active".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: None,
            multi_tenant: true,
            action_key_version: 2,
            supports_crates_io_fetch: false,
            suspended: false,
            trial_active_compile_ms: 0,
            trial_max_active_compile_ms: 0,
            trial_expires_at_unix_secs: 0,
            trial_limit_reached: false,
            coordinator_version: None,
            latest_client_version: None,
            min_client_version: None,
        };
        assert!(!format_whoami_response(&active_resp).contains("Suspended:"));

        let suspended_resp = WhoAmIResponse {
            suspended: true,
            ..active_resp
        };
        assert!(format_whoami_response(&suspended_resp).ends_with("Suspended: true\n"));

        let usage_resp = GetUsageResponse {
            tenant_id: "acme".to_string(),
            totals: Some(UsageBucketProto {
                bucket_start_unix_secs: 0,
                jobs_executed: 1,
                jobs_failed: 0,
                remote_cpu_ms: 100,
                remote_wall_ms: 100,
                private_ac_hits: 0,
                public_ac_hits: 0,
                ac_misses: 1,
                c_ac_hits: 4,
                c_ac_misses: 3,
                cas_upload_bytes: 0,
                cas_download_bytes: 0,
                peak_private_cas_bytes: 0,
                active_compile_ms: 0,
            }),
            buckets: vec![UsageBucketProto {
                bucket_start_unix_secs: 1_700_000_400,
                jobs_executed: 1,
                jobs_failed: 0,
                remote_cpu_ms: 100,
                remote_wall_ms: 100,
                private_ac_hits: 0,
                public_ac_hits: 0,
                ac_misses: 1,
                c_ac_hits: 4,
                c_ac_misses: 3,
                cas_upload_bytes: 0,
                cas_download_bytes: 0,
                peak_private_cas_bytes: 0,
                active_compile_ms: 0,
            }],
            current_private_cas_bytes: 0,
            current_private_cas_blobs: 0,
            current_session_pinned_bytes: 0,
            current_active_jobs: 0,
            quotas: None,
            trial_active_compile_ms: 0,
            trial_max_active_compile_ms: 0,
            trial_expires_at_unix_secs: 0,
            trial_limit_reached: false,
        };
        let rendered = format_usage_response(&usage_resp);
        assert!(rendered.contains("C-AC: 4 hits / 3 misses"));
        assert!(rendered.contains("c_ac_hits=4 c_ac_misses=3"));

        let usage_json: serde_json::Value =
            serde_json::to_value(usage_response_to_json(&usage_resp)).unwrap();
        assert_eq!(usage_json["totals"]["c_ac_misses"], 3);
        assert_eq!(usage_json["buckets"][0]["c_ac_misses"], 3);

        // Local tenant CLI + policy inheritance on TokenCommand::Create.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("auth.db");
        let cfg = Config::default();

        run_tenant_command(
            &cfg,
            TenantCommand::SetQuotas {
                tenant_id: "acme".to_string(),
                plan: Some("pro".to_string()),
                fair_share_weight: None,
                max_concurrent_jobs: None,
                max_private_cas_bytes: None,
                max_session_pin_bytes: None,
                auth_db: Some(db_path.clone()),
                coordinator: None,
                tls_ca_cert: None,
                auth_token_file: None,
                json: true,
            },
        )
        .await
        .unwrap();

        run_token_command(
            &cfg,
            TokenCommand::Create {
                role: "tenant".to_string(),
                tenant_id: Some("acme".to_string()),
                pools: vec!["default".to_string()],
                worker_id_prefix: None,
                plan: None,
                fair_share_weight: None,
                max_concurrent_jobs: None,
                max_private_cas_bytes: None,
                max_session_pin_bytes: None,
                expires_in_days: None,
                label: "inherited".to_string(),
                auth_db: Some(db_path.clone()),
                coordinator: None,
                tls_ca_cert: None,
                auth_token_file: None,
                json: true,
            },
        )
        .await
        .unwrap();

        run_tenant_command(
            &cfg,
            TenantCommand::Suspend {
                tenant_id: "acme".to_string(),
                auth_db: Some(db_path.clone()),
                coordinator: None,
                tls_ca_cert: None,
                auth_token_file: None,
                json: true,
            },
        )
        .await
        .unwrap();

        let store = TokenStore::open(&db_path).unwrap();
        assert!(store.is_tenant_suspended("acme"));
        let tokens = store.list_tokens(false, Some("acme"), Some(AuthRole::Tenant)).unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].quotas, Some(TenantQuotas::pro()));
        assert!(!tokens[0].token_hint.is_empty());
        let tj = serde_json::to_value(TokenRecordJson::from(&tokens[0])).unwrap();
        assert_eq!(tj["token_hint"], tokens[0].token_hint);
        assert!(tj["last_used_unix_secs"].is_null());

        run_tenant_command(
            &cfg,
            TenantCommand::Resume {
                tenant_id: "acme".to_string(),
                auth_db: Some(db_path.clone()),
                coordinator: None,
                tls_ca_cert: None,
                auth_token_file: None,
                json: false,
            },
        )
        .await
        .unwrap();
        let store_reloaded = TokenStore::open(&db_path).unwrap();
        assert!(!store_reloaded.is_tenant_suspended("acme"));
    }
}
