use std::collections::{HashMap, HashSet};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::{Request, Response, Status, Streaming};

use crate::action_cache::{LEGACY_NAMESPACE, PUBLIC_NAMESPACE};
use crate::action_key::{
    BitcodeShardingAnalysis, analyze_bitcode_sharding, analyze_cgu_sharding,
    compute_bitcode_sharded_action_key, compute_remote_c_action_key, compute_sharded_action_key,
    request_is_linked_binary, request_is_proc_macro, should_allow_overlapped_upload,
    should_skip_action_cache,
};
use crate::cas::{
    CasBlobKey, CasError, CasStore, CasWriter, HotChunkCache, PinGuard, ZSTD_LEVEL_DEFAULT,
    adaptive_zstd_level, compress_chunk_level, decode_inline_blob, decode_inline_blobs_bounded,
    decompress_chunk,
    encode_inline_blob, hot_chunks_from_inline_blob, inline_blob_from_hot_chunks,
    resolve_download_zstd_level, spawn_stream_encode_file_chunks_with_level,
};
use crate::config::{Config, MAX_C_OBJECT_STDIO_BYTES};
use crate::coordinator::admin_events::{
    ActiveJobKindSnapshot, AdminEventCategory, AdminEventRingBuffer, AdminEventSeverity,
    classify_worker_error, extract_rust_oom_message, is_cancellation_reason,
    is_rust_oom_completion,
};
use crate::coordinator::auth::{
    AuthPrincipal, AuthRole, CreateTokenParams, LiveTrialStatus, TenantQuotas, TokenRecord,
    TokenStore, TokenStoreError, TrialLimitViolation, now_unix_secs,
};
use crate::coordinator::prewarm::extract_prewarm_spec_from_request;
use crate::coordinator::state::{
    AdminWorkerSnapshot, AssignCJobOutcome, AssignDecision, AssignedCJob, AssignedJob, AssignedShard,
    CAS_PIN_GRACE, ClientShardsAssignment, CoordinatorState, DispatchAccess, JobEvent,
    LiveReadStep, LiveUploadEntry, LiveUploadRegistry, LiveUploadTerminal, QueueWaiterGuard,
    SessionLeaseError, ShardedAssignment, WorkerDigestLease,
};
use crate::coordinator::usage::UsageCounters;
use crate::proto::admin_service_server::{AdminService, AdminServiceServer};
use crate::proto::build_telemetry_service_server::{
    BuildTelemetryService, BuildTelemetryServiceServer,
};
use crate::proto::cas_service_server::{CasService, CasServiceServer};
use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use crate::proto::identity_service_server::{IdentityService, IdentityServiceServer};
use crate::proto::prewarm_service_server::{PrewarmService, PrewarmServiceServer};
use crate::proto::usage_service_server::{UsageService, UsageServiceServer};
use crate::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use crate::proto::{
    ActionResult, ActiveJobAdminInfo, AdminEventProto, AssignCJob, AssignJob,
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BitcodeCguResult,
    BitcodeCguTask, BitcodeShardSpec, BlobChunk, BuildSourceProto, BuildStatusProto,
    CHUNK_SIZE_BYTES, CObjectResult, ClusterStatus, ConfirmPresignedUploadsRequest,
    ConfirmPresignedUploadsResponse, CoordinatorToWorker, CratesIoHint, CreateTokenRequest,
    CreateTokenResponse, DeliverShardObjects, DirectBlobHint, DownloadBlobRequest,
    DrainWorkerRequest, DrainWorkerResponse, DrainWorkerSignal, DriverKind, ExecuteCRequest,
    ExecuteCResponse, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
    GetActionResultResponse, GetAdminOverviewRequest, GetAdminOverviewResponse, GetBuildRequest,
    GetBuildResponse, GetCObjectResultRequest, GetCObjectResultResponse, GetClusterStatusRequest,
    GetPresignedDownloadUrlsRequest, GetPresignedDownloadUrlsResponse, GetPrewarmStatsRequest,
    GetPrewarmStatsResponse, GetUsageRequest, GetUsageResponse, GlibcVersion,
    HTTP2_CONN_WINDOW_BYTES, HTTP2_STREAM_WINDOW_BYTES, HeartbeatAck, InlineBlob, InputFile,
    InputKind, InstallToolchain, JobSlotsGrant, LeasePrewarmSpecsRequest,
    LeasePrewarmSpecsResponse, LinkFallbackEvent, LinkMode, ListAdminEventsRequest,
    ListAdminEventsResponse, ListBuildsRequest, ListBuildsResponse, ListTokensRequest,
    ListTokensResponse, ListWorkersRequest, ListWorkersResponse, MAX_GRPC_MESSAGE_BYTES,
    MAX_INLINE_INPUT_BLOBS, MAX_INLINE_INPUT_FILE_BYTES, MAX_INLINE_INPUT_TOTAL_BYTES,
    MAX_INLINE_OUTPUT_BLOBS, MAX_INLINE_OUTPUT_FILE_BYTES, MAX_INLINE_OUTPUT_TOTAL_BYTES,
    MissingBlobsEvent, OutputFile, PROTOCOL_VERSION, PipelinedMetadataEvent, PoolQueueDepth,
    PrepareActionRequest, PrepareActionResponse, PresignedBlobUrl, PrewarmReportOutcomeProto,
    PutCObjectResultRequest, PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    ReportBuildRequest, ReportBuildResponse, ReportPrewarmResultRequest,
    ReportPrewarmResultResponse, RequestPresignedUploadUrlsRequest,
    RequestPresignedUploadUrlsResponse, RevokeTokenRequest, RevokeTokenResponse,
    RotateTokenRequest, RotateTokenResponse, SetTenantSuspendedRequest, SetTenantSuspendedResponse,
    ShardCguArtifact, ShardObjectsEvent, ShardRole, ShardSpec, ShardsAccepted,
    TenantAdminSummary, TokenRole, UpdateTenantQuotasRequest, UpdateTenantQuotasResponse,
    UploadBlobLiveAck, UploadBlobLiveStage, UploadBlobResponse, UsageBucketProto, WhoAmIRequest,
    WhoAmIResponse, WorkerAdminInfo, WorkerRegistered, WorkerToCoordinator,
    batch_download_blob_event, coordinator_to_worker, execute_event, execute_shards_event,
    worker_to_coordinator,
};
use crate::transport::extract_principal;
use crate::worker::codegen_plugin::is_safe_filename;

const BITCODE_CGU_TASK_TIMEOUT: Duration = Duration::from_secs(300);

struct TaskAbortGuard(tokio::task::JoinHandle<()>);

impl Drop for TaskAbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct CancelCJobOnDrop {
    state: Arc<CoordinatorState>,
    job_id: Option<String>,
}

impl CancelCJobOnDrop {
    fn new(state: Arc<CoordinatorState>, job_id: String) -> Self {
        Self {
            state,
            job_id: Some(job_id),
        }
    }

    fn disarm(&mut self) {
        self.job_id = None;
    }
}

impl Drop for CancelCJobOnDrop {
    fn drop(&mut self) {
        if let Some(job_id) = self.job_id.take() {
            self.state.cancel_job_sync(&job_id, "client disconnected");
        }
    }
}

#[derive(Clone)]
struct CasServiceImpl {
    state: Arc<CoordinatorState>,
}

#[derive(Clone)]
struct ExecutionServiceImpl {
    state: Arc<CoordinatorState>,
}

#[derive(Clone)]
struct WorkerServiceImpl {
    state: Arc<CoordinatorState>,
}

#[derive(Clone)]
struct IdentityServiceImpl {
    state: Arc<CoordinatorState>,
}

#[derive(Clone)]
struct AdminServiceImpl {
    state: Arc<CoordinatorState>,
}

#[derive(Clone)]
struct UsageServiceImpl {
    state: Arc<CoordinatorState>,
}

#[derive(Clone)]
struct BuildTelemetryServiceImpl {
    state: Arc<CoordinatorState>,
}

#[derive(Clone)]
struct PrewarmServiceImpl {
    state: Arc<CoordinatorState>,
}

fn require_roles(principal: &AuthPrincipal, allowed: &[AuthRole], rpc: &str) -> Result<(), Status> {
    if allowed.contains(&principal.role()) {
        Ok(())
    } else {
        Err(Status::permission_denied(format!(
            "role '{}' is not permitted to call {rpc}",
            principal.role().as_str()
        )))
    }
}

fn require_not_suspended(principal: &AuthPrincipal) -> Result<(), Status> {
    if principal.is_suspended() {
        Err(Status::permission_denied("tenant account suspended"))
    } else {
        Ok(())
    }
}

fn require_min_client_version(
    state: &CoordinatorState,
    principal: &AuthPrincipal,
    metadata: &tonic::metadata::MetadataMap,
) -> Result<(), Status> {
    let Some(min_ver) = state.config.min_client_version.as_deref() else {
        return Ok(());
    };
    if matches!(
        principal.role(),
        AuthRole::Admin | AuthRole::Worker | AuthRole::Prewarmer
    ) {
        return Ok(());
    }
    let raw_header = metadata
        .get(crate::version::CLIENT_VERSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ok = raw_header
        .and_then(|cv| {
            crate::version::parse_semver_tuple(cv)
                .map(|_| !crate::version::is_version_older_than(cv, min_ver))
        })
        .unwrap_or(false);
    if ok {
        return Ok(());
    }
    let detected = raw_header.unwrap_or("unknown");
    Err(Status::failed_precondition(format!(
        "shardc CLI v{min_ver} or newer is required (detected: {detected}). Run `shardc update` or `curl -fsSL https://shardc.dev/install.sh | sh`."
    )))
}

fn trial_violation_to_status(v: TrialLimitViolation) -> Status {
    match v {
        TrialLimitViolation::CompileCap { .. } => Status::resource_exhausted(
            "trial_limit_reached:compile_cap: Free trial compile limit (60 min) reached. Upgrade at https://shardc.dev/dashboard",
        ),
        TrialLimitViolation::Expired { .. } => Status::resource_exhausted(
            "trial_limit_reached:expired: 7-day free trial expired. Upgrade at https://shardc.dev/dashboard",
        ),
    }
}

fn require_trial_within_limits(
    state: &CoordinatorState,
    principal: &AuthPrincipal,
) -> Result<(), Status> {
    if let Some(tid) = principal.tenant_id() {
        state
            .check_trial_limit(tid)
            .map_err(trial_violation_to_status)?;
    }
    Ok(())
}

fn require_admin_store(
    state: &CoordinatorState,
    principal: &AuthPrincipal,
    rpc: &str,
) -> Result<Arc<TokenStore>, Status> {
    if principal.role() == AuthRole::Legacy {
        return Err(Status::failed_precondition(
            "AdminService requires coordinator.multi_tenant = true",
        ));
    }
    require_roles(principal, &[AuthRole::Admin], rpc)?;
    state
        .auth_store
        .as_ref()
        .cloned()
        .ok_or_else(|| Status::failed_precondition("token store not initialized"))
}

fn parse_proto_token_role(raw: i32) -> Result<AuthRole, Status> {
    let proto_role = TokenRole::try_from(raw)
        .map_err(|_| Status::invalid_argument(format!("unknown token role {raw}")))?;
    AuthRole::from_proto(proto_role).map_err(|e| Status::invalid_argument(e.to_string()))
}

fn principal_namespace(principal: &AuthPrincipal) -> &str {
    match principal {
        AuthPrincipal::Legacy => LEGACY_NAMESPACE,
        AuthPrincipal::Tenant { tenant_id, .. } => tenant_id.as_str(),
        AuthPrincipal::Prewarmer { .. } => PUBLIC_NAMESPACE,
        AuthPrincipal::Worker { .. } | AuthPrincipal::Admin { .. } => "",
    }
}

fn principal_max_pin_bytes(principal: &AuthPrincipal) -> Option<u64> {
    principal.quotas().map(|q| q.max_session_pin_bytes)
}

fn register_principal_cas_quota(state: &CoordinatorState, principal: &AuthPrincipal) {
    if let AuthPrincipal::Tenant {
        tenant_id, quotas, ..
    } = principal
    {
        state.register_tenant_cas_quota(tenant_id, quotas.max_private_cas_bytes);
    }
}

async fn post_record_visibility_quota_check(
    state: &Arc<CoordinatorState>,
    namespace: &str,
    skip_digests: Vec<String>,
) {
    if namespace.is_empty() || namespace == PUBLIC_NAMESPACE || namespace == LEGACY_NAMESPACE {
        return;
    }
    let Some(vis) = &state.cas_visibility else {
        return;
    };
    let current_bytes = vis.namespace_stats(namespace).1;
    state
        .usage
        .record_peak_private_cas_bytes(namespace, current_bytes);
    if let Some(limit) = state.tenant_cas_quota(namespace)
        && limit > 0
        && current_bytes > limit
    {
        let state_c = Arc::clone(state);
        let ns_c = namespace.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            let skip_refs: Vec<&str> = skip_digests.iter().map(String::as_str).collect();
            state_c.enforce_tenant_private_cas_quota(&ns_c, limit, &skip_refs);
        })
        .await;
    }
}

fn is_digest_visible_to(state: &CoordinatorState, namespace: &str, digest: &str) -> bool {
    match &state.cas_visibility {
        Some(vis) => vis.is_visible(namespace, digest),
        None => !state.is_multi_tenant(),
    }
}

fn existing_action_outputs_present_in_cas(
    state: &CoordinatorState,
    namespace: &str,
    existing: &ActionResult,
) -> bool {
    if existing.exit_code != 0 {
        return false;
    }
    for o in &existing.outputs {
        if CasStore::validate_digest(&o.digest).is_err()
            || !is_digest_visible_to(state, namespace, &o.digest)
        {
            return false;
        }
        match state.pin_or_verify_blob_any_tier(&o.digest, CAS_PIN_GRACE) {
            Ok((_guard, actual_size)) if actual_size == o.size_bytes => {}
            _ => return false,
        }
    }
    true
}

fn record_visibility_blob_status(
    state: &CoordinatorState,
    namespace: &str,
    digest: &str,
    size_bytes: u64,
) -> Result<(), Status> {
    if let Some(vis) = &state.cas_visibility {
        vis.record_blob(namespace, digest, size_bytes)
            .map_err(|e| Status::internal(format!("failed to record CAS visibility: {e}")))?;
    }
    Ok(())
}

fn record_visibility_blobs_batch_status(
    state: &CoordinatorState,
    namespace: &str,
    blobs: &[(String, u64)],
) -> Result<(), Status> {
    if let Some(vis) = &state.cas_visibility
        && !blobs.is_empty()
    {
        vis.record_blobs_batch(namespace, blobs).map_err(|e| {
            Status::internal(format!("failed to record CAS visibility batch: {e}"))
        })?;
    }
    Ok(())
}

fn record_visibility_blob_anyhow(
    state: &CoordinatorState,
    namespace: &str,
    digest: &str,
    size_bytes: u64,
) -> anyhow::Result<()> {
    if let Some(vis) = &state.cas_visibility {
        vis.record_blob(namespace, digest, size_bytes)?;
    }
    Ok(())
}

fn record_visibility_blobs_batch_anyhow(
    state: &CoordinatorState,
    namespace: &str,
    blobs: &[(String, u64)],
) -> anyhow::Result<()> {
    if let Some(vis) = &state.cas_visibility
        && !blobs.is_empty()
    {
        vis.record_blobs_batch(namespace, blobs)?;
    }
    Ok(())
}

fn record_ingested_inline_pairs(
    state: &CoordinatorState,
    caller_namespace: &str,
    worker_token_id: Option<&str>,
    pairs: &[(String, u64)],
    is_client_upload: bool,
) -> anyhow::Result<()> {
    if pairs.is_empty() {
        return Ok(());
    }
    if let Some(tid) = worker_token_id {
        for (digest, _) in pairs {
            state.record_worker_uploaded_digest(tid, digest);
        }
    }
    record_visibility_blobs_batch_anyhow(state, caller_namespace, pairs)?;
    for (d, sz) in pairs {
        state.enqueue_s3_spill(d.clone(), *sz);
    }
    if is_client_upload {
        let total_bytes: u64 = pairs
            .iter()
            .fold(0u64, |acc, (_, sz)| acc.saturating_add(*sz));
        state.usage.record_cas_upload(caller_namespace, total_bytes);
    }
    Ok(())
}

fn record_ingested_inline_blobs(
    state: &CoordinatorState,
    caller_namespace: &str,
    worker_token_id: Option<&str>,
    verified_bytes: &HashMap<String, Vec<u8>>,
    is_client_upload: bool,
) -> anyhow::Result<()> {
    if verified_bytes.is_empty() {
        return Ok(());
    }
    let pairs: Vec<(String, u64)> = verified_bytes
        .iter()
        .map(|(d, raw)| (d.clone(), raw.len() as u64))
        .collect();
    record_ingested_inline_pairs(
        state,
        caller_namespace,
        worker_token_id,
        &pairs,
        is_client_upload,
    )
}

fn non_system_tenant_opt(ns: &str) -> Option<String> {
    (!ns.is_empty() && ns != PUBLIC_NAMESPACE && ns != LEGACY_NAMESPACE).then(|| ns.to_string())
}

fn cas_err_to_status(err: CasError) -> Status {
    match err {
        CasError::InvalidDigest(msg) | CasError::Codec(msg) => Status::invalid_argument(msg),
        CasError::ChunkTooLarge { actual, max } => {
            Status::invalid_argument(format!("chunk size {actual} exceeds limit {max}"))
        }
        CasError::DigestMismatch { expected, actual } => {
            Status::invalid_argument(format!("digest mismatch: expected {expected}, got {actual}"))
        }
        CasError::NotFound(msg) => Status::not_found(msg),
        CasError::Io(e) => Status::internal(format!("cas io error: {e}")),
    }
}

fn cas_err_to_status_recorded(
    admin_events: &AdminEventRingBuffer,
    context: &str,
    err: CasError,
) -> Status {
    if matches!(&err, CasError::Io(_)) {
        admin_events.record(
            AdminEventSeverity::Error,
            AdminEventCategory::CasError,
            None,
            None,
            None,
            format!("{context}: {err}"),
        );
    }
    cas_err_to_status(err)
}

type VerifiedOutputs = (Vec<PinGuard>, Vec<(String, u64)>);

fn verify_and_pin_outputs_or_live(
    state: &CoordinatorState,
    caller_namespace: &str,
    worker_token_ids: &[&str],
    outputs: &[OutputFile],
    allow_live: bool,
) -> Result<VerifiedOutputs, CasError> {
    let mut pins = Vec::with_capacity(outputs.len());
    let mut committed_outputs = Vec::with_capacity(outputs.len());
    for output in outputs {
        if state.verify_worker_output_provenance(
            worker_token_ids,
            caller_namespace,
            &output.digest,
        ) {
            match state.pin_or_verify_blob_any_tier(&output.digest, CAS_PIN_GRACE) {
                Ok((pin_opt, actual_size)) => {
                    if let Some(pin) = pin_opt {
                        pins.push(pin);
                    }
                    committed_outputs.push((output.digest.clone(), actual_size));
                    continue;
                }
                Err(CasError::NotFound(_)) if allow_live => {}
                Err(err) => return Err(err),
            }
        }
        if !allow_live {
            return Err(CasError::NotFound(output.digest.clone()));
        }
        if state.live_uploads.verify_and_authorize_for_worker(
            &output.digest,
            output.size_bytes,
            worker_token_ids,
            caller_namespace,
            state.is_multi_tenant(),
        ) {
            continue;
        }
        // Commit-boundary TOCTOU re-check: upload may have committed just as it left
        // live_uploads.
        if state.verify_worker_output_provenance(
            worker_token_ids,
            caller_namespace,
            &output.digest,
        ) {
            let (pin_opt, actual_size) =
                state.pin_or_verify_blob_any_tier(&output.digest, CAS_PIN_GRACE)?;
            if let Some(pin) = pin_opt {
                pins.push(pin);
            }
            committed_outputs.push((output.digest.clone(), actual_size));
            continue;
        }
        return Err(CasError::NotFound(output.digest.clone()));
    }
    Ok((pins, committed_outputs))
}

fn total_output_bytes(outputs: &[OutputFile]) -> u64 {
    outputs
        .iter()
        .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes))
}

/// Evaluates whether a completed job may satisfy CAS verification via in-flight
/// `UploadBlobLive` (`allow_live`) and whether its result should be written to
/// Action Cache (`should_write_ac`).
fn evaluate_completion_cache_policy(
    req: &ExecuteRequest,
    worker_supports_conditional_overlapped_upload: bool,
    max_cached_binary_bytes: u64,
    outputs: &[OutputFile],
) -> (bool, bool) {
    if !request_is_linked_binary(req) {
        return (
            should_allow_overlapped_upload(req),
            !should_skip_action_cache(req),
        );
    }
    if should_skip_action_cache(req) {
        return (!req.omit_output_blobs, false);
    }
    if !worker_supports_conditional_overlapped_upload {
        // Pre-M8b worker always uses UploadBlobLive for linked binaries when
        // !omit_output_blobs; accept live completion and skip AC write.
        return (!req.omit_output_blobs, false);
    }
    if max_cached_binary_bytes == 0 || total_output_bytes(outputs) > max_cached_binary_bytes {
        // Oversized binary (or coordinator cap == 0): worker used UploadBlobLive;
        // accept live completion and skip AC write.
        return (!req.omit_output_blobs, false);
    }
    // M8b worker with output <= cap: outputs committed to CAS before JobCompleted;
    // require committed CAS verification and persist AC entry.
    (false, true)
}

fn assign_max_cached_binary_bytes(
    req: &ExecuteRequest,
    worker_supports_conditional_overlapped_upload: bool,
    max_cached_binary_bytes: u64,
) -> Option<u64> {
    if request_is_linked_binary(req)
        && !should_skip_action_cache(req)
        && worker_supports_conditional_overlapped_upload
    {
        Some(max_cached_binary_bytes)
    } else {
        None
    }
}

type IngestedInlineBlobs = (Vec<PinGuard>, HashMap<String, Vec<u8>>);
type IngestedInlineInputMeta = (Vec<PinGuard>, Vec<(String, u64)>);

/// Streams untrusted client `inline_inputs` into CAS while enforcing strict
/// count, per-blob, cumulative decoded byte, and uniqueness bounds.
/// Two-phase: decodes and verifies *all* blobs first so a failing blob never
/// leaves partial unaccounted writes in coordinator CAS, then persists each
/// verified blob and drops its `Vec<u8>` immediately.
fn ingest_inline_inputs_blocking(
    cas: Arc<CasStore>,
    blobs: Vec<InlineBlob>,
) -> anyhow::Result<IngestedInlineInputMeta> {
    let decoded = decode_inline_blobs_bounded(
        blobs,
        MAX_INLINE_INPUT_BLOBS,
        MAX_INLINE_INPUT_FILE_BYTES,
        MAX_INLINE_INPUT_TOTAL_BYTES,
    )?;
    let mut pins = Vec::with_capacity(decoded.len());
    let mut ingested_meta = Vec::with_capacity(decoded.len());

    for (digest, raw) in decoded {
        let raw_len = raw.len();
        let key = CasBlobKey::new(&digest, false);
        let pin = match cas.pin(&key, CAS_PIN_GRACE) {
            Ok(pin) => pin,
            Err(_) => {
                let (_digest, pin) =
                    cas.put_bytes_and_pin(Some(&digest), false, &raw, CAS_PIN_GRACE)?;
                pin
            }
        };
        drop(raw);
        pins.push(pin);
        ingested_meta.push((digest, raw_len as u64));
    }
    Ok((pins, ingested_meta))
}

/// Builds a digest -> `size_bytes` lookup map from declared worker outputs,
/// rejecting conflicting `size_bytes` for the same digest.
fn build_expected_output_sizes(outputs: &[OutputFile]) -> anyhow::Result<HashMap<String, u64>> {
    let mut expected = HashMap::with_capacity(outputs.len());
    for out in outputs {
        if let Some(&prev) = expected.get(&out.digest) {
            anyhow::ensure!(
                prev == out.size_bytes,
                "conflicting declared output size_bytes for digest {}: {prev} vs {}",
                out.digest,
                out.size_bytes
            );
        } else {
            expected.insert(out.digest.clone(), out.size_bytes);
        }
    }
    Ok(expected)
}

/// Ingests worker-emitted `inline_outputs` into CAS under strict count,
/// per-blob, cumulative decoded byte, uniqueness, output-membership, and
/// exact-size bounds.
/// Two-phase: verifies all blobs against `expected_outputs` before writing any
/// blob to coordinator CAS so a failing batch leaves zero unaccounted blobs.
fn ingest_inline_outputs_blocking(
    cas: Arc<CasStore>,
    blobs: Vec<InlineBlob>,
    expected_outputs: &[OutputFile],
) -> anyhow::Result<IngestedInlineBlobs> {
    anyhow::ensure!(
        blobs.len() <= MAX_INLINE_OUTPUT_BLOBS,
        "inline_outputs count {} exceeds MAX_INLINE_OUTPUT_BLOBS ({MAX_INLINE_OUTPUT_BLOBS})",
        blobs.len()
    );
    let expected = build_expected_output_sizes(expected_outputs)?;
    for blob in &blobs {
        let Some(&expected_size) = expected.get(&blob.digest) else {
            anyhow::bail!(
                "inline_outputs digest {} is not referenced by declared outputs",
                blob.digest
            );
        };
        anyhow::ensure!(
            expected_size <= MAX_INLINE_OUTPUT_FILE_BYTES as u64,
            "inline_outputs digest {} declared size {expected_size} exceeds MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
            blob.digest
        );
        anyhow::ensure!(
            blob.data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES,
            "inline_outputs digest {} wire size {} exceeds MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
            blob.digest,
            blob.data.len()
        );
        let declared_len = if blob.is_zstd {
            blob.raw_len
        } else {
            blob.data.len() as u64
        };
        anyhow::ensure!(
            declared_len == expected_size,
            "inline_outputs digest {} declared length {declared_len} does not match expected size_bytes {expected_size}",
            blob.digest
        );
    }

    let decoded = decode_inline_blobs_bounded(
        blobs,
        MAX_INLINE_OUTPUT_BLOBS,
        MAX_INLINE_OUTPUT_FILE_BYTES,
        MAX_INLINE_OUTPUT_TOTAL_BYTES,
    )?;
    for (digest, raw) in &decoded {
        let expected_size = expected[digest];
        anyhow::ensure!(
            raw.len() as u64 == expected_size,
            "inline_outputs digest {digest} decoded length {} does not match expected size_bytes {expected_size}",
            raw.len()
        );
    }

    let mut pins = Vec::with_capacity(decoded.len());
    let mut verified_bytes = HashMap::with_capacity(decoded.len());
    for (digest, raw) in decoded {
        let key = CasBlobKey::new(&digest, false);
        let pin = match cas.pin(&key, CAS_PIN_GRACE) {
            Ok(pin) => pin,
            Err(_) => {
                let (_digest, pin) =
                    cas.put_bytes_and_pin(Some(&digest), false, &raw, CAS_PIN_GRACE)?;
                pin
            }
        };
        pins.push(pin);
        verified_bytes.insert(digest, raw);
    }
    Ok((pins, verified_bytes))
}

fn collect_inline_outputs_blocking(
    cas: Arc<CasStore>,
    hot_cache: Arc<HotChunkCache>,
    outputs: &[OutputFile],
    mut preloaded: HashMap<String, Vec<u8>>,
    skip_digests: &HashSet<String>,
    omit_stub_eligible: bool,
) -> Vec<InlineBlob> {
    let mut seen = HashSet::with_capacity(outputs.len());
    let mut running_total = 0usize;
    let mut inline_blobs = Vec::new();
    for out in outputs {
        if inline_blobs.len() >= MAX_INLINE_OUTPUT_BLOBS {
            break;
        }
        if omit_stub_eligible && crate::stub::is_stub_eligible_output(&out.rel_path) {
            continue;
        }
        if out.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64 {
            continue;
        }
        if skip_digests.contains(&out.digest) {
            continue;
        }
        if !seen.insert(out.digest.clone()) {
            continue;
        }
        if running_total.saturating_add(out.size_bytes as usize) > MAX_INLINE_OUTPUT_TOTAL_BYTES {
            continue;
        }
        if cas.touch_if_present(&CasBlobKey::new(&out.digest, false)) {
            if let Some(chunks) = hot_cache.get(&out.digest)
                && let Some(inline) =
                    inline_blob_from_hot_chunks(&out.digest, out.size_bytes, &chunks)
            {
                running_total += out.size_bytes as usize;
                inline_blobs.push(inline);
                continue;
            }
        } else {
            hot_cache.remove(&out.digest);
            continue;
        }
        let data = if let Some(bytes) = preloaded.remove(&out.digest) {
            bytes
        } else {
            match cas.read_bytes(&CasBlobKey::new(&out.digest, false)) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            }
        };
        if data.len() as u64 != out.size_bytes {
            continue;
        }
        let blob = encode_inline_blob(out.digest.clone(), data);
        if let Some(chunks) = hot_chunks_from_inline_blob(&blob) {
            hot_cache.insert_with_level(out.digest.clone(), chunks, ZSTD_LEVEL_DEFAULT);
        }
        running_total += out.size_bytes as usize;
        inline_blobs.push(blob);
    }
    inline_blobs
}

async fn send_execute_event_with_blobs(
    tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
    event: execute_event::Event,
    inline_blobs: Vec<InlineBlob>,
) -> bool {
    tx.send(Ok(ExecuteEvent {
        event: Some(event),
        inline_blobs,
        slow_spillover: false,
        remote_duration_ms: 0,
        is_sharded: false,
        was_sharded: false,
        executed_speed_score: 0.0,
        direct_blob_hints: Vec::new(),
    }))
    .await
    .is_ok()
}

async fn send_completed_event(
    tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
    result: ActionResult,
    inline_blobs: Vec<InlineBlob>,
    remote_duration_ms: u64,
    was_sharded: bool,
    executed_speed_score: f64,
    direct_blob_hints: Vec<DirectBlobHint>,
) -> bool {
    tx.send(Ok(ExecuteEvent {
        event: Some(execute_event::Event::Completed(result)),
        inline_blobs,
        slow_spillover: false,
        remote_duration_ms,
        is_sharded: false,
        was_sharded,
        executed_speed_score,
        direct_blob_hints,
    }))
    .await
    .is_ok()
}

async fn send_accepted_event(
    tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
    job_id: String,
    slow_spillover: bool,
    is_sharded: bool,
) -> bool {
    tx.send(Ok(ExecuteEvent {
        event: Some(execute_event::Event::AcceptedJobId(job_id)),
        inline_blobs: Vec::new(),
        slow_spillover,
        remote_duration_ms: 0,
        is_sharded,
        was_sharded: false,
        executed_speed_score: 0.0,
        direct_blob_hints: Vec::new(),
    }))
    .await
    .is_ok()
}

async fn try_lookup_single_key_in(
    state: &CoordinatorState,
    hit_ns: &str,
    key: &str,
    omit_output_blobs: bool,
    max_worker_glibc: Option<&GlibcVersion>,
    is_linked_binary: bool,
) -> anyhow::Result<Option<(ActionResult, Vec<InlineBlob>)>> {
    let Some(result) = state.action_cache.get_in(hit_ns, key)? else {
        return Ok(None);
    };
    if is_linked_binary && total_output_bytes(&result.outputs) > state.config.max_cached_binary_bytes
    {
        return Ok(None);
    }
    if let Some(max_g) = max_worker_glibc {
        let compatible = result
            .linked_glibc
            .as_ref()
            .is_some_and(|built| (built.major, built.minor) <= (max_g.major, max_g.minor));
        if !compatible {
            return Ok(None);
        }
    }
    match verify_and_pin_outputs_or_live(state, hit_ns, &[], &result.outputs, false) {
        Ok((_pins, _committed)) => {
            let cas = Arc::clone(&state.cas);
            let hot_cache = Arc::clone(&state.hot_cache);
            let outputs = result.outputs.clone();
            let inline_blobs = tokio::task::spawn_blocking(move || {
                collect_inline_outputs_blocking(
                    cas,
                    hot_cache,
                    &outputs,
                    HashMap::new(),
                    &HashSet::new(),
                    omit_output_blobs,
                )
            })
            .await
            .unwrap_or_default();
            Ok(Some((result, inline_blobs)))
        }
        Err(_) => {
            let _ = state.action_cache.delete_in(hit_ns, key);
            Ok(None)
        }
    }
}

async fn try_lookup_single_key(
    state: &CoordinatorState,
    caller_namespace: &str,
    key: &str,
    omit_output_blobs: bool,
    max_worker_glibc: Option<&GlibcVersion>,
    is_linked_binary: bool,
) -> anyhow::Result<Option<(ActionResult, Vec<InlineBlob>, bool)>> {
    if let Some((result, inline_blobs)) = try_lookup_single_key_in(
        state,
        caller_namespace,
        key,
        omit_output_blobs,
        max_worker_glibc,
        is_linked_binary,
    )
    .await?
    {
        return Ok(Some((
            result,
            inline_blobs,
            caller_namespace == PUBLIC_NAMESPACE,
        )));
    }
    if state.is_multi_tenant()
        && caller_namespace != PUBLIC_NAMESPACE
        && let Some((result, inline_blobs)) = try_lookup_single_key_in(
            state,
            PUBLIC_NAMESPACE,
            key,
            omit_output_blobs,
            max_worker_glibc,
            is_linked_binary,
        )
        .await?
    {
        return Ok(Some((result, inline_blobs, true)));
    }
    Ok(None)
}

async fn try_lookup_c_object_in(
    state: &CoordinatorState,
    hit_ns: &str,
    caller_ns: &str,
    session_id: &str,
    max_pin_bytes: Option<u64>,
    cache_key: &str,
) -> Result<Option<(CObjectResult, Option<InlineBlob>)>, Status> {
    let Some(result) = state
        .action_cache
        .get_c_object_in(hit_ns, cache_key)
        .map_err(|e| Status::internal(e.to_string()))?
    else {
        return Ok(None);
    };

    let Some(obj) = result.object_file.as_ref() else {
        let _ = state.action_cache.delete_c_object_in(hit_ns, cache_key);
        return Ok(None);
    };

    if result.exit_code != 0
        || result.stdout.len() > MAX_C_OBJECT_STDIO_BYTES
        || result.stderr.len() > MAX_C_OBJECT_STDIO_BYTES
        || obj.is_executable
        || !is_safe_filename(&obj.rel_path)
        || CasStore::validate_digest(&obj.digest).is_err()
    {
        let _ = state.action_cache.delete_c_object_in(hit_ns, cache_key);
        return Ok(None);
    }

    if obj.size_bytes > state.config.max_cached_c_object_bytes {
        return Ok(None);
    }

    if !is_digest_visible_to(state, hit_ns, &obj.digest) {
        let _ = state.action_cache.delete_c_object_in(hit_ns, cache_key);
        return Ok(None);
    }

    let pin_guard = match state.pin_or_verify_blob_any_tier(&obj.digest, CAS_PIN_GRACE) {
        Ok((guard, actual_size)) if actual_size == obj.size_bytes => guard,
        Ok(_) | Err(CasError::NotFound(_)) => {
            let _ = state.action_cache.delete_c_object_in(hit_ns, cache_key);
            return Ok(None);
        }
        Err(err) => {
            return Err(cas_err_to_status_recorded(
                &state.admin_events,
                "lookup_cached_c_object CAS verify",
                err,
            ));
        }
    };

    if !session_id.is_empty() {
        state.pin_digests_for_session_in(
            caller_ns,
            session_id,
            max_pin_bytes,
            std::iter::once(obj.digest.as_str()),
        );
    }

    let inline_object = if pin_guard.is_some() && obj.size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64 {
        let cas = Arc::clone(&state.cas);
        let hot_cache = Arc::clone(&state.hot_cache);
        let obj_clone = obj.clone();
        tokio::task::spawn_blocking(move || {
            collect_inline_outputs_blocking(
                cas,
                hot_cache,
                std::slice::from_ref(&obj_clone),
                HashMap::new(),
                &HashSet::new(),
                false,
            )
            .into_iter()
            .next()
        })
        .await
        .unwrap_or(None)
    } else {
        None
    };

    drop(pin_guard);
    Ok(Some((result, inline_object)))
}

#[allow(clippy::too_many_arguments)]
async fn lookup_action_cache_entry(
    state: &CoordinatorState,
    caller_namespace: &str,
    primary_key: &str,
    secondary_key: Option<&str>,
    bitcode_key: Option<&str>,
    omit_output_blobs: bool,
    max_worker_glibc: Option<&GlibcVersion>,
    is_linked_binary: bool,
) -> anyhow::Result<Option<(ActionResult, Vec<InlineBlob>)>> {
    if is_linked_binary && state.config.max_cached_binary_bytes == 0 {
        state.record_cache_miss();
        state.usage.record_ac_miss(caller_namespace);
        return Ok(None);
    }
    if let Some((result, inline_blobs, is_public)) = try_lookup_single_key(
        state,
        caller_namespace,
        primary_key,
        omit_output_blobs,
        max_worker_glibc,
        is_linked_binary,
    )
    .await?
    {
        state.record_cache_hit();
        state.usage.record_ac_hit(caller_namespace, is_public);
        return Ok(Some((result, inline_blobs)));
    }
    if let Some(sec) = secondary_key
        && !sec.is_empty()
        && sec != primary_key
        && let Some((result, inline_blobs, is_public)) = try_lookup_single_key(
            state,
            caller_namespace,
            sec,
            omit_output_blobs,
            max_worker_glibc,
            is_linked_binary,
        )
        .await?
    {
        state.record_cache_hit();
        state.usage.record_ac_hit(caller_namespace, is_public);
        return Ok(Some((result, inline_blobs)));
    }
    if let Some(bc) = bitcode_key
        && !bc.is_empty()
        && bc != primary_key
        && Some(bc) != secondary_key
        && let Some((result, inline_blobs, is_public)) = try_lookup_single_key(
            state,
            caller_namespace,
            bc,
            omit_output_blobs,
            max_worker_glibc,
            is_linked_binary,
        )
        .await?
    {
        state.record_cache_hit();
        state.usage.record_ac_hit(caller_namespace, is_public);
        return Ok(Some((result, inline_blobs)));
    }
    state.record_cache_miss();
    state.usage.record_ac_miss(caller_namespace);
    Ok(None)
}

async fn send_execute_event(
    tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
    event: execute_event::Event,
) -> bool {
    send_execute_event_with_blobs(tx, event, Vec::new()).await
}

async fn send_execute_shards_event(
    tx: &mpsc::Sender<Result<ExecuteShardsEvent, Status>>,
    event: execute_shards_event::Event,
) -> bool {
    tx.send(Ok(ExecuteShardsEvent { event: Some(event) }))
        .await
        .is_ok()
}

fn collect_shard_output_files(
    shard_idx: u32,
    worker_id: &str,
    artifacts: &[ShardCguArtifact],
) -> Result<Vec<OutputFile>, String> {
    let mut shard_files = Vec::with_capacity(artifacts.len());
    for art in artifacts {
        if !is_safe_filename(&art.cgu_name) {
            return Err(format!(
                "shard {shard_idx} worker {worker_id} emitted unsafe CGU name {:?}",
                art.cgu_name
            ));
        }
        let Some(obj) = art.object.as_ref() else {
            return Err(format!(
                "shard {shard_idx} worker {worker_id} emitted artifact {:?} without object",
                art.cgu_name
            ));
        };
        shard_files.push(obj.clone());
        if let Some(asm) = art.global_asm_object.as_ref() {
            shard_files.push(asm.clone());
        }
        if let Some(dwo) = art.dwarf_object.as_ref() {
            shard_files.push(dwo.clone());
        }
    }
    Ok(shard_files)
}

async fn find_missing_and_pin_blobs(
    state: &CoordinatorState,
    namespace: &str,
    max_pin_bytes: Option<u64>,
    digests: Vec<String>,
    crates_io_hints: &[CratesIoHint],
    session_id: &str,
) -> Vec<String> {
    let mut missing_digests: Vec<String> = Vec::new();
    let mut visible_keys: Vec<CasBlobKey> = Vec::with_capacity(digests.len());
    for d in &digests {
        if is_digest_visible_to(state, namespace, d) {
            visible_keys.push(CasBlobKey::new(d.clone(), false));
        } else {
            missing_digests.push(d.clone());
        }
    }
    if !visible_keys.is_empty() {
        for missing_key in state.cas.find_missing(&visible_keys) {
            if !state
                .s3_cas
                .as_ref()
                .is_some_and(|s3| s3.contains(&missing_key.digest))
            {
                missing_digests.push(missing_key.digest);
            }
        }
    }
    if !missing_digests.is_empty()
        && !crates_io_hints.is_empty()
        && let Some(ref fetcher) = state.crates_io_fetcher
    {
        let fetched = fetcher
            .fetch_missing_for_namespace(
                &state.cas,
                &missing_digests,
                crates_io_hints,
                CAS_PIN_GRACE,
                state.cas_visibility.as_ref(),
                Some(namespace),
            )
            .await;
        if state.s3_cas.is_some() {
            for d in &fetched {
                if let Ok((pin, size)) = state
                    .cas
                    .pin_with_size(&CasBlobKey::new(d.clone(), false), Duration::ZERO)
                {
                    state.enqueue_s3_spill(d.clone(), size);
                    drop(pin);
                }
            }
        }
        missing_digests.retain(|d| !fetched.contains(d));
    }
    if !session_id.is_empty() {
        let missing_set: HashSet<&str> = missing_digests.iter().map(String::as_str).collect();
        let present = digests
            .iter()
            .map(String::as_str)
            .filter(|d| !missing_set.contains(d));
        state.pin_digests_for_session_in(namespace, session_id, max_pin_bytes, present);
    }
    missing_digests
}

#[tonic::async_trait]
impl CasService for CasServiceImpl {
    async fn find_missing_blobs(
        &self,
        request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "CasService/FindMissingBlobs",
        )?;
        require_not_suspended(&principal)?;
        require_trial_within_limits(&self.state, &principal)?;
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        let missing_digests = find_missing_and_pin_blobs(
            &self.state,
            ns,
            max_pin_bytes,
            req.digests,
            &req.crates_io_hints,
            &req.session_id,
        )
        .await;
        Ok(Response::new(FindMissingBlobsResponse { missing_digests }))
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[
                AuthRole::Legacy,
                AuthRole::Tenant,
                AuthRole::Prewarmer,
                AuthRole::Worker,
            ],
            "CasService/UploadBlob",
        )?;
        require_not_suspended(&principal)?;
        require_trial_within_limits(&self.state, &principal)?;
        register_principal_cas_quota(&self.state, &principal);
        let mut stream = request.into_inner();
        let first = stream
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("empty upload stream"))?;
        let session_id = first.session_id.clone();

        CasStore::validate_digest(&first.digest)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        if first.offset != 0 {
            return Err(Status::invalid_argument(format!(
                "first chunk offset must be 0, got {}",
                first.offset
            )));
        }

        let (chunk_tx, mut chunk_rx) = mpsc::channel::<Option<BlobChunk>>(4);
        let cas = Arc::clone(&self.state.cas);
        let hot_cache = Arc::clone(&self.state.hot_cache);
        let admin_events = Arc::clone(&self.state.admin_events);

        let blocking_handle = tokio::task::spawn_blocking(move || {
            upload_blob_blocking(cas, hot_cache, admin_events, first, &mut chunk_rx)
        });

        loop {
            match stream.message().await {
                Ok(Some(chunk)) => {
                    if chunk_tx.send(Some(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = chunk_tx.send(None).await;
                    break;
                }
                Err(status) => {
                    drop(chunk_tx);
                    let _ = blocking_handle.await;
                    return Err(status);
                }
            }
        }
        drop(chunk_tx);
        let (resp, _pin_guard) = blocking_handle
            .await
            .map_err(|e| Status::internal(format!("upload_blob task failed: {e}")))??;
        match &principal {
            AuthPrincipal::Tenant { .. } | AuthPrincipal::Prewarmer { .. } => {
                let ns = principal_namespace(&principal);
                record_visibility_blob_status(&self.state, ns, &resp.digest, resp.committed_bytes)?;
                self.state.pin_digests_for_session_in(
                    ns,
                    &session_id,
                    principal_max_pin_bytes(&principal),
                    [resp.digest.as_str()],
                );
                self.state.usage.record_cas_upload(ns, resp.committed_bytes);
                post_record_visibility_quota_check(
                    &self.state,
                    ns,
                    vec![resp.digest.clone()],
                )
                .await;
            }
            AuthPrincipal::Worker { token_id, .. } => {
                self.state
                    .record_worker_uploaded_digest(token_id, &resp.digest);
            }
            AuthPrincipal::Legacy => {
                self.state
                    .pin_digests_for_session(&session_id, [resp.digest.as_str()]);
                self.state
                    .usage
                    .record_cas_upload(LEGACY_NAMESPACE, resp.committed_bytes);
            }
            AuthPrincipal::Admin { .. } => {}
        }
        self.state
            .enqueue_s3_spill(resp.digest.clone(), resp.committed_bytes);
        drop(_pin_guard);
        Ok(Response::new(resp))
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Worker],
            "CasService/UploadBlobLive",
        )?;
        let mut stream = request.into_inner();
        let (out_tx, out_rx) = mpsc::channel::<Result<UploadBlobLiveAck, Status>>(4);
        let state = Arc::clone(&self.state);
        let is_legacy = matches!(principal, AuthPrincipal::Legacy);
        let worker_token_id: Option<String> = match &principal {
            AuthPrincipal::Worker { token_id, .. } => Some(token_id.clone()),
            _ => None,
        };
        let initial_namespace = is_legacy.then(|| LEGACY_NAMESPACE.to_string());

        tokio::spawn(async move {
            let first = tokio::select! {
                biased;
                () = out_tx.closed() => return,
                msg = stream.message() => match msg {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => {
                        let _ = out_tx
                            .send(Err(Status::invalid_argument("empty upload stream")))
                            .await;
                        return;
                    }
                    Err(status) => {
                        let _ = out_tx.send(Err(status)).await;
                        return;
                    }
                }
            };

            if let Err(err) = CasStore::validate_digest(&first.digest) {
                let _ = out_tx
                    .send(Err(Status::invalid_argument(err.to_string())))
                    .await;
                return;
            }
            if first.offset != 0 {
                let _ = out_tx
                    .send(Err(Status::invalid_argument(format!(
                        "first chunk offset must be 0, got {}",
                        first.offset
                    ))))
                    .await;
                return;
            }

            let session_id = first.session_id.clone();
            let digest = first.digest.clone();
            let total_size = first.total_size;
            let mut first_for_ring = first.clone();
            first_for_ring.session_id.clear();

            let cas = Arc::clone(&state.cas);
            let hot_cache = Arc::clone(&state.hot_cache);
            let admin_events = Arc::clone(&state.admin_events);
            let (mut upload, tmp_path) = match tokio::task::spawn_blocking(move || {
                let upload = ActiveBlobUpload::start(&cas, &hot_cache, admin_events, first)?;
                let tmp_path = upload.writer.tmp_path().to_path_buf();
                Ok::<_, Status>((upload, tmp_path))
            })
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(status)) => {
                    let _ = out_tx.send(Err(status)).await;
                    return;
                }
                Err(e) => {
                    let _ = out_tx
                        .send(Err(Status::internal(format!(
                            "upload_blob_live start task failed: {e}"
                        ))))
                        .await;
                    return;
                }
            };

            if out_tx.is_closed() {
                drop(upload);
                return;
            }

            let live_entry = state.live_uploads.register_for_worker(
                digest.clone(),
                total_size,
                tmp_path,
                first_for_ring,
                worker_token_id.clone(),
                initial_namespace,
            );
            let mut abort_guard =
                LiveAbortOnDrop::new(Arc::clone(&state.live_uploads), Arc::clone(&live_entry));

            if out_tx
                .send(Ok(UploadBlobLiveAck {
                    stage: UploadBlobLiveStage::Registered as i32,
                    digest: digest.clone(),
                    committed_bytes: 0,
                }))
                .await
                .is_err()
            {
                abort_guard.set_reason_and_abort("live upload ack stream closed".to_string());
                drop(upload);
                return;
            }

            let (chunk_tx, mut chunk_rx) = mpsc::channel::<Option<BlobChunk>>(4);
            let hot_cache = Arc::clone(&state.hot_cache);
            let live_entry_blocking = Arc::clone(&live_entry);
            let state_blocking = Arc::clone(&state);
            let worker_tid_blocking = worker_token_id.clone();
            let blocking_handle = tokio::task::spawn_blocking(move || {
                loop {
                    match chunk_rx.blocking_recv() {
                        Some(Some(chunk)) => {
                            let chunk_for_ring = chunk.clone();
                            upload.push_chunk(chunk)?;
                            live_entry_blocking.push_chunk(chunk_for_ring, upload.expected_offset);
                        }
                        Some(None) => break,
                        None => return Err(Status::cancelled("upload stream aborted")),
                    }
                }
                let (resp, pin_guard) = upload.commit_and_pin(&hot_cache)?;
                if let Some(ref tid) = worker_tid_blocking {
                    state_blocking.record_worker_uploaded_digest(tid, &resp.digest);
                }
                Ok((resp, pin_guard))
            });

            let mut stream_err: Option<Status> = None;
            loop {
                let msg = tokio::select! {
                    biased;
                    () = out_tx.closed() => {
                        stream_err = Some(Status::cancelled("live upload response stream closed"));
                        break;
                    }
                    () = chunk_tx.closed() => break,
                    msg = stream.message() => msg,
                };
                match msg {
                    Ok(Some(chunk)) => {
                        tokio::select! {
                            biased;
                            () = out_tx.closed() => {
                                stream_err = Some(Status::cancelled("live upload response stream closed"));
                                break;
                            }
                            send_res = chunk_tx.send(Some(chunk)) => {
                                if send_res.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        tokio::select! {
                            biased;
                            () = out_tx.closed() => {
                                stream_err = Some(Status::cancelled("live upload response stream closed"));
                            }
                            _ = chunk_tx.send(None) => {}
                        }
                        break;
                    }
                    Err(status) => {
                        stream_err = Some(status);
                        break;
                    }
                }
            }
            drop(chunk_tx);

            let blocking_res = blocking_handle.await;
            if let Some(status) = stream_err {
                abort_guard.set_reason_and_abort(status.to_string());
                let _ = out_tx.send(Err(status)).await;
                return;
            }

            match blocking_res {
                Ok(Ok((
                    UploadBlobResponse {
                        digest,
                        committed_bytes,
                    },
                    _pin_guard,
                ))) => {
                    let bound_namespaces = live_entry.begin_commit_namespaces();
                    if let Some(vis) = &state.cas_visibility {
                        for ns in &bound_namespaces {
                            if !ns.is_empty()
                                && let Err(err) = vis.record_blob(ns, &digest, committed_bytes)
                            {
                                let status = Status::internal(format!(
                                    "failed to persist live upload visibility: {err}"
                                ));
                                abort_guard.set_reason_and_abort(status.to_string());
                                let _ = out_tx.send(Err(status)).await;
                                return;
                            }
                        }
                    }
                    live_entry.mark_committed(&state.live_uploads);
                    abort_guard.disarm();
                    if is_legacy {
                        state.pin_digests_for_session(&session_id, [digest.as_str()]);
                    }
                    for ns in &bound_namespaces {
                        if !ns.is_empty() {
                            post_record_visibility_quota_check(
                                &state,
                                ns,
                                vec![digest.clone()],
                            )
                            .await;
                        }
                    }
                    state.enqueue_s3_spill(digest.clone(), committed_bytes);
                    drop(_pin_guard);
                    let _ = out_tx
                        .send(Ok(UploadBlobLiveAck {
                            stage: UploadBlobLiveStage::Committed as i32,
                            digest,
                            committed_bytes,
                        }))
                        .await;
                }
                Ok(Err(status)) => {
                    abort_guard.set_reason_and_abort(status.to_string());
                    let _ = out_tx.send(Err(status)).await;
                }
                Err(e) => {
                    let status = Status::internal(format!("upload_blob_live task failed: {e}"));
                    abort_guard.set_reason_and_abort(status.to_string());
                    let _ = out_tx.send(Err(status)).await;
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(out_rx)))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

    async fn download_blob(
        &self,
        request: Request<DownloadBlobRequest>,
    ) -> Result<Response<Self::DownloadBlobStream>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[
                AuthRole::Legacy,
                AuthRole::Tenant,
                AuthRole::Prewarmer,
                AuthRole::Worker,
            ],
            "CasService/DownloadBlob",
        )?;
        require_not_suspended(&principal)?;
        require_trial_within_limits(&self.state, &principal)?;
        let req = request.into_inner();
        let digest = req.digest;
        let preferred_zstd_level = req.preferred_zstd_level;
        CasStore::validate_digest(&digest).map_err(cas_err_to_status)?;

        let source =
            prepare_blob_stream_source(&self.state, &principal, &digest, preferred_zstd_level)?
                .ok_or_else(|| cas_err_to_status(CasError::NotFound(digest.clone())))?;

        let state = Arc::clone(&self.state);
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let sink = BlobChunkSink::single(&tx);
            let res = stream_blob_source(&state, digest, source, &sink).await;
            let bytes = sink.delivered_bytes();
            if bytes > 0
                && !matches!(
                    principal,
                    AuthPrincipal::Worker { .. } | AuthPrincipal::Admin { .. }
                )
            {
                state
                    .usage
                    .record_cas_download(principal_namespace(&principal), bytes);
            }
            if let Err(status) = res {
                let _ = tx.send(Err(status)).await;
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn batch_upload_blobs(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "CasService/BatchUploadBlobs",
        )?;
        require_not_suspended(&principal)?;
        require_trial_within_limits(&self.state, &principal)?;
        register_principal_cas_quota(&self.state, &principal);
        let mut stream = request.into_inner();
        let (chunk_tx, mut chunk_rx) = mpsc::channel::<Option<BlobChunk>>(8);
        let cas = Arc::clone(&self.state.cas);
        let hot_cache = Arc::clone(&self.state.hot_cache);
        let admin_events = Arc::clone(&self.state.admin_events);

        let blocking_handle = tokio::task::spawn_blocking(move || {
            batch_upload_blobs_blocking(cas, hot_cache, admin_events, &mut chunk_rx)
        });

        loop {
            match stream.message().await {
                Ok(Some(chunk)) => {
                    if chunk_tx.send(Some(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = chunk_tx.send(None).await;
                    break;
                }
                Err(status) => {
                    drop(chunk_tx);
                    let _ = blocking_handle.await;
                    return Err(status);
                }
            }
        }
        drop(chunk_tx);
        let (uploaded, session_bindings, _pin_guards) = blocking_handle
            .await
            .map_err(|e| Status::internal(format!("batch_upload_blobs task failed: {e}")))??;
        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        if matches!(
            principal,
            AuthPrincipal::Tenant { .. } | AuthPrincipal::Prewarmer { .. }
        ) {
            let committed_pairs: Vec<(String, u64)> = uploaded
                .iter()
                .map(|r| (r.digest.clone(), r.committed_bytes))
                .collect();
            record_visibility_blobs_batch_status(&self.state, ns, &committed_pairs)?;
        }
        let mut by_session: HashMap<&str, Vec<&str>> = HashMap::new();
        for (sid, digest) in &session_bindings {
            by_session
                .entry(sid.as_str())
                .or_default()
                .push(digest.as_str());
        }
        for (sid, digests) in by_session {
            self.state
                .pin_digests_for_session_in(ns, sid, max_pin_bytes, digests);
        }
        let total_uploaded_bytes: u64 = uploaded
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.committed_bytes));
        if total_uploaded_bytes > 0 {
            self.state.usage.record_cas_upload(ns, total_uploaded_bytes);
        }
        let skip_digests: Vec<String> = uploaded.iter().map(|r| r.digest.clone()).collect();
        post_record_visibility_quota_check(&self.state, ns, skip_digests).await;
        for r in &uploaded {
            self.state
                .enqueue_s3_spill(r.digest.clone(), r.committed_bytes);
        }
        drop(_pin_guards);
        Ok(Response::new(BatchUploadBlobsResponse { uploaded }))
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[
                AuthRole::Legacy,
                AuthRole::Tenant,
                AuthRole::Prewarmer,
                AuthRole::Worker,
            ],
            "CasService/BatchDownloadBlobs",
        )?;
        require_not_suspended(&principal)?;
        require_trial_within_limits(&self.state, &principal)?;
        let req = request.into_inner();
        let digests = req.digests;
        let preferred_zstd_level = req.preferred_zstd_level;
        for digest in &digests {
            CasStore::validate_digest(digest).map_err(cas_err_to_status)?;
        }

        let state = Arc::clone(&self.state);
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let sink = BlobChunkSink::batch(&tx);
            for digest in digests {
                match prepare_blob_stream_source(&state, &principal, &digest, preferred_zstd_level)
                {
                    Ok(Some(source)) => {
                        match stream_blob_source(&state, digest, source, &sink).await {
                            Ok(true) => {}
                            Ok(false) => break,
                            Err(status) => {
                                let _ = tx.send(Err(status)).await;
                                break;
                            }
                        }
                    }
                    Ok(None) => {
                        let ev = BatchDownloadBlobEvent {
                            event: Some(batch_download_blob_event::Event::NotFoundDigest(digest)),
                        };
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
            let bytes = sink.delivered_bytes();
            if bytes > 0
                && !matches!(
                    principal,
                    AuthPrincipal::Worker { .. } | AuthPrincipal::Admin { .. }
                )
            {
                state
                    .usage
                    .record_cas_download(principal_namespace(&principal), bytes);
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn renew_session_lease(
        &self,
        request: Request<RenewSessionLeaseRequest>,
    ) -> Result<Response<RenewSessionLeaseResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "CasService/RenewSessionLease",
        )?;
        require_not_suspended(&principal)?;
        require_trial_within_limits(&self.state, &principal)?;
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        let ttl_secs = self
            .state
            .renew_session_lease_in(ns, &req.session_id, Instant::now())
            .map_err(|err| match err {
                SessionLeaseError::TenantSessionLimitExceeded => {
                    Status::resource_exhausted("tenant session lease limit exceeded")
                }
                SessionLeaseError::EmptySessionId
                | SessionLeaseError::TooLongSessionId
                | SessionLeaseError::InvalidControlChars => {
                    Status::invalid_argument("invalid session_id")
                }
            })?;
        Ok(Response::new(RenewSessionLeaseResponse { ttl_secs }))
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "CasService/ReleaseSessionLease",
        )?;
        require_not_suspended(&principal)?;
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        if !req.session_id.is_empty() {
            self.state.release_session_lease_in(ns, &req.session_id);
        }
        Ok(Response::new(ReleaseSessionLeaseResponse {}))
    }

    async fn get_presigned_download_urls(
        &self,
        request: Request<GetPresignedDownloadUrlsRequest>,
    ) -> Result<Response<GetPresignedDownloadUrlsResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[
                AuthRole::Legacy,
                AuthRole::Tenant,
                AuthRole::Prewarmer,
                AuthRole::Worker,
            ],
            "CasService/GetPresignedDownloadUrls",
        )?;
        require_not_suspended(&principal)?;
        let Some(ref s3) = self.state.s3_cas else {
            return Err(Status::unimplemented("S3 CAS not configured"));
        };
        let req = request.into_inner();
        if req.digests.len() > crate::s3_cas::MAX_PRESIGNED_RPC_ITEMS {
            return Err(Status::invalid_argument(format!(
                "too many digests ({} > {})",
                req.digests.len(),
                crate::s3_cas::MAX_PRESIGNED_RPC_ITEMS
            )));
        }

        let mut seen = HashSet::with_capacity(req.digests.len());
        let mut urls = Vec::new();
        for digest in req.digests {
            CasStore::validate_digest(&digest).map_err(cas_err_to_status)?;
            if !seen.insert(digest.clone()) {
                continue;
            }
            let authorized = match &principal {
                AuthPrincipal::Tenant { .. } | AuthPrincipal::Prewarmer { .. } => {
                    is_digest_visible_to(&self.state, principal_namespace(&principal), &digest)
                }
                AuthPrincipal::Worker { token_id, .. } => {
                    !self.state.is_multi_tenant()
                        || self.state.can_worker_download_digest(token_id, &digest)
                }
                AuthPrincipal::Legacy => true,
                AuthPrincipal::Admin { .. } => false,
            };
            if !authorized {
                continue;
            }
            if let Some(meta) = s3.get_meta(&digest) {
                let presigned = s3.presign_get(&digest).map_err(|e| {
                    let msg = format!("failed to presign S3 GET for {digest}: {e}");
                    self.state.admin_events.record(
                        AdminEventSeverity::Error,
                        AdminEventCategory::CasError,
                        None,
                        non_system_tenant_opt(principal_namespace(&principal)),
                        None,
                        &msg,
                    );
                    Status::internal(msg)
                })?;
                urls.push(PresignedBlobUrl {
                    digest,
                    url: presigned.url,
                    raw_size_bytes: meta.raw_size_bytes,
                    expires_at_unix_secs: presigned.expires_at_unix_secs,
                });
            }
        }
        Ok(Response::new(GetPresignedDownloadUrlsResponse { urls }))
    }

    async fn request_presigned_upload_urls(
        &self,
        request: Request<RequestPresignedUploadUrlsRequest>,
    ) -> Result<Response<RequestPresignedUploadUrlsResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Worker],
            "CasService/RequestPresignedUploadUrls",
        )?;
        let Some(ref s3) = self.state.s3_cas else {
            return Err(Status::unimplemented("S3 CAS not configured"));
        };
        let req = request.into_inner();
        if req.items.len() > crate::s3_cas::MAX_PRESIGNED_RPC_ITEMS {
            return Err(Status::invalid_argument(format!(
                "too many upload items ({} > {})",
                req.items.len(),
                crate::s3_cas::MAX_PRESIGNED_RPC_ITEMS
            )));
        }
        let caller_key = match &principal {
            AuthPrincipal::Worker { token_id, .. } => token_id.as_str(),
            AuthPrincipal::Legacy => "__legacy__",
            _ => return Err(Status::permission_denied("unauthorized caller")),
        };

        for item in &req.items {
            CasStore::validate_digest(&item.digest).map_err(cas_err_to_status)?;
        }

        let tier_threshold_bytes = s3.tier_threshold_bytes();
        let ticket_ttl = Duration::from_secs(s3.presign_ttl_secs().saturating_add(60));
        let mut seen = HashSet::with_capacity(req.items.len());
        let mut upload_urls = Vec::new();
        let mut already_present_digests = Vec::new();

        for item in req.items {
            if !seen.insert(item.digest.clone()) {
                continue;
            }
            if item.raw_size_bytes < tier_threshold_bytes {
                continue;
            }
            if let Some(meta) = s3.get_meta(&item.digest) {
                let is_public = self
                    .state
                    .cas_visibility
                    .as_ref()
                    .is_some_and(|v| v.is_public(&item.digest));
                if meta.raw_size_bytes == item.raw_size_bytes
                    && (!self.state.is_multi_tenant() || is_public)
                {
                    already_present_digests.push(item.digest);
                }
                continue;
            }
            if self.state.record_pending_presigned_upload(
                caller_key,
                &item.digest,
                item.raw_size_bytes,
                ticket_ttl,
            ) {
                let presigned = s3.presign_put(&item.digest).map_err(|e| {
                    let msg = format!("failed to presign S3 PUT for {}: {e}", item.digest);
                    self.state.admin_events.record(
                        AdminEventSeverity::Error,
                        AdminEventCategory::CasError,
                        None,
                        None,
                        None,
                        &msg,
                    );
                    Status::internal(msg)
                })?;
                upload_urls.push(PresignedBlobUrl {
                    digest: item.digest,
                    url: presigned.url,
                    raw_size_bytes: item.raw_size_bytes,
                    expires_at_unix_secs: presigned.expires_at_unix_secs,
                });
            }
        }

        Ok(Response::new(RequestPresignedUploadUrlsResponse {
            upload_urls,
            already_present_digests,
            tier_threshold_bytes,
        }))
    }

    async fn confirm_presigned_uploads(
        &self,
        request: Request<ConfirmPresignedUploadsRequest>,
    ) -> Result<Response<ConfirmPresignedUploadsResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Worker],
            "CasService/ConfirmPresignedUploads",
        )?;
        let Some(ref s3) = self.state.s3_cas else {
            return Err(Status::unimplemented("S3 CAS not configured"));
        };
        let req = request.into_inner();
        if req.items.len() > crate::s3_cas::MAX_PRESIGNED_RPC_ITEMS {
            return Err(Status::invalid_argument(format!(
                "too many confirm items ({} > {})",
                req.items.len(),
                crate::s3_cas::MAX_PRESIGNED_RPC_ITEMS
            )));
        }
        let caller_key = match &principal {
            AuthPrincipal::Worker { token_id, .. } => token_id.as_str(),
            AuthPrincipal::Legacy => "__legacy__",
            _ => return Err(Status::permission_denied("unauthorized caller")),
        };

        for item in &req.items {
            CasStore::validate_digest(&item.digest).map_err(cas_err_to_status)?;
        }

        let tier_threshold_bytes = s3.tier_threshold_bytes();
        let mut seen = HashSet::with_capacity(req.items.len());
        let mut confirmed_digests = Vec::new();
        let mut missing_digests = Vec::new();

        for item in req.items {
            if !seen.insert(item.digest.clone()) {
                continue;
            }
            let Some(expected_raw_size) = self
                .state
                .take_pending_presigned_upload(caller_key, &item.digest)
            else {
                missing_digests.push(item.digest);
                continue;
            };
            if expected_raw_size != item.raw_size_bytes
                || expected_raw_size < tier_threshold_bytes
            {
                missing_digests.push(item.digest);
                continue;
            }
            if let Some(meta) = s3.get_meta(&item.digest) {
                let is_public = self
                    .state
                    .cas_visibility
                    .as_ref()
                    .is_some_and(|v| v.is_public(&item.digest));
                if meta.raw_size_bytes == expected_raw_size
                    && (!self.state.is_multi_tenant() || is_public)
                {
                    confirmed_digests.push(item.digest);
                } else {
                    missing_digests.push(item.digest);
                }
                continue;
            }
            match s3.head_object(&item.digest).await {
                Ok(Some(s3_size)) if s3_size > 0 => {
                    s3.record_uploaded(&item.digest, expected_raw_size, s3_size)
                        .map_err(|e| {
                            let msg = format!(
                                "failed to record S3 upload metadata for {}: {e}",
                                item.digest
                            );
                            self.state.admin_events.record(
                                AdminEventSeverity::Error,
                                AdminEventCategory::CasError,
                                None,
                                None,
                                None,
                                &msg,
                            );
                            Status::internal(msg)
                        })?;
                    if let AuthPrincipal::Worker { token_id, .. } = &principal {
                        self.state
                            .record_worker_uploaded_digest(token_id, &item.digest);
                    }
                    confirmed_digests.push(item.digest);
                }
                Ok(_) => {
                    missing_digests.push(item.digest);
                }
                Err(err) => {
                    tracing::warn!(
                        digest = %item.digest,
                        error = %err,
                        "S3 HEAD check failed during ConfirmPresignedUploads"
                    );
                    self.state.admin_events.record(
                        AdminEventSeverity::Error,
                        AdminEventCategory::CasError,
                        None,
                        None,
                        None,
                        format!(
                            "S3 HEAD check failed during ConfirmPresignedUploads for {}: {err}",
                            item.digest
                        ),
                    );
                    missing_digests.push(item.digest);
                }
            }
        }

        Ok(Response::new(ConfirmPresignedUploadsResponse {
            confirmed_digests,
            missing_digests,
        }))
    }
}

struct LiveAbortOnDrop {
    registry: Arc<LiveUploadRegistry>,
    entry: Arc<LiveUploadEntry>,
    disarmed: bool,
}

impl LiveAbortOnDrop {
    fn new(registry: Arc<LiveUploadRegistry>, entry: Arc<LiveUploadEntry>) -> Self {
        Self {
            registry,
            entry,
            disarmed: false,
        }
    }

    fn set_reason_and_abort(&mut self, reason: String) {
        if !self.disarmed {
            self.entry.mark_aborted(&self.registry, reason);
            self.disarmed = true;
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for LiveAbortOnDrop {
    fn drop(&mut self) {
        if !self.disarmed {
            self.entry.mark_aborted(
                &self.registry,
                "live upload task dropped before commit".to_string(),
            );
        }
    }
}

enum BlobStreamSource {
    Hot(Arc<Vec<BlobChunk>>),
    Disk {
        path: PathBuf,
        total_size: u64,
        pin: PinGuard,
        zstd_level: i32,
    },
    Live(Arc<LiveUploadEntry>),
    S3 {
        total_size: u64,
        zstd_level: i32,
    },
}

enum BlobChunkSinkTarget<'a> {
    Single(&'a mpsc::Sender<Result<BlobChunk, Status>>),
    Batch(&'a mpsc::Sender<Result<BatchDownloadBlobEvent, Status>>),
}

struct BlobChunkSink<'a> {
    target: BlobChunkSinkTarget<'a>,
    delivered_raw_bytes: AtomicU64,
}

impl<'a> BlobChunkSink<'a> {
    fn single(tx: &'a mpsc::Sender<Result<BlobChunk, Status>>) -> Self {
        Self {
            target: BlobChunkSinkTarget::Single(tx),
            delivered_raw_bytes: AtomicU64::new(0),
        }
    }

    fn batch(tx: &'a mpsc::Sender<Result<BatchDownloadBlobEvent, Status>>) -> Self {
        Self {
            target: BlobChunkSinkTarget::Batch(tx),
            delivered_raw_bytes: AtomicU64::new(0),
        }
    }

    fn delivered_bytes(&self) -> u64 {
        self.delivered_raw_bytes.load(Ordering::Relaxed)
    }

    async fn send_chunk(&self, chunk: BlobChunk) -> bool {
        let raw_len = u64::from(chunk.raw_len);
        let ok = match self.target {
            BlobChunkSinkTarget::Single(tx) => tx.send(Ok(chunk)).await.is_ok(),
            BlobChunkSinkTarget::Batch(tx) => tx
                .send(Ok(BatchDownloadBlobEvent {
                    event: Some(batch_download_blob_event::Event::Chunk(chunk)),
                }))
                .await
                .is_ok(),
        };
        if ok {
            self.delivered_raw_bytes
                .fetch_add(raw_len, Ordering::Relaxed);
        }
        ok
    }

    async fn closed(&self) {
        match self.target {
            BlobChunkSinkTarget::Single(tx) => tx.closed().await,
            BlobChunkSinkTarget::Batch(tx) => tx.closed().await,
        }
    }
}

fn live_abort_status(digest: &str, reason: &str) -> Status {
    tracing::warn!(%digest, %reason, "live upload aborted during streaming download");
    Status::data_loss(format!("live upload aborted for {digest}"))
}

async fn stream_file_range_chunks(
    file: &Arc<std::fs::File>,
    digest: &str,
    total_size: u64,
    start_offset: u64,
    end_offset: u64,
    sink: &BlobChunkSink<'_>,
) -> Result<(u64, bool), Status> {
    let mut offset = start_offset;
    let level = adaptive_zstd_level(total_size);
    while offset < end_offset {
        let chunk_len = (end_offset - offset).min(CHUNK_SIZE_BYTES as u64) as usize;
        let file_c = Arc::clone(file);
        let chunk_digest = if offset == 0 {
            digest.to_string()
        } else {
            String::new()
        };
        let chunk_total_size = if offset == 0 { total_size } else { 0 };
        let chunk = tokio::task::spawn_blocking(move || -> Result<BlobChunk, Status> {
            let mut raw = vec![0u8; chunk_len];
            file_c
                .read_exact_at(&mut raw, offset)
                .map_err(|e| Status::internal(format!("blob failover read error: {e}")))?;
            let zstd_data = compress_chunk_level(&raw, level)
                .map_err(|e| Status::internal(format!("blob failover compress error: {e}")))?;
            Ok(BlobChunk {
                digest: chunk_digest,
                total_size: chunk_total_size,
                offset,
                zstd_data,
                raw_len: chunk_len as u32,
                session_id: String::new(),
            })
        })
        .await
        .map_err(|e| Status::internal(format!("blob failover read task failed: {e}")))??;

        if !sink.send_chunk(chunk).await {
            return Ok((offset, false));
        }
        offset += chunk_len as u64;
    }
    Ok((offset, true))
}

async fn stream_remaining_from_committed_cas(
    state: &CoordinatorState,
    digest: &str,
    next_offset: u64,
    expected_total_size: u64,
    sink: &BlobChunkSink<'_>,
) -> Result<Option<bool>, Status> {
    let key = CasBlobKey::new(digest.to_string(), false);
    let (pin, cas_size) = match state.cas.pin_with_size(&key, Duration::ZERO) {
        Ok(found) => found,
        Err(CasError::NotFound(_)) => return Ok(None),
        Err(err) => {
            return Err(Status::internal(format!(
                "committed CAS pin failed for {digest}: {err}"
            )));
        }
    };
    if cas_size != expected_total_size {
        return Err(Status::internal(format!(
            "committed CAS size mismatch for {digest}: expected {expected_total_size}, got {cas_size}"
        )));
    }
    let path = state.cas.blob_path(&key).map_err(|err| {
        Status::internal(format!("committed CAS path failed for {digest}: {err}"))
    })?;
    let file = tokio::task::spawn_blocking(move || std::fs::File::open(&path))
        .await
        .map_err(|e| Status::internal(format!("committed CAS open task failed: {e}")))?
        .map_err(|e| Status::internal(format!("committed CAS open failed for {digest}: {e}")))?;
    let file = Arc::new(file);
    let (_end, delivered) = stream_file_range_chunks(
        &file,
        digest,
        expected_total_size,
        next_offset,
        expected_total_size,
        sink,
    )
    .await?;
    drop(file);
    drop(pin);
    Ok(Some(delivered))
}

fn try_open_committed_blob_source(
    state: &CoordinatorState,
    key: &CasBlobKey,
    digest: &str,
    preferred_zstd_level: u32,
) -> Result<Option<BlobStreamSource>, Status> {
    let (pin, total_size) = match state.cas.pin_with_size(key, Duration::ZERO) {
        Ok(found) => found,
        Err(CasError::NotFound(_)) => {
            if let Some(meta) = state.s3_cas.as_ref().and_then(|s3| s3.get_meta(digest)) {
                return Ok(Some(BlobStreamSource::S3 {
                    total_size: meta.raw_size_bytes,
                    zstd_level: resolve_download_zstd_level(
                        meta.raw_size_bytes,
                        preferred_zstd_level,
                    ),
                }));
            }
            return Ok(None);
        }
        Err(err) => {
            return Err(cas_err_to_status_recorded(
                &state.admin_events,
                "CAS pin_with_size",
                err,
            ));
        }
    };
    let effective_level = resolve_download_zstd_level(total_size, preferred_zstd_level);
    if let Some(chunks) = state
        .hot_cache
        .get_with_min_level(digest, effective_level)
    {
        drop(pin);
        return Ok(Some(BlobStreamSource::Hot(chunks)));
    }
    let path = state
        .cas
        .blob_path(key)
        .map_err(|err| cas_err_to_status_recorded(&state.admin_events, "CAS blob_path", err))?;
    Ok(Some(BlobStreamSource::Disk {
        path,
        total_size,
        pin,
        zstd_level: effective_level,
    }))
}

fn prepare_blob_stream_source(
    state: &CoordinatorState,
    principal: &AuthPrincipal,
    digest: &str,
    preferred_zstd_level: u32,
) -> Result<Option<BlobStreamSource>, Status> {
    let key = CasBlobKey::new(digest.to_string(), false);
    match principal {
        AuthPrincipal::Tenant { .. } | AuthPrincipal::Prewarmer { .. } => {
            let ns = principal_namespace(principal);
            if is_digest_visible_to(state, ns, digest)
                && let Some(src) =
                    try_open_committed_blob_source(state, &key, digest, preferred_zstd_level)?
            {
                return Ok(Some(src));
            }
            if let Some(live) = state.live_uploads.get_for_namespace(digest, ns) {
                return Ok(Some(BlobStreamSource::Live(live)));
            }
            // Commit-boundary TOCTOU re-check: visibility may have been persisted just as
            // mark_committed() removed digest from live_uploads.
            if is_digest_visible_to(state, ns, digest)
                && let Some(src) =
                    try_open_committed_blob_source(state, &key, digest, preferred_zstd_level)?
            {
                return Ok(Some(src));
            }
            if !is_digest_visible_to(state, ns, digest) {
                return Ok(None);
            }
            state.hot_cache.remove(digest);
            Ok(None)
        }
        AuthPrincipal::Worker { token_id, .. } => {
            if state.is_multi_tenant() && !state.can_worker_download_digest(token_id, digest) {
                return Ok(None);
            }
            if let Some(src) =
                try_open_committed_blob_source(state, &key, digest, preferred_zstd_level)?
            {
                return Ok(Some(src));
            }
            if !state.is_multi_tenant() {
                if let Some(live) = state.live_uploads.get(digest) {
                    return Ok(Some(BlobStreamSource::Live(live)));
                }
                if let Some(src) =
                    try_open_committed_blob_source(state, &key, digest, preferred_zstd_level)?
                {
                    return Ok(Some(src));
                }
            }
            state.hot_cache.remove(digest);
            Ok(None)
        }
        AuthPrincipal::Legacy => {
            if let Some(src) =
                try_open_committed_blob_source(state, &key, digest, preferred_zstd_level)?
            {
                return Ok(Some(src));
            }
            if let Some(live) = state.live_uploads.get(digest) {
                return Ok(Some(BlobStreamSource::Live(live)));
            }
            // Commit-boundary TOCTOU re-check: upload.commit() may have finished just before
            // mark_committed() removed digest from live_uploads.
            if let Some(src) =
                try_open_committed_blob_source(state, &key, digest, preferred_zstd_level)?
            {
                return Ok(Some(src));
            }
            state.hot_cache.remove(digest);
            Ok(None)
        }
        AuthPrincipal::Admin { .. } => Ok(None),
    }
}

async fn stream_blob_source(
    state: &CoordinatorState,
    digest: String,
    source: BlobStreamSource,
    sink: &BlobChunkSink<'_>,
) -> Result<bool, Status> {
    match source {
        BlobStreamSource::Hot(chunks) => {
            for chunk in chunks.iter() {
                if !sink.send_chunk(chunk.clone()).await {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        BlobStreamSource::Disk {
            path,
            total_size,
            pin,
            zstd_level,
        } => {
            let (chunk_tx, mut chunk_rx) = mpsc::channel(8);
            let enc_handle = spawn_stream_encode_file_chunks_with_level(
                digest.clone(),
                path,
                total_size,
                String::new(),
                Some(pin),
                Some(zstd_level),
                chunk_tx,
            );

            let max_hot_entry = state.hot_cache.max_bytes() / 4;
            let mut hot_accum: Option<Vec<BlobChunk>> = (max_hot_entry > 0).then(Vec::new);
            let mut hot_bytes: u64 = 0;

            while let Some(res) = chunk_rx.recv().await {
                match res {
                    Err(err) => {
                        drop(chunk_rx);
                        let _ = enc_handle.await;
                        return Err(cas_err_to_status_recorded(
                            &state.admin_events,
                            "CAS stream disk read",
                            err,
                        ));
                    }
                    Ok(chunk) => {
                        if let Some(ref mut acc) = hot_accum {
                            hot_bytes = hot_bytes.saturating_add(chunk.zstd_data.len() as u64);
                            if hot_bytes <= max_hot_entry {
                                acc.push(chunk.clone());
                            } else {
                                hot_accum = None;
                            }
                        }
                        if !sink.send_chunk(chunk).await {
                            drop(chunk_rx);
                            let _ = enc_handle.await;
                            return Ok(false);
                        }
                    }
                }
            }

            drop(chunk_rx);
            enc_handle
                .await
                .map_err(|e| Status::internal(format!("download_blob encoder task failed: {e}")))?;

            if let Some(acc) = hot_accum
                && !acc.is_empty()
            {
                state
                    .hot_cache
                    .insert_with_level(digest, Arc::new(acc), zstd_level);
            }
            Ok(true)
        }
        BlobStreamSource::S3 {
            total_size,
            zstd_level,
        } => {
            if total_size == 0 {
                let empty_chunk = BlobChunk {
                    digest,
                    total_size: 0,
                    offset: 0,
                    zstd_data: Vec::new(),
                    raw_len: 0,
                    session_id: String::new(),
                };
                return Ok(sink.send_chunk(empty_chunk).await);
            }
            let Some(ref s3) = state.s3_cas else {
                return Err(Status::internal("S3 CAS store not configured"));
            };
            let mut resp = match s3.get_zstd_response(&digest).await {
                Ok(Some(resp)) => resp,
                Ok(None) => {
                    let _ = s3.remove_digest(&digest);
                    return Err(Status::not_found(format!(
                        "S3 blob {digest} not found in object storage"
                    )));
                }
                Err(err) => {
                    let msg = format!("S3 GET failed for {digest}: {err}");
                    state.admin_events.record(
                        AdminEventSeverity::Error,
                        AdminEventCategory::CasError,
                        None,
                        None,
                        None,
                        &msg,
                    );
                    return Err(Status::internal(msg));
                }
            };

            struct S3RechunkWriter {
                digest: String,
                total_size: u64,
                zstd_level: i32,
                total_decompressed: u64,
                next_offset: u64,
                chunk_idx: usize,
                hasher: blake3::Hasher,
                buf: Vec<u8>,
                out_tx: mpsc::Sender<Result<BlobChunk, Status>>,
                downstream_closed: bool,
            }

            impl S3RechunkWriter {
                fn emit_chunk(&mut self, slice: &[u8]) -> std::io::Result<()> {
                    let zstd_data = compress_chunk_level(slice, self.zstd_level)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    let chunk = BlobChunk {
                        digest: if self.chunk_idx == 0 {
                            self.digest.clone()
                        } else {
                            String::new()
                        },
                        total_size: if self.chunk_idx == 0 {
                            self.total_size
                        } else {
                            0
                        },
                        offset: self.next_offset,
                        zstd_data,
                        raw_len: slice.len() as u32,
                        session_id: String::new(),
                    };
                    self.next_offset += slice.len() as u64;
                    self.chunk_idx += 1;
                    if self.out_tx.blocking_send(Ok(chunk)).is_err() {
                        self.downstream_closed = true;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "download stream closed",
                        ));
                    }
                    Ok(())
                }
            }

            impl std::io::Write for S3RechunkWriter {
                fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                    let new_total = self
                        .total_decompressed
                        .checked_add(data.len() as u64)
                        .ok_or_else(|| std::io::Error::other("S3 blob size overflow"))?;
                    if new_total > self.total_size {
                        return Err(std::io::Error::other(format!(
                            "S3 blob {} decompressed size {} exceeds expected {}",
                            self.digest, new_total, self.total_size
                        )));
                    }
                    self.total_decompressed = new_total;
                    self.hasher.update(data);
                    let mut pos = 0;
                    while pos < data.len() {
                        if self.buf.is_empty() && data.len() - pos >= CHUNK_SIZE_BYTES {
                            self.emit_chunk(&data[pos..pos + CHUNK_SIZE_BYTES])?;
                            pos += CHUNK_SIZE_BYTES;
                        } else {
                            let take = (CHUNK_SIZE_BYTES - self.buf.len()).min(data.len() - pos);
                            self.buf.extend_from_slice(&data[pos..pos + take]);
                            pos += take;
                            if self.buf.len() == CHUNK_SIZE_BYTES {
                                let full = std::mem::take(&mut self.buf);
                                self.emit_chunk(&full)?;
                                self.buf.reserve(CHUNK_SIZE_BYTES);
                            }
                        }
                    }
                    Ok(data.len())
                }

                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }

            let (in_tx, mut in_rx) = mpsc::channel::<Result<Option<Vec<u8>>, String>>(8);
            let (out_tx, mut out_rx) = mpsc::channel::<Result<BlobChunk, Status>>(8);

            let feeder_handle = tokio::spawn(async move {
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            if chunk.is_empty() {
                                continue;
                            }
                            if in_tx.send(Ok(Some(chunk.to_vec()))).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => {
                            let _ = in_tx.send(Ok(None)).await;
                            break;
                        }
                        Err(err) => {
                            let _ = in_tx.send(Err(err.to_string())).await;
                            break;
                        }
                    }
                }
            });

            let digest_for_dec = digest.clone();
            let decode_handle = tokio::task::spawn_blocking(move || {
                let writer = S3RechunkWriter {
                    digest: digest_for_dec.clone(),
                    total_size,
                    zstd_level,
                    total_decompressed: 0,
                    next_offset: 0,
                    chunk_idx: 0,
                    hasher: blake3::Hasher::new(),
                    buf: Vec::with_capacity(CHUNK_SIZE_BYTES),
                    out_tx: out_tx.clone(),
                    downstream_closed: false,
                };
                let mut decoder = match zstd::stream::write::Decoder::new(writer) {
                    Ok(d) => d,
                    Err(err) => {
                        let _ = out_tx.blocking_send(Err(Status::internal(format!(
                            "failed to initialize S3 zstd decoder for {digest_for_dec}: {err}"
                        ))));
                        return;
                    }
                };
                loop {
                    match in_rx.blocking_recv() {
                        Some(Ok(Some(bytes))) => {
                            if let Err(err) = std::io::Write::write_all(&mut decoder, &bytes) {
                                if !decoder.get_ref().downstream_closed {
                                    let _ = out_tx.blocking_send(Err(Status::internal(format!(
                                        "S3 zstd decode failed for {digest_for_dec}: {err}"
                                    ))));
                                }
                                return;
                            }
                        }
                        Some(Ok(None)) => break,
                        Some(Err(err)) => {
                            let _ = out_tx.blocking_send(Err(Status::internal(format!(
                                "S3 HTTP stream failed for {digest_for_dec}: {err}"
                            ))));
                            return;
                        }
                        None => {
                            let _ = out_tx.blocking_send(Err(Status::internal(format!(
                                "S3 HTTP feeder stopped prematurely for {digest_for_dec}"
                            ))));
                            return;
                        }
                    }
                }
                let mut writer = match decoder.finish() {
                    Ok(w) => w,
                    Err(err) => {
                        let _ = out_tx.blocking_send(Err(Status::internal(format!(
                            "S3 zstd finish failed for {digest_for_dec}: {err}"
                        ))));
                        return;
                    }
                };
                if writer.total_decompressed != writer.total_size {
                    let _ = out_tx.blocking_send(Err(Status::internal(format!(
                        "S3 blob {digest_for_dec} decompressed size mismatch: expected {}, got {}",
                        writer.total_size, writer.total_decompressed
                    ))));
                    return;
                }
                let actual_digest = writer.hasher.finalize().to_hex();
                if actual_digest.as_str() != digest_for_dec {
                    let _ = out_tx.blocking_send(Err(Status::internal(format!(
                        "S3 blob BLAKE3 mismatch: expected {digest_for_dec}, got {actual_digest}"
                    ))));
                    return;
                }
                if !writer.buf.is_empty() {
                    let tail = std::mem::take(&mut writer.buf);
                    if let Err(err) = writer.emit_chunk(&tail)
                        && !writer.downstream_closed
                    {
                        let _ = out_tx.blocking_send(Err(Status::internal(format!(
                            "S3 final chunk encode failed for {digest_for_dec}: {err}"
                        ))));
                    }
                }
            });

            while let Some(res) = out_rx.recv().await {
                match res {
                    Ok(chunk) => {
                        if !sink.send_chunk(chunk).await {
                            drop(out_rx);
                            feeder_handle.abort();
                            let _ = feeder_handle.await;
                            let _ = decode_handle.await;
                            return Ok(false);
                        }
                    }
                    Err(status) => {
                        drop(out_rx);
                        feeder_handle.abort();
                        let _ = feeder_handle.await;
                        let _ = decode_handle.await;
                        return Err(status);
                    }
                }
            }
            drop(out_rx);
            feeder_handle
                .await
                .map_err(|e| Status::internal(format!("S3 feeder task failed: {e}")))?;
            decode_handle
                .await
                .map_err(|e| Status::internal(format!("S3 decoder task failed: {e}")))?;
            Ok(true)
        }
        BlobStreamSource::Live(entry) => {
            let mut next_offset: u64 = 0;
            let mut chunk0_sent = false;
            let mut in_disk_failover = false;
            let mut disk_file: Option<Arc<std::fs::File>> = None;

            loop {
                let notified = entry.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                match entry.poll_chunk_or_state(next_offset, chunk0_sent, in_disk_failover) {
                    LiveReadStep::RingChunk(chunk) => {
                        if chunk.offset != next_offset {
                            return Err(Status::internal(format!(
                                "live ring chunk offset mismatch for {digest}: expected {next_offset}, got {}",
                                chunk.offset
                            )));
                        }
                        let raw_len = chunk.raw_len as u64;
                        if !sink.send_chunk(chunk).await {
                            return Ok(false);
                        }
                        chunk0_sent = true;
                        next_offset += raw_len;
                    }
                    LiveReadStep::FailoverToDisk {
                        written_bytes,
                        terminal,
                    } => {
                        in_disk_failover = true;
                        if next_offset < written_bytes {
                            if disk_file.is_none() {
                                let tmp_path = entry.tmp_path.clone();
                                let open_res = tokio::task::spawn_blocking(move || {
                                    std::fs::File::open(&tmp_path)
                                })
                                .await
                                .map_err(|e| {
                                    Status::internal(format!(
                                        "live disk failover open task failed: {e}"
                                    ))
                                })?;
                                match open_res {
                                    Ok(file) => {
                                        disk_file = Some(Arc::new(file));
                                    }
                                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                        loop {
                                            let term_notified = entry.notified();
                                            tokio::pin!(term_notified);
                                            term_notified.as_mut().enable();
                                            match entry.terminal_state() {
                                                Some(LiveUploadTerminal::Committed) => {
                                                    return match stream_remaining_from_committed_cas(
                                                        state,
                                                        &digest,
                                                        next_offset,
                                                        entry.total_size,
                                                        sink,
                                                    )
                                                    .await?
                                                    {
                                                        Some(delivered) => Ok(delivered),
                                                        None => Err(live_abort_status(
                                                            &digest,
                                                            "committed blob missing after rename",
                                                        )),
                                                    };
                                                }
                                                Some(LiveUploadTerminal::Aborted(reason)) => {
                                                    return Err(live_abort_status(
                                                        &digest, &reason,
                                                    ));
                                                }
                                                None => {
                                                    tokio::select! {
                                                        biased;
                                                        () = sink.closed() => return Ok(false),
                                                        () = &mut term_notified => {}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        return Err(Status::internal(format!(
                                            "live disk failover open failed for {digest}: {err}"
                                        )));
                                    }
                                }
                            }

                            let file = disk_file.as_ref().expect("disk_file opened above");
                            let (new_offset, sent_all) = stream_file_range_chunks(
                                file,
                                &digest,
                                entry.total_size,
                                next_offset,
                                written_bytes,
                                sink,
                            )
                            .await?;
                            if !sent_all {
                                return Ok(false);
                            }
                            if new_offset > next_offset {
                                chunk0_sent = true;
                                next_offset = new_offset;
                            }
                        } else {
                            match terminal {
                                Some(LiveUploadTerminal::Committed)
                                    if next_offset == entry.total_size =>
                                {
                                    return Ok(true);
                                }
                                Some(LiveUploadTerminal::Committed) => {
                                    return Err(live_abort_status(
                                        &digest,
                                        "live upload committed with truncated written_bytes",
                                    ));
                                }
                                Some(LiveUploadTerminal::Aborted(reason)) => {
                                    return Err(live_abort_status(&digest, &reason));
                                }
                                None => {
                                    tokio::select! {
                                        biased;
                                        () = sink.closed() => return Ok(false),
                                        () = &mut notified => {}
                                    }
                                }
                            }
                        }
                    }
                    LiveReadStep::WaitForMore => {
                        tokio::select! {
                            biased;
                            () = sink.closed() => return Ok(false),
                            () = &mut notified => {}
                        }
                    }
                    LiveReadStep::DoneCommitted => return Ok(true),
                    LiveReadStep::Aborted(reason) => {
                        return Err(live_abort_status(&digest, &reason));
                    }
                }
            }
        }
    }
}

struct ActiveBlobUpload {
    expected_digest: String,
    expected_total_size: u64,
    expected_offset: u64,
    chunk_idx: usize,
    writer: CasWriter,
    admin_events: Arc<AdminEventRingBuffer>,
    hot_accum: Option<Vec<BlobChunk>>,
    hot_bytes: u64,
    max_hot_entry: u64,
}

impl ActiveBlobUpload {
    fn start(
        cas: &Arc<CasStore>,
        hot_cache: &HotChunkCache,
        admin_events: Arc<AdminEventRingBuffer>,
        first: BlobChunk,
    ) -> Result<Self, Status> {
        CasStore::validate_digest(&first.digest)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        if first.offset != 0 {
            return Err(Status::invalid_argument(format!(
                "first chunk offset must be 0, got {}",
                first.offset
            )));
        }
        if first.total_size > 0 && first.raw_len == 0 {
            return Err(Status::invalid_argument(
                "zero-length chunk 0 for non-empty blob",
            ));
        }

        let writer = cas
            .begin_write(first.digest.clone(), false)
            .map_err(|err| cas_err_to_status_recorded(&admin_events, "CAS begin_write", err))?;
        let max_hot_entry = hot_cache.max_bytes() / 4;
        let mut active = Self {
            expected_digest: first.digest.clone(),
            expected_total_size: first.total_size,
            expected_offset: 0,
            chunk_idx: 0,
            writer,
            admin_events,
            hot_accum: (max_hot_entry > 0).then(Vec::new),
            hot_bytes: 0,
            max_hot_entry,
        };
        active.push_chunk(first)?;
        Ok(active)
    }

    fn push_chunk(&mut self, mut chunk: BlobChunk) -> Result<(), Status> {
        let chunk_idx = self.chunk_idx;
        if chunk_idx > 0 && !chunk.digest.is_empty() && chunk.digest != self.expected_digest {
            return Err(Status::invalid_argument(format!(
                "chunk {chunk_idx} digest mismatch: expected {}, got {}",
                self.expected_digest, chunk.digest
            )));
        }
        if chunk.offset != self.expected_offset {
            return Err(Status::invalid_argument(format!(
                "non-contiguous offset at chunk {chunk_idx}: expected {}, got {}",
                self.expected_offset, chunk.offset
            )));
        }
        if chunk_idx > 0 && chunk.total_size != 0 && chunk.total_size != self.expected_total_size {
            return Err(Status::invalid_argument(format!(
                "chunk {chunk_idx} total_size mismatch: expected {}, got {}",
                self.expected_total_size, chunk.total_size
            )));
        }
        if chunk_idx > 0 && (self.expected_total_size == 0 || chunk.raw_len == 0) {
            return Err(Status::invalid_argument(format!(
                "unexpected empty or trailing chunk {chunk_idx}"
            )));
        }
        if self.expected_total_size > 0 && chunk.raw_len == 0 {
            return Err(Status::invalid_argument(format!(
                "zero-length chunk {chunk_idx} for non-empty blob"
            )));
        }

        let raw_len = usize::try_from(chunk.raw_len)
            .map_err(|_| Status::invalid_argument("chunk raw_len overflow"))?;
        let raw = decompress_chunk(&chunk.zstd_data, raw_len).map_err(cas_err_to_status)?;

        let next_offset = self
            .expected_offset
            .checked_add(raw.len() as u64)
            .ok_or_else(|| Status::invalid_argument("blob size overflow"))?;
        if next_offset > self.expected_total_size {
            return Err(Status::invalid_argument(format!(
                "uploaded byte count {next_offset} exceeds declared total_size {}",
                self.expected_total_size
            )));
        }

        self.writer
            .write_chunk(&raw)
            .map_err(|err| cas_err_to_status_recorded(&self.admin_events, "CAS write_chunk", err))?;
        self.expected_offset = next_offset;
        self.chunk_idx += 1;

        if let Some(ref mut acc) = self.hot_accum {
            self.hot_bytes = self
                .hot_bytes
                .saturating_add(chunk.zstd_data.len() as u64);
            if self.hot_bytes > self.max_hot_entry {
                self.hot_accum = None;
            } else {
                chunk.session_id.clear();
                acc.push(chunk);
            }
        }

        Ok(())
    }

    fn is_complete(&self) -> bool {
        self.expected_offset == self.expected_total_size
    }

    fn commit_and_pin(
        self,
        hot_cache: &HotChunkCache,
    ) -> Result<(UploadBlobResponse, PinGuard), Status> {
        if !self.is_complete() {
            return Err(Status::invalid_argument(format!(
                "incomplete upload: expected {} bytes, got {}",
                self.expected_total_size, self.expected_offset
            )));
        }
        let (committed_bytes, pin) = self
            .writer
            .commit_and_pin(CAS_PIN_GRACE)
            .map_err(|err| {
                cas_err_to_status_recorded(&self.admin_events, "CAS commit_and_pin", err)
            })?;
        if let Some(chunks) = self.hot_accum {
            hot_cache.insert_with_level(
                self.expected_digest.clone(),
                Arc::new(chunks),
                adaptive_zstd_level(self.expected_total_size),
            );
        }
        Ok((
            UploadBlobResponse {
                digest: self.expected_digest,
                committed_bytes,
            },
            pin,
        ))
    }
}

fn upload_blob_blocking(
    cas: Arc<CasStore>,
    hot_cache: Arc<HotChunkCache>,
    admin_events: Arc<AdminEventRingBuffer>,
    first: BlobChunk,
    chunk_rx: &mut mpsc::Receiver<Option<BlobChunk>>,
) -> Result<(UploadBlobResponse, PinGuard), Status> {
    let mut active = ActiveBlobUpload::start(&cas, &hot_cache, admin_events, first)?;
    loop {
        match chunk_rx.blocking_recv() {
            Some(Some(chunk)) => active.push_chunk(chunk)?,
            Some(None) => break,
            None => return Err(Status::cancelled("upload stream aborted")),
        }
    }
    active.commit_and_pin(&hot_cache)
}

type BatchUploadOutput = (Vec<UploadBlobResponse>, Vec<(String, String)>, Vec<PinGuard>);

fn batch_upload_blobs_blocking(
    cas: Arc<CasStore>,
    hot_cache: Arc<HotChunkCache>,
    admin_events: Arc<AdminEventRingBuffer>,
    chunk_rx: &mut mpsc::Receiver<Option<BlobChunk>>,
) -> Result<BatchUploadOutput, Status> {
    let mut uploaded = Vec::new();
    let mut session_bindings: Vec<(String, String)> = Vec::new();
    let mut pin_guards: Vec<PinGuard> = Vec::new();
    let mut stream_session_id = String::new();
    let mut current_session_id = String::new();
    let mut active: Option<ActiveBlobUpload> = None;

    loop {
        match chunk_rx.blocking_recv() {
            Some(Some(chunk)) => {
                if active.is_none() {
                    if !chunk.session_id.is_empty() {
                        if stream_session_id.is_empty() {
                            stream_session_id = chunk.session_id.clone();
                        }
                        current_session_id = chunk.session_id.clone();
                    } else {
                        current_session_id = stream_session_id.clone();
                    }
                    active = Some(ActiveBlobUpload::start(
                        &cas,
                        &hot_cache,
                        Arc::clone(&admin_events),
                        chunk,
                    )?);
                } else if let Some(ref mut current) = active {
                    current.push_chunk(chunk)?;
                }
                if active.as_ref().is_some_and(ActiveBlobUpload::is_complete) {
                    let done = active.take().expect("checked above");
                    let (resp, pin) = done.commit_and_pin(&hot_cache)?;
                    if !current_session_id.is_empty() {
                        session_bindings.push((
                            std::mem::take(&mut current_session_id),
                            resp.digest.clone(),
                        ));
                    }
                    pin_guards.push(pin);
                    uploaded.push(resp);
                }
            }
            Some(None) => {
                if active.is_some() {
                    return Err(Status::invalid_argument("incomplete blob in batch upload"));
                }
                break;
            }
            None => return Err(Status::cancelled("upload stream aborted")),
        }
    }

    Ok((uploaded, session_bindings, pin_guards))
}

fn validate_input_manifest(
    manifest: &[InputFile],
    link_mode: i32,
    target_triple: &str,
) -> Result<(), Status> {
    let mut seen_tree_roots: HashSet<&str> = HashSet::new();
    let mut has_sysroot_metadata_file = false;
    for entry in manifest {
        let kind = InputKind::try_from(entry.kind).map_err(|_| {
            Status::invalid_argument(format!(
                "unknown input kind {} for {}",
                entry.kind, entry.canonical_path
            ))
        })?;
        match kind {
            InputKind::Regular => {
                CasStore::validate_digest(&entry.digest).map_err(|e| {
                    Status::invalid_argument(format!(
                        "invalid digest for {}: {e}",
                        entry.canonical_path
                    ))
                })?;
                if entry.canonical_path == "sysroot/metadata.json" {
                    if has_sysroot_metadata_file {
                        return Err(Status::invalid_argument(
                            "duplicate Regular entry for \"sysroot/metadata.json\"",
                        ));
                    }
                    has_sysroot_metadata_file = true;
                }
            }
            InputKind::Symlink => {
                if entry.canonical_path == "sysroot/metadata.json" {
                    return Err(Status::invalid_argument(
                        "Symlink entry for \"sysroot/metadata.json\" is disallowed",
                    ));
                }
            }
            InputKind::TreeBundle => {
                if !matches!(
                    entry.canonical_path.as_str(),
                    "src" | "out" | "sysroot" | "sysroot/sdk" | "sysroot/ext"
                ) {
                    return Err(Status::invalid_argument(format!(
                        "invalid TreeBundle canonical_path {:?}: expected \"src\", \"out\", \"sysroot\", \"sysroot/sdk\", or \"sysroot/ext\"",
                        entry.canonical_path
                    )));
                }
                if !seen_tree_roots.insert(entry.canonical_path.as_str()) {
                    return Err(Status::invalid_argument(format!(
                        "duplicate TreeBundle entry for {:?}",
                        entry.canonical_path
                    )));
                }
                if !entry.symlink_target.is_empty() {
                    return Err(Status::invalid_argument(format!(
                        "TreeBundle entry {:?} must have empty symlink_target",
                        entry.canonical_path
                    )));
                }
                if entry.is_executable {
                    return Err(Status::invalid_argument(format!(
                        "TreeBundle entry {:?} must not have is_executable set",
                        entry.canonical_path
                    )));
                }
                CasStore::validate_digest(&entry.digest).map_err(|e| {
                    Status::invalid_argument(format!(
                        "invalid digest for TreeBundle {}: {e}",
                        entry.canonical_path
                    ))
                })?;
            }
        }
    }

    if seen_tree_roots.contains("sysroot")
        && (seen_tree_roots.contains("sysroot/sdk") || seen_tree_roots.contains("sysroot/ext"))
    {
        return Err(Status::invalid_argument(
            "TreeBundle \"sysroot\" cannot be combined with \"sysroot/sdk\" or \"sysroot/ext\"",
        ));
    }

    if !seen_tree_roots.is_empty() {
        for entry in manifest {
            let kind = InputKind::try_from(entry.kind).expect("validated in pass 1");
            if matches!(kind, InputKind::Regular | InputKind::Symlink) {
                for root in &seen_tree_roots {
                    if entry.canonical_path == *root
                        || entry
                            .canonical_path
                            .strip_prefix(root)
                            .is_some_and(|rest| rest.starts_with('/'))
                        || root
                            .strip_prefix(entry.canonical_path.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                    {
                        return Err(Status::invalid_argument(format!(
                            "manifest entry {:?} overlaps with TreeBundle root {:?}",
                            entry.canonical_path, root
                        )));
                    }
                }
            }
        }
    }

    if link_mode == LinkMode::ClientVirtualSysroot as i32 {
        if crate::worker::toolchain::is_darwin_target(target_triple) {
            if seen_tree_roots.contains("sysroot") {
                return Err(Status::invalid_argument(
                    "Darwin CLIENT_VIRTUAL_SYSROOT does not allow single-mount \"sysroot\" TreeBundle",
                ));
            }
            if !seen_tree_roots.contains("sysroot/sdk") || !has_sysroot_metadata_file {
                return Err(Status::invalid_argument(
                    "Darwin CLIENT_VIRTUAL_SYSROOT requires \"sysroot/sdk\" TreeBundle and \"sysroot/metadata.json\" Regular input",
                ));
            }
        } else {
            if seen_tree_roots.contains("sysroot/sdk")
                || seen_tree_roots.contains("sysroot/ext")
                || has_sysroot_metadata_file
            {
                return Err(Status::invalid_argument(
                    "Linux CLIENT_VIRTUAL_SYSROOT does not allow \"sysroot/sdk\", \"sysroot/ext\", or \"sysroot/metadata.json\"",
                ));
            }
            if !seen_tree_roots.contains("sysroot") {
                return Err(Status::invalid_argument(
                    "CLIENT_VIRTUAL_SYSROOT requires a sysroot TreeBundle input",
                ));
            }
        }
    } else if seen_tree_roots.contains("sysroot/sdk")
        || seen_tree_roots.contains("sysroot/ext")
        || has_sysroot_metadata_file
    {
        return Err(Status::invalid_argument(
            "\"sysroot/sdk\", \"sysroot/ext\", and \"sysroot/metadata.json\" require CLIENT_VIRTUAL_SYSROOT link_mode",
        ));
    }

    Ok(())
}

fn manifest_blob_digests(manifest: &[InputFile]) -> impl Iterator<Item = &str> {
    manifest.iter().filter_map(|entry| {
        matches!(
            InputKind::try_from(entry.kind),
            Ok(InputKind::Regular | InputKind::TreeBundle)
        )
        .then_some(entry.digest.as_str())
    })
}

fn pin_manifest_inputs(
    state: &CoordinatorState,
    caller_namespace: &str,
    manifest: &[InputFile],
) -> Result<Vec<PinGuard>, Vec<String>> {
    let mut seen_digests = HashSet::new();
    let mut input_pins = Vec::new();
    let mut missing_digests = Vec::new();

    for entry in manifest {
        let Ok(InputKind::Regular | InputKind::TreeBundle) = InputKind::try_from(entry.kind) else {
            continue;
        };
        if !seen_digests.insert(entry.digest.clone()) {
            continue;
        }
        if !is_digest_visible_to(state, caller_namespace, &entry.digest) {
            missing_digests.push(entry.digest.clone());
            continue;
        }
        match state.pin_or_verify_blob_any_tier(&entry.digest, CAS_PIN_GRACE) {
            Ok((Some(pin), _size)) => input_pins.push(pin),
            Ok((None, _size)) => {}
            Err(_) => missing_digests.push(entry.digest.clone()),
        }
    }

    if missing_digests.is_empty() {
        Ok(input_pins)
    } else {
        Err(missing_digests)
    }
}

async fn pin_manifest_inputs_with_crates_io_fallback(
    state: &CoordinatorState,
    caller_namespace: &str,
    manifest: &[InputFile],
    crates_io_hints: &[crate::proto::CratesIoHint],
) -> Result<Vec<PinGuard>, Vec<String>> {
    match pin_manifest_inputs(state, caller_namespace, manifest) {
        Ok(pins) => Ok(pins),
        Err(missing_digests) => {
            if !crates_io_hints.is_empty()
                && let Some(ref fetcher) = state.crates_io_fetcher
            {
                let fetched = fetcher
                    .fetch_missing_for_namespace(
                        &state.cas,
                        &missing_digests,
                        crates_io_hints,
                        CAS_PIN_GRACE,
                        state.cas_visibility.as_ref(),
                        Some(caller_namespace),
                    )
                    .await;
                if !fetched.is_empty() {
                    if state.s3_cas.is_some() {
                        for d in &fetched {
                            if let Ok((pin, size)) = state
                                .cas
                                .pin_with_size(&CasBlobKey::new(d.clone(), false), Duration::ZERO)
                            {
                                state.enqueue_s3_spill(d.clone(), size);
                                drop(pin);
                            }
                        }
                    }
                    return pin_manifest_inputs(state, caller_namespace, manifest);
                }
            }
            Err(missing_digests)
        }
    }
}

#[tonic::async_trait]
impl ExecutionService for ExecutionServiceImpl {
    async fn get_cluster_status(
        &self,
        request: Request<GetClusterStatusRequest>,
    ) -> Result<Response<ClusterStatus>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[
                AuthRole::Legacy,
                AuthRole::Tenant,
                AuthRole::Prewarmer,
                AuthRole::Admin,
            ],
            "ExecutionService/GetClusterStatus",
        )?;
        require_not_suspended(&principal)?;
        let req = request.into_inner();
        let status = self
            .state
            .cluster_status_for_principal(&principal, req.host_triple.as_deref())
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(status))
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "ExecutionService/GetActionResult",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        let hit = lookup_action_cache_entry(
            &self.state,
            ns,
            &req.action_key,
            req.secondary_action_key.as_deref(),
            req.bitcode_action_key.as_deref(),
            req.omit_output_blobs,
            req.max_worker_glibc.as_ref(),
            req.is_linked_binary,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        match hit {
            Some((result, inline_blobs)) => {
                self.state.pin_digests_for_session_in(
                    ns,
                    &req.session_id,
                    max_pin_bytes,
                    result.outputs.iter().map(|o| o.digest.as_str()),
                );
                Ok(Response::new(GetActionResultResponse {
                    hit: true,
                    result: Some(result),
                    inline_blobs,
                }))
            }
            None => Ok(Response::new(GetActionResultResponse {
                hit: false,
                result: None,
                inline_blobs: Vec::new(),
            })),
        }
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "ExecutionService/PrepareAction",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        let mut ac_lookup_ms: u64 = 0;

        if !req.skip_action_cache && !req.action_key.is_empty() {
            let ac_started = Instant::now();
            let hit = lookup_action_cache_entry(
                &self.state,
                ns,
                &req.action_key,
                req.secondary_action_key.as_deref(),
                req.bitcode_action_key.as_deref(),
                req.omit_output_blobs,
                req.max_worker_glibc.as_ref(),
                req.is_linked_binary,
            )
            .await;
            ac_lookup_ms = ac_started.elapsed().as_millis() as u64;

            match hit {
                Ok(Some((result, inline_blobs))) => {
                    if !req.session_id.is_empty() {
                        self.state.pin_digests_for_session_in(
                            ns,
                            &req.session_id,
                            max_pin_bytes,
                            result.outputs.iter().map(|o| o.digest.as_str()),
                        );
                    }
                    return Ok(Response::new(PrepareActionResponse {
                        hit: true,
                        result: Some(result),
                        inline_blobs,
                        missing_digests: Vec::new(),
                        ac_lookup_ms,
                        find_missing_ms: 0,
                    }));
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        action_key = %req.action_key,
                        error = %err,
                        "prepare_action action cache lookup failed"
                    );
                    return Err(Status::internal(format!(
                        "action cache lookup failed: {err}"
                    )));
                }
            }
        }

        let find_started = Instant::now();
        let missing_digests = find_missing_and_pin_blobs(
            &self.state,
            ns,
            max_pin_bytes,
            req.digests,
            &req.crates_io_hints,
            &req.session_id,
        )
        .await;
        let find_missing_ms = find_started.elapsed().as_millis() as u64;

        Ok(Response::new(PrepareActionResponse {
            hit: false,
            result: None,
            inline_blobs: Vec::new(),
            missing_digests,
            ac_lookup_ms,
            find_missing_ms,
        }))
    }

    async fn get_c_object_result(
        &self,
        request: Request<GetCObjectResultRequest>,
    ) -> Result<Response<GetCObjectResultResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "ExecutionService/GetCObjectResult",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        CasStore::validate_digest(&req.cache_key).map_err(cas_err_to_status)?;

        let miss = || {
            self.state.usage.record_c_ac_miss(ns);
            Response::new(GetCObjectResultResponse {
                hit: false,
                result: None,
                inline_object: None,
            })
        };

        if self.state.config.max_cached_c_object_bytes == 0 {
            return Ok(miss());
        }

        let found = match try_lookup_c_object_in(
            &self.state,
            ns,
            ns,
            &req.session_id,
            max_pin_bytes,
            &req.cache_key,
        )
        .await?
        {
            Some(hit) => Some(hit),
            None if self.state.is_multi_tenant() && ns != PUBLIC_NAMESPACE => {
                try_lookup_c_object_in(
                    &self.state,
                    PUBLIC_NAMESPACE,
                    ns,
                    &req.session_id,
                    max_pin_bytes,
                    &req.cache_key,
                )
                .await?
            }
            None => None,
        };

        let Some((result, inline_object)) = found else {
            return Ok(miss());
        };

        self.state.usage.record_c_ac_hit(ns);
        Ok(Response::new(GetCObjectResultResponse {
            hit: true,
            result: Some(result),
            inline_object,
        }))
    }

    async fn put_c_object_result(
        &self,
        request: Request<PutCObjectResultRequest>,
    ) -> Result<Response<PutCObjectResultResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "ExecutionService/PutCObjectResult",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        register_principal_cas_quota(&self.state, &principal);
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        CasStore::validate_digest(&req.cache_key).map_err(cas_err_to_status)?;

        if !self.state.config.allow_client_c_cache_writes
            || self.state.config.max_cached_c_object_bytes == 0
        {
            return Ok(Response::new(PutCObjectResultResponse { stored: false }));
        }

        let result = req
            .result
            .ok_or_else(|| Status::invalid_argument("missing result"))?;

        if result.exit_code != 0 {
            return Err(Status::invalid_argument(format!(
                "non-zero exit_code {} cannot be cached",
                result.exit_code
            )));
        }
        if result.stdout.len() > MAX_C_OBJECT_STDIO_BYTES {
            return Err(Status::invalid_argument(format!(
                "stdout size {} exceeds MAX_C_OBJECT_STDIO_BYTES ({MAX_C_OBJECT_STDIO_BYTES})",
                result.stdout.len()
            )));
        }
        if result.stderr.len() > MAX_C_OBJECT_STDIO_BYTES {
            return Err(Status::invalid_argument(format!(
                "stderr size {} exceeds MAX_C_OBJECT_STDIO_BYTES ({MAX_C_OBJECT_STDIO_BYTES})",
                result.stderr.len()
            )));
        }

        let obj = result
            .object_file
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("missing object_file"))?;

        CasStore::validate_digest(&obj.digest).map_err(cas_err_to_status)?;
        if obj.is_executable {
            return Err(Status::invalid_argument(
                "object_file must not be executable",
            ));
        }
        if !is_safe_filename(&obj.rel_path) {
            return Err(Status::invalid_argument(format!(
                "unsafe object_file rel_path {:?}",
                obj.rel_path
            )));
        }
        if obj.size_bytes > self.state.config.max_cached_c_object_bytes {
            return Err(Status::invalid_argument(format!(
                "object_file size {} exceeds max_cached_c_object_bytes ({})",
                obj.size_bytes, self.state.config.max_cached_c_object_bytes
            )));
        }

        let (_inline_pin, uploaded_inline) = if let Some(inline) = req.inline_object {
            if inline.digest != obj.digest {
                return Err(Status::invalid_argument(
                    "inline_object digest does not match object_file digest",
                ));
            }
            if obj.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64 {
                return Err(Status::invalid_argument(format!(
                    "inline_object size {} exceeds MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
                    obj.size_bytes
                )));
            }
            if inline.data.len() > MAX_INLINE_OUTPUT_FILE_BYTES {
                return Err(Status::invalid_argument(format!(
                    "inline_object wire size {} exceeds MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
                    inline.data.len()
                )));
            }
            let declared_len = if inline.is_zstd {
                inline.raw_len
            } else {
                inline.data.len() as u64
            };
            if declared_len != obj.size_bytes {
                return Err(Status::invalid_argument(format!(
                    "inline_object declared length {declared_len} does not match object_file size_bytes {}",
                    obj.size_bytes
                )));
            }

            let cas = Arc::clone(&self.state.cas);
            let admin_events = Arc::clone(&self.state.admin_events);
            let expected_digest = obj.digest.clone();
            let expected_size = obj.size_bytes;
            let pin = tokio::task::spawn_blocking(move || -> Result<PinGuard, Status> {
                let (_digest, bytes) =
                    decode_inline_blob(inline, MAX_INLINE_OUTPUT_FILE_BYTES)
                        .map_err(cas_err_to_status)?;
                if bytes.len() as u64 != expected_size {
                    return Err(Status::invalid_argument(format!(
                        "decoded inline_object length {} does not match object_file size_bytes {expected_size}",
                        bytes.len()
                    )));
                }
                let (_d, pin) = cas
                    .put_bytes_and_pin(Some(&expected_digest), false, &bytes, CAS_PIN_GRACE)
                    .map_err(|err| {
                        cas_err_to_status_recorded(&admin_events, "put_c_object_result CAS put", err)
                    })?;
                Ok(pin)
            })
            .await
            .map_err(|e| Status::internal(format!("inline object store task failed: {e}")))??;

            record_visibility_blob_status(&self.state, ns, &obj.digest, obj.size_bytes)?;
            self.state.usage.record_cas_upload(ns, obj.size_bytes);
            self.state
                .enqueue_s3_spill(obj.digest.clone(), obj.size_bytes);
            (Some(pin), true)
        } else if !is_digest_visible_to(&self.state, ns, &obj.digest) {
            return Err(Status::failed_precondition(
                "object blob missing from CAS",
            ));
        } else {
            (None, false)
        };

        let pin_guard = match self
            .state
            .pin_or_verify_blob_any_tier(&obj.digest, CAS_PIN_GRACE)
        {
            Ok((guard, actual_size)) if actual_size == obj.size_bytes => guard,
            Ok(_) => {
                return Err(Status::invalid_argument(
                    "object size_bytes mismatch with CAS",
                ));
            }
            Err(CasError::NotFound(_)) => {
                return Err(Status::failed_precondition(
                    "object blob missing from CAS",
                ));
            }
            Err(err) => {
                return Err(cas_err_to_status_recorded(
                    &self.state.admin_events,
                    "put_c_object_result CAS verify",
                    err,
                ));
            }
        };

        self.state
            .action_cache
            .put_c_object_in(ns, &req.cache_key, &result)
            .map_err(|e| Status::internal(e.to_string()))?;

        if !req.session_id.is_empty() {
            self.state.pin_digests_for_session_in(
                ns,
                &req.session_id,
                max_pin_bytes,
                std::iter::once(obj.digest.as_str()),
            );
        }

        if uploaded_inline {
            post_record_visibility_quota_check(&self.state, ns, vec![obj.digest.clone()]).await;
        }
        drop(pin_guard);
        drop(_inline_pin);
        Ok(Response::new(PutCObjectResultResponse { stored: true }))
    }

    async fn execute_c(
        &self,
        request: Request<ExecuteCRequest>,
    ) -> Result<Response<ExecuteCResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant],
            "ExecutionService/ExecuteC",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        register_principal_cas_quota(&self.state, &principal);

        let req = request.into_inner();
        crate::coordinator::validate::validate_execute_c_request(&req)
            .map_err(Status::invalid_argument)?;

        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        let access = self.state.dispatch_access_for_principal(&principal);

        let _input_pin = if let Some(ref inline_ref) = req.inline_preprocessed {
            if inline_ref.digest != req.preprocessed_digest {
                return Err(Status::invalid_argument(
                    "inline_preprocessed digest does not match preprocessed_digest",
                ));
            }
            if req.preprocessed_size_bytes > MAX_INLINE_INPUT_FILE_BYTES as u64 {
                return Err(Status::invalid_argument(format!(
                    "inline_preprocessed size {} exceeds MAX_INLINE_INPUT_FILE_BYTES ({MAX_INLINE_INPUT_FILE_BYTES})",
                    req.preprocessed_size_bytes
                )));
            }
            if inline_ref.data.len() > MAX_INLINE_INPUT_FILE_BYTES {
                return Err(Status::invalid_argument(format!(
                    "inline_preprocessed wire size {} exceeds MAX_INLINE_INPUT_FILE_BYTES ({MAX_INLINE_INPUT_FILE_BYTES})",
                    inline_ref.data.len()
                )));
            }
            let declared_len = if inline_ref.is_zstd {
                inline_ref.raw_len
            } else {
                inline_ref.data.len() as u64
            };
            if declared_len != req.preprocessed_size_bytes {
                return Err(Status::invalid_argument(format!(
                    "inline_preprocessed declared length {declared_len} does not match preprocessed_size_bytes {}",
                    req.preprocessed_size_bytes
                )));
            }
            let inline = inline_ref.clone();

            let cas = Arc::clone(&self.state.cas);
            let admin_events = Arc::clone(&self.state.admin_events);
            let expected_digest = req.preprocessed_digest.clone();
            let expected_size = req.preprocessed_size_bytes;
            let pin = tokio::task::spawn_blocking(move || -> Result<PinGuard, Status> {
                let (digest, bytes) =
                    decode_inline_blob(inline, MAX_INLINE_INPUT_FILE_BYTES)
                        .map_err(cas_err_to_status)?;
                if digest != expected_digest {
                    return Err(Status::invalid_argument(
                        "decoded inline_preprocessed digest mismatch",
                    ));
                }
                if bytes.len() as u64 != expected_size {
                    return Err(Status::invalid_argument(format!(
                        "decoded inline_preprocessed length {} does not match preprocessed_size_bytes {expected_size}",
                        bytes.len()
                    )));
                }
                let (_d, pin) = cas
                    .put_bytes_and_pin(Some(&expected_digest), false, &bytes, CAS_PIN_GRACE)
                    .map_err(|err| {
                        cas_err_to_status_recorded(&admin_events, "execute_c CAS put", err)
                    })?;
                Ok(pin)
            })
            .await
            .map_err(|e| Status::internal(format!("inline preprocessed store task failed: {e}")))??;

            record_visibility_blob_status(
                &self.state,
                ns,
                &req.preprocessed_digest,
                req.preprocessed_size_bytes,
            )?;
            self.state
                .usage
                .record_cas_upload(ns, req.preprocessed_size_bytes);
            post_record_visibility_quota_check(
                &self.state,
                ns,
                vec![req.preprocessed_digest.clone()],
            )
            .await;
            self.state.enqueue_s3_spill(
                req.preprocessed_digest.clone(),
                req.preprocessed_size_bytes,
            );
            Some(pin)
        } else {
            if !is_digest_visible_to(&self.state, ns, &req.preprocessed_digest) {
                return Ok(Response::new(ExecuteCResponse {
                    fallback_reason: "missing_preprocessed_blob".to_string(),
                    ..Default::default()
                }));
            }
            match self
                .state
                .pin_or_verify_blob_any_tier(&req.preprocessed_digest, CAS_PIN_GRACE)
            {
                Ok((guard, actual_size)) if actual_size == req.preprocessed_size_bytes => guard,
                Ok(_) | Err(CasError::NotFound(_)) => {
                    return Ok(Response::new(ExecuteCResponse {
                        fallback_reason: "missing_preprocessed_blob".to_string(),
                        ..Default::default()
                    }));
                }
                Err(err) => {
                    return Err(cas_err_to_status_recorded(
                        &self.state.admin_events,
                        "execute_c CAS verify",
                        err,
                    ));
                }
            }
        };

        if !req.session_id.is_empty() {
            self.state.pin_digests_for_session_in(
                ns,
                &req.session_id,
                max_pin_bytes,
                std::iter::once(req.preprocessed_digest.as_str()),
            );
        }

        let distinct_clangs =
            self.state
                .distinct_online_clang_infos(&access, &req.target_triple, &req.language);
        if distinct_clangs.is_empty() {
            return Ok(Response::new(ExecuteCResponse {
                fallback_reason: "no_matching_clang_worker".to_string(),
                ..Default::default()
            }));
        }

        if !req.no_cache && self.state.config.max_cached_c_object_bytes > 0 {
            for clang_info in &distinct_clangs {
                let key = compute_remote_c_action_key(&req, clang_info);
                if let Some((result, inline_object)) = try_lookup_c_object_in(
                    &self.state,
                    ns,
                    ns,
                    &req.session_id,
                    max_pin_bytes,
                    &key,
                )
                .await?
                {
                    self.state.usage.record_c_ac_hit(ns);
                    return Ok(Response::new(ExecuteCResponse {
                        cache_hit: true,
                        result: Some(result),
                        inline_object,
                        fallback_reason: String::new(),
                        worker_clang_version: clang_info.clang_version.clone(),
                        duration_ms: 0,
                    }));
                }
            }
            self.state.usage.record_c_ac_miss(ns);
        }

        let mut exclude_worker_id: Option<String> = None;
        for attempt in 0..=1u8 {
            let effective_queue_wait_ms = if req.prefer_remote_queue && req.local_idle_slots == 0 {
                self.state
                    .config
                    .bwob_queue_wait_ms
                    .max(self.state.config.queue_wait_ms)
            } else {
                self.state.config.queue_wait_ms
            };
            let queue_deadline =
                tokio::time::Instant::now() + Duration::from_millis(effective_queue_wait_ms);

            let mut waiter: Option<QueueWaiterGuard> = None;
            let mut assigned: AssignedCJob = loop {
                if self.state.is_tenant_suspended(ns) {
                    drop(waiter);
                    return Err(Status::permission_denied("tenant account suspended"));
                }
                if let Err(v) = self.state.check_trial_limit(ns) {
                    drop(waiter);
                    self.state.cancel_tenant_queued_waiters(ns);
                    return Err(trial_violation_to_status(v));
                }
                if waiter.as_ref().is_some_and(QueueWaiterGuard::is_canceled) {
                    drop(waiter);
                    return Err(Status::permission_denied("tenant account suspended"));
                }
                let mut notified = waiter.as_ref().map(|w| Box::pin(w.notified_owned()));
                if let Some(ref mut n) = notified {
                    n.as_mut().enable();
                }

                match self.state.try_assign_c_job_with_label(
                    &access,
                    &req.target_triple,
                    &req.language,
                    &req.output_rel_path,
                    exclude_worker_id.as_deref(),
                    waiter.as_ref(),
                ) {
                    AssignCJobOutcome::Assigned(job) => {
                        drop(waiter);
                        break job;
                    }
                    AssignCJobOutcome::NoMatchingWorker => {
                        drop(waiter);
                        return Ok(Response::new(ExecuteCResponse {
                            fallback_reason: if attempt > 0 {
                                "worker_execution_failed".to_string()
                            } else {
                                "no_matching_clang_worker".to_string()
                            },
                            ..Default::default()
                        }));
                    }
                    AssignCJobOutcome::AllWorkersBusy | AssignCJobOutcome::TenantAtCapacity => {
                        if req.local_idle_slots > 0 && !req.prefer_remote_queue {
                            drop(waiter);
                            return Ok(Response::new(ExecuteCResponse {
                                fallback_reason: "try_local".to_string(),
                                ..Default::default()
                            }));
                        }
                        if tokio::time::Instant::now() >= queue_deadline {
                            drop(waiter);
                            return Ok(Response::new(ExecuteCResponse {
                                fallback_reason: "worker_queue_timeout".to_string(),
                                ..Default::default()
                            }));
                        }
                        if waiter.is_none() {
                            if self.state.is_tenant_suspended(ns) {
                                return Err(Status::permission_denied("tenant account suspended"));
                            }
                            if let Err(v) = self.state.check_trial_limit(ns) {
                                self.state.cancel_tenant_queued_waiters(ns);
                                return Err(trial_violation_to_status(v));
                            }
                            match self.state.enqueue_c_waiter(
                                access.clone(),
                                &req.target_triple,
                                &req.language,
                                exclude_worker_id.as_deref(),
                            ) {
                                Ok(guard) => {
                                    waiter = Some(guard);
                                    continue;
                                }
                                Err(_) => {
                                    return Ok(Response::new(ExecuteCResponse {
                                        fallback_reason: "worker_queue_full".to_string(),
                                        ..Default::default()
                                    }));
                                }
                            }
                        }
                        let notified_fut = notified.expect("waiter is Some");
                        tokio::select! {
                            _ = tokio::time::sleep_until(queue_deadline) => {
                                drop(waiter);
                                return Ok(Response::new(ExecuteCResponse {
                                    fallback_reason: "worker_queue_timeout".to_string(),
                                    ..Default::default()
                                }));
                            }
                            _ = notified_fut => {
                                if self.state.is_tenant_suspended(ns) {
                                    drop(waiter);
                                    return Err(Status::permission_denied("tenant account suspended"));
                                }
                                if let Err(v) = self.state.check_trial_limit(ns) {
                                    drop(waiter);
                                    self.state.cancel_tenant_queued_waiters(ns);
                                    return Err(trial_violation_to_status(v));
                                }
                                if waiter.as_ref().is_some_and(QueueWaiterGuard::is_canceled) {
                                    drop(waiter);
                                    return Err(Status::permission_denied("tenant account suspended"));
                                }
                            }
                        }
                    }
                }
            };

            let mut cancel_guard =
                CancelCJobOnDrop::new(Arc::clone(&self.state), assigned.job_id.clone());
            let worker_clang_version = assigned.worker_clang.clang_version.clone();
            let remote_key = compute_remote_c_action_key(&req, &assigned.worker_clang);
            let _worker_input_lease = self.state.authorize_worker_digests(
                assigned.owner_token_id.as_deref().unwrap_or(""),
                std::slice::from_ref(&req.preprocessed_digest),
            );

            let assign_msg = CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::AssignCJob(AssignCJob {
                    job_id: assigned.job_id.clone(),
                    request: Some(req.clone()),
                    tenant_id: ns.to_string(),
                })),
            };
            let send_res = assigned.worker_tx.try_send(Ok(assign_msg));
            drop(assigned.worker_tx);
            if send_res.is_err() {
                cancel_guard.disarm();
                self.state
                    .cancel_job_sync(&assigned.job_id, "worker channel closed");
                if attempt == 0 {
                    exclude_worker_id = Some(assigned.worker_id);
                    continue;
                }
                self.state.usage.record_job(ns, true, 0, 0);
                return Ok(Response::new(ExecuteCResponse {
                    fallback_reason: "worker_execution_failed".to_string(),
                    ..Default::default()
                }));
            }

            let ev = assigned.event_rx.recv().await;

            match ev {
                Some(JobEvent::CCompleted {
                    result,
                    inline_object,
                    duration_ms,
                    embeds_canonical_path,
                }) => {
                    cancel_guard.disarm();
                    self.state.usage.record_job(
                        ns,
                        result.exit_code != 0 || embeds_canonical_path,
                        duration_ms,
                        duration_ms,
                    );

                    if embeds_canonical_path {
                        return Ok(Response::new(ExecuteCResponse {
                            fallback_reason: "embeds_canonical_path".to_string(),
                            worker_clang_version,
                            duration_ms,
                            ..Default::default()
                        }));
                    }

                    if result.exit_code != 0 {
                        return Ok(Response::new(ExecuteCResponse {
                            result: Some(result),
                            worker_clang_version,
                            duration_ms,
                            ..Default::default()
                        }));
                    }

                    let Some(ref obj) = result.object_file else {
                        return Ok(Response::new(ExecuteCResponse {
                            fallback_reason: "unverified_worker_output".to_string(),
                            worker_clang_version,
                            duration_ms,
                            ..Default::default()
                        }));
                    };

                    if !is_safe_filename(&obj.rel_path)
                        || CasStore::validate_digest(&obj.digest).is_err()
                        || obj.is_executable
                        || obj.size_bytes > crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES
                    {
                        return Ok(Response::new(ExecuteCResponse {
                            fallback_reason: "unverified_worker_output".to_string(),
                            worker_clang_version,
                            duration_ms,
                            ..Default::default()
                        }));
                    }

                    let _output_pin = if let Some(ref inline) = inline_object {
                        if inline.digest != obj.digest
                            || obj.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64
                            || inline.data.len() > MAX_INLINE_OUTPUT_FILE_BYTES
                        {
                            return Ok(Response::new(ExecuteCResponse {
                                fallback_reason: "unverified_worker_output".to_string(),
                                worker_clang_version,
                                duration_ms,
                                ..Default::default()
                            }));
                        }
                        let declared_len = if inline.is_zstd {
                            inline.raw_len
                        } else {
                            inline.data.len() as u64
                        };
                        if declared_len != obj.size_bytes {
                            return Ok(Response::new(ExecuteCResponse {
                                fallback_reason: "unverified_worker_output".to_string(),
                                worker_clang_version,
                                duration_ms,
                                ..Default::default()
                            }));
                        }

                        let cas = Arc::clone(&self.state.cas);
                        let inline_clone = inline.clone();
                        let expected_digest = obj.digest.clone();
                        let expected_size = obj.size_bytes;
                        let pin = match tokio::task::spawn_blocking(move || -> anyhow::Result<PinGuard> {
                            let (digest, bytes) =
                                decode_inline_blob(inline_clone, MAX_INLINE_OUTPUT_FILE_BYTES)?;
                            anyhow::ensure!(
                                digest == expected_digest,
                                "decoded inline_object digest mismatch"
                            );
                            anyhow::ensure!(
                                bytes.len() as u64 == expected_size,
                                "decoded inline_object size mismatch"
                            );
                            let (_d, pin) = cas.put_bytes_and_pin(
                                Some(&expected_digest),
                                false,
                                &bytes,
                                CAS_PIN_GRACE,
                            )?;
                            Ok(pin)
                        })
                        .await
                        {
                            Ok(Ok(pin)) => pin,
                            Ok(Err(err)) => {
                                tracing::warn!(worker_id = %assigned.worker_id, error = %err, "ExecuteC inline output verification failed");
                                return Ok(Response::new(ExecuteCResponse {
                                    fallback_reason: "unverified_worker_output".to_string(),
                                    worker_clang_version,
                                    duration_ms,
                                    ..Default::default()
                                }));
                            }
                            Err(err) => {
                                return Err(Status::internal(format!(
                                    "inline output store task failed: {err}"
                                )));
                            }
                        };

                        if let Some(ref tid) = assigned.owner_token_id {
                            self.state.record_worker_uploaded_digest(tid, &obj.digest);
                        }
                        record_visibility_blob_status(&self.state, ns, &obj.digest, obj.size_bytes)?;
                        post_record_visibility_quota_check(
                            &self.state,
                            ns,
                            vec![obj.digest.clone()],
                        )
                        .await;
                        self.state
                            .enqueue_s3_spill(obj.digest.clone(), obj.size_bytes);
                        Some(pin)
                    } else {
                        let worker_tids: Vec<&str> =
                            assigned.owner_token_id.as_deref().into_iter().collect();
                        if !self.state.verify_worker_output_provenance(
                            &worker_tids,
                            ns,
                            &obj.digest,
                        ) {
                            return Ok(Response::new(ExecuteCResponse {
                                fallback_reason: "unverified_worker_output".to_string(),
                                worker_clang_version,
                                duration_ms,
                                ..Default::default()
                            }));
                        }
                        let pin = match self
                            .state
                            .pin_or_verify_blob_any_tier(&obj.digest, CAS_PIN_GRACE)
                        {
                            Ok((pin, actual_size)) if actual_size == obj.size_bytes => pin,
                            _ => {
                                return Ok(Response::new(ExecuteCResponse {
                                    fallback_reason: "unverified_worker_output".to_string(),
                                    worker_clang_version,
                                    duration_ms,
                                    ..Default::default()
                                }));
                            }
                        };
                        record_visibility_blob_status(&self.state, ns, &obj.digest, obj.size_bytes)?;
                        post_record_visibility_quota_check(
                            &self.state,
                            ns,
                            vec![obj.digest.clone()],
                        )
                        .await;
                        pin
                    };

                    if !req.session_id.is_empty() {
                        self.state.pin_digests_for_session_in(
                            ns,
                            &req.session_id,
                            max_pin_bytes,
                            std::iter::once(obj.digest.as_str()),
                        );
                    }

                    if !req.no_cache
                        && self.state.config.max_cached_c_object_bytes > 0
                        && obj.size_bytes <= self.state.config.max_cached_c_object_bytes
                        && result.stdout.len() <= MAX_C_OBJECT_STDIO_BYTES
                        && result.stderr.len() <= MAX_C_OBJECT_STDIO_BYTES
                        && let Err(err) = self
                            .state
                            .action_cache
                            .put_c_object_in(ns, &remote_key, &result)
                    {
                        tracing::warn!(%remote_key, error = %err, "failed to store remote C action cache entry");
                    }

                    return Ok(Response::new(ExecuteCResponse {
                        cache_hit: false,
                        result: Some(result),
                        inline_object,
                        fallback_reason: String::new(),
                        worker_clang_version,
                        duration_ms,
                    }));
                }
                Some(JobEvent::Failed(_)) | None => {
                    cancel_guard.disarm();
                    if attempt == 0 {
                        exclude_worker_id = Some(assigned.worker_id);
                        continue;
                    }
                    self.state.usage.record_job(ns, true, 0, 0);
                    return Ok(Response::new(ExecuteCResponse {
                        fallback_reason: "worker_execution_failed".to_string(),
                        ..Default::default()
                    }));
                }
                Some(_) => {
                    cancel_guard.disarm();
                    self.state
                        .cancel_job_sync(&assigned.job_id, "unexpected non-terminal C job event");
                    if attempt == 0 {
                        exclude_worker_id = Some(assigned.worker_id);
                        continue;
                    }
                    self.state.usage.record_job(ns, true, 0, 0);
                    return Ok(Response::new(ExecuteCResponse {
                        fallback_reason: "worker_execution_failed".to_string(),
                        ..Default::default()
                    }));
                }
            }
        }

        Ok(Response::new(ExecuteCResponse {
            fallback_reason: "worker_execution_failed".to_string(),
            ..Default::default()
        }))
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, Status>>;

    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "ExecutionService/Execute",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        register_principal_cas_quota(&self.state, &principal);
        let req = request.into_inner();
        if req.protocol_version != PROTOCOL_VERSION {
            return Err(Status::invalid_argument(format!(
                "unsupported protocol_version {}, expected {}",
                req.protocol_version, PROTOCOL_VERSION
            )));
        }
        validate_input_manifest(&req.input_manifest, req.link_mode, &req.target_triple)?;
        crate::coordinator::validate::validate_execute_request_args_and_env(&req)
            .map_err(Status::invalid_argument)?;

        let action_key = crate::action_key::compute_action_key(&req);
        let (tx, rx) = mpsc::channel(16);
        let state = Arc::clone(&self.state);
        let caller_namespace = principal_namespace(&principal).to_string();
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        let access = state.dispatch_access_for_principal(&principal);
        let is_tenant = matches!(principal, AuthPrincipal::Tenant { .. });

        tokio::spawn(async move {
            run_execute_task(
                state,
                caller_namespace,
                max_pin_bytes,
                access,
                is_tenant,
                req,
                action_key,
                tx,
            )
            .await;
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, Status>>;

    async fn execute_shards(
        &self,
        request: Request<ExecuteShardsRequest>,
    ) -> Result<Response<Self::ExecuteShardsStream>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant],
            "ExecutionService/ExecuteShards",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        register_principal_cas_quota(&self.state, &principal);
        let req = request.into_inner();
        {
            let Some(base_ref) = req.base_request.as_ref() else {
                return Err(Status::invalid_argument("missing base_request"));
            };
            if base_ref.protocol_version != PROTOCOL_VERSION {
                return Err(Status::invalid_argument(format!(
                    "unsupported protocol_version {}, expected {}",
                    base_ref.protocol_version, PROTOCOL_VERSION
                )));
            }
            validate_input_manifest(
                &base_ref.input_manifest,
                base_ref.link_mode,
                &base_ref.target_triple,
            )?;
        }
        crate::coordinator::validate::validate_execute_shards_request(&req)
            .map_err(Status::invalid_argument)?;
        let base_req = req
            .base_request
            .clone()
            .expect("base_request validated above");

        let (tx, rx) = mpsc::channel(16);
        let state = Arc::clone(&self.state);
        let caller_namespace = principal_namespace(&principal).to_string();
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        let access = state.dispatch_access_for_principal(&principal);
        tokio::spawn(async move {
            run_execute_shards_task(
                state,
                caller_namespace,
                max_pin_bytes,
                access,
                req,
                base_req,
                tx,
            )
            .await;
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

async fn run_execute_shards_task(
    state: Arc<CoordinatorState>,
    caller_namespace: String,
    max_pin_bytes: Option<u64>,
    access: DispatchAccess,
    req: ExecuteShardsRequest,
    base_req: ExecuteRequest,
    tx: mpsc::Sender<Result<ExecuteShardsEvent, Status>>,
) {
    // 1. Pre-upload eligibility guards (before MissingBlobs so cold targets never waste CAS uploads).
    if req.max_remote_shards == 0 {
        let _ = send_execute_shards_event(
            &tx,
            execute_shards_event::Event::UnavailableReason(
                "max_remote_shards must be greater than 0".to_string(),
            ),
        )
        .await;
        return;
    }
    if base_req.rustc_commit_hash == "unknown" || base_req.rustc_commit_hash.is_empty() {
        let _ = send_execute_shards_event(
            &tx,
            execute_shards_event::Event::UnavailableReason(
                "rustc_commit_hash is unknown or empty".to_string(),
            ),
        )
        .await;
        return;
    }
    if crate::action_key::parse_effective_codegen_backend(&base_req.normalized_args)
        .has_explicit_flag
    {
        let _ = send_execute_shards_event(
            &tx,
            execute_shards_event::Event::UnavailableReason(
                "cgu sharding unsupported with explicit -Z codegen-backend".to_string(),
            ),
        )
        .await;
        return;
    }
    if state.config.cgu_shard_min_duration_ms > 0
        && base_req.estimated_duration_ms < state.config.cgu_shard_min_duration_ms
    {
        let _ = send_execute_shards_event(
            &tx,
            execute_shards_event::Event::UnavailableReason(
                "estimated duration below cgu_shard_min_duration_ms".to_string(),
            ),
        )
        .await;
        return;
    }

    // 2. Ingest inline inputs; hold _inline_input_pins until input_pins are acquired.
    let _inline_input_pins = if !base_req.inline_inputs.is_empty() {
        let cas = Arc::clone(&state.cas);
        let inline_inputs = base_req.inline_inputs.clone();
        match tokio::task::spawn_blocking(move || ingest_inline_inputs_blocking(cas, inline_inputs))
            .await
        {
            Ok(Ok((pins, ingested_meta))) => {
                if let Err(err) = record_ingested_inline_pairs(
                    &state,
                    &caller_namespace,
                    None,
                    &ingested_meta,
                    true,
                ) {
                    let _ = send_execute_shards_event(
                        &tx,
                        execute_shards_event::Event::UnavailableReason(format!(
                            "failed to persist inline input CAS visibility: {err}"
                        )),
                    )
                    .await;
                    return;
                }
                let skip_digests: Vec<String> =
                    ingested_meta.into_iter().map(|(d, _)| d).collect();
                post_record_visibility_quota_check(&state, &caller_namespace, skip_digests).await;
                pins
            }
            Ok(Err(err)) => {
                let _ = send_execute_shards_event(
                    &tx,
                    execute_shards_event::Event::UnavailableReason(format!(
                        "invalid inline input blob: {err}"
                    )),
                )
                .await;
                return;
            }
            Err(err) => {
                let _ = send_execute_shards_event(
                    &tx,
                    execute_shards_event::Event::UnavailableReason(format!(
                        "inline input ingest task failed: {err}"
                    )),
                )
                .await;
                return;
            }
        }
    } else {
        Vec::new()
    };

    // 3. Pin all unique Regular and TreeBundle input_manifest digests; try crates.io fetch before MissingBlobs.
    let _input_pins = match pin_manifest_inputs_with_crates_io_fallback(
        &state,
        &caller_namespace,
        &base_req.input_manifest,
        &base_req.crates_io_hints,
    )
    .await
    {
        Ok(pins) => pins,
        Err(missing_digests) => {
            let _ = send_execute_shards_event(
                &tx,
                execute_shards_event::Event::MissingBlobs(MissingBlobsEvent {
                    digests: missing_digests,
                }),
            )
            .await;
            return;
        }
    };
    drop(_inline_input_pins);
    state.pin_digests_for_session_in(
        &caller_namespace,
        &base_req.session_id,
        max_pin_bytes,
        manifest_blob_digests(&base_req.input_manifest),
    );

    // 4. Atomically reserve M = K - 1 remote shard workers.
    let Some(ClientShardsAssignment {
        parent_job_id,
        shard_total,
        shards,
    }) = state.try_assign_client_shards_with_access(
        &base_req,
        req.exclude_worker_id.as_deref(),
        req.max_remote_shards,
        req.explicit_codegen_units,
        &access,
    )
    else {
        let _ = send_execute_shards_event(
            &tx,
            execute_shards_event::Event::UnavailableReason(
                "no eligible remote shard workers".to_string(),
            ),
        )
        .await;
        return;
    };

    // 4b. Authorize each shard worker to download the manifest input digests.
    let input_digests: Vec<String> = manifest_blob_digests(&base_req.input_manifest)
        .map(str::to_string)
        .collect();
    let mut _shard_input_leases: Vec<WorkerDigestLease> = Vec::with_capacity(shards.len());
    let mut shard_owner_tokens: HashMap<u32, Option<String>> = HashMap::with_capacity(shards.len());
    for shard in &shards {
        let input_lease = state.authorize_worker_digests(
            shard.owner_token_id.as_deref().unwrap_or(""),
            &input_digests,
        );
        shard_owner_tokens.insert(shard.shard_index, shard.owner_token_id.clone());
        _shard_input_leases.push(input_lease);
    }

    // 5. Dispatch AssignJob to all M remote workers.
    for shard in &shards {
        let msg = CoordinatorToWorker {
            msg: Some(coordinator_to_worker::Msg::AssignJob(AssignJob {
                job_id: shard.job_id.clone(),
                request: Some(base_req.clone()),
                disable_pipelining: true,
                shard_spec: Some(ShardSpec {
                    shard_index: shard.shard_index,
                    shard_total,
                    role: ShardRole::Shard as i32,
                    inject_lto_off: req.inject_lto_off,
                    parent_job_id: parent_job_id.clone(),
                    remap_overrides: req.remap_overrides.clone(),
                    collect_env_deps: true,
                }),
                bitcode_shard_spec: None,
                max_cached_binary_bytes: None,
                parallel_frontend_threads: 0,
                cpu_slots: 1,
                tenant_id: caller_namespace.clone(),
            })),
        };
        let send_res = tokio::select! {
            () = tx.closed() => {
                for s in &shards {
                    state.cancel_job(&s.job_id, "client disconnected").await;
                }
                return;
            }
            res = shard.worker_tx.send(Ok(msg)) => res,
        };
        if let Err(err) = send_res {
            let reason = format!(
                "worker {} channel closed during sharded dispatch: {err}",
                shard.worker_id
            );
            for s in &shards {
                state.cancel_job(&s.job_id, &reason).await;
            }
            let _ = send_execute_shards_event(
                &tx,
                execute_shards_event::Event::UnavailableReason(reason),
            )
            .await;
            return;
        }
    }

    // 6. Notify client that M remote shards are reserved and dispatched.
    if !send_execute_shards_event(
        &tx,
        execute_shards_event::Event::ShardsAccepted(ShardsAccepted { shard_total }),
    )
    .await
    {
        for s in &shards {
            state.cancel_job(&s.job_id, "client disconnected").await;
        }
        return;
    }

    // 7. Await remote shard events; hold shard_blob_pins for the full RPC lifetime.
    let shards_started = Instant::now();
    let mut total_cpu_ms: u64 = 0;
    let mut shard_blob_pins: Vec<PinGuard> = Vec::new();
    let mut pending_remote_shards: HashMap<u32, (String, String)> = HashMap::new();
    let mut remote_events: JoinSet<(u32, Option<JobEvent>)> = JoinSet::new();

    for shard in shards {
        let shard_index = shard.shard_index;
        pending_remote_shards.insert(shard_index, (shard.job_id, shard.worker_id));
        let mut event_rx = shard.event_rx;
        remote_events.spawn(async move {
            let ev = event_rx.recv().await;
            (shard_index, ev)
        });
    }

    // 8. Stream ShardObjects / fast-fail on ShardCompileError / cancel on error or disconnect.
    while !pending_remote_shards.is_empty() {
        tokio::select! {
            () = tx.closed() => {
                cancel_remaining_shards(&state, None, &mut pending_remote_shards, "client disconnected").await;
                if total_cpu_ms > 0 {
                    state.usage.record_job(
                        &caller_namespace,
                        true,
                        total_cpu_ms,
                        shards_started.elapsed().as_millis() as u64,
                    );
                }
                return;
            }
            Some(joined) = remote_events.join_next() => {
                match joined {
                    Err(join_err) => {
                        let reason = format!("remote shard waiter task failed: {join_err}");
                        cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                        state.usage.record_job(
                            &caller_namespace,
                            true,
                            total_cpu_ms,
                            shards_started.elapsed().as_millis() as u64,
                        );
                        let _ = send_execute_shards_event(
                            &tx,
                            execute_shards_event::Event::UnavailableReason(reason),
                        )
                        .await;
                        return;
                    }
                    Ok((shard_idx, remote_ev)) => {
                        let Some((remote_job_id, remote_worker_id)) = pending_remote_shards.remove(&shard_idx) else {
                            let reason = format!("unknown remote shard index {shard_idx}");
                            cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                            state.usage.record_job(
                                &caller_namespace,
                                true,
                                total_cpu_ms,
                                shards_started.elapsed().as_millis() as u64,
                            );
                            let _ = send_execute_shards_event(
                                &tx,
                                execute_shards_event::Event::UnavailableReason(reason),
                            )
                            .await;
                            return;
                        };
                        match remote_ev {
                            Some(JobEvent::ShardCompleted(sc)) => {
                                total_cpu_ms = total_cpu_ms.saturating_add(sc.duration_ms);
                                if sc.shard_index != shard_idx {
                                    let reason = format!(
                                        "shard {shard_idx} worker {remote_worker_id} reported mismatched shard_index {}",
                                        sc.shard_index
                                    );
                                    cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                    state.usage.record_job(
                                        &caller_namespace,
                                        true,
                                        total_cpu_ms,
                                        shards_started.elapsed().as_millis() as u64,
                                    );
                                    let _ = send_execute_shards_event(
                                        &tx,
                                        execute_shards_event::Event::UnavailableReason(reason),
                                    )
                                    .await;
                                    return;
                                }

                                let shard_files = match collect_shard_output_files(
                                    shard_idx,
                                    &remote_worker_id,
                                    &sc.artifacts,
                                ) {
                                    Ok(files) => files,
                                    Err(reason) => {
                                        cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                        state.usage.record_job(
                                            &caller_namespace,
                                            true,
                                            total_cpu_ms,
                                            shards_started.elapsed().as_millis() as u64,
                                        );
                                        let _ = send_execute_shards_event(
                                            &tx,
                                            execute_shards_event::Event::UnavailableReason(reason),
                                        )
                                        .await;
                                        return;
                                    }
                                };

                                let shard_owner_token = shard_owner_tokens
                                    .get(&shard_idx)
                                    .and_then(|o| o.as_deref());

                                let verified_bytes = if !sc.inline_outputs.is_empty() {
                                    let cas = Arc::clone(&state.cas);
                                    let inline_outputs = sc.inline_outputs;
                                    let expected_outputs = shard_files.clone();
                                    match tokio::task::spawn_blocking(move || {
                                        ingest_inline_outputs_blocking(
                                            cas,
                                            inline_outputs,
                                            &expected_outputs,
                                        )
                                    })
                                    .await
                                    {
                                        Ok(Ok((pins, bytes))) => {
                                            if let Err(err) = record_ingested_inline_blobs(
                                                &state,
                                                &caller_namespace,
                                                shard_owner_token,
                                                &bytes,
                                                false,
                                            ) {
                                                let reason = format!(
                                                    "shard {shard_idx} worker {remote_worker_id} inline output visibility failed: {err}"
                                                );
                                                cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                                state.usage.record_job(
                                                    &caller_namespace,
                                                    true,
                                                    total_cpu_ms,
                                                    shards_started.elapsed().as_millis() as u64,
                                                );
                                                let _ = send_execute_shards_event(
                                                    &tx,
                                                    execute_shards_event::Event::UnavailableReason(reason),
                                                )
                                                .await;
                                                return;
                                            }
                                            shard_blob_pins.extend(pins);
                                            let skip_digests: Vec<String> =
                                                bytes.keys().cloned().collect();
                                            post_record_visibility_quota_check(
                                                &state,
                                                &caller_namespace,
                                                skip_digests,
                                            )
                                            .await;
                                            bytes
                                        }
                                        Ok(Err(err)) => {
                                            let reason = format!(
                                                "shard {shard_idx} worker {remote_worker_id} inline output ingest failed: {err}"
                                            );
                                            cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                            state.usage.record_job(
                                                &caller_namespace,
                                                true,
                                                total_cpu_ms,
                                                shards_started.elapsed().as_millis() as u64,
                                            );
                                            let _ = send_execute_shards_event(
                                                &tx,
                                                execute_shards_event::Event::UnavailableReason(reason),
                                            )
                                            .await;
                                            return;
                                        }
                                        Err(err) => {
                                            let reason = format!(
                                                "shard {shard_idx} worker {remote_worker_id} inline output ingest task failed: {err}"
                                            );
                                            cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                            state.usage.record_job(
                                                &caller_namespace,
                                                true,
                                                total_cpu_ms,
                                                shards_started.elapsed().as_millis() as u64,
                                            );
                                            let _ = send_execute_shards_event(
                                                &tx,
                                                execute_shards_event::Event::UnavailableReason(reason),
                                            )
                                            .await;
                                            return;
                                        }
                                    }
                                } else {
                                    HashMap::new()
                                };

                                let shard_tids: Vec<&str> = shard_owner_token.into_iter().collect();
                                let committed_outputs = match verify_and_pin_outputs_or_live(
                                    &state,
                                    &caller_namespace,
                                    &shard_tids,
                                    &shard_files,
                                    false,
                                ) {
                                    Ok((pins, committed)) => {
                                        shard_blob_pins.extend(pins);
                                        committed
                                    }
                                    Err(err) => {
                                        let reason = format!(
                                            "shard {shard_idx} worker {remote_worker_id} outputs missing from CAS: {err}"
                                        );
                                        cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                        state.usage.record_job(
                                            &caller_namespace,
                                            true,
                                            total_cpu_ms,
                                            shards_started.elapsed().as_millis() as u64,
                                        );
                                        let _ = send_execute_shards_event(
                                            &tx,
                                            execute_shards_event::Event::UnavailableReason(reason),
                                        )
                                        .await;
                                        return;
                                    }
                                };
                                if let Err(err) = record_visibility_blobs_batch_anyhow(
                                    &state,
                                    &caller_namespace,
                                    &committed_outputs,
                                ) {
                                    let reason = format!(
                                        "shard {shard_idx} worker {remote_worker_id} output CAS visibility failed: {err}"
                                    );
                                    cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                    state.usage.record_job(
                                        &caller_namespace,
                                        true,
                                        total_cpu_ms,
                                        shards_started.elapsed().as_millis() as u64,
                                    );
                                    let _ = send_execute_shards_event(
                                        &tx,
                                        execute_shards_event::Event::UnavailableReason(reason),
                                    )
                                    .await;
                                    return;
                                }
                                state.pin_digests_for_session_in(
                                    &caller_namespace,
                                    &base_req.session_id,
                                    max_pin_bytes,
                                    committed_outputs.iter().map(|(d, _)| d.as_str()),
                                );
                                let committed_skip: Vec<String> = committed_outputs
                                    .iter()
                                    .map(|(d, _)| d.clone())
                                    .collect();
                                post_record_visibility_quota_check(
                                    &state,
                                    &caller_namespace,
                                    committed_skip,
                                )
                                .await;

                                let cas = Arc::clone(&state.cas);
                                let hot_cache = Arc::clone(&state.hot_cache);
                                let shard_files_for_inline = shard_files;
                                let verified_inlines = tokio::task::spawn_blocking(move || {
                                    collect_inline_outputs_blocking(
                                        cas,
                                        hot_cache,
                                        &shard_files_for_inline,
                                        verified_bytes,
                                        &HashSet::new(),
                                        false,
                                    )
                                })
                                .await
                                .unwrap_or_default();

                                if !send_execute_shards_event(
                                    &tx,
                                    execute_shards_event::Event::ShardObjects(ShardObjectsEvent {
                                        shard_index: sc.shard_index,
                                        all_cgu_names: sc.all_cgu_names,
                                        artifacts: sc.artifacts,
                                        inline_outputs: verified_inlines,
                                        env_dep_lines: sc.env_dep_lines,
                                    }),
                                )
                                .await
                                {
                                    cancel_remaining_shards(&state, None, &mut pending_remote_shards, "client disconnected").await;
                                    return;
                                }
                            }
                            Some(JobEvent::ShardCompileError(mut ce)) => {
                                if ce.exit_code == 0 {
                                    ce.exit_code = 1;
                                }
                                cancel_remaining_shards(
                                    &state,
                                    None,
                                    &mut pending_remote_shards,
                                    "peer shard compile error",
                                )
                                .await;
                                state.usage.record_job(
                                    &caller_namespace,
                                    true,
                                    total_cpu_ms,
                                    shards_started.elapsed().as_millis() as u64,
                                );
                                let _ = send_execute_shards_event(
                                    &tx,
                                    execute_shards_event::Event::ShardCompileError(ce),
                                )
                                .await;
                                return;
                            }
                            Some(JobEvent::Failed(reason)) => {
                                cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                state.usage.record_job(
                                    &caller_namespace,
                                    true,
                                    total_cpu_ms,
                                    shards_started.elapsed().as_millis() as u64,
                                );
                                let _ = send_execute_shards_event(
                                    &tx,
                                    execute_shards_event::Event::UnavailableReason(reason),
                                )
                                .await;
                                return;
                            }
                            None => {
                                let reason = format!(
                                    "shard {shard_idx} worker {remote_worker_id} job channel dropped"
                                );
                                cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                state.usage.record_job(
                                    &caller_namespace,
                                    true,
                                    total_cpu_ms,
                                    shards_started.elapsed().as_millis() as u64,
                                );
                                let _ = send_execute_shards_event(
                                    &tx,
                                    execute_shards_event::Event::UnavailableReason(reason),
                                )
                                .await;
                                return;
                            }
                            Some(other) => {
                                let reason = format!(
                                    "unexpected event from shard {shard_idx} worker {remote_worker_id}: {other:?}"
                                );
                                state.cancel_job(&remote_job_id, &reason).await;
                                cancel_remaining_shards(&state, None, &mut pending_remote_shards, &reason).await;
                                state.usage.record_job(
                                    &caller_namespace,
                                    true,
                                    total_cpu_ms,
                                    shards_started.elapsed().as_millis() as u64,
                                );
                                let _ = send_execute_shards_event(
                                    &tx,
                                    execute_shards_event::Event::UnavailableReason(reason),
                                )
                                .await;
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
    state.usage.record_job(
        &caller_namespace,
        false,
        total_cpu_ms,
        shards_started.elapsed().as_millis() as u64,
    );
}

enum ShardedAttemptOutcome {
    Done,
    FallbackUnsharded {
        reason: String,
        failed_worker_id: Option<String>,
        disable_parallel_frontend: bool,
    },
    ClientDisconnected,
}

fn make_deliver_abort_msg(
    parent_job_id: &str,
    shard_index: u32,
    reason: &str,
) -> CoordinatorToWorker {
    CoordinatorToWorker {
        msg: Some(coordinator_to_worker::Msg::DeliverShardObjects(
            DeliverShardObjects {
                parent_job_id: parent_job_id.to_string(),
                shard_index,
                all_cgu_names: Vec::new(),
                artifacts: Vec::new(),
                inline_outputs: Vec::new(),
                abort: true,
                abort_reason: reason.to_string(),
            },
        )),
    }
}

async fn send_w0_abort(
    w0_tx: &mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    parent_job_id: &str,
    shard_index: u32,
    reason: &str,
) {
    let msg = make_deliver_abort_msg(parent_job_id, shard_index, reason);
    let _ = tokio::time::timeout(Duration::from_millis(500), w0_tx.send(Ok(msg))).await;
}

async fn cancel_remaining_shards(
    state: &CoordinatorState,
    w0_job_id: Option<&str>,
    pending_remote_shards: &mut HashMap<u32, (String, String)>,
    reason: &str,
) {
    if let Some(id) = w0_job_id {
        state.cancel_job(id, reason).await;
    }
    for (_, (job_id, _)) in pending_remote_shards.drain() {
        state.cancel_job(&job_id, reason).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_w0_terminal_event(
    state: &Arc<CoordinatorState>,
    caller_namespace: &str,
    max_pin_bytes: Option<u64>,
    is_tenant: bool,
    req: &ExecuteRequest,
    w0_owner_token: Option<&str>,
    all_worker_token_ids: &[String],
    tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
    session_id: &str,
    no_cache: bool,
    omit_output_blobs: bool,
    action_key: &str,
    secondary_key: Option<&str>,
    inject_lto_off: bool,
    w0_job_id: &str,
    w0_worker_id: &str,
    w0_session_id: u64,
    w0_speed_score: f64,
    peer_shard_cpu_ms: u64,
    attempt_started: Instant,
    pending_remote_shards: &mut HashMap<u32, (String, String)>,
    w0_ev: Option<JobEvent>,
) -> ShardedAttemptOutcome {
    match w0_ev {
        Some(JobEvent::Completed {
            mut result,
            inline_outputs,
            duration_ms,
        }) => {
            cancel_remaining_shards(state, None, pending_remote_shards, "assembler completed")
                .await;
            let total_cpu_ms = peer_shard_cpu_ms.saturating_add(duration_ms);
            let wall_ms = attempt_started.elapsed().as_millis() as u64;
            if result.exit_code != 0 {
                state
                    .usage
                    .record_job(caller_namespace, true, total_cpu_ms, wall_ms);
                let _ = send_completed_event(
                    tx,
                    result,
                    Vec::new(),
                    duration_ms,
                    true,
                    0.0,
                    Vec::new(),
                )
                .await;
                return ShardedAttemptOutcome::Done;
            }

            let (_inline_output_pins, verified_inline_map) = if !inline_outputs.is_empty() {
                let cas = Arc::clone(&state.cas);
                let expected_outputs = result.outputs.clone();
                match tokio::task::spawn_blocking(move || {
                    ingest_inline_outputs_blocking(cas, inline_outputs, &expected_outputs)
                })
                .await
                {
                    Ok(Ok((pins, bytes))) => {
                        if let Err(err) = record_ingested_inline_blobs(
                            state,
                            caller_namespace,
                            w0_owner_token,
                            &bytes,
                            false,
                        ) {
                            let reason = format!(
                                "assembler inline output CAS visibility failed: {err}"
                            );
                            tracing::warn!(%action_key, worker_id = %w0_worker_id, error = %err, "assembler inline output CAS visibility failed");
                            return ShardedAttemptOutcome::FallbackUnsharded {
                                reason,
                                failed_worker_id: None,
                                disable_parallel_frontend: false,
                            };
                        }
                        let skip_digests: Vec<String> = bytes.keys().cloned().collect();
                        post_record_visibility_quota_check(state, caller_namespace, skip_digests)
                            .await;
                        (pins, bytes)
                    }
                    Ok(Err(err)) => {
                        let reason =
                            format!("assembler inline output verification failed: {err}");
                        tracing::warn!(%action_key, worker_id = %w0_worker_id, error = %err, "assembler inline output verification failed");
                        return ShardedAttemptOutcome::FallbackUnsharded {
                            reason,
                            failed_worker_id: Some(w0_worker_id.to_string()),
                            disable_parallel_frontend: false,
                        };
                    }
                    Err(err) => {
                        let reason =
                            format!("assembler inline output ingest task failed: {err}");
                        tracing::warn!(%action_key, worker_id = %w0_worker_id, error = %err, "assembler inline output ingest task failed");
                        return ShardedAttemptOutcome::FallbackUnsharded {
                            reason,
                            failed_worker_id: Some(w0_worker_id.to_string()),
                            disable_parallel_frontend: false,
                        };
                    }
                }
            } else {
                (Vec::new(), HashMap::new())
            };

            let worker_tids: Vec<&str> = all_worker_token_ids.iter().map(String::as_str).collect();
            let (_output_pins, committed_outputs) = match verify_and_pin_outputs_or_live(
                state,
                caller_namespace,
                &worker_tids,
                &result.outputs,
                false,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!(%action_key, worker_id = %w0_worker_id, error = %err, "assembler job outputs missing from CAS");
                    return ShardedAttemptOutcome::FallbackUnsharded {
                        reason: "assembler job outputs missing from CAS".to_string(),
                        failed_worker_id: Some(w0_worker_id.to_string()),
                        disable_parallel_frontend: false,
                    };
                }
            };
            if let Err(err) =
                record_visibility_blobs_batch_anyhow(state, caller_namespace, &committed_outputs)
            {
                tracing::warn!(%action_key, worker_id = %w0_worker_id, error = %err, "failed to persist assembler output CAS visibility");
                return ShardedAttemptOutcome::FallbackUnsharded {
                    reason: format!("failed to persist assembler output CAS visibility: {err}"),
                    failed_worker_id: None,
                    disable_parallel_frontend: false,
                };
            }
            state.pin_digests_for_session_in(
                caller_namespace,
                session_id,
                max_pin_bytes,
                committed_outputs.iter().map(|(d, _)| d.as_str()),
            );
            let committed_skip: Vec<String> =
                committed_outputs.iter().map(|(d, _)| d.clone()).collect();
            post_record_visibility_quota_check(state, caller_namespace, committed_skip).await;

            result.orig_compile_ms = total_cpu_ms;
            result.orig_worker_speed_score = state
                .worker_speed_score(w0_worker_id)
                .unwrap_or(w0_speed_score);

            if !no_cache {
                let cache_write_key = if inject_lto_off {
                    secondary_key.unwrap_or(action_key)
                } else {
                    action_key
                };
                if let Err(e) = state
                    .action_cache
                    .put_in(caller_namespace, cache_write_key, &result)
                {
                    tracing::warn!(cache_key = %cache_write_key, error = %e, "failed to store sharded action cache entry");
                }
            }
            maybe_record_prewarm_miss(state, is_tenant, req, total_cpu_ms);

            let cas = Arc::clone(&state.cas);
            let hot_cache = Arc::clone(&state.hot_cache);
            let outputs = result.outputs.clone();
            let out_inlines = tokio::task::spawn_blocking(move || {
                collect_inline_outputs_blocking(
                    cas,
                    hot_cache,
                    &outputs,
                    verified_inline_map,
                    &HashSet::new(),
                    omit_output_blobs,
                )
            })
            .await
            .unwrap_or_default();

            let skip_digests: HashSet<String> =
                out_inlines.iter().map(|b| b.digest.clone()).collect();
            let direct_blob_hints = state.mint_direct_blob_hints(
                w0_worker_id,
                w0_session_id,
                &result.outputs,
                &skip_digests,
                omit_output_blobs,
            );
            state
                .usage
                .record_job(caller_namespace, false, total_cpu_ms, wall_ms);
            let _ = send_completed_event(
                tx,
                result,
                out_inlines,
                duration_ms,
                true,
                0.0,
                direct_blob_hints,
            )
            .await;
            ShardedAttemptOutcome::Done
        }
        Some(JobEvent::Failed(reason)) => {
            cancel_remaining_shards(state, Some(w0_job_id), pending_remote_shards, &reason).await;
            ShardedAttemptOutcome::FallbackUnsharded {
                reason,
                failed_worker_id: Some(w0_worker_id.to_string()),
                disable_parallel_frontend: false,
            }
        }
        None => {
            let reason = format!("assembler worker {w0_worker_id} job channel dropped");
            cancel_remaining_shards(state, Some(w0_job_id), pending_remote_shards, &reason).await;
            ShardedAttemptOutcome::FallbackUnsharded {
                reason,
                failed_worker_id: Some(w0_worker_id.to_string()),
                disable_parallel_frontend: false,
            }
        }
        Some(other) => {
            let reason =
                format!("unexpected event from assembler worker {w0_worker_id}: {other:?}");
            cancel_remaining_shards(state, Some(w0_job_id), pending_remote_shards, &reason).await;
            ShardedAttemptOutcome::FallbackUnsharded {
                reason,
                failed_worker_id: Some(w0_worker_id.to_string()),
                disable_parallel_frontend: false,
            }
        }
    }
}

struct BitcodeParentCleanupGuard {
    state: Arc<CoordinatorState>,
    parent_job_id: String,
    reason: &'static str,
}

impl Drop for BitcodeParentCleanupGuard {
    fn drop(&mut self) {
        self.state
            .cleanup_bitcode_parent_and_tasks(&self.parent_job_id, self.reason);
    }
}

async fn send_local_bitcode_result(
    shard0_tx: &mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    parent_job_id: &str,
    cgu_id: &str,
) {
    let msg = CoordinatorToWorker {
        msg: Some(coordinator_to_worker::Msg::BitcodeCguResult(BitcodeCguResult {
            parent_job_id: parent_job_id.to_string(),
            cgu_id: cgu_id.to_string(),
            compile_locally: true,
            obj_digest: String::new(),
            obj_raw_size: 0,
            obj_zstd_inline: Vec::new(),
        })),
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), shard0_tx.send(Ok(msg))).await;
}

#[allow(clippy::too_many_arguments)]
async fn run_bitcode_sharded_attempt(
    state: &Arc<CoordinatorState>,
    caller_namespace: &str,
    max_pin_bytes: Option<u64>,
    access: &DispatchAccess,
    is_tenant: bool,
    tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
    req: &ExecuteRequest,
    bitcode_key: Option<&str>,
    analysis: &BitcodeShardingAnalysis,
    shard0: AssignedJob,
) -> ShardedAttemptOutcome {
    let AssignedJob {
        job_id: parent_job_id,
        worker_id: shard0_worker_id,
        session_id: shard0_session_id,
        owner_token_id: shard0_owner_token,
        speed_score: shard0_speed_score,
        supports_conditional_overlapped_upload: shard0_supports_conditional_overlapped_upload,
        worker_tx: shard0_tx,
        event_rx: mut shard0_event_rx,
        parallel_frontend_threads: shard0_parallel_frontend_threads,
        cpu_slots: shard0_cpu_slots,
    } = shard0;

    if !send_accepted_event(tx, parent_job_id.clone(), false, true).await {
        state.cancel_job(&parent_job_id, "client disconnected").await;
        return ShardedAttemptOutcome::ClientDisconnected;
    }

    let input_digests: Vec<String> = manifest_blob_digests(&req.input_manifest)
        .map(str::to_string)
        .collect();
    let _shard0_input_lease = state.authorize_worker_digests(
        shard0_owner_token.as_deref().unwrap_or(""),
        &input_digests,
    );

    let mut emit_rx = state.register_bitcode_parent(parent_job_id.clone());
    let mut cleanup_guard = BitcodeParentCleanupGuard {
        state: Arc::clone(state),
        parent_job_id: parent_job_id.clone(),
        reason: "bitcode parent job ended",
    };

    let assign_msg = CoordinatorToWorker {
        msg: Some(coordinator_to_worker::Msg::AssignJob(AssignJob {
            job_id: parent_job_id.clone(),
            request: Some(req.clone()),
            disable_pipelining: true,
            shard_spec: None,
            bitcode_shard_spec: Some(BitcodeShardSpec {
                parent_job_id: parent_job_id.clone(),
                codegen_spec: Some(analysis.codegen_spec.to_proto()),
                explicit_codegen_units: analysis.explicit_codegen_units.unwrap_or(0),
            }),
            max_cached_binary_bytes: assign_max_cached_binary_bytes(
                req,
                shard0_supports_conditional_overlapped_upload,
                state.config.max_cached_binary_bytes,
            ),
            parallel_frontend_threads: shard0_parallel_frontend_threads,
            cpu_slots: shard0_cpu_slots,
            tenant_id: caller_namespace.to_string(),
        })),
    };
    let send_res = tokio::select! {
        () = tx.closed() => {
            cleanup_guard.reason = "client disconnected";
            state.cancel_job(&parent_job_id, "client disconnected").await;
            return ShardedAttemptOutcome::ClientDisconnected;
        }
        res = tokio::time::timeout(Duration::from_secs(5), shard0_tx.send(Ok(assign_msg))) => res,
    };
    match send_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let reason = format!(
                "worker {shard0_worker_id} channel closed during bitcode shard0 dispatch: {err}"
            );
            cleanup_guard.reason = "failed to dispatch bitcode shard0";
            state
                .cancel_job(&parent_job_id, "failed to dispatch bitcode shard0")
                .await;
            return ShardedAttemptOutcome::FallbackUnsharded {
                reason,
                failed_worker_id: Some(shard0_worker_id),
                disable_parallel_frontend: false,
            };
        }
        Err(_) => {
            let reason =
                format!("timed out dispatching bitcode shard0 to worker {shard0_worker_id}");
            cleanup_guard.reason = "failed to dispatch bitcode shard0";
            state
                .cancel_job(&parent_job_id, "failed to dispatch bitcode shard0")
                .await;
            return ShardedAttemptOutcome::FallbackUnsharded {
                reason,
                failed_worker_id: Some(shard0_worker_id),
                disable_parallel_frontend: false,
            };
        }
    }

    let target_arch =
        crate::worker::bitcode::target_arch_from_triple(&req.target_triple).to_string();
    let codegen_spec_proto = analysis.codegen_spec.to_proto();
    let mut broker_tasks: JoinSet<Option<(Option<PinGuard>, WorkerDigestLease)>> = JoinSet::new();
    let mut cgu_obj_pins: Vec<PinGuard> = Vec::new();
    let mut cgu_obj_leases: Vec<WorkerDigestLease> = Vec::new();
    let participating_peer_token_ids: Arc<std::sync::Mutex<HashSet<String>>> =
        Arc::new(std::sync::Mutex::new(HashSet::new()));
    let peer_cpu_ms = Arc::new(AtomicU64::new(0));
    let mut emit_closed = false;
    let mut seen_cgu_ids: HashSet<String> = HashSet::new();

    loop {
        tokio::select! {
            () = tx.closed() => {
                cleanup_guard.reason = "client disconnected";
                state.cancel_job(&parent_job_id, "client disconnected").await;
                broker_tasks.abort_all();
                return ShardedAttemptOutcome::ClientDisconnected;
            }
            Some(res) = broker_tasks.join_next(), if !broker_tasks.is_empty() => {
                if let Ok(Some((pin_opt, lease))) = res {
                    if let Some(pin) = pin_opt {
                        cgu_obj_pins.push(pin);
                    }
                    cgu_obj_leases.push(lease);
                }
            }
            maybe_emit = emit_rx.recv(), if !emit_closed => {
                let Some(emit) = maybe_emit else {
                    emit_closed = true;
                    continue;
                };
                if !crate::worker::bitcode::validate_bitcode_cgu_id(&emit.cgu_id) {
                    tracing::warn!(
                        parent_job_id = %parent_job_id,
                        cgu_id_len = emit.cgu_id.len(),
                        "bitcode shard0 emitted invalid cgu_id; ignoring"
                    );
                    continue;
                }
                if seen_cgu_ids.contains(&emit.cgu_id) {
                    tracing::warn!(
                        parent_job_id = %parent_job_id,
                        cgu_id = %emit.cgu_id,
                        "bitcode shard0 emitted duplicate cgu_id; ignoring"
                    );
                    continue;
                }
                if seen_cgu_ids.len() >= crate::worker::bitcode::MAX_WATCHED_BITCODE_CGUS {
                    tracing::warn!(
                        parent_job_id = %parent_job_id,
                        cgu_id = %emit.cgu_id,
                        count = seen_cgu_ids.len(),
                        "bitcode shard0 exceeded MAX_WATCHED_BITCODE_CGUS; falling back locally"
                    );
                    send_local_bitcode_result(&shard0_tx, &parent_job_id, &emit.cgu_id).await;
                    continue;
                }
                seen_cgu_ids.insert(emit.cgu_id.clone());
                if CasStore::validate_digest(&emit.bc_digest).is_err() {
                    tracing::warn!(
                        parent_job_id = %parent_job_id,
                        cgu_id = %emit.cgu_id,
                        bc_digest = %emit.bc_digest,
                        "bitcode shard0 emitted invalid bc_digest; falling back locally"
                    );
                    send_local_bitcode_result(&shard0_tx, &parent_job_id, &emit.cgu_id).await;
                    continue;
                }
                if !emit.bc_zstd_inline.is_empty() {
                    let raw_ok = emit.bc_raw_size > 0
                        && emit.bc_raw_size
                            <= crate::worker::bitcode::BITCODE_INLINE_MAX_RAW_BYTES as u64;
                    let wire_ok = raw_ok
                        && emit.bc_zstd_inline.len()
                            <= crate::worker::bitcode::bitcode_inline_max_wire_bytes(
                                emit.bc_raw_size as usize,
                            );
                    if !wire_ok {
                        tracing::warn!(
                            parent_job_id = %parent_job_id,
                            cgu_id = %emit.cgu_id,
                            inline_len = emit.bc_zstd_inline.len(),
                            bc_raw_size = emit.bc_raw_size,
                            "bitcode shard0 emitted invalid/bloated inline bc payload; falling back locally"
                        );
                        send_local_bitcode_result(&shard0_tx, &parent_job_id, &emit.cgu_id).await;
                        continue;
                    }
                }
                let task_state = Arc::clone(state);
                let task_access = access.clone();
                let task_caller_namespace = caller_namespace.to_string();
                let task_shard0_owner_token = shard0_owner_token.clone();
                let task_participating_peers = Arc::clone(&participating_peer_token_ids);
                let task_peer_cpu_ms = Arc::clone(&peer_cpu_ms);
                let task_parent_job_id = parent_job_id.clone();
                let task_shard0_worker_id = shard0_worker_id.clone();
                let task_shard0_tx = shard0_tx.clone();
                let commit_hash = req.rustc_commit_hash.clone();
                let llvm_version = req.llvm_version.clone();
                let target_triple = req.target_triple.clone();
                let task_target_arch = target_arch.clone();
                let task_codegen_spec = codegen_spec_proto.clone();

                broker_tasks.spawn(async move {
                    let _bc_pin = if emit.bc_zstd_inline.is_empty() {
                        let shard0_tids: Vec<&str> =
                            task_shard0_owner_token.as_deref().into_iter().collect();
                        if !task_state.verify_worker_output_provenance(
                            &shard0_tids,
                            &task_caller_namespace,
                            &emit.bc_digest,
                        ) {
                            tracing::warn!(
                                parent_job_id = %task_parent_job_id,
                                cgu_id = %emit.cgu_id,
                                bc_digest = %emit.bc_digest,
                                "bitcode shard0 emitted unverified bc_digest; falling back locally"
                            );
                            send_local_bitcode_result(
                                &task_shard0_tx,
                                &task_parent_job_id,
                                &emit.cgu_id,
                            )
                            .await;
                            return None;
                        }
                        match task_state.pin_or_verify_blob_any_tier(&emit.bc_digest, CAS_PIN_GRACE) {
                            Ok((pin_opt, _)) => pin_opt,
                            Err(_) => {
                                send_local_bitcode_result(
                                    &task_shard0_tx,
                                    &task_parent_job_id,
                                    &emit.cgu_id,
                                )
                                .await;
                                return None;
                            }
                        }
                    } else {
                        None
                    };

                    let mut exclude: Option<String> = None;
                    for _attempt in 0..2 {
                        let Some(assigned) = task_state.try_assign_bitcode_cgu_task_with_access(
                            &task_parent_job_id,
                            &emit.cgu_id,
                            &task_shard0_worker_id,
                            exclude.as_deref(),
                            &commit_hash,
                            &llvm_version,
                            &task_target_arch,
                            &task_access,
                        ) else {
                            break;
                        };
                        let task_id = assigned.task_id;
                        let remote_worker_id = assigned.worker_id;
                        let peer_owner_token = assigned.owner_token_id;
                        let _peer_bc_lease = if emit.bc_zstd_inline.is_empty() {
                            peer_owner_token.as_deref().map(|tid| {
                                task_state.authorize_worker_digests(
                                    tid,
                                    std::slice::from_ref(&emit.bc_digest),
                                )
                            })
                        } else {
                            None
                        };
                        let task_msg = CoordinatorToWorker {
                            msg: Some(coordinator_to_worker::Msg::BitcodeCguTask(
                                BitcodeCguTask {
                                    task_id: task_id.clone(),
                                    parent_job_id: task_parent_job_id.clone(),
                                    cgu_id: emit.cgu_id.clone(),
                                    rustc_commit_hash: commit_hash.clone(),
                                    llvm_version: llvm_version.clone(),
                                    target_triple: target_triple.clone(),
                                    codegen_spec: Some(task_codegen_spec.clone()),
                                    bc_digest: emit.bc_digest.clone(),
                                    bc_raw_size: emit.bc_raw_size,
                                    bc_zstd_inline: emit.bc_zstd_inline.clone(),
                                    tenant_id: task_caller_namespace.clone(),
                                },
                            )),
                        };
                        let send_ok = matches!(
                            tokio::time::timeout(
                                Duration::from_secs(5),
                                assigned.worker_tx.send(Ok(task_msg)),
                            )
                            .await,
                            Ok(Ok(()))
                        );
                        if !send_ok {
                            task_state.cancel_bitcode_cgu_task(&task_id, "send failed");
                            exclude = Some(remote_worker_id);
                            continue;
                        }
                        match tokio::time::timeout(BITCODE_CGU_TASK_TIMEOUT, assigned.done_rx)
                            .await
                        {
                            Ok(Ok(done)) if done.ok => {
                                if CasStore::validate_digest(&done.obj_digest).is_err()
                                    || done.obj_raw_size == 0
                                {
                                    exclude = Some(remote_worker_id);
                                    continue;
                                }
                                let obj_pin_and_lease = if done.obj_zstd_inline.is_empty() {
                                    let peer_tids: Vec<&str> =
                                        peer_owner_token.as_deref().into_iter().collect();
                                    if !task_state.verify_worker_output_provenance(
                                        &peer_tids,
                                        &task_caller_namespace,
                                        &done.obj_digest,
                                    ) {
                                        tracing::warn!(
                                            parent_job_id = %task_parent_job_id,
                                            cgu_id = %emit.cgu_id,
                                            worker_id = %remote_worker_id,
                                            obj_digest = %done.obj_digest,
                                            "peer bitcode CGU worker returned unverified obj_digest; retrying"
                                        );
                                        exclude = Some(remote_worker_id);
                                        continue;
                                    }
                                    match task_state.pin_or_verify_blob_any_tier(
                                        &done.obj_digest,
                                        CAS_PIN_GRACE,
                                    ) {
                                        Ok((pin_opt, cas_size)) if cas_size == done.obj_raw_size => {
                                            let lease = match task_shard0_owner_token.as_deref() {
                                                Some(tid) => task_state.authorize_worker_digests(
                                                    tid,
                                                    std::slice::from_ref(&done.obj_digest),
                                                ),
                                                None => task_state.authorize_worker_digests("", &[]),
                                            };
                                            Some((pin_opt, lease))
                                        }
                                        _ => {
                                            exclude = Some(remote_worker_id);
                                            continue;
                                        }
                                    }
                                } else {
                                    let raw_ok = done.obj_raw_size
                                        <= crate::worker::bitcode::BITCODE_INLINE_MAX_RAW_BYTES
                                            as u64;
                                    let wire_ok = raw_ok
                                        && done.obj_zstd_inline.len()
                                            <= crate::worker::bitcode::bitcode_inline_max_wire_bytes(
                                                done.obj_raw_size as usize,
                                            );
                                    if !wire_ok {
                                        tracing::warn!(
                                            parent_job_id = %task_parent_job_id,
                                            cgu_id = %emit.cgu_id,
                                            worker_id = %remote_worker_id,
                                            inline_len = done.obj_zstd_inline.len(),
                                            obj_raw_size = done.obj_raw_size,
                                            "peer bitcode CGU worker returned invalid/bloated inline obj payload; retrying"
                                        );
                                        exclude = Some(remote_worker_id);
                                        continue;
                                    }
                                    None
                                };
                                if let Some(ref peer_tid) = peer_owner_token {
                                    task_participating_peers
                                        .lock()
                                        .expect("participating_peer_token_ids lock")
                                        .insert(peer_tid.clone());
                                }
                                task_peer_cpu_ms.fetch_add(done.duration_ms, Ordering::Relaxed);
                                let res_msg = CoordinatorToWorker {
                                    msg: Some(coordinator_to_worker::Msg::BitcodeCguResult(
                                        BitcodeCguResult {
                                            parent_job_id: task_parent_job_id.clone(),
                                            cgu_id: emit.cgu_id.clone(),
                                            compile_locally: false,
                                            obj_digest: done.obj_digest,
                                            obj_raw_size: done.obj_raw_size,
                                            obj_zstd_inline: done.obj_zstd_inline,
                                        },
                                    )),
                                };
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    task_shard0_tx.send(Ok(res_msg)),
                                )
                                .await;
                                return obj_pin_and_lease;
                            }
                            Ok(Ok(_)) | Ok(Err(_)) | Err(_) => {
                                task_state.cancel_bitcode_cgu_task(
                                    &task_id,
                                    "bitcode cgu failed/timed out",
                                );
                                exclude = Some(remote_worker_id);
                                continue;
                            }
                        }
                    }

                    send_local_bitcode_result(
                        &task_shard0_tx,
                        &task_parent_job_id,
                        &emit.cgu_id,
                    )
                    .await;
                    None
                });
            }
            ev = shard0_event_rx.recv() => {
                match ev {
                    Some(JobEvent::PipelinedMetadata(_)) => {}
                    Some(JobEvent::Completed {
                        mut result,
                        inline_outputs,
                        duration_ms,
                    }) => {
                        let ice_under_parallel_frontend =
                            result.exit_code == 101 && shard0_parallel_frontend_threads >= 2;
                        cleanup_guard.reason = if ice_under_parallel_frontend {
                            "bitcode shard0 exited with code 101 under -Z threads"
                        } else {
                            "bitcode shard0 completed"
                        };
                        broker_tasks.abort_all();
                        drop(cleanup_guard);

                        if ice_under_parallel_frontend {
                            tracing::warn!(
                                worker_id = %shard0_worker_id,
                                threads = shard0_parallel_frontend_threads,
                                "bitcode shard0 exited with code 101 under -Z threads; falling back unsharded without -Z threads"
                            );
                            return ShardedAttemptOutcome::FallbackUnsharded {
                                reason: "bitcode shard0 exited with code 101 under -Z threads; retrying unsharded without -Z threads".to_string(),
                                failed_worker_id: None,
                                disable_parallel_frontend: true,
                            };
                        }

                        if result.exit_code != 0 {
                            let peer_ms = peer_cpu_ms.load(Ordering::Relaxed);
                            let shard0_cpu_ms = duration_ms.saturating_mul(u64::from(
                                shard0_cpu_slots.max(1),
                            ));
                            state.usage.record_job(
                                caller_namespace,
                                true,
                                peer_ms.saturating_add(shard0_cpu_ms),
                                duration_ms,
                            );
                            let _ = send_completed_event(
                                tx,
                                result,
                                Vec::new(),
                                duration_ms,
                                true,
                                0.0,
                                Vec::new(),
                            )
                            .await;
                            return ShardedAttemptOutcome::Done;
                        }

                        let (_inline_output_pins, verified_inline_map) = if !inline_outputs.is_empty() {
                            let cas = Arc::clone(&state.cas);
                            let expected_outputs = result.outputs.clone();
                            match tokio::task::spawn_blocking(move || {
                                ingest_inline_outputs_blocking(
                                    cas,
                                    inline_outputs,
                                    &expected_outputs,
                                )
                            })
                            .await
                            {
                                Ok(Ok((pins, bytes))) => {
                                    if let Err(err) = record_ingested_inline_blobs(
                                        state,
                                        caller_namespace,
                                        shard0_owner_token.as_deref(),
                                        &bytes,
                                        false,
                                    ) {
                                        let reason = format!(
                                            "bitcode shard0 inline output CAS visibility failed: {err}"
                                        );
                                        tracing::warn!(worker_id = %shard0_worker_id, error = %err, "bitcode shard0 inline output CAS visibility failed");
                                        return ShardedAttemptOutcome::FallbackUnsharded {
                                            reason,
                                            failed_worker_id: None,
                                            disable_parallel_frontend: false,
                                        };
                                    }
                                    let skip_digests: Vec<String> =
                                        bytes.keys().cloned().collect();
                                    post_record_visibility_quota_check(
                                        state,
                                        caller_namespace,
                                        skip_digests,
                                    )
                                    .await;
                                    (pins, bytes)
                                }
                                Ok(Err(err)) => {
                                    let reason = format!(
                                        "bitcode shard0 inline output verification failed: {err}"
                                    );
                                    tracing::warn!(worker_id = %shard0_worker_id, error = %err, "bitcode shard0 inline output verification failed");
                                    return ShardedAttemptOutcome::FallbackUnsharded {
                                        reason,
                                        failed_worker_id: Some(shard0_worker_id),
                                        disable_parallel_frontend: false,
                                    };
                                }
                                Err(err) => {
                                    let reason = format!(
                                        "bitcode shard0 inline output ingest task failed: {err}"
                                    );
                                    tracing::warn!(worker_id = %shard0_worker_id, error = %err, "bitcode shard0 inline output ingest task failed");
                                    return ShardedAttemptOutcome::FallbackUnsharded {
                                        reason,
                                        failed_worker_id: Some(shard0_worker_id),
                                        disable_parallel_frontend: false,
                                    };
                                }
                            }
                        } else {
                            (Vec::new(), HashMap::new())
                        };

                        let (allow_live, should_write_ac) = evaluate_completion_cache_policy(
                            req,
                            shard0_supports_conditional_overlapped_upload,
                            state.config.max_cached_binary_bytes,
                            &result.outputs,
                        );
                        let mut worker_tids_owned: Vec<String> = participating_peer_token_ids
                            .lock()
                            .expect("participating_peer_token_ids lock")
                            .iter()
                            .cloned()
                            .collect();
                        if let Some(ref s0_tid) = shard0_owner_token
                            && !worker_tids_owned.contains(s0_tid)
                        {
                            worker_tids_owned.push(s0_tid.clone());
                        }
                        let worker_tids: Vec<&str> =
                            worker_tids_owned.iter().map(String::as_str).collect();
                        let (_output_pins, committed_outputs) = match verify_and_pin_outputs_or_live(
                            state,
                            caller_namespace,
                            &worker_tids,
                            &result.outputs,
                            allow_live,
                        ) {
                            Ok(pair) => pair,
                            Err(err) => {
                                tracing::warn!(worker_id = %shard0_worker_id, error = %err, "bitcode shard0 job outputs missing from CAS");
                                return ShardedAttemptOutcome::FallbackUnsharded {
                                    reason: "bitcode shard0 job outputs missing from CAS"
                                        .to_string(),
                                    failed_worker_id: Some(shard0_worker_id),
                                    disable_parallel_frontend: false,
                                };
                            }
                        };
                        if let Err(err) = record_visibility_blobs_batch_anyhow(
                            state,
                            caller_namespace,
                            &committed_outputs,
                        ) {
                            tracing::warn!(worker_id = %shard0_worker_id, error = %err, "failed to persist bitcode shard0 CAS visibility");
                            return ShardedAttemptOutcome::FallbackUnsharded {
                                reason: format!(
                                    "failed to persist bitcode shard0 CAS visibility: {err}"
                                ),
                                failed_worker_id: None,
                                disable_parallel_frontend: false,
                            };
                        }

                        let peer_ms = peer_cpu_ms.load(Ordering::Relaxed);
                        let shard0_cpu_ms = duration_ms.saturating_mul(u64::from(
                            shard0_cpu_slots.max(1),
                        ));
                        let total_cpu_ms = peer_ms.saturating_add(shard0_cpu_ms);
                        let exec_speed = state
                            .worker_speed_score(&shard0_worker_id)
                            .unwrap_or(shard0_speed_score);
                        result.orig_compile_ms = total_cpu_ms;
                        result.orig_worker_speed_score = exec_speed;

                        if should_write_ac
                            && let Some(bk) = bitcode_key
                            && let Err(e) = state
                                .action_cache
                                .put_in(caller_namespace, bk, &result)
                        {
                            tracing::warn!(cache_key = %bk, error = %e, "failed to store bitcode sharded action cache entry");
                        }
                        maybe_record_prewarm_miss(state, is_tenant, req, total_cpu_ms);

                        let committed_set: HashSet<&str> = committed_outputs
                            .iter()
                            .map(|(d, _)| d.as_str())
                            .collect();
                        state.pin_digests_for_session_in(
                            caller_namespace,
                            &req.session_id,
                            max_pin_bytes,
                            committed_outputs.iter().map(|(d, _)| d.as_str()),
                        );
                        let committed_skip: Vec<String> =
                            committed_outputs.iter().map(|(d, _)| d.clone()).collect();
                        post_record_visibility_quota_check(state, caller_namespace, committed_skip)
                            .await;

                        let mut inline_skip_digests: HashSet<String> = HashSet::new();
                        for out in &result.outputs {
                            if !committed_set.contains(out.digest.as_str()) {
                                inline_skip_digests.insert(out.digest.clone());
                            }
                        }

                        let cas = Arc::clone(&state.cas);
                        let hot_cache = Arc::clone(&state.hot_cache);
                        let outputs_clone = result.outputs.clone();
                        let omit_output_blobs = req.omit_output_blobs;
                        let out_inline_blobs = tokio::task::spawn_blocking(move || {
                            collect_inline_outputs_blocking(
                                cas,
                                hot_cache,
                                &outputs_clone,
                                verified_inline_map,
                                &inline_skip_digests,
                                omit_output_blobs,
                            )
                        })
                        .await
                        .unwrap_or_default();

                        let skip_digests: HashSet<String> = out_inline_blobs
                            .iter()
                            .map(|b| b.digest.clone())
                            .collect();
                        let direct_blob_hints = state.mint_direct_blob_hints(
                            &shard0_worker_id,
                            shard0_session_id,
                            &result.outputs,
                            &skip_digests,
                            omit_output_blobs,
                        );
                        state.usage.record_job(
                            caller_namespace,
                            false,
                            total_cpu_ms,
                            duration_ms,
                        );
                        let _ = send_completed_event(
                            tx,
                            result,
                            out_inline_blobs,
                            duration_ms,
                            true,
                            0.0,
                            direct_blob_hints,
                        )
                        .await;
                        return ShardedAttemptOutcome::Done;
                    }
                    Some(JobEvent::LinkFallback {
                        reason,
                        missing_native_libs,
                    }) => {
                        cleanup_guard.reason = "bitcode shard0 link fallback";
                        broker_tasks.abort_all();
                        drop(cleanup_guard);
                        let _ = send_execute_event(
                            tx,
                            execute_event::Event::LinkFallback(LinkFallbackEvent {
                                reason,
                                missing_native_libs,
                            }),
                        )
                        .await;
                        return ShardedAttemptOutcome::Done;
                    }
                    other => {
                        let reason = match other {
                            Some(JobEvent::Failed(reason)) => reason,
                            Some(ev) => format!(
                                "unexpected event from bitcode shard0 worker {shard0_worker_id}: {ev:?}"
                            ),
                            None => format!(
                                "bitcode shard0 worker {shard0_worker_id} job channel dropped"
                            ),
                        };
                        cleanup_guard.reason = "bitcode shard0 aborted";
                        state
                            .cancel_job(&parent_job_id, "bitcode shard0 aborted")
                            .await;
                        broker_tasks.abort_all();
                        return ShardedAttemptOutcome::FallbackUnsharded {
                            reason,
                            failed_worker_id: Some(shard0_worker_id),
                            disable_parallel_frontend: false,
                        };
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_sharded_attempt(
    state: &Arc<CoordinatorState>,
    caller_namespace: &str,
    max_pin_bytes: Option<u64>,
    is_tenant: bool,
    tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
    req: &ExecuteRequest,
    action_key: &str,
    secondary_key: Option<&str>,
    inject_lto_off: bool,
    assignment: ShardedAssignment,
) -> ShardedAttemptOutcome {
    if !send_accepted_event(tx, assignment.parent_job_id.clone(), false, true).await {
        for shard in &assignment.shards {
            state.cancel_job(&shard.job_id, "client disconnected").await;
        }
        return ShardedAttemptOutcome::ClientDisconnected;
    }

    let input_digests: Vec<String> = manifest_blob_digests(&req.input_manifest)
        .map(str::to_string)
        .collect();
    let mut shard_leases: Vec<WorkerDigestLease> = Vec::with_capacity(assignment.shards.len());
    let mut shard_owner_tokens: HashMap<u32, Option<String>> =
        HashMap::with_capacity(assignment.shards.len());
    for shard in &assignment.shards {
        let input_lease = state.authorize_worker_digests(
            shard.owner_token_id.as_deref().unwrap_or(""),
            &input_digests,
        );
        shard_owner_tokens.insert(shard.shard_index, shard.owner_token_id.clone());
        shard_leases.push(input_lease);
    }
    let w0_owner_token: Option<String> = shard_owner_tokens.get(&0).cloned().flatten();
    let all_worker_token_ids: Vec<String> = shard_owner_tokens
        .values()
        .flatten()
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    for shard in &assignment.shards {
        let role = if shard.shard_index == 0 {
            ShardRole::Assemble as i32
        } else {
            ShardRole::Shard as i32
        };
        let msg = CoordinatorToWorker {
            msg: Some(coordinator_to_worker::Msg::AssignJob(AssignJob {
                job_id: shard.job_id.clone(),
                request: Some(req.clone()),
                disable_pipelining: true,
                shard_spec: Some(ShardSpec {
                    shard_index: shard.shard_index,
                    shard_total: assignment.shard_total,
                    role,
                    inject_lto_off,
                    parent_job_id: assignment.parent_job_id.clone(),
                    remap_overrides: Vec::new(),
                    collect_env_deps: false,
                }),
                bitcode_shard_spec: None,
                max_cached_binary_bytes: None,
                parallel_frontend_threads: 0,
                cpu_slots: 1,
                tenant_id: caller_namespace.to_string(),
            })),
        };
        let send_res = tokio::select! {
            () = tx.closed() => {
                for s in &assignment.shards {
                    state.cancel_job(&s.job_id, "client disconnected").await;
                }
                return ShardedAttemptOutcome::ClientDisconnected;
            }
            res = shard.worker_tx.send(Ok(msg)) => res,
        };
        if let Err(err) = send_res {
            let reason = format!(
                "worker {} channel closed during sharded dispatch: {err}",
                shard.worker_id
            );
            let failed_wid = shard.worker_id.clone();
            for s in &assignment.shards {
                state.cancel_job(&s.job_id, &reason).await;
            }
            return ShardedAttemptOutcome::FallbackUnsharded {
                reason,
                failed_worker_id: Some(failed_wid),
                disable_parallel_frontend: false,
            };
        }
    }

    let parent_job_id = assignment.parent_job_id;
    let mut shard_blob_pins: Vec<PinGuard> = Vec::new();
    let mut pending_remote_shards: HashMap<u32, (String, String)> = HashMap::new();
    let mut remote_events: JoinSet<(u32, Option<JobEvent>)> = JoinSet::new();
    let mut w0: Option<AssignedShard> = None;

    for shard in assignment.shards {
        if shard.shard_index == 0 {
            w0 = Some(shard);
        } else {
            let shard_index = shard.shard_index;
            pending_remote_shards.insert(shard_index, (shard.job_id, shard.worker_id));
            let mut event_rx = shard.event_rx;
            remote_events.spawn(async move {
                let ev = event_rx.recv().await;
                (shard_index, ev)
            });
        }
    }

    let Some(w0) = w0 else {
        let reason = "sharded assignment missing assembler shard 0".to_string();
        cancel_remaining_shards(state, None, &mut pending_remote_shards, &reason).await;
        return ShardedAttemptOutcome::FallbackUnsharded {
            reason,
            failed_worker_id: None,
            disable_parallel_frontend: false,
        };
    };

    let AssignedShard {
        shard_index: _,
        job_id: w0_job_id,
        worker_id: w0_worker_id,
        session_id: w0_session_id,
        owner_token_id: _,
        speed_score: w0_speed_score,
        worker_tx: w0_tx,
        event_rx: mut w0_rx,
    } = w0;

    let attempt_started = Instant::now();
    let mut peer_shard_cpu_ms: u64 = 0;

    loop {
        tokio::select! {
            () = tx.closed() => {
                cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, "client disconnected").await;
                return ShardedAttemptOutcome::ClientDisconnected;
            }
            Some(joined) = remote_events.join_next(), if !pending_remote_shards.is_empty() => {
                match joined {
                    Err(join_err) => {
                        let reason = format!("remote shard waiter task failed: {join_err}");
                        send_w0_abort(&w0_tx, &parent_job_id, 0, &reason).await;
                        cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                        return ShardedAttemptOutcome::FallbackUnsharded {
                            reason,
                            failed_worker_id: None,
                            disable_parallel_frontend: false,
                        };
                    }
                    Ok((shard_idx, remote_ev)) => {
                        let Some((remote_job_id, remote_worker_id)) = pending_remote_shards.remove(&shard_idx) else {
                            let reason = format!("unknown remote shard index {shard_idx}");
                            send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                            cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                            return ShardedAttemptOutcome::FallbackUnsharded {
                                reason,
                                failed_worker_id: None,
                                disable_parallel_frontend: false,
                            };
                        };
                        match remote_ev {
                            Some(JobEvent::ShardCompleted(sc)) => {
                                peer_shard_cpu_ms =
                                    peer_shard_cpu_ms.saturating_add(sc.duration_ms);
                                if sc.shard_index != shard_idx {
                                    let reason = format!(
                                        "shard {shard_idx} worker {remote_worker_id} reported mismatched shard_index {}",
                                        sc.shard_index
                                    );
                                    send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                    cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                    return ShardedAttemptOutcome::FallbackUnsharded {
                                        reason,
                                        failed_worker_id: Some(remote_worker_id),
                                        disable_parallel_frontend: false,
                                    };
                                }

        let shard_files = match collect_shard_output_files(shard_idx, &remote_worker_id, &sc.artifacts) {
                                    Ok(files) => files,
                                    Err(reason) => {
                                        send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                        cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                        return ShardedAttemptOutcome::FallbackUnsharded {
                                            reason,
                                            failed_worker_id: Some(remote_worker_id),
                                            disable_parallel_frontend: false,
                                        };
                                    }
                                };

                                let shard_owner_token = shard_owner_tokens
                                    .get(&shard_idx)
                                    .and_then(|o| o.as_deref());

                                let verified_bytes = if !sc.inline_outputs.is_empty() {
                                    let cas = Arc::clone(&state.cas);
                                    let inline_outputs = sc.inline_outputs;
                                    let expected_outputs = shard_files.clone();
                                    match tokio::task::spawn_blocking(move || {
                                        ingest_inline_outputs_blocking(
                                            cas,
                                            inline_outputs,
                                            &expected_outputs,
                                        )
                                    })
                                    .await
                                    {
                                        Ok(Ok((pins, bytes))) => {
                                            if let Err(err) = record_ingested_inline_blobs(
                                                state,
                                                caller_namespace,
                                                shard_owner_token,
                                                &bytes,
                                                false,
                                            ) {
                                                let reason = format!(
                                                    "shard {shard_idx} worker {remote_worker_id} inline output CAS visibility failed: {err}"
                                                );
                                                send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                                cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                                return ShardedAttemptOutcome::FallbackUnsharded {
                                                    reason,
                                                    failed_worker_id: None,
                                                    disable_parallel_frontend: false,
                                                };
                                            }
                                            shard_blob_pins.extend(pins);
                                            let skip_digests: Vec<String> =
                                                bytes.keys().cloned().collect();
                                            post_record_visibility_quota_check(
                                                state,
                                                caller_namespace,
                                                skip_digests,
                                            )
                                            .await;
                                            bytes
                                        }
                                        Ok(Err(err)) => {
                                            let reason = format!(
                                                "shard {shard_idx} worker {remote_worker_id} inline output ingest failed: {err}"
                                            );
                                            send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                            cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                            return ShardedAttemptOutcome::FallbackUnsharded {
                                                reason,
                                                failed_worker_id: Some(remote_worker_id),
                                                disable_parallel_frontend: false,
                                            };
                                        }
                                        Err(err) => {
                                            let reason = format!(
                                                "shard {shard_idx} worker {remote_worker_id} inline output ingest task failed: {err}"
                                            );
                                            send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                            cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                            return ShardedAttemptOutcome::FallbackUnsharded {
                                                reason,
                                                failed_worker_id: Some(remote_worker_id),
                                                disable_parallel_frontend: false,
                                            };
                                        }
                                    }
                                } else {
                                    HashMap::new()
                                };

                                let shard_tids: Vec<&str> = shard_owner_token.into_iter().collect();
                                let committed_outputs = match verify_and_pin_outputs_or_live(
                                    state,
                                    caller_namespace,
                                    &shard_tids,
                                    &shard_files,
                                    false,
                                ) {
                                    Ok((pins, committed)) => {
                                        shard_blob_pins.extend(pins);
                                        committed
                                    }
                                    Err(err) => {
                                        let reason = format!(
                                            "shard {shard_idx} worker {remote_worker_id} outputs missing from CAS: {err}"
                                        );
                                        send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                        cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                        return ShardedAttemptOutcome::FallbackUnsharded {
                                            reason,
                                            failed_worker_id: Some(remote_worker_id),
                                            disable_parallel_frontend: false,
                                        };
                                    }
                                };
                                if let Err(err) = record_visibility_blobs_batch_anyhow(
                                    state,
                                    caller_namespace,
                                    &committed_outputs,
                                ) {
                                    let reason = format!(
                                        "shard {shard_idx} worker {remote_worker_id} output CAS visibility failed: {err}"
                                    );
                                    send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                    cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                    return ShardedAttemptOutcome::FallbackUnsharded {
                                        reason,
                                        failed_worker_id: None,
                                        disable_parallel_frontend: false,
                                    };
                                }
                                let committed_skip: Vec<String> =
                                    committed_outputs.iter().map(|(d, _)| d.clone()).collect();
                                post_record_visibility_quota_check(
                                    state,
                                    caller_namespace,
                                    committed_skip,
                                )
                                .await;
                                if let Some(ref w0_tid) = w0_owner_token {
                                    let shard_out_digests: Vec<String> = committed_outputs
                                        .iter()
                                        .map(|(d, _)| d.clone())
                                        .collect();
                                    shard_leases
                                        .push(state.authorize_worker_digests(w0_tid, &shard_out_digests));
                                }

                                let cas = Arc::clone(&state.cas);
                                let hot_cache = Arc::clone(&state.hot_cache);
                                let shard_files_for_inline = shard_files;
                                let verified_inlines = tokio::task::spawn_blocking(move || {
                                    collect_inline_outputs_blocking(
                                        cas,
                                        hot_cache,
                                        &shard_files_for_inline,
                                        verified_bytes,
                                        &HashSet::new(),
                                        false,
                                    )
                                })
                                .await
                                .unwrap_or_default();

                                let deliver_msg = CoordinatorToWorker {
                                    msg: Some(coordinator_to_worker::Msg::DeliverShardObjects(
                                        DeliverShardObjects {
                                            parent_job_id: parent_job_id.clone(),
                                            shard_index: sc.shard_index,
                                            all_cgu_names: sc.all_cgu_names,
                                            artifacts: sc.artifacts,
                                            inline_outputs: verified_inlines,
                                            abort: false,
                                            abort_reason: String::new(),
                                        },
                                    )),
                                };

                                let send_outcome = tokio::select! {
                                    () = tx.closed() => {
                                        cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, "client disconnected").await;
                                        return ShardedAttemptOutcome::ClientDisconnected;
                                    }
                                    w0_ev = w0_rx.recv() => {
                                        return handle_w0_terminal_event(
                                            state,
                                            caller_namespace,
                                            max_pin_bytes,
                                            is_tenant,
                                            req,
                                            w0_owner_token.as_deref(),
                                            &all_worker_token_ids,
                                            tx,
                                            &req.session_id,
                                            should_skip_action_cache(req),
                                            req.omit_output_blobs,
                                            action_key,
                                            secondary_key,
                                            inject_lto_off,
                                            &w0_job_id,
                                            &w0_worker_id,
                                            w0_session_id,
                                            w0_speed_score,
                                            peer_shard_cpu_ms,
                                            attempt_started,
                                            &mut pending_remote_shards,
                                            w0_ev,
                                        )
                                        .await;
                                    }
                                    res = w0_tx.send(Ok(deliver_msg)) => res,
                                };
                                if let Err(err) = send_outcome {
                                    let reason = format!(
                                        "assembler worker {w0_worker_id} channel closed delivering shard {shard_idx}: {err}"
                                    );
                                    cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                    return ShardedAttemptOutcome::FallbackUnsharded {
                                        reason,
                                        failed_worker_id: Some(w0_worker_id),
                                        disable_parallel_frontend: false,
                                    };
                                }
                            }
                            Some(JobEvent::ShardCompileError(ce)) => {
                                let exit_code = if ce.exit_code == 0 { 1 } else { ce.exit_code };
                                send_w0_abort(
                                    &w0_tx,
                                    &parent_job_id,
                                    shard_idx,
                                    "peer shard compile error",
                                )
                                .await;
                                cancel_remaining_shards(
                                    state,
                                    Some(&w0_job_id),
                                    &mut pending_remote_shards,
                                    "peer shard compile error",
                                )
                                .await;
                                state.usage.record_job(
                                    caller_namespace,
                                    true,
                                    peer_shard_cpu_ms,
                                    attempt_started.elapsed().as_millis() as u64,
                                );
                                let _ = send_completed_event(
                                    tx,
                                    ActionResult {
                                        exit_code,
                                        stdout: ce.stdout,
                                        stderr: ce.stderr,
                                        outputs: Vec::new(),
                                        linked_glibc: None,
                                        orig_compile_ms: 0,
                                        orig_worker_speed_score: 0.0,
                                        embeds_canonical_src_path: false,
                                        embeds_canonical_out_path: false,
                                    },
                                    Vec::new(),
                                    0,
                                    true,
                                    0.0,
                                    Vec::new(),
                                )
                                .await;
                                return ShardedAttemptOutcome::Done;
                            }
                            Some(JobEvent::Failed(reason)) => {
                                send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                return ShardedAttemptOutcome::FallbackUnsharded {
                                    reason,
                                    failed_worker_id: Some(remote_worker_id),
                                    disable_parallel_frontend: false,
                                };
                            }
                            None => {
                                let reason = format!(
                                    "shard {shard_idx} worker {remote_worker_id} job channel dropped"
                                );
                                send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                return ShardedAttemptOutcome::FallbackUnsharded {
                                    reason,
                                    failed_worker_id: Some(remote_worker_id),
                                    disable_parallel_frontend: false,
                                };
                            }
                            Some(other) => {
                                let reason = format!(
                                    "unexpected event from shard {shard_idx} worker {remote_worker_id}: {other:?}"
                                );
                                send_w0_abort(&w0_tx, &parent_job_id, shard_idx, &reason).await;
                                state.cancel_job(&remote_job_id, &reason).await;
                                cancel_remaining_shards(state, Some(&w0_job_id), &mut pending_remote_shards, &reason).await;
                                return ShardedAttemptOutcome::FallbackUnsharded {
                                    reason,
                                    failed_worker_id: Some(remote_worker_id),
                                    disable_parallel_frontend: false,
                                };
                            }
                        }
                    }
                }
            }
            w0_ev = w0_rx.recv() => {
                return handle_w0_terminal_event(
                    state,
                    caller_namespace,
                    max_pin_bytes,
                    is_tenant,
                    req,
                    w0_owner_token.as_deref(),
                    &all_worker_token_ids,
                    tx,
                    &req.session_id,
                    should_skip_action_cache(req),
                    req.omit_output_blobs,
                    action_key,
                    secondary_key,
                    inject_lto_off,
                    &w0_job_id,
                    &w0_worker_id,
                    w0_session_id,
                    w0_speed_score,
                    peer_shard_cpu_ms,
                    attempt_started,
                    &mut pending_remote_shards,
                    w0_ev,
                )
                .await;
            }
        }
    }
}

fn maybe_record_prewarm_miss(
    state: &Arc<CoordinatorState>,
    is_tenant: bool,
    req: &ExecuteRequest,
    cpu_ms: u64,
) {
    if req.driver_kind != DriverKind::Rustc as i32
        || !state.config.prewarm_queue_enabled
        || !is_tenant
        || req.no_cache
        || cpu_ms < state.config.prewarm_min_compile_ms
    {
        return;
    }
    let Some(spec) = extract_prewarm_spec_from_request(req, state.cas_visibility.as_deref()) else {
        return;
    };
    let queue = Arc::clone(&state.prewarm_queue);
    tokio::task::spawn_blocking(move || {
        if let Err(err) = queue.record_miss(&spec, cpu_ms) {
            tracing::warn!(error = %err, crate_name = %spec.crate_name, "failed to record prewarm miss");
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_execute_task(
    state: Arc<CoordinatorState>,
    caller_namespace: String,
    max_pin_bytes: Option<u64>,
    access: DispatchAccess,
    is_tenant: bool,
    req: ExecuteRequest,
    action_key: String,
    tx: mpsc::Sender<Result<ExecuteEvent, Status>>,
) {
    let sharding = analyze_cgu_sharding(&req);
    let secondary_key = compute_sharded_action_key(&req);
    let bitcode_sharding = analyze_bitcode_sharding(&req);
    let bitcode_key = compute_bitcode_sharded_action_key(&req);

    if !should_skip_action_cache(&req) {
        let max_worker_glibc = if req.link_mode == LinkMode::WorkerNativeLibc as i32 {
            req.max_worker_glibc.as_ref()
        } else {
            None
        };
        match lookup_action_cache_entry(
            &state,
            &caller_namespace,
            &action_key,
            secondary_key.as_deref(),
            bitcode_key.as_deref(),
            req.omit_output_blobs,
            max_worker_glibc,
            request_is_linked_binary(&req),
        )
        .await
        {
            Ok(Some((cached, inline_blobs))) => {
                state.pin_digests_for_session_in(
                    &caller_namespace,
                    &req.session_id,
                    max_pin_bytes,
                    cached.outputs.iter().map(|o| o.digest.as_str()),
                );
                let _ = send_completed_event(
                    &tx,
                    cached,
                    inline_blobs,
                    0,
                    false,
                    0.0,
                    Vec::new(),
                )
                .await;
                return;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(%action_key, error = %e, "action cache lookup failed");
            }
        }
    }

    let _inline_input_pins = if !req.inline_inputs.is_empty() {
        let cas = Arc::clone(&state.cas);
        let inline_inputs = req.inline_inputs.clone();
        match tokio::task::spawn_blocking(move || ingest_inline_inputs_blocking(cas, inline_inputs))
            .await
        {
            Ok(Ok((pins, ingested_meta))) => {
                if let Err(err) = record_ingested_inline_pairs(
                    &state,
                    &caller_namespace,
                    None,
                    &ingested_meta,
                    true,
                ) {
                    let _ = send_execute_event(
                        &tx,
                        execute_event::Event::UnavailableReason(format!(
                            "failed to persist inline input CAS visibility: {err}"
                        )),
                    )
                    .await;
                    return;
                }
                let skip_digests: Vec<String> =
                    ingested_meta.into_iter().map(|(d, _)| d).collect();
                post_record_visibility_quota_check(&state, &caller_namespace, skip_digests).await;
                pins
            }
            Ok(Err(err)) => {
                let _ = send_execute_event(
                    &tx,
                    execute_event::Event::UnavailableReason(format!(
                        "invalid inline input blob: {err}"
                    )),
                )
                .await;
                return;
            }
            Err(err) => {
                let _ = send_execute_event(
                    &tx,
                    execute_event::Event::UnavailableReason(format!(
                        "inline input ingest task failed: {err}"
                    )),
                )
                .await;
                return;
            }
        }
    } else {
        Vec::new()
    };

    let _pins_guard = match pin_manifest_inputs_with_crates_io_fallback(
        &state,
        &caller_namespace,
        &req.input_manifest,
        &req.crates_io_hints,
    )
    .await
    {
        Ok(pins) => pins,
        Err(missing_digests) => {
            let _ = send_execute_event(
                &tx,
                execute_event::Event::MissingBlobs(MissingBlobsEvent {
                    digests: missing_digests,
                }),
            )
            .await;
            return;
        }
    };
    drop(_inline_input_pins);
    state.pin_digests_for_session_in(
        &caller_namespace,
        &req.session_id,
        max_pin_bytes,
        manifest_blob_digests(&req.input_manifest),
    );

    let mut exclude_worker_id: Option<String> = None;
    let mut last_failure_reason: Option<String> = None;
    let mut attempted_sharded = false;
    let mut disable_parallel_frontend_from_sharded = false;

    if state.config.enable_bitcode_sharding
        && bitcode_sharding.eligible
        && crate::coordinator::state::should_try_bitcode_sharding(&state.config, &req)
        && let Some(shard0) = state.try_assign_bitcode_shard0_with_access(&req, &access)
    {
        match run_bitcode_sharded_attempt(
            &state,
            &caller_namespace,
            max_pin_bytes,
            &access,
            is_tenant,
            &tx,
            &req,
            bitcode_key.as_deref(),
            &bitcode_sharding,
            shard0,
        )
        .await
        {
            ShardedAttemptOutcome::Done | ShardedAttemptOutcome::ClientDisconnected => return,
            ShardedAttemptOutcome::FallbackUnsharded {
                reason,
                failed_worker_id,
                disable_parallel_frontend,
            } => {
                tracing::warn!(%action_key, ?failed_worker_id, %reason, "bitcode sharded attempt failed; falling back to single unsharded attempt");
                last_failure_reason = Some(reason);
                exclude_worker_id = failed_worker_id;
                disable_parallel_frontend_from_sharded |= disable_parallel_frontend;
                attempted_sharded = true;
            }
        }
    }

    if !attempted_sharded
        && sharding.eligible
        && (state.config.cgu_shard_min_duration_ms == 0
            || req.estimated_duration_ms >= state.config.cgu_shard_min_duration_ms)
        && let Some(assignment) =
            state.try_assign_sharded_job_with_access(&req, sharding.explicit_codegen_units, &access)
    {
        match run_sharded_attempt(
            &state,
            &caller_namespace,
            max_pin_bytes,
            is_tenant,
            &tx,
            &req,
            &action_key,
            secondary_key.as_deref(),
            sharding.inject_lto_off,
            assignment,
        )
        .await
        {
            ShardedAttemptOutcome::Done | ShardedAttemptOutcome::ClientDisconnected => return,
            ShardedAttemptOutcome::FallbackUnsharded {
                reason,
                failed_worker_id,
                disable_parallel_frontend,
            } => {
                tracing::warn!(
                    %action_key,
                    ?failed_worker_id,
                    %reason,
                    "sharded attempt failed; falling back to single unsharded attempt"
                );
                last_failure_reason = Some(reason);
                exclude_worker_id = failed_worker_id;
                disable_parallel_frontend_from_sharded |= disable_parallel_frontend;
                attempted_sharded = true;
            }
        }
    }

    let input_digests: Vec<String> = manifest_blob_digests(&req.input_manifest)
        .map(str::to_string)
        .collect();
    let mut _pipelined_pins: Vec<PinGuard> = Vec::new();
    let start_attempt = if attempted_sharded { 1 } else { 0 };
    let mut allow_parallel_frontend = !disable_parallel_frontend_from_sharded;
    let mut retried_parallel_frontend_ice = false;
    let mut attempt = start_attempt;

    'attempt: loop {
        let effective_queue_wait_ms = if req.prefer_remote_queue && req.local_idle_slots == 0 {
            state.config.bwob_queue_wait_ms.max(state.config.queue_wait_ms)
        } else {
            state.config.queue_wait_ms
        };
        let mut queue_deadline =
            tokio::time::Instant::now() + Duration::from_millis(effective_queue_wait_ms);
        let auto_install_deadline = tokio::time::Instant::now()
            + Duration::from_secs(state.config.auto_install_wait_secs.max(1));

        let mut waiter: Option<QueueWaiterGuard> = None;
        let mut sent_installing_notice = false;
        let assigned = loop {
            if state.is_tenant_suspended(&caller_namespace) {
                drop(waiter);
                let _ = tx
                    .send(Err(Status::permission_denied("tenant account suspended")))
                    .await;
                return;
            }
            if let Err(v) = state.check_trial_limit(&caller_namespace) {
                drop(waiter);
                state.cancel_tenant_queued_waiters(&caller_namespace);
                let _ = tx.send(Err(trial_violation_to_status(v))).await;
                return;
            }
            if waiter.as_ref().is_some_and(QueueWaiterGuard::is_canceled) {
                drop(waiter);
                let _ = tx
                    .send(Err(Status::permission_denied("tenant account suspended")))
                    .await;
                return;
            }
            let mut notified = waiter.as_ref().map(|w| Box::pin(w.notified_owned()));
            if let Some(ref mut n) = notified {
                n.as_mut().enable();
            }
            let mut auto_install_notified =
                Box::pin(state.auto_install_notify().notified_owned());
            auto_install_notified.as_mut().enable();

            match state.try_assign_job_for_waiter_with_access(
                &req,
                exclude_worker_id.as_deref(),
                waiter.as_ref(),
                allow_parallel_frontend,
                &access,
            ) {
                AssignDecision::Assigned(job) => {
                    drop(waiter);
                    break job;
                }
                AssignDecision::Busy => {
                    if attempt == 0 && exclude_worker_id.is_none() {
                        let busy_install_targets =
                            state.collect_auto_install_targets_for_busy_request(&req, &access);
                        if !busy_install_targets.is_empty() {
                            let require_cranelift =
                                crate::action_key::request_requires_cranelift(&req);
                            let require_clippy = crate::action_key::request_requires_clippy(&req);
                            let install_msg = CoordinatorToWorker {
                                msg: Some(coordinator_to_worker::Msg::InstallToolchain(
                                    InstallToolchain {
                                        rustc_release: req.rustc_release.clone(),
                                        commit_hash: req.rustc_commit_hash.clone(),
                                        commit_date: req.rustc_commit_date.clone(),
                                        host_triple: req.host_triple.clone(),
                                        target_triple: req.target_triple.clone(),
                                        rustup_toolchain_hint: req.rustup_toolchain_hint.clone(),
                                        requires_host_abi:
                                            crate::action_key::request_requires_host_abi(&req)
                                                || req.link_mode
                                                    == LinkMode::WorkerNativeLibc as i32,
                                        require_cranelift,
                                        require_clippy,
                                    },
                                )),
                            };
                            tracing::info!(
                                rustc_release = %req.rustc_release,
                                commit_hash = %req.rustc_commit_hash,
                                target = %req.target_triple,
                                workers = busy_install_targets.len(),
                                "proactively propagating toolchain auto-install to busy-pool worker(s)"
                            );
                            for (target_worker_id, target) in busy_install_targets {
                                if target.try_send(Ok(install_msg.clone())).is_err() {
                                    state.rollback_failed_auto_install_send(
                                        &target_worker_id,
                                        &req.rustc_commit_hash,
                                        &req.target_triple,
                                        require_cranelift,
                                        require_clippy,
                                    );
                                }
                            }
                        }
                    }
                    if req.local_idle_slots > 0 {
                        drop(waiter);
                        let _ = send_execute_event(
                            &tx,
                            execute_event::Event::TryLocalReason(
                                "all eligible workers busy; local cores idle".to_string(),
                            ),
                        )
                        .await;
                        return;
                    }
                    if tokio::time::Instant::now() >= queue_deadline {
                        drop(waiter);
                        let _ = send_execute_event(
                            &tx,
                            execute_event::Event::UnavailableReason(
                                last_failure_reason.unwrap_or_else(|| {
                                    "all eligible workers busy after queue wait".to_string()
                                }),
                            ),
                        )
                        .await;
                        return;
                    }
                    if waiter.is_none() {
                        if state.is_tenant_suspended(&caller_namespace) {
                            drop(waiter);
                            let _ = tx
                                .send(Err(Status::permission_denied("tenant account suspended")))
                                .await;
                            return;
                        }
                        if let Err(v) = state.check_trial_limit(&caller_namespace) {
                            state.cancel_tenant_queued_waiters(&caller_namespace);
                            let _ = tx.send(Err(trial_violation_to_status(v))).await;
                            return;
                        }
                        match state.try_register_queue_waiter_with_access(
                            &req,
                            exclude_worker_id.as_deref(),
                            access.clone(),
                        ) {
                            Some(guard) => {
                                waiter = Some(guard);
                                continue;
                            }
                            None => {
                                let _ = send_execute_event(
                                    &tx,
                                    execute_event::Event::UnavailableReason(
                                        "tenant wait queue full".to_string(),
                                    ),
                                )
                                .await;
                                return;
                            }
                        }
                    }
                    let notified_fut = notified.expect("waiter is Some");
                    tokio::select! {
                        _ = tx.closed() => {
                            drop(waiter);
                            return;
                        }
                        _ = tokio::time::sleep_until(queue_deadline) => {
                            drop(waiter);
                            let _ = send_execute_event(
                                &tx,
                                execute_event::Event::UnavailableReason(
                                    last_failure_reason.unwrap_or_else(|| {
                                        "all eligible workers busy after queue wait".to_string()
                                    }),
                                ),
                            )
                            .await;
                            return;
                        }
                        _ = notified_fut => {
                            if state.is_tenant_suspended(&caller_namespace) {
                                drop(waiter);
                                let _ = tx
                                    .send(Err(Status::permission_denied("tenant account suspended")))
                                    .await;
                                return;
                            }
                            if let Err(v) = state.check_trial_limit(&caller_namespace) {
                                drop(waiter);
                                state.cancel_tenant_queued_waiters(&caller_namespace);
                                let _ = tx.send(Err(trial_violation_to_status(v))).await;
                                return;
                            }
                            if waiter.as_ref().is_some_and(QueueWaiterGuard::is_canceled) {
                                drop(waiter);
                                let _ = tx
                                    .send(Err(Status::permission_denied("tenant account suspended")))
                                    .await;
                                return;
                            }
                        }
                    }
                }
                AssignDecision::NoEligibleWorker {
                    auto_install_targets,
                } => {
                    waiter = None;
                    if attempted_sharded && exclude_worker_id.is_some() {
                        exclude_worker_id = None;
                        continue;
                    }
                    let mut triggered_install = false;
                    if attempt == 0 && !auto_install_targets.is_empty() {
                        let require_cranelift = crate::action_key::request_requires_cranelift(&req);
                        let require_clippy = crate::action_key::request_requires_clippy(&req);
                        let install_msg = CoordinatorToWorker {
                            msg: Some(coordinator_to_worker::Msg::InstallToolchain(
                                InstallToolchain {
                                    rustc_release: req.rustc_release.clone(),
                                    commit_hash: req.rustc_commit_hash.clone(),
                                    commit_date: req.rustc_commit_date.clone(),
                                    host_triple: req.host_triple.clone(),
                                    target_triple: req.target_triple.clone(),
                                    rustup_toolchain_hint: req.rustup_toolchain_hint.clone(),
                                    requires_host_abi: crate::action_key::request_requires_host_abi(
                                        &req,
                                    ) || req.link_mode == LinkMode::WorkerNativeLibc as i32,
                                    require_cranelift,
                                    require_clippy,
                                },
                            )),
                        };
                        tracing::info!(
                            rustc_release = %req.rustc_release,
                            commit_hash = %req.rustc_commit_hash,
                            target = %req.target_triple,
                            workers = auto_install_targets.len(),
                            "requesting background toolchain auto-install on worker(s)"
                        );
                        for (target_worker_id, target) in auto_install_targets {
                            if target.try_send(Ok(install_msg.clone())).is_ok() {
                                triggered_install = true;
                            } else {
                                state.rollback_failed_auto_install_send(
                                    &target_worker_id,
                                    &req.rustc_commit_hash,
                                    &req.target_triple,
                                    require_cranelift,
                                    require_clippy,
                                );
                            }
                        }
                    }
                    let wait_for_install = attempt == 0
                        && (triggered_install
                            || state.has_matching_in_flight_auto_install(&req, &access));
                    if wait_for_install {
                        if !sent_installing_notice {
                            sent_installing_notice = true;
                            if !send_execute_event(
                                &tx,
                                execute_event::Event::InstallingToolchain(
                                    crate::proto::InstallingToolchainEvent {
                                        rustc_release: req.rustc_release.clone(),
                                        target_triple: req.target_triple.clone(),
                                    },
                                ),
                            )
                            .await
                            {
                                return;
                            }
                        }
                        if tokio::time::Instant::now() >= auto_install_deadline {
                            let _ = send_execute_event(
                                &tx,
                                execute_event::Event::UnavailableReason(
                                    "toolchain auto-install timed out".to_string(),
                                ),
                            )
                            .await;
                            return;
                        }
                        tokio::select! {
                            _ = tx.closed() => return,
                            _ = tokio::time::sleep_until(auto_install_deadline) => {
                                let _ = send_execute_event(
                                    &tx,
                                    execute_event::Event::UnavailableReason(
                                        "toolchain auto-install timed out".to_string(),
                                    ),
                                )
                                .await;
                                return;
                            }
                            _ = auto_install_notified => {
                                queue_deadline = tokio::time::Instant::now()
                                    + Duration::from_millis(effective_queue_wait_ms);
                                continue;
                            }
                        }
                    }
                    let _ = send_execute_event(
                        &tx,
                        execute_event::Event::UnavailableReason(
                            last_failure_reason.unwrap_or_else(|| {
                                "no eligible online worker available".to_string()
                            }),
                        ),
                    )
                    .await;
                    return;
                }
            }
        };

        if !send_accepted_event(&tx, assigned.job_id.clone(), false, false).await {
            state
                .cancel_job(&assigned.job_id, "client disconnected")
                .await;
            return;
        }

        let AssignedJob {
            job_id,
            worker_id,
            session_id: worker_session_id,
            owner_token_id: worker_owner_token,
            speed_score: assigned_speed_score,
            supports_conditional_overlapped_upload,
            worker_tx,
            mut event_rx,
            parallel_frontend_threads: assigned_parallel_frontend_threads,
            cpu_slots: assigned_cpu_slots,
        } = assigned;

        let _worker_input_lease = state.authorize_worker_digests(
            worker_owner_token.as_deref().unwrap_or(""),
            &input_digests,
        );

        let assign_msg = CoordinatorToWorker {
            msg: Some(coordinator_to_worker::Msg::AssignJob(AssignJob {
                job_id: job_id.clone(),
                request: Some(req.clone()),
                disable_pipelining: req.driver_kind != DriverKind::Rustc as i32,
                shard_spec: None,
                bitcode_shard_spec: None,
                max_cached_binary_bytes: assign_max_cached_binary_bytes(
                    &req,
                    supports_conditional_overlapped_upload,
                    state.config.max_cached_binary_bytes,
                ),
                parallel_frontend_threads: assigned_parallel_frontend_threads,
                cpu_slots: assigned_cpu_slots,
                tenant_id: caller_namespace.clone(),
            })),
        };
        let send_res = worker_tx.try_send(Ok(assign_msg));
        drop(worker_tx);
        if send_res.is_err() {
            state.cancel_job(&job_id, "worker channel closed").await;
            if attempt == 0 {
                exclude_worker_id = Some(worker_id);
                last_failure_reason = Some("worker channel closed".to_string());
                attempt += 1;
                continue 'attempt;
            }
            let _ = send_execute_event(
                &tx,
                execute_event::Event::UnavailableReason("worker channel closed".to_string()),
            )
            .await;
            state.usage.record_job(&caller_namespace, true, 0, 0);
            return;
        }

        let mut pipelined_emitted = false;
        let mut pipelined_inlined_digests: HashSet<String> = HashSet::new();
        loop {
            let ev = tokio::select! {
                ev = event_rx.recv() => ev,
                _ = tx.closed() => {
                    state.cancel_job(&job_id, "client disconnected").await;
                    return;
                }
            };

            match ev {
                Some(JobEvent::PipelinedMetadata(pm)) => {
                    let Some(meta) = pm.metadata else {
                        continue;
                    };
                    if CasStore::validate_digest(&meta.digest).is_err() {
                        tracing::warn!(%action_key, %worker_id, digest = %meta.digest, "worker pipelined metadata has invalid digest");
                        continue;
                    }
                    let omit_this_inline = req.omit_output_blobs
                        && crate::stub::is_stub_eligible_output(&meta.rel_path);
                    let mut out_inline: Vec<InlineBlob> = Vec::new();
                    if let Some(inline) = pm.inline_blob {
                        let declared_len = if inline.is_zstd {
                            inline.raw_len
                        } else {
                            inline.data.len() as u64
                        };
                        if inline.digest != meta.digest
                            || meta.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64
                            || inline.data.len() > MAX_INLINE_OUTPUT_FILE_BYTES
                            || declared_len != meta.size_bytes
                        {
                            tracing::warn!(
                                %action_key,
                                %worker_id,
                                meta_digest = %meta.digest,
                                inline_digest = %inline.digest,
                                meta_size = meta.size_bytes,
                                declared_len,
                                wire_len = inline.data.len(),
                                "worker pipelined inline metadata mismatch or oversized"
                            );
                            continue;
                        }
                        let cas = Arc::clone(&state.cas);
                        let expected_outputs = vec![meta.clone()];
                        match tokio::task::spawn_blocking(move || {
                            ingest_inline_outputs_blocking(cas, vec![inline], &expected_outputs)
                        })
                        .await
                        {
                            Ok(Ok((pins, mut verified_map))) => {
                                let Some(data) = verified_map.remove(&meta.digest) else {
                                    continue;
                                };
                                if data.len() as u64 != meta.size_bytes {
                                    tracing::warn!(
                                        %action_key,
                                        %worker_id,
                                        meta_digest = %meta.digest,
                                        expected_size = meta.size_bytes,
                                        actual_size = data.len(),
                                        "worker pipelined inline metadata size mismatch"
                                    );
                                    continue;
                                }
                                if let Some(ref tid) = worker_owner_token {
                                    state.record_worker_uploaded_digest(tid, &meta.digest);
                                }
                                if let Err(err) = record_visibility_blob_anyhow(
                                    &state,
                                    &caller_namespace,
                                    &meta.digest,
                                    data.len() as u64,
                                ) {
                                    tracing::warn!(%action_key, %worker_id, digest = %meta.digest, error = %err, "failed to persist pipelined inline metadata CAS visibility");
                                    continue;
                                }
                                _pipelined_pins.extend(pins);
                                state.enqueue_s3_spill(meta.digest.clone(), data.len() as u64);
                                post_record_visibility_quota_check(
                                    &state,
                                    &caller_namespace,
                                    vec![meta.digest.clone()],
                                )
                                .await;
                                if data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES {
                                    let blob = encode_inline_blob(meta.digest.clone(), data);
                                    if let Some(chunks) = hot_chunks_from_inline_blob(&blob) {
                                        state.hot_cache.insert_with_level(
                                            meta.digest.clone(),
                                            chunks,
                                            ZSTD_LEVEL_DEFAULT,
                                        );
                                    }
                                    if !omit_this_inline {
                                        out_inline.push(blob);
                                    }
                                }
                            }
                            Ok(Err(err)) => {
                                tracing::warn!(%action_key, %worker_id, error = %err, "worker pipelined inline metadata ingest failed");
                                continue;
                            }
                            Err(err) => {
                                tracing::warn!(%action_key, %worker_id, error = %err, "worker pipelined inline metadata task failed");
                                continue;
                            }
                        }
                    } else {
                        let worker_tids: Vec<&str> =
                            worker_owner_token.as_deref().into_iter().collect();
                        if !state.verify_worker_output_provenance(
                            &worker_tids,
                            &caller_namespace,
                            &meta.digest,
                        ) {
                            tracing::warn!(%action_key, %worker_id, digest = %meta.digest, "worker pipelined metadata failed CAS provenance check");
                            continue;
                        }
                        let actual_size = match state
                            .pin_or_verify_blob_any_tier(&meta.digest, CAS_PIN_GRACE)
                        {
                            Ok((pin_opt, actual_size)) => {
                                if let Some(pin) = pin_opt {
                                    _pipelined_pins.push(pin);
                                }
                                actual_size
                            }
                            Err(err) => {
                                tracing::warn!(%action_key, %worker_id, digest = %meta.digest, error = %err, "worker pipelined metadata missing from CAS");
                                continue;
                            }
                        };
                        if let Err(err) = record_visibility_blob_anyhow(
                            &state,
                            &caller_namespace,
                            &meta.digest,
                            actual_size,
                        ) {
                            tracing::warn!(%action_key, %worker_id, digest = %meta.digest, error = %err, "failed to persist pipelined metadata CAS visibility");
                            continue;
                        }
                        post_record_visibility_quota_check(
                            &state,
                            &caller_namespace,
                            vec![meta.digest.clone()],
                        )
                        .await;
                        if !omit_this_inline
                            && meta.size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64
                        {
                            let cached_inline = if state
                                .cas
                                .touch_if_present(&CasBlobKey::new(meta.digest.clone(), false))
                            {
                                state.hot_cache.get(&meta.digest).and_then(|chunks| {
                                    inline_blob_from_hot_chunks(
                                        &meta.digest,
                                        meta.size_bytes,
                                        &chunks,
                                    )
                                })
                            } else {
                                state.hot_cache.remove(&meta.digest);
                                None
                            };
                            if let Some(blob) = cached_inline {
                                out_inline.push(blob);
                            } else {
                                let cas = Arc::clone(&state.cas);
                                let digest = meta.digest.clone();
                                if let Ok(Ok(data)) = tokio::task::spawn_blocking(move || {
                                    cas.read_bytes(&CasBlobKey::new(digest, false))
                                })
                                .await
                                    && data.len() as u64 == meta.size_bytes
                                    && data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES
                                {
                                    let blob = encode_inline_blob(meta.digest.clone(), data);
                                    if let Some(chunks) = hot_chunks_from_inline_blob(&blob) {
                                        state.hot_cache.insert_with_level(
                                            meta.digest.clone(),
                                            chunks,
                                            ZSTD_LEVEL_DEFAULT,
                                        );
                                    }
                                    out_inline.push(blob);
                                }
                            }
                        }
                    }

                    state.pin_digests_for_session_in(
                        &caller_namespace,
                        &req.session_id,
                        max_pin_bytes,
                        [meta.digest.as_str()],
                    );

                    let inlined_digest = (!out_inline.is_empty()).then(|| meta.digest.clone());
                    if !send_execute_event_with_blobs(
                        &tx,
                        execute_event::Event::PipelinedMetadata(PipelinedMetadataEvent {
                            metadata: Some(meta),
                            json_artifact_line: pm.json_artifact_line,
                        }),
                        out_inline,
                    )
                    .await
                    {
                        state.cancel_job(&job_id, "client disconnected").await;
                        return;
                    }
                    if let Some(digest) = inlined_digest {
                        pipelined_inlined_digests.insert(digest);
                    }
                    pipelined_emitted = true;
                }
                Some(JobEvent::Completed {
                    mut result,
                    inline_outputs,
                    duration_ms,
                }) => {
                    if result.exit_code == 0 {
                        let (_inline_output_pins, verified_inline_map) = if !inline_outputs.is_empty() {
                            let cas = Arc::clone(&state.cas);
                            let expected_outputs = result.outputs.clone();
                            match tokio::task::spawn_blocking(move || {
                                ingest_inline_outputs_blocking(
                                    cas,
                                    inline_outputs,
                                    &expected_outputs,
                                )
                            })
                            .await
                            {
                                Ok(Ok((pins, bytes))) => {
                                    if let Err(err) = record_ingested_inline_blobs(
                                        &state,
                                        &caller_namespace,
                                        worker_owner_token.as_deref(),
                                        &bytes,
                                        false,
                                    ) {
                                        tracing::warn!(%action_key, %worker_id, error = %err, "failed to persist inline output CAS visibility");
                                        state.usage.record_job(&caller_namespace, true, 0, 0);
                                        let _ = send_execute_event(
                                            &tx,
                                            execute_event::Event::UnavailableReason(format!(
                                                "failed to persist inline output CAS visibility: {err}"
                                            )),
                                        )
                                        .await;
                                        return;
                                    }
                                    let skip_digests: Vec<String> =
                                        bytes.keys().cloned().collect();
                                    post_record_visibility_quota_check(
                                        &state,
                                        &caller_namespace,
                                        skip_digests,
                                    )
                                    .await;
                                    (pins, bytes)
                                }
                                Ok(Err(err)) => {
                                    tracing::warn!(%action_key, %worker_id, error = %err, "worker inline output verification failed");
                                    if attempt == 0 && !pipelined_emitted {
                                        exclude_worker_id = Some(worker_id);
                                        last_failure_reason = Some(format!(
                                            "worker inline output verification failed: {err}"
                                        ));
                                        attempt += 1;
                                        continue 'attempt;
                                    }
                                    state.usage.record_job(&caller_namespace, true, 0, 0);
                                    let _ = send_execute_event(
                                        &tx,
                                        execute_event::Event::UnavailableReason(format!(
                                            "worker inline output verification failed: {err}"
                                        )),
                                    )
                                    .await;
                                    return;
                                }
                                Err(err) => {
                                    tracing::warn!(%action_key, %worker_id, error = %err, "inline output ingest task failed");
                                    if attempt == 0 && !pipelined_emitted {
                                        exclude_worker_id = Some(worker_id);
                                        last_failure_reason =
                                            Some(format!("inline output ingest task failed: {err}"));
                                        attempt += 1;
                                        continue 'attempt;
                                    }
                                    state.usage.record_job(&caller_namespace, true, 0, 0);
                                    let _ = send_execute_event(
                                        &tx,
                                        execute_event::Event::UnavailableReason(format!(
                                            "inline output ingest task failed: {err}"
                                        )),
                                    )
                                    .await;
                                    return;
                                }
                            }
                        } else {
                            (Vec::new(), HashMap::new())
                        };

                        let (allow_live, should_write_ac) = evaluate_completion_cache_policy(
                            &req,
                            supports_conditional_overlapped_upload,
                            state.config.max_cached_binary_bytes,
                            &result.outputs,
                        );
                        let worker_tids: Vec<&str> =
                            worker_owner_token.as_deref().into_iter().collect();
                        match verify_and_pin_outputs_or_live(
                            &state,
                            &caller_namespace,
                            &worker_tids,
                            &result.outputs,
                            allow_live,
                        ) {
                            Ok((_output_pins, committed_outputs)) => {
                                if let Err(err) = record_visibility_blobs_batch_anyhow(
                                    &state,
                                    &caller_namespace,
                                    &committed_outputs,
                                ) {
                                    tracing::warn!(%action_key, %worker_id, error = %err, "failed to persist completed job CAS visibility");
                                    state.usage.record_job(&caller_namespace, true, 0, 0);
                                    let _ = send_execute_event(
                                        &tx,
                                        execute_event::Event::UnavailableReason(format!(
                                            "failed to persist job CAS visibility: {err}"
                                        )),
                                    )
                                    .await;
                                    return;
                                }
                                let committed_skip: Vec<String> = committed_outputs
                                    .iter()
                                    .map(|(d, _)| d.clone())
                                    .collect();
                                post_record_visibility_quota_check(
                                    &state,
                                    &caller_namespace,
                                    committed_skip,
                                )
                                .await;
                                let committed_set: HashSet<&str> = committed_outputs
                                    .iter()
                                    .map(|(d, _)| d.as_str())
                                    .collect();
                                state.pin_digests_for_session_in(
                                    &caller_namespace,
                                    &req.session_id,
                                    max_pin_bytes,
                                    committed_outputs.iter().map(|(d, _)| d.as_str()),
                                );
                                let exec_speed = state
                                    .worker_speed_score(&worker_id)
                                    .unwrap_or(assigned_speed_score);
                                let cpu_ms = duration_ms.saturating_mul(u64::from(
                                    assigned_cpu_slots.max(1),
                                ));
                                result.orig_compile_ms = cpu_ms;
                                result.orig_worker_speed_score = exec_speed;
                                if should_write_ac {
                                    if req.link_mode == LinkMode::WorkerNativeLibc as i32
                                        && request_is_proc_macro(&req)
                                    {
                                        if result.linked_glibc.is_none() {
                                            tracing::warn!(
                                                %action_key,
                                                "skipping action cache write for WorkerNativeLibc proc-macro without linked_glibc"
                                            );
                                        } else if let Err(e) =
                                            state.action_cache.put_in_preserving_lower_glibc(
                                                &caller_namespace,
                                                &action_key,
                                                &result,
                                                |existing| {
                                                    existing_action_outputs_present_in_cas(
                                                        &state,
                                                        &caller_namespace,
                                                        existing,
                                                    )
                                                },
                                            )
                                        {
                                            tracing::warn!(%action_key, error = %e, "failed to store cross-glibc proc-macro action cache entry");
                                        }
                                    } else if let Err(e) = state.action_cache.put_in(
                                        &caller_namespace,
                                        &action_key,
                                        &result,
                                    ) {
                                        tracing::warn!(%action_key, error = %e, "failed to store action cache entry");
                                    }
                                }
                                maybe_record_prewarm_miss(&state, is_tenant, &req, cpu_ms);
                                let cas = Arc::clone(&state.cas);
                                let hot_cache = Arc::clone(&state.hot_cache);
                                let outputs = result.outputs.clone();
                                let omit_output_blobs = req.omit_output_blobs;
                                let mut inline_skip_digests = pipelined_inlined_digests.clone();
                                for out in &result.outputs {
                                    if !committed_set.contains(out.digest.as_str()) {
                                        inline_skip_digests.insert(out.digest.clone());
                                    }
                                }
                                let mut skip_digests = pipelined_inlined_digests.clone();
                                let out_inline_blobs = tokio::task::spawn_blocking(move || {
                                    collect_inline_outputs_blocking(
                                        cas,
                                        hot_cache,
                                        &outputs,
                                        verified_inline_map,
                                        &inline_skip_digests,
                                        omit_output_blobs,
                                    )
                                })
                                .await
                                .unwrap_or_default();
                                skip_digests.extend(out_inline_blobs.iter().map(|b| b.digest.clone()));
                                let direct_blob_hints = state.mint_direct_blob_hints(
                                    &worker_id,
                                    worker_session_id,
                                    &result.outputs,
                                    &skip_digests,
                                    omit_output_blobs,
                                );
                                state.usage.record_job(
                                    &caller_namespace,
                                    false,
                                    cpu_ms,
                                    duration_ms,
                                );
                                let _ = send_completed_event(
                                    &tx,
                                    result,
                                    out_inline_blobs,
                                    duration_ms,
                                    false,
                                    exec_speed,
                                    direct_blob_hints,
                                )
                                .await;
                                return;
                            }
                            Err(e) => {
                                tracing::warn!(%action_key, %worker_id, error = %e, "completed job outputs missing from CAS");
                                if attempt == 0 && !pipelined_emitted {
                                    exclude_worker_id = Some(worker_id);
                                    last_failure_reason =
                                        Some("job outputs missing from CAS".to_string());
                                    attempt += 1;
                                    continue 'attempt;
                                }
                                state.usage.record_job(&caller_namespace, true, 0, 0);
                                let _ = send_execute_event(
                                    &tx,
                                    execute_event::Event::UnavailableReason(
                                        "job outputs missing from CAS".to_string(),
                                    ),
                                )
                                .await;
                                return;
                            }
                        }
                    } else {
                        if result.exit_code == 101
                            && assigned_parallel_frontend_threads >= 2
                            && !pipelined_emitted
                            && !retried_parallel_frontend_ice
                        {
                            tracing::warn!(
                                %action_key,
                                %worker_id,
                                threads = assigned_parallel_frontend_threads,
                                "nightly -Z threads job exited with code 101 (ICE) before pipelining; retrying once without -Z threads"
                            );
                            retried_parallel_frontend_ice = true;
                            allow_parallel_frontend = false;
                            // Do NOT clear exclude_worker_id: if attempt 0 failed on another worker,
                            // keep that worker excluded; if attempt 0 itself ICE'd, exclude_worker_id is
                            // already None so 1-worker clusters still retry on the same worker.
                            continue 'attempt;
                        }
                        let cpu_ms = duration_ms.saturating_mul(u64::from(
                            assigned_cpu_slots.max(1),
                        ));
                        state.usage.record_job(
                            &caller_namespace,
                            result.exit_code != 0,
                            cpu_ms,
                            duration_ms,
                        );
                        let exec_speed = state
                            .worker_speed_score(&worker_id)
                            .unwrap_or(assigned_speed_score);
                        let _ = send_completed_event(
                            &tx,
                            result,
                            Vec::new(),
                            duration_ms,
                            false,
                            exec_speed,
                            Vec::new(),
                        )
                        .await;
                        return;
                    }
                }
                Some(JobEvent::ShardCompleted(_) | JobEvent::ShardCompileError(_)) => {
                    let reason = "worker sent sharded event for unsharded job".to_string();
                    if attempt == 0 && !pipelined_emitted {
                        tracing::warn!(
                            %action_key,
                            %worker_id,
                            %reason,
                            "worker protocol failure on unsharded job; retrying on another worker"
                        );
                        exclude_worker_id = Some(worker_id);
                        last_failure_reason = Some(reason);
                        attempt += 1;
                        continue 'attempt;
                    }
                    state.usage.record_job(&caller_namespace, true, 0, 0);
                    let _ =
                        send_execute_event(&tx, execute_event::Event::UnavailableReason(reason))
                            .await;
                    return;
                }
                Some(JobEvent::CCompleted { .. }) => {
                    let reason = "worker sent CCompleted event for Rust job".to_string();
                    if attempt == 0 && !pipelined_emitted {
                        tracing::warn!(
                            %action_key,
                            %worker_id,
                            %reason,
                            "worker protocol failure on Rust job; retrying on another worker"
                        );
                        exclude_worker_id = Some(worker_id);
                        last_failure_reason = Some(reason);
                        attempt += 1;
                        continue 'attempt;
                    }
                    state.usage.record_job(&caller_namespace, true, 0, 0);
                    let _ =
                        send_execute_event(&tx, execute_event::Event::UnavailableReason(reason))
                            .await;
                    return;
                }
                Some(JobEvent::LinkFallback {
                    reason,
                    missing_native_libs,
                }) => {
                    let _ = send_execute_event(
                        &tx,
                        execute_event::Event::LinkFallback(LinkFallbackEvent {
                            reason,
                            missing_native_libs,
                        }),
                    )
                    .await;
                    return;
                }
                Some(JobEvent::Failed(reason)) => {
                    if attempt == 0 && !pipelined_emitted {
                        tracing::warn!(
                            %action_key,
                            %worker_id,
                            %reason,
                            "worker job failed; retrying on another worker"
                        );
                        exclude_worker_id = Some(worker_id);
                        last_failure_reason = Some(reason);
                        attempt += 1;
                        continue 'attempt;
                    }
                    state.usage.record_job(&caller_namespace, true, 0, 0);
                    let _ =
                        send_execute_event(&tx, execute_event::Event::UnavailableReason(reason)).await;
                    return;
                }
                None => {
                    let reason = "worker job channel dropped".to_string();
                    if attempt == 0 && !pipelined_emitted {
                        tracing::warn!(
                            %action_key,
                            %worker_id,
                            %reason,
                            "worker job channel dropped; retrying on another worker"
                        );
                        exclude_worker_id = Some(worker_id);
                        last_failure_reason = Some(reason);
                        attempt += 1;
                        continue 'attempt;
                    }
                    state.usage.record_job(&caller_namespace, true, 0, 0);
                    let _ =
                        send_execute_event(&tx, execute_event::Event::UnavailableReason(reason)).await;
                    return;
                }
            }
        }
    }
}

#[tonic::async_trait]
impl WorkerService for WorkerServiceImpl {
    type WorkerSessionStream = ReceiverStream<Result<CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Worker],
            "WorkerService/WorkerSession",
        )?;
        let mut in_stream = request.into_inner();
        let session_id = self.state.alloc_session_id();

        let first_msg = in_stream
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("worker stream closed before WorkerRegister"))?;
        let reg = match first_msg.msg {
            Some(worker_to_coordinator::Msg::Register(reg)) => reg,
            _ => {
                return Err(Status::invalid_argument(
                    "first message in WorkerSession must be WorkerRegister",
                ));
            }
        };
        if reg.worker_id.is_empty() {
            return Err(Status::invalid_argument("worker_id must not be empty"));
        }

        let worker_id = reg.worker_id.clone();
        let (tx, rx) = mpsc::channel(256);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let direct_fetch_secret = self.state.register_worker_for_principal(
            &principal,
            session_id,
            reg,
            tx.clone(),
            shutdown_tx,
        )?;

        let heartbeat_interval_ms = self.state.config.heartbeat_interval_secs.saturating_mul(1000);
        let registered = CoordinatorToWorker {
            msg: Some(coordinator_to_worker::Msg::Registered(WorkerRegistered {
                worker_id: worker_id.clone(),
                heartbeat_interval_ms,
                direct_fetch_hmac_secret: direct_fetch_secret
                    .map_or_else(Vec::new, |s| s.as_bytes().to_vec()),
            })),
        };
        if tx.send(Ok(registered)).await.is_err() {
            self.state
                .unregister_worker_session(&worker_id, session_id);
            return Err(Status::internal("failed to send WorkerRegistered"));
        }

        let proactive_installs = self
            .state
            .collect_auto_install_for_new_worker(&worker_id, session_id);
        for install in proactive_installs {
            let commit_hash = install.commit_hash.clone();
            let target_triple = install.target_triple.clone();
            let require_cranelift = install.require_cranelift;
            let require_clippy = install.require_clippy;
            tracing::info!(
                worker_id = %worker_id,
                rustc_release = %install.rustc_release,
                commit_hash = %commit_hash,
                target = %target_triple,
                "proactively propagating toolchain auto-install to newly registered worker"
            );
            if tx
                .try_send(Ok(CoordinatorToWorker {
                    msg: Some(coordinator_to_worker::Msg::InstallToolchain(install)),
                }))
                .is_err()
            {
                self.state.rollback_failed_auto_install_send(
                    &worker_id,
                    &commit_hash,
                    &target_triple,
                    require_cranelift,
                    require_clippy,
                );
            }
        }

        let state = Arc::clone(&self.state);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    _ = tx.closed() => {
                        break;
                    }
                    msg_res = in_stream.message() => {
                        match msg_res {
                            Ok(Some(msg)) => match msg.msg {
                                Some(worker_to_coordinator::Msg::Heartbeat(hb)) => {
                                    let ping_seq = hb.ping_seq;
                                    let other_tenants_queued =
                                        state.update_heartbeat(&worker_id, session_id, hb);
                                    if ping_seq > 0 {
                                        let ack_msg = CoordinatorToWorker {
                                            msg: Some(coordinator_to_worker::Msg::HeartbeatAck(
                                                HeartbeatAck {
                                                    ping_seq,
                                                    other_tenants_queued,
                                                },
                                            )),
                                        };
                                        let _ = tx.try_send(Ok(ack_msg));
                                    }
                                }
                                Some(worker_to_coordinator::Msg::JobCompleted(done)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    let oom_info = done.result.as_ref().and_then(|r| {
                                        is_rust_oom_completion(r.exit_code, &r.stderr)
                                            .then(|| extract_rust_oom_message(&r.stderr))
                                    });
                                    let missing_result = done.result.is_none();
                                    let event = match done.result {
                                        Some(res) => JobEvent::Completed {
                                            result: res,
                                            inline_outputs: done.inline_outputs,
                                            duration_ms: done.duration_ms,
                                        },
                                        None => JobEvent::Failed(
                                            "worker sent JobCompleted without result".to_string(),
                                        ),
                                    };
                                    if let Some(meta) =
                                        state.finish_job(session_id, &done.job_id, event)
                                    {
                                        if let Some(stderr_text) = oom_info {
                                            state.admin_events.record(
                                                AdminEventSeverity::Error,
                                                AdminEventCategory::OomKill,
                                                Some(meta.worker_id),
                                                non_system_tenant_opt(&meta.namespace),
                                                (!meta.label.is_empty()).then_some(meta.label),
                                                stderr_text.trim(),
                                            );
                                        } else if missing_result {
                                            state.admin_events.record(
                                                AdminEventSeverity::Warn,
                                                AdminEventCategory::ExecError,
                                                Some(meta.worker_id),
                                                non_system_tenant_opt(&meta.namespace),
                                                (!meta.label.is_empty()).then_some(meta.label),
                                                "worker sent JobCompleted without result",
                                            );
                                        }
                                    }
                                }
                                Some(worker_to_coordinator::Msg::JobPipelinedMetadata(pm)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    state.emit_pipelined_metadata(session_id, pm);
                                }
                                Some(worker_to_coordinator::Msg::JobError(err)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    let reason = err.reason.clone();
                                    if let Some(meta) = state.finish_job(
                                        session_id,
                                        &err.job_id,
                                        JobEvent::Failed(err.reason),
                                    ) && !is_cancellation_reason(&reason)
                                    {
                                        let (sev, cat) = classify_worker_error(&reason);
                                        state.admin_events.record(
                                            sev,
                                            cat,
                                            Some(meta.worker_id),
                                            non_system_tenant_opt(&meta.namespace),
                                            (!meta.label.is_empty()).then_some(meta.label),
                                            &reason,
                                        );
                                    }
                                }
                                Some(worker_to_coordinator::Msg::UpdateToolchains(upd)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    state.update_toolchains(&worker_id, session_id, upd.toolchains);
                                }
                                Some(worker_to_coordinator::Msg::InstallToolchainFailed(failed)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    tracing::warn!(
                                        %worker_id,
                                        session_id,
                                        commit_hash = %failed.commit_hash,
                                        target = %failed.target_triple,
                                        reason = %failed.reason,
                                        "worker reported toolchain auto-install failure"
                                    );
                                    state.fail_auto_install(&worker_id, session_id, &failed);
                                }
                                Some(worker_to_coordinator::Msg::Register(_)) => {
                                    tracing::warn!(
                                        %worker_id,
                                        session_id,
                                        "ignoring duplicate WorkerRegister on active session"
                                    );
                                }
                                Some(worker_to_coordinator::Msg::ShardCompleted(sc)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    let job_id = sc.job_id.clone();
                                    state.finish_job(
                                        session_id,
                                        &job_id,
                                        JobEvent::ShardCompleted(sc),
                                    );
                                }
                                Some(worker_to_coordinator::Msg::ShardCompileError(ce)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    let job_id = ce.job_id.clone();
                                    let oom_info = is_rust_oom_completion(ce.exit_code, &ce.stderr)
                                        .then(|| extract_rust_oom_message(&ce.stderr));
                                    if let Some(meta) = state.finish_job(
                                        session_id,
                                        &job_id,
                                        JobEvent::ShardCompileError(ce),
                                    ) && let Some(stderr_text) = oom_info
                                    {
                                        state.admin_events.record(
                                            AdminEventSeverity::Error,
                                            AdminEventCategory::OomKill,
                                            Some(meta.worker_id),
                                            non_system_tenant_opt(&meta.namespace),
                                            (!meta.label.is_empty()).then_some(meta.label),
                                            stderr_text.trim(),
                                        );
                                    }
                                }
                                Some(worker_to_coordinator::Msg::JobLinkFallback(fb)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    state.finish_job(
                                        session_id,
                                        &fb.job_id,
                                        JobEvent::LinkFallback {
                                            reason: fb.reason,
                                            missing_native_libs: fb.missing_native_libs,
                                        },
                                    );
                                }
                                Some(worker_to_coordinator::Msg::BitcodeCguEmit(emit)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    state.deliver_bitcode_cgu_emit(session_id, emit);
                                }
                                Some(worker_to_coordinator::Msg::BitcodeCguDone(done)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    let failed_error = (!done.ok).then(|| done.error.clone());
                                    if let Some(meta) =
                                        state.finish_bitcode_cgu_task(session_id, done)
                                        && let Some(err_text) = failed_error
                                        && !is_cancellation_reason(&err_text)
                                    {
                                        let (sev, cat) = classify_worker_error(&err_text);
                                        state.admin_events.record(
                                            sev,
                                            cat,
                                            Some(meta.worker_id),
                                            non_system_tenant_opt(&meta.namespace),
                                            Some(meta.cgu_id),
                                            &err_text,
                                        );
                                    }
                                }
                                Some(worker_to_coordinator::Msg::JobSlotsReleased(rel)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    state.release_job_slots(
                                        session_id,
                                        &rel.job_id,
                                        rel.released_slots,
                                    );
                                }
                                Some(worker_to_coordinator::Msg::JobSlotsRequest(req)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    let (granted, worker_tx) = state.grant_extra_job_slots(
                                        session_id,
                                        &req.job_id,
                                        req.desired_extra_slots,
                                    );
                                    if let Some(tx) = worker_tx {
                                        let msg = CoordinatorToWorker {
                                            msg: Some(coordinator_to_worker::Msg::JobSlotsGrant(
                                                JobSlotsGrant {
                                                    job_id: req.job_id.clone(),
                                                    granted_extra_slots: granted,
                                                },
                                            )),
                                        };
                                        if let Err(err) = tx.try_send(Ok(msg)) {
                                            tracing::warn!(
                                                %worker_id,
                                                job_id = %req.job_id,
                                                error = %err,
                                                "failed to enqueue JobSlotsGrant on worker channel"
                                            );
                                            if granted > 0 {
                                                state.release_job_slots(
                                                    session_id,
                                                    &req.job_id,
                                                    granted,
                                                );
                                            }
                                        }
                                    }
                                }
                                Some(worker_to_coordinator::Msg::CJobCompleted(done)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    let missing_result = done.result.is_none();
                                    let event = match done.result {
                                        Some(result) => JobEvent::CCompleted {
                                            result,
                                            inline_object: done.inline_object,
                                            duration_ms: done.duration_ms,
                                            embeds_canonical_path: done.embeds_canonical_path,
                                        },
                                        None => JobEvent::Failed(
                                            "worker sent CJobCompleted without result".to_string(),
                                        ),
                                    };
                                    if let Some(meta) =
                                        state.finish_job(session_id, &done.job_id, event)
                                        && missing_result
                                    {
                                        state.admin_events.record(
                                            AdminEventSeverity::Warn,
                                            AdminEventCategory::ExecError,
                                            Some(meta.worker_id),
                                            non_system_tenant_opt(&meta.namespace),
                                            (!meta.label.is_empty()).then_some(meta.label),
                                            "worker sent CJobCompleted without result",
                                        );
                                    }
                                }
                                Some(worker_to_coordinator::Msg::Draining(_)) => {
                                    state.touch_worker_liveness(&worker_id, session_id);
                                    if state.mark_worker_draining(&worker_id, session_id) {
                                        tracing::info!(
                                            %worker_id,
                                            session_id,
                                            "worker reported draining state"
                                        );
                                    }
                                }
                                None => {}
                            },
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
            }
            drop(tx);
            state.unregister_worker_session(&worker_id, session_id);
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

#[tonic::async_trait]
impl IdentityService for IdentityServiceImpl {
    async fn who_am_i(
        &self,
        request: Request<WhoAmIRequest>,
    ) -> Result<Response<WhoAmIResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[
                AuthRole::Legacy,
                AuthRole::Tenant,
                AuthRole::Prewarmer,
                AuthRole::Worker,
                AuthRole::Admin,
            ],
            "IdentityService/WhoAmI",
        )?;
        let authoritative_quotas = match &principal {
            AuthPrincipal::Tenant {
                tenant_id, quotas, ..
            } => {
                let policy_quotas = self
                    .state
                    .auth_store
                    .as_ref()
                    .and_then(|s| s.get_tenant_policy(tenant_id))
                    .map(|p| p.quotas);
                Some(policy_quotas.unwrap_or(*quotas).to_proto())
            }
            _ => principal.quotas().as_ref().map(TenantQuotas::to_proto),
        };
        let trial_status = match principal.tenant_id() {
            Some(tid) => self.state.live_trial_status(tid),
            None => LiveTrialStatus::default(),
        };
        Ok(Response::new(WhoAmIResponse {
            role: principal.role().to_proto() as i32,
            token_id: principal.token_id().unwrap_or_default().to_string(),
            tenant_id: principal.tenant_id().unwrap_or_default().to_string(),
            allowed_pools: principal.allowed_pools().to_vec(),
            quotas: authoritative_quotas,
            multi_tenant: self.state.is_multi_tenant(),
            action_key_version: 2,
            supports_crates_io_fetch: self.state.crates_io_fetcher.is_some(),
            suspended: principal.is_suspended(),
            trial_active_compile_ms: trial_status.active_compile_ms,
            trial_max_active_compile_ms: trial_status.max_active_compile_ms,
            trial_expires_at_unix_secs: trial_status.expires_at_unix_secs,
            trial_limit_reached: trial_status.limit_reached,
            coordinator_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            latest_client_version: Some(self.state.config.effective_latest_client_version()),
            min_client_version: self.state.config.min_client_version.clone(),
        }))
    }
}

#[tonic::async_trait]
impl AdminService for AdminServiceImpl {
    async fn create_token(
        &self,
        request: Request<CreateTokenRequest>,
    ) -> Result<Response<CreateTokenResponse>, Status> {
        let principal = extract_principal(&request)?;
        let store = require_admin_store(&self.state, &principal, "AdminService/CreateToken")?;
        let req = request.into_inner();
        let role = parse_proto_token_role(req.role)?;
        let tenant_id = (!req.tenant_id.is_empty()).then_some(req.tenant_id);
        let quotas = req
            .quotas
            .as_ref()
            .map(TenantQuotas::from_proto)
            .transpose()
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let params = CreateTokenParams {
            role,
            tenant_id,
            allowed_pools: req.allowed_pools,
            worker_id_prefix: req.worker_id_prefix,
            quotas,
            expires_at_unix_secs: req.expires_at_unix_secs,
            label: req.label,
        };
        let created = tokio::task::spawn_blocking(move || store.create_token(params))
            .await
            .map_err(|e| Status::internal(format!("create_token task failed: {e}")))?
            .map_err(TokenStoreError::into_status)?;
        Ok(Response::new(CreateTokenResponse {
            record: Some(created.record.to_proto()),
            plaintext_token: created.plaintext_token.as_str().to_string(),
        }))
    }

    async fn list_tokens(
        &self,
        request: Request<ListTokensRequest>,
    ) -> Result<Response<ListTokensResponse>, Status> {
        let principal = extract_principal(&request)?;
        let store = require_admin_store(&self.state, &principal, "AdminService/ListTokens")?;
        let req = request.into_inner();
        let role = req.role.map(parse_proto_token_role).transpose()?;
        let include_revoked = req.include_revoked;
        let tenant_id = req.tenant_id;
        let tokens = tokio::task::spawn_blocking(move || {
            store.list_tokens(include_revoked, tenant_id.as_deref(), role)
        })
        .await
        .map_err(|e| Status::internal(format!("list_tokens task failed: {e}")))?
        .map_err(TokenStoreError::into_status)?;
        Ok(Response::new(ListTokensResponse {
            tokens: tokens.iter().map(TokenRecord::to_proto).collect(),
        }))
    }

    async fn revoke_token(
        &self,
        request: Request<RevokeTokenRequest>,
    ) -> Result<Response<RevokeTokenResponse>, Status> {
        let principal = extract_principal(&request)?;
        let store = require_admin_store(&self.state, &principal, "AdminService/RevokeToken")?;
        let token_id = request.into_inner().token_id;
        let revoked = tokio::task::spawn_blocking(move || store.revoke_token(&token_id))
            .await
            .map_err(|e| Status::internal(format!("revoke_token task failed: {e}")))?
            .map_err(TokenStoreError::into_status)?;
        Ok(Response::new(RevokeTokenResponse { revoked }))
    }

    async fn rotate_token(
        &self,
        request: Request<RotateTokenRequest>,
    ) -> Result<Response<RotateTokenResponse>, Status> {
        let principal = extract_principal(&request)?;
        let store = require_admin_store(&self.state, &principal, "AdminService/RotateToken")?;
        let req = request.into_inner();
        let token_id = req.token_id;
        let expires_at = req.expires_at_unix_secs;
        let created =
            tokio::task::spawn_blocking(move || store.rotate_token(&token_id, expires_at))
                .await
                .map_err(|e| Status::internal(format!("rotate_token task failed: {e}")))?
                .map_err(TokenStoreError::into_status)?;
        Ok(Response::new(RotateTokenResponse {
            record: Some(created.record.to_proto()),
            plaintext_token: created.plaintext_token.as_str().to_string(),
        }))
    }

    async fn update_tenant_quotas(
        &self,
        request: Request<UpdateTenantQuotasRequest>,
    ) -> Result<Response<UpdateTenantQuotasResponse>, Status> {
        let principal = extract_principal(&request)?;
        let store =
            require_admin_store(&self.state, &principal, "AdminService/UpdateTenantQuotas")?;
        let req = request.into_inner();
        let tenant_id = req.tenant_id;
        let quotas_proto = req
            .quotas
            .ok_or_else(|| Status::invalid_argument("quotas is required"))?;
        let quotas = TenantQuotas::from_proto(&quotas_proto)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.state.checkpoint_active_compile_ms(Some(&tenant_id));
        let (policy, updated_active_tokens) =
            tokio::task::spawn_blocking(move || store.update_tenant_quotas(&tenant_id, quotas))
                .await
                .map_err(|e| Status::internal(format!("update_tenant_quotas task failed: {e}")))?
                .map_err(TokenStoreError::into_status)?;
        self.state
            .register_tenant_cas_quota(&policy.tenant_id, policy.quotas.max_private_cas_bytes);
        Ok(Response::new(UpdateTenantQuotasResponse {
            tenant_id: policy.tenant_id,
            quotas: Some(policy.quotas.to_proto()),
            updated_active_tokens,
            suspended: policy.suspended,
        }))
    }

    async fn set_tenant_suspended(
        &self,
        request: Request<SetTenantSuspendedRequest>,
    ) -> Result<Response<SetTenantSuspendedResponse>, Status> {
        let principal = extract_principal(&request)?;
        let store =
            require_admin_store(&self.state, &principal, "AdminService/SetTenantSuspended")?;
        let req = request.into_inner();
        let tenant_id = req.tenant_id;
        let suspended = req.suspended;
        let policy =
            tokio::task::spawn_blocking(move || store.set_tenant_suspended(&tenant_id, suspended))
                .await
                .map_err(|e| Status::internal(format!("set_tenant_suspended task failed: {e}")))?
                .map_err(TokenStoreError::into_status)?;
        let (canceled_waiters, released_session_leases) = if policy.suspended {
            (
                self.state.cancel_tenant_queued_waiters(&policy.tenant_id) as u64,
                self.state
                    .release_all_session_leases_in(&policy.tenant_id) as u64,
            )
        } else {
            (0, 0)
        };
        Ok(Response::new(SetTenantSuspendedResponse {
            tenant_id: policy.tenant_id,
            suspended: policy.suspended,
            canceled_waiters,
            released_session_leases,
        }))
    }

    async fn list_workers(
        &self,
        request: Request<ListWorkersRequest>,
    ) -> Result<Response<ListWorkersResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Admin],
            "AdminService/ListWorkers",
        )?;
        let snap = self.state.list_workers_admin();
        let workers = snap.workers.into_iter().map(worker_snapshot_to_proto).collect();
        Ok(Response::new(ListWorkersResponse {
            workers,
            wait_queue_depth: snap.wait_queue_depth,
            dispatchable_wait_queue_depth: snap.dispatchable_wait_queue_depth,
            ready_occupied_slots: snap.ready_occupied_slots,
        }))
    }

    async fn drain_worker(
        &self,
        request: Request<DrainWorkerRequest>,
    ) -> Result<Response<DrainWorkerResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Admin],
            "AdminService/DrainWorker",
        )?;
        let worker_id = request.into_inner().worker_id;
        if worker_id.trim().is_empty() {
            return Err(Status::invalid_argument("worker_id must not be empty"));
        }
        let outcome = self.state.drain_worker(&worker_id);
        if let Some(tx) = outcome.worker_tx {
            let msg = CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::Drain(DrainWorkerSignal {})),
            };
            match tx.try_send(Ok(msg)) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(msg)) => {
                    match tokio::time::timeout(Duration::from_secs(2), tx.send(msg)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            tracing::warn!(
                                %worker_id,
                                "failed to send Drain signal: worker session channel closed"
                            );
                        }
                        Err(_) => {
                            tracing::warn!(
                                %worker_id,
                                "timed out sending Drain signal to worker session channel"
                            );
                        }
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    tracing::warn!(
                        %worker_id,
                        "failed to send Drain signal: worker session channel closed"
                    );
                }
            }
        }
        Ok(Response::new(DrainWorkerResponse {
            found: outcome.found,
            draining: outcome.draining,
            active_jobs: outcome.active_jobs,
            active_bitcode_tasks: outcome.active_bitcode_tasks,
        }))
    }

    async fn get_admin_overview(
        &self,
        request: Request<GetAdminOverviewRequest>,
    ) -> Result<Response<GetAdminOverviewResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Admin],
            "AdminService/GetAdminOverview",
        )?;
        let state = Arc::clone(&self.state);
        let snap = tokio::task::spawn_blocking(move || state.admin_overview_snapshot())
            .await
            .map_err(|e| Status::internal(format!("get_admin_overview task failed: {e}")))?;

        Ok(Response::new(GetAdminOverviewResponse {
            coordinator_started_at_unix_secs: snap.coordinator_started_at_unix_secs,
            cluster_cores: snap.cluster_cores,
            ready_occupied_slots: snap.ready_occupied_slots,
            wait_queue_depth: snap.wait_queue_depth,
            dispatchable_wait_queue_depth: snap.dispatchable_wait_queue_depth,
            pool_wait_queue_depths: snap
                .pool_wait_queue_depths
                .into_iter()
                .map(|(pool, wait_queue_depth)| PoolQueueDepth {
                    pool,
                    wait_queue_depth,
                })
                .collect(),
            workers: snap
                .workers
                .into_iter()
                .map(worker_snapshot_to_proto)
                .collect(),
            active_jobs: snap
                .active_jobs
                .into_iter()
                .map(|j| ActiveJobAdminInfo {
                    job_id: j.job_id,
                    worker_id: j.worker_id,
                    tenant_id: j.tenant_id,
                    label: j.label,
                    kind: match j.kind {
                        ActiveJobKindSnapshot::Rust => crate::proto::ActiveJobKind::Rust as i32,
                        ActiveJobKindSnapshot::C => crate::proto::ActiveJobKind::C as i32,
                        ActiveJobKindSnapshot::CguShard => {
                            crate::proto::ActiveJobKind::CguShard as i32
                        }
                    },
                    cpu_slots: j.cpu_slots,
                    started_at_unix_secs: j.started_at_unix_secs,
                })
                .collect(),
            cas_bytes: snap.cas_bytes,
            cas_blobs: snap.cas_blobs,
            s3_cas_bytes: snap.s3_cas_bytes,
            s3_cas_blobs: snap.s3_cas_blobs,
            action_cache_hits: snap.action_cache_hits,
            action_cache_misses: snap.action_cache_misses,
            prewarm_pending: snap.prewarm_queue_counts.pending,
            prewarm_leased: snap.prewarm_queue_counts.leased,
            prewarm_completed: snap.prewarm_queue_counts.completed,
            prewarm_failed: snap.prewarm_queue_counts.failed,
            tenants: snap
                .tenants
                .into_iter()
                .map(|t| TenantAdminSummary {
                    tenant_id: t.tenant_id,
                    active_jobs: t.active_jobs,
                    queued_jobs: t.queued_jobs,
                    private_cas_bytes: t.private_cas_bytes,
                    suspended: t.suspended,
                    quotas: t.quotas.as_ref().map(TenantQuotas::to_proto),
                    trial_active_compile_ms: t.trial_active_compile_ms,
                })
                .collect(),
        }))
    }

    async fn list_admin_events(
        &self,
        request: Request<ListAdminEventsRequest>,
    ) -> Result<Response<ListAdminEventsResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Admin],
            "AdminService/ListAdminEvents",
        )?;
        let req = request.into_inner();
        let min_severity = match req.min_severity {
            None | Some(0) => None,
            Some(raw) => {
                let proto_sev = crate::proto::AdminEventSeverity::try_from(raw)
                    .map_err(|_| Status::invalid_argument(format!("unknown min_severity {raw}")))?;
                match proto_sev {
                    crate::proto::AdminEventSeverity::Unspecified => None,
                    crate::proto::AdminEventSeverity::Warn => Some(AdminEventSeverity::Warn),
                    crate::proto::AdminEventSeverity::Error => Some(AdminEventSeverity::Error),
                    crate::proto::AdminEventSeverity::Critical => {
                        Some(AdminEventSeverity::Critical)
                    }
                }
            }
        };

        let (events, latest_event_id) =
            self.state
                .admin_events
                .list(req.since_id, min_severity, req.limit as usize);
        let events = events
            .into_iter()
            .map(|e| AdminEventProto {
                id: e.id,
                unix_secs: e.unix_secs,
                severity: match e.severity {
                    AdminEventSeverity::Warn => crate::proto::AdminEventSeverity::Warn as i32,
                    AdminEventSeverity::Error => crate::proto::AdminEventSeverity::Error as i32,
                    AdminEventSeverity::Critical => {
                        crate::proto::AdminEventSeverity::Critical as i32
                    }
                },
                category: match e.category {
                    AdminEventCategory::WorkerDisconnect => {
                        crate::proto::AdminEventCategory::WorkerDisconnect as i32
                    }
                    AdminEventCategory::OomKill => crate::proto::AdminEventCategory::OomKill as i32,
                    AdminEventCategory::SandboxError => {
                        crate::proto::AdminEventCategory::SandboxError as i32
                    }
                    AdminEventCategory::ExecError => {
                        crate::proto::AdminEventCategory::ExecError as i32
                    }
                    AdminEventCategory::CasError => {
                        crate::proto::AdminEventCategory::CasError as i32
                    }
                    AdminEventCategory::System => crate::proto::AdminEventCategory::System as i32,
                },
                worker_id: e.worker_id,
                tenant_id: e.tenant_id,
                crate_name: e.crate_name,
                message: e.message,
            })
            .collect();

        Ok(Response::new(ListAdminEventsResponse {
            events,
            coordinator_started_at_unix_secs: self.state.started_at_unix_secs(),
            latest_event_id,
        }))
    }
}

fn worker_snapshot_to_proto(w: AdminWorkerSnapshot) -> WorkerAdminInfo {
    WorkerAdminInfo {
        worker_id: w.worker_id,
        pool: w.pool,
        cpu_cores: w.cpu_cores,
        max_concurrent_jobs: w.max_concurrent_jobs,
        active_jobs: w.active_jobs,
        active_bitcode_tasks: w.active_bitcode_tasks,
        occupied_slots: w.occupied_slots,
        draining: w.draining,
        connected_at_unix_secs: w.connected_at_unix_secs,
        idle_since_unix_secs: w.idle_since_unix_secs,
        sandbox_mode: w.sandbox_mode,
    }
}

fn usage_counters_to_proto(bucket_start_unix_secs: u64, c: &UsageCounters) -> UsageBucketProto {
    UsageBucketProto {
        bucket_start_unix_secs,
        jobs_executed: c.jobs_executed,
        jobs_failed: c.jobs_failed,
        remote_cpu_ms: c.remote_cpu_ms,
        remote_wall_ms: c.remote_wall_ms,
        private_ac_hits: c.private_ac_hits,
        public_ac_hits: c.public_ac_hits,
        ac_misses: c.ac_misses,
        c_ac_hits: c.c_ac_hits,
        c_ac_misses: c.c_ac_misses,
        cas_upload_bytes: c.cas_upload_bytes,
        cas_download_bytes: c.cas_download_bytes,
        peak_private_cas_bytes: c.peak_private_cas_bytes,
        active_compile_ms: c.active_compile_ms,
    }
}

#[tonic::async_trait]
impl UsageService for UsageServiceImpl {
    async fn get_usage(
        &self,
        request: Request<GetUsageRequest>,
    ) -> Result<Response<GetUsageResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Admin],
            "UsageService/GetUsage",
        )?;
        let req = request.into_inner();
        if req.from_unix_secs.is_some_and(|v| v > i64::MAX as u64) {
            return Err(Status::invalid_argument(
                "from_unix_secs must be <= i64::MAX",
            ));
        }
        if req.to_unix_secs.is_some_and(|v| v > i64::MAX as u64) {
            return Err(Status::invalid_argument(
                "to_unix_secs must be <= i64::MAX",
            ));
        }

        let (target_tenant, quotas) = match &principal {
            AuthPrincipal::Tenant {
                tenant_id, quotas, ..
            } => {
                if let Some(ref requested) = req.tenant_id
                    && !requested.is_empty()
                    && requested != tenant_id
                {
                    return Err(Status::permission_denied(
                        "tenant tokens may only query their own usage",
                    ));
                }
                let auth_quotas = self
                    .state
                    .auth_store
                    .as_ref()
                    .and_then(|s| s.get_tenant_policy(tenant_id))
                    .map(|p| p.quotas)
                    .unwrap_or(*quotas);
                (tenant_id.clone(), Some(auth_quotas.to_proto()))
            }
            AuthPrincipal::Admin { .. } => {
                let target_tenant = req
                    .tenant_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Status::invalid_argument("admin GetUsage requires a non-empty tenant_id")
                    })?
                    .to_string();
                let quotas = if let Some(store) = self.state.auth_store.clone() {
                    if let Some(policy) = store.get_tenant_policy(&target_tenant) {
                        Some(policy.quotas.to_proto())
                    } else {
                        let tenant_c = target_tenant.clone();
                        let tokens = tokio::task::spawn_blocking(move || {
                            store.list_tokens(false, Some(&tenant_c), Some(AuthRole::Tenant))
                        })
                        .await
                        .map_err(|e| {
                            Status::internal(format!("usage quota lookup task failed: {e}"))
                        })?
                        .map_err(TokenStoreError::into_status)?;
                        let now = now_unix_secs();
                        tokens
                            .into_iter()
                            .find(|t| t.expires_at_unix_secs.is_none_or(|exp| exp > now))
                            .and_then(|t| t.quotas.map(|q| q.to_proto()))
                    }
                } else {
                    None
                };
                (target_tenant, quotas)
            }
            AuthPrincipal::Legacy => {
                let target_tenant = req
                    .tenant_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(LEGACY_NAMESPACE)
                    .to_string();
                (target_tenant, None)
            }
            AuthPrincipal::Prewarmer { .. } | AuthPrincipal::Worker { .. } => {
                unreachable!("rejected by require_roles")
            }
        };

        self.state
            .checkpoint_active_compile_ms(Some(&target_tenant));

        let usage = Arc::clone(&self.state.usage);
        let tenant_c = target_tenant.clone();
        let from = req.from_unix_secs;
        let to = req.to_unix_secs;
        let limit = req.limit_buckets;
        let (totals, buckets) = tokio::task::spawn_blocking(move || {
            usage.query_usage(&tenant_c, from, to, limit)
        })
        .await
        .map_err(|e| Status::internal(format!("usage query task failed: {e}")))?
        .map_err(|e| Status::internal(format!("usage query failed: {e}")))?;

        let (current_private_cas_blobs, current_private_cas_bytes) = self
            .state
            .cas_visibility
            .as_ref()
            .map(|v| v.namespace_stats(&target_tenant))
            .unwrap_or((0, 0));
        let current_session_pinned_bytes = self
            .state
            .session_lease_pinned_bytes_in(&target_tenant);
        let current_active_jobs = self.state.tenant_active_job_count(&target_tenant);
        let trial_status = self.state.live_trial_status(&target_tenant);

        Ok(Response::new(GetUsageResponse {
            tenant_id: target_tenant,
            totals: Some(usage_counters_to_proto(0, &totals)),
            buckets: buckets
                .iter()
                .map(|(ts, c)| usage_counters_to_proto(*ts, c))
                .collect(),
            current_private_cas_bytes,
            current_private_cas_blobs,
            current_session_pinned_bytes,
            current_active_jobs,
            quotas,
            trial_active_compile_ms: trial_status.active_compile_ms,
            trial_max_active_compile_ms: trial_status.max_active_compile_ms,
            trial_expires_at_unix_secs: trial_status.expires_at_unix_secs,
            trial_limit_reached: trial_status.limit_reached,
        }))
    }
}

fn resolve_build_telemetry_target_tenant(
    principal: &AuthPrincipal,
    requested_tenant_id: Option<&str>,
    rpc: &str,
) -> Result<String, Status> {
    match principal {
        AuthPrincipal::Legacy => Ok(LEGACY_NAMESPACE.to_string()),
        AuthPrincipal::Tenant { tenant_id, .. } => {
            if let Some(requested) = requested_tenant_id.map(str::trim).filter(|s| !s.is_empty())
                && requested != tenant_id
            {
                return Err(Status::permission_denied(
                    "tenant tokens may only query their own build telemetry",
                ));
            }
            Ok(tenant_id.clone())
        }
        AuthPrincipal::Admin { .. } => requested_tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                Status::invalid_argument(format!("admin {rpc} requires a non-empty tenant_id"))
            }),
        AuthPrincipal::Prewarmer { .. } | AuthPrincipal::Worker { .. } => {
            unreachable!("rejected by require_roles")
        }
    }
}

fn resolve_list_builds_target_tenant(
    principal: &AuthPrincipal,
    requested_tenant_id: Option<&str>,
) -> Result<Option<String>, Status> {
    match principal {
        AuthPrincipal::Admin { .. } => Ok(requested_tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)),
        AuthPrincipal::Legacy => Ok(Some(LEGACY_NAMESPACE.to_string())),
        AuthPrincipal::Tenant { .. } => {
            resolve_build_telemetry_target_tenant(principal, requested_tenant_id, "ListBuilds")
                .map(Some)
        }
        AuthPrincipal::Prewarmer { .. } | AuthPrincipal::Worker { .. } => {
            unreachable!("rejected by require_roles")
        }
    }
}

#[tonic::async_trait]
impl BuildTelemetryService for BuildTelemetryServiceImpl {
    async fn report_build(
        &self,
        request: Request<ReportBuildRequest>,
    ) -> Result<Response<ReportBuildResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant],
            "BuildTelemetryService/ReportBuild",
        )?;
        require_not_suspended(&principal)?;

        let tenant_id = principal_namespace(&principal).to_string();
        if !self.state.builds.try_consume_report_permit(&tenant_id) {
            return Err(Status::resource_exhausted(
                "build telemetry rate limit exceeded",
            ));
        }

        let req = request.into_inner();
        let builds = Arc::clone(&self.state.builds);
        let build_id = tokio::task::spawn_blocking(move || builds.record_build(&tenant_id, req))
            .await
            .map_err(|e| Status::internal(format!("report_build task failed: {e}")))?
            .map_err(|e| Status::internal(format!("failed to record build telemetry: {e}")))?;

        Ok(Response::new(ReportBuildResponse { build_id }))
    }

    async fn list_builds(
        &self,
        request: Request<ListBuildsRequest>,
    ) -> Result<Response<ListBuildsResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Admin],
            "BuildTelemetryService/ListBuilds",
        )?;

        let req = request.into_inner();
        if req.from_unix_ms.is_some_and(|v| v > i64::MAX as u64) {
            return Err(Status::invalid_argument(
                "from_unix_ms must be <= i64::MAX",
            ));
        }
        let status = match req.status {
            None | Some(0) => None,
            Some(raw) => {
                BuildStatusProto::try_from(raw)
                    .map_err(|_| Status::invalid_argument(format!("unknown build status {raw}")))?;
                Some(raw)
            }
        };
        let source = match req.source {
            None | Some(0) => None,
            Some(raw) => {
                BuildSourceProto::try_from(raw)
                    .map_err(|_| Status::invalid_argument(format!("unknown build source {raw}")))?;
                Some(raw)
            }
        };
        let target_tenant =
            resolve_list_builds_target_tenant(&principal, req.tenant_id.as_deref())?;

        let builds = Arc::clone(&self.state.builds);
        let limit = req.limit;
        let from_unix_ms = req.from_unix_ms;
        let query = req.query;
        let (summaries, aggregates) = tokio::task::spawn_blocking(move || match target_tenant {
            Some(tid) => builds.list_builds(
                &tid,
                limit,
                from_unix_ms,
                status,
                source,
                query.as_deref(),
            ),
            None => builds.list_builds_all_tenants(
                limit,
                from_unix_ms,
                status,
                source,
                query.as_deref(),
            ),
        })
        .await
        .map_err(|e| Status::internal(format!("list_builds task failed: {e}")))?
        .map_err(|e| Status::internal(format!("failed to list build telemetry: {e}")))?;

        Ok(Response::new(ListBuildsResponse {
            builds: summaries,
            aggregates: Some(aggregates),
        }))
    }

    async fn get_build(
        &self,
        request: Request<GetBuildRequest>,
    ) -> Result<Response<GetBuildResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Admin],
            "BuildTelemetryService/GetBuild",
        )?;

        let req = request.into_inner();
        let target_tenant = resolve_build_telemetry_target_tenant(
            &principal,
            req.tenant_id.as_deref(),
            "GetBuild",
        )?;
        let build_id = req.build_id.trim().to_string();
        if build_id.is_empty() {
            return Err(Status::invalid_argument("build_id must not be empty"));
        }

        let builds = Arc::clone(&self.state.builds);
        let found =
            tokio::task::spawn_blocking(move || builds.get_build(&target_tenant, &build_id))
                .await
                .map_err(|e| Status::internal(format!("get_build task failed: {e}")))?
                .map_err(|e| Status::internal(format!("failed to get build telemetry: {e}")))?;

        let Some((summary, spans)) = found else {
            return Err(Status::not_found("build not found"));
        };

        Ok(Response::new(GetBuildResponse {
            summary: Some(summary),
            spans,
        }))
    }
}

#[tonic::async_trait]
impl PrewarmService for PrewarmServiceImpl {
    async fn lease_prewarm_specs(
        &self,
        request: Request<LeasePrewarmSpecsRequest>,
    ) -> Result<Response<LeasePrewarmSpecsResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Prewarmer, AuthRole::Admin],
            "PrewarmService/LeasePrewarmSpecs",
        )?;
        require_not_suspended(&principal)?;

        let req = request.into_inner();
        let worker_id = req.worker_id.trim().to_string();
        if worker_id.is_empty() || worker_id.len() > 128 {
            return Err(Status::invalid_argument(
                "worker_id must be between 1 and 128 bytes",
            ));
        }
        if req.rustc_releases.len() > 32 || req.target_triples.len() > 32 {
            return Err(Status::invalid_argument(
                "rustc_releases and target_triples filters must have at most 32 entries",
            ));
        }

        let queue = Arc::clone(&self.state.prewarm_queue);
        let limit = req.limit;
        let lease_secs = req.lease_secs;
        let rustc_releases = req.rustc_releases;
        let target_triples = req.target_triples;
        let specs = tokio::task::spawn_blocking(move || {
            queue.lease_specs(limit, lease_secs, &worker_id, &rustc_releases, &target_triples)
        })
        .await
        .map_err(|e| Status::internal(format!("lease_prewarm_specs task failed: {e}")))?
        .map_err(|e| Status::internal(format!("failed to lease prewarm specs: {e}")))?;

        Ok(Response::new(LeasePrewarmSpecsResponse { specs }))
    }

    async fn report_prewarm_result(
        &self,
        request: Request<ReportPrewarmResultRequest>,
    ) -> Result<Response<ReportPrewarmResultResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Prewarmer, AuthRole::Admin],
            "PrewarmService/ReportPrewarmResult",
        )?;
        require_not_suspended(&principal)?;

        let req = request.into_inner();
        let spec_hash = req.spec_hash.trim().to_string();
        if spec_hash.is_empty() || spec_hash.len() > 128 {
            return Err(Status::invalid_argument(
                "spec_hash must be between 1 and 128 bytes",
            ));
        }
        let worker_id = req.worker_id.trim().to_string();
        if worker_id.is_empty() || worker_id.len() > 128 {
            return Err(Status::invalid_argument(
                "worker_id must be between 1 and 128 bytes",
            ));
        }
        let outcome = PrewarmReportOutcomeProto::try_from(req.outcome).map_err(|_| {
            Status::invalid_argument(format!("unknown prewarm outcome {}", req.outcome))
        })?;
        if outcome == PrewarmReportOutcomeProto::PrewarmOutcomeUnspecified {
            return Err(Status::invalid_argument(
                "outcome must not be PREWARM_OUTCOME_UNSPECIFIED",
            ));
        }

        let queue = Arc::clone(&self.state.prewarm_queue);
        let error_message = req.error_message;
        let compile_ms = req.compile_ms;
        let accepted = tokio::task::spawn_blocking(move || {
            queue.report_result(&spec_hash, &worker_id, outcome, &error_message, compile_ms)
        })
        .await
        .map_err(|e| Status::internal(format!("report_prewarm_result task failed: {e}")))?
        .map_err(|e| Status::internal(format!("failed to report prewarm result: {e}")))?;

        Ok(Response::new(ReportPrewarmResultResponse { accepted }))
    }

    async fn get_prewarm_stats(
        &self,
        request: Request<GetPrewarmStatsRequest>,
    ) -> Result<Response<GetPrewarmStatsResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Prewarmer, AuthRole::Admin],
            "PrewarmService/GetPrewarmStats",
        )?;
        require_not_suspended(&principal)?;

        let queue = Arc::clone(&self.state.prewarm_queue);
        let stats = tokio::task::spawn_blocking(move || queue.stats())
            .await
            .map_err(|e| Status::internal(format!("get_prewarm_stats task failed: {e}")))?
            .map_err(|e| Status::internal(format!("failed to query prewarm stats: {e}")))?;

        Ok(Response::new(stats))
    }
}

pub async fn run_coordinator(config: &Config) -> anyhow::Result<()> {
    let state = CoordinatorState::open(config)?;
    let listener = TcpListener::bind(&config.coordinator.listen_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind coordinator on {}",
                config.coordinator.listen_addr
            )
        })?;
    tracing::info!(
        addr = %listener.local_addr()?,
        tls = config.coordinator.tls_cert.is_some(),
        bearer_auth = config.coordinator.auth_token_file.is_some() || config.coordinator.multi_tenant,
        multi_tenant = config.coordinator.multi_tenant,
        "coordinator listening"
    );
    let shutdown = async {
        #[cfg(unix)]
        {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    tokio::select! {
                        res = tokio::signal::ctrl_c() => {
                            if let Err(err) = res {
                                tracing::warn!(error = %err, "failed listening for SIGINT");
                            }
                        }
                        _ = sigterm.recv() => {}
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to install SIGTERM handler; falling back to SIGINT only");
                    if let Err(err) = tokio::signal::ctrl_c().await {
                        tracing::warn!(error = %err, "failed listening for SIGINT");
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            if let Err(err) = tokio::signal::ctrl_c().await {
                tracing::warn!(error = %err, "failed listening for SIGINT");
            }
        }
    };
    serve_coordinator_on_listener_with_shutdown(listener, state, shutdown).await
}

pub async fn serve_coordinator_on_listener(
    listener: TcpListener,
    state: Arc<CoordinatorState>,
) -> anyhow::Result<()> {
    serve_coordinator_on_listener_with_shutdown(listener, state, std::future::pending::<()>()).await
}

pub async fn serve_coordinator_on_listener_with_shutdown<F>(
    listener: TcpListener,
    state: Arc<CoordinatorState>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let transport =
        crate::transport::CoordinatorServerTransport::from_coordinator_config_with_auth_store(
            &state.config,
            state.auth_store.clone(),
        )?;

    let _metrics_guard = if let Some(ref addr) = state.config.metrics_listen_addr {
        let metrics_listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind Prometheus metrics listener on {addr}"))?;
        let local_addr = metrics_listener.local_addr()?;
        state.set_metrics_local_addr(local_addr);
        let legacy_token_sha256: Option<[u8; 32]> = if !state.is_multi_tenant() {
            if let Some(ref token_path) = state.config.auth_token_file {
                let secret = crate::transport::load_auth_token_file(token_path)?;
                Some(Sha256::digest(secret.as_str().as_bytes()).into())
            } else {
                None
            }
        } else {
            None
        };
        tracing::info!(addr = %local_addr, "prometheus /metrics listening");
        Some(TaskAbortGuard(tokio::spawn(
            crate::coordinator::metrics::serve_metrics_http(
                metrics_listener,
                Arc::clone(&state),
                legacy_token_sha256,
            ),
        )))
    } else {
        None
    };

    let reaper_state = Arc::clone(&state);
    let reaper_interval = (Duration::from_secs(state.config.lease_ttl_secs.max(1)) / 3)
        .clamp(Duration::from_millis(50), Duration::from_secs(1));
    let _reaper_guard = TaskAbortGuard(tokio::spawn(async move {
        let mut interval = tokio::time::interval(reaper_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        let mut last_maintenance = Instant::now();
        let mut last_builds_prune = Instant::now();
        loop {
            interval.tick().await;
            let now = Instant::now();
            let evicted = reaper_state.expire_stale_workers(now);
            if !evicted.is_empty() {
                tracing::warn!(?evicted, "evicted workers with expired heartbeat leases");
            }
            let expired_leases = reaper_state.expire_stale_session_leases(now);
            if expired_leases > 0 {
                tracing::debug!(expired_leases, "expired stale client CAS session leases");
            }
            if last_maintenance.elapsed() >= Duration::from_secs(5) {
                let should_prune_builds = last_builds_prune.elapsed() >= Duration::from_secs(60);
                let maintenance_state = Arc::clone(&reaper_state);
                let _ = tokio::task::spawn_blocking(move || {
                    maintenance_state.checkpoint_active_compile_ms(None);
                    if let Err(err) = maintenance_state.usage.flush() {
                        tracing::warn!(error = %err, "periodic usage rollup flush failed");
                    }
                    if let Some(ref store) = maintenance_state.auth_store {
                        if let Err(err) = store.flush_trial_active_compile_ms() {
                            tracing::warn!(
                                error = %err,
                                "failed to flush trial active compile ms"
                            );
                        }
                        if let Err(err) = store.flush_last_used() {
                            tracing::warn!(
                                error = %err,
                                "failed to flush auth token last_used timestamps"
                            );
                        }
                    }
                    let evicted = maintenance_state.sweep_all_tenant_private_cas_quotas();
                    if evicted > 0 {
                        tracing::debug!(
                            evicted,
                            "periodic tenant private CAS soft-LRU sweep evicted blobs"
                        );
                    }
                    if should_prune_builds
                        && let Err(err) = maintenance_state.builds.prune_expired(now_unix_secs())
                    {
                        tracing::warn!(
                            error = %err,
                            "periodic build telemetry retention pruning failed"
                        );
                    }
                })
                .await;
                if should_prune_builds {
                    last_builds_prune = Instant::now();
                }
                last_maintenance = Instant::now();
            }
        }
    }));

    let cas_svc = tonic::service::interceptor::InterceptedService::new(
        CasServiceServer::new(CasServiceImpl {
            state: Arc::clone(&state),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        transport.auth_interceptor.clone(),
    );

    let exec_svc = tonic::service::interceptor::InterceptedService::new(
        ExecutionServiceServer::new(ExecutionServiceImpl {
            state: Arc::clone(&state),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        transport.auth_interceptor.clone(),
    );

    let worker_svc = tonic::service::interceptor::InterceptedService::new(
        WorkerServiceServer::new(WorkerServiceImpl {
            state: Arc::clone(&state),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        transport.auth_interceptor.clone(),
    );

    let identity_svc = tonic::service::interceptor::InterceptedService::new(
        IdentityServiceServer::new(IdentityServiceImpl {
            state: Arc::clone(&state),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        transport.auth_interceptor.clone(),
    );

    let admin_svc = tonic::service::interceptor::InterceptedService::new(
        AdminServiceServer::new(AdminServiceImpl {
            state: Arc::clone(&state),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        transport.auth_interceptor.clone(),
    );

    let usage_svc = tonic::service::interceptor::InterceptedService::new(
        UsageServiceServer::new(UsageServiceImpl {
            state: Arc::clone(&state),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        transport.auth_interceptor.clone(),
    );

    let build_telemetry_svc = tonic::service::interceptor::InterceptedService::new(
        BuildTelemetryServiceServer::new(BuildTelemetryServiceImpl {
            state: Arc::clone(&state),
        })
        .max_decoding_message_size(crate::telemetry::MAX_TELEMETRY_GRPC_DECODE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        transport.auth_interceptor.clone(),
    );

    let prewarm_svc = tonic::service::interceptor::InterceptedService::new(
        PrewarmServiceServer::new(PrewarmServiceImpl {
            state: Arc::clone(&state),
        })
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        transport.auth_interceptor,
    );

    let incoming = TcpIncoming::from(listener)
        .with_nodelay(Some(true))
        .with_keepalive(Some(crate::transport::GRPC_TCP_KEEPALIVE));
    let mut builder = tonic::transport::Server::builder()
        .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)
        .http2_keepalive_interval(Some(crate::transport::GRPC_HTTP2_KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(crate::transport::GRPC_HTTP2_KEEPALIVE_TIMEOUT));
    if let Some(tls_cfg) = transport.tls_config {
        builder = builder
            .tls_config(tls_cfg)
            .context("failed to configure coordinator server TLS")?;
    }
    let shutdown_state = Arc::clone(&state);
    let shutdown_signal = async move {
        shutdown.await;
        shutdown_state.checkpoint_active_compile_ms(None);
        shutdown_state.shutdown_all_workers();
    };
    let serve_res = builder
        .add_service(cas_svc)
        .add_service(exec_svc)
        .add_service(worker_svc)
        .add_service(identity_svc)
        .add_service(admin_svc)
        .add_service(usage_svc)
        .add_service(build_telemetry_svc)
        .add_service(prewarm_svc)
        .serve_with_incoming_shutdown(incoming, shutdown_signal)
        .await;

    drop(_reaper_guard);
    drop(_metrics_guard);

    let flush_state = Arc::clone(&state);
    let _ = tokio::task::spawn_blocking(move || {
        flush_state.checkpoint_active_compile_ms(None);
        if let Err(err) = flush_state.usage.flush() {
            tracing::warn!(error = %err, "shutdown usage rollup flush failed");
        }
        if let Some(ref store) = flush_state.auth_store {
            if let Err(err) = store.flush_trial_active_compile_ms() {
                tracing::warn!(
                    error = %err,
                    "shutdown trial active compile ms flush failed"
                );
            }
            if let Err(err) = store.flush_last_used() {
                tracing::warn!(
                    error = %err,
                    "shutdown auth token last_used flush failed"
                );
            }
        }
    })
    .await;

    serve_res.map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_key::compute_action_key;
    use crate::cas::{ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES, encode_blob_chunks};
    use crate::proto::cas_service_client::CasServiceClient;
    use crate::proto::execution_service_client::ExecutionServiceClient;
    use crate::proto::worker_service_client::WorkerServiceClient;
    use crate::proto::{
        ActionResult, BitcodeCguDone, CObjectResult, EMPTY_BLAKE3_HEX, InputFile, JobCompleted,
        JobExecutionError,
        JobLinkFallback, JobPipelinedMetadata, PROTOCOL_VERSION, ToolchainInfo, UpdateToolchains,
        WorkerHeartbeat, WorkerRegister,
    };
    use tempfile::TempDir;
    use tokio::task::JoinHandle;
    use tonic::Code;
    use tonic::transport::{Channel, Endpoint};

    struct TestCoordinator {
        _dir: TempDir,
        state: Arc<CoordinatorState>,
        channel: Channel,
        server_task: JoinHandle<()>,
    }

    impl Drop for TestCoordinator {
        fn drop(&mut self) {
            self.server_task.abort();
        }
    }

    async fn spawn_test_coordinator_with_config(
        mutate: impl FnOnce(&mut Config),
    ) -> TestCoordinator {
        let dir = TempDir::new().unwrap();
        let mut config = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        mutate(&mut config);
        let state = CoordinatorState::open(&config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();

        TestCoordinator {
            _dir: dir,
            state,
            channel,
            server_task,
        }
    }

    async fn spawn_test_coordinator() -> TestCoordinator {
        spawn_test_coordinator_with_config(|_| {}).await
    }

    fn cas_client(ch: Channel) -> CasServiceClient<Channel> {
        CasServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn exec_client(ch: Channel) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn worker_client(ch: Channel) -> WorkerServiceClient<Channel> {
        WorkerServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn sample_toolchain() -> ToolchainInfo {
        ToolchainInfo {
            rustc_release: "1.85.0".to_string(),
            commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
            commit_date: "2025-02-17".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "19.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
        }
    }

    fn sample_execute_request(manifest: Vec<InputFile>, client_glibc: Option<GlibcVersion>) -> ExecuteRequest {
        ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: "1.85.0".to_string(),
            rustc_commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
            rustc_commit_date: "2025-02-17".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "19.1".to_string(),
            normalized_args: vec![
                "--crate-type".to_string(),
                "rlib".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            normalized_env: Vec::new(),
            input_manifest: manifest,
            no_cache: false,
            client_glibc,
            local_idle_slots: 0,
            rustup_toolchain_hint: None,
            local_speed_score: 0.0,
            inline_inputs: Vec::new(),
            estimated_duration_ms: 0,
            allow_cgu_sharding: false,
            crates_io_hints: Vec::new(),
            omit_output_blobs: false,
            session_id: String::new(),
            prefer_remote_queue: false,
            link_mode: crate::proto::LinkMode::None as i32,
            min_worker_glibc: None,
            max_worker_glibc: None,
            source_bytes: 0,
            is_workspace_crate: false,
            parallel_frontend_threads: 0,
            driver_kind: crate::proto::DriverKind::Rustc as i32,
            rustdoc_merge_mode: crate::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_mock_worker_native(
        ch: Channel,
        worker_id: &str,
        max_concurrent_jobs: u32,
        speed_score: f64,
        auto_install_toolchains: bool,
        toolchains: Vec<ToolchainInfo>,
        glibc_version: Option<GlibcVersion>,
        supports_native_linking: bool,
    ) -> (
        mpsc::Sender<WorkerToCoordinator>,
        tonic::Streaming<CoordinatorToWorker>,
    ) {
        let mut client = worker_client(ch);
        let (tx, rx) = mpsc::channel(32);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores: max_concurrent_jobs,
                max_concurrent_jobs,
                toolchains,
                glibc_version,
                auto_install_toolchains,
                speed_score,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            })),
        })
        .await
        .unwrap();

        let mut resp_stream = client
            .worker_session(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();

        let first = resp_stream.message().await.unwrap().unwrap();
        match first.msg {
            Some(coordinator_to_worker::Msg::Registered(reg)) => {
                assert_eq!(reg.worker_id, worker_id);
            }
            other => panic!("expected WorkerRegistered, got {other:?}"),
        }

        (tx, resp_stream)
    }

    async fn connect_mock_worker_opts(
        ch: Channel,
        worker_id: &str,
        max_concurrent_jobs: u32,
        speed_score: f64,
        auto_install_toolchains: bool,
        toolchains: Vec<ToolchainInfo>,
        glibc_version: Option<GlibcVersion>,
    ) -> (
        mpsc::Sender<WorkerToCoordinator>,
        tonic::Streaming<CoordinatorToWorker>,
    ) {
        connect_mock_worker_native(
            ch,
            worker_id,
            max_concurrent_jobs,
            speed_score,
            auto_install_toolchains,
            toolchains,
            glibc_version,
            false,
        )
        .await
    }

    async fn connect_mock_worker(
        ch: Channel,
        worker_id: &str,
        glibc_version: Option<GlibcVersion>,
    ) -> (
        mpsc::Sender<WorkerToCoordinator>,
        tonic::Streaming<CoordinatorToWorker>,
    ) {
        connect_mock_worker_opts(
            ch,
            worker_id,
            1,
            0.0,
            false,
            vec![sample_toolchain()],
            glibc_version,
        )
        .await
    }

    #[tokio::test]
    async fn coordinator_cas_upload_download_and_missing() {
        let coord = spawn_test_coordinator().await;
        let mut client = cas_client(coord.channel.clone());

        let payload_len = 2 * 1024 * 1024 + 128 * 1024;
        let multi_payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect();
        let multi_digest = blake3::hash(&multi_payload).to_hex().to_string();

        // Both empty and multi-chunk blobs are initially missing.
        let missing = client
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![EMPTY_BLAKE3_HEX.to_string(), multi_digest.clone()],
                crates_io_hints: Vec::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            missing.missing_digests,
            vec![EMPTY_BLAKE3_HEX.to_string(), multi_digest.clone()]
        );

        // Upload 0-byte blob.
        let empty_chunks = encode_blob_chunks(EMPTY_BLAKE3_HEX, b"").unwrap();
        let empty_up = client
            .upload_blob(tokio_stream::iter(empty_chunks))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(empty_up.digest, EMPTY_BLAKE3_HEX);
        assert_eq!(empty_up.committed_bytes, 0);

        // Upload multi-chunk blob.
        let multi_chunks = encode_blob_chunks(&multi_digest, &multi_payload).unwrap();
        assert!(multi_chunks.len() > 1);
        let multi_up = client
            .upload_blob(tokio_stream::iter(multi_chunks))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(multi_up.digest, multi_digest);
        assert_eq!(multi_up.committed_bytes, payload_len as u64);

        // FindMissingBlobs now returns empty.
        let missing_after = client
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![EMPTY_BLAKE3_HEX.to_string(), multi_digest.clone()],
                crates_io_hints: Vec::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(missing_after.missing_digests.is_empty());

        // Download 0-byte blob.
        let mut dl_empty = client
            .download_blob(DownloadBlobRequest {
                digest: EMPTY_BLAKE3_HEX.to_string(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut empty_out = Vec::new();
        while let Some(c) = dl_empty.message().await.unwrap() {
            let raw = decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap();
            empty_out.extend_from_slice(&raw);
        }
        assert!(empty_out.is_empty());

        // Download multi-chunk blob.
        let mut dl_multi = client
            .download_blob(DownloadBlobRequest {
                digest: multi_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut multi_out = Vec::new();
        while let Some(c) = dl_multi.message().await.unwrap() {
            let raw = decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap();
            multi_out.extend_from_slice(&raw);
        }
        assert_eq!(multi_out, multi_payload);

        // Download errors: missing -> NotFound, bad digest -> InvalidArgument.
        let err_missing = client
            .download_blob(DownloadBlobRequest {
                digest: "f".repeat(64),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err_missing.code(), Code::NotFound);

        let err_invalid_dl = client
            .download_blob(DownloadBlobRequest {
                digest: "bad".to_string(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err_invalid_dl.code(), Code::InvalidArgument);

        // Reject empty upload stream.
        let err_empty_stream = client
            .upload_blob(tokio_stream::iter(Vec::<BlobChunk>::new()))
            .await
            .unwrap_err();
        assert_eq!(err_empty_stream.code(), Code::InvalidArgument);

        // Reject bad offset.
        let mut bad_offset = encode_blob_chunks(EMPTY_BLAKE3_HEX, b"").unwrap();
        bad_offset[0].offset = 10;
        let err_bad_offset = client
            .upload_blob(tokio_stream::iter(bad_offset))
            .await
            .unwrap_err();
        assert_eq!(err_bad_offset.code(), Code::InvalidArgument);

        // Reject bad digest / mismatch.
        let bad_digest_chunk = vec![BlobChunk {
            digest: "not-a-digest".to_string(),
            total_size: 0,
            offset: 0,
            zstd_data: Vec::new(),
            raw_len: 0,
            session_id: String::new(),
        }];
        let err_bad_digest = client
            .upload_blob(tokio_stream::iter(bad_digest_chunk))
            .await
            .unwrap_err();
        assert_eq!(err_bad_digest.code(), Code::InvalidArgument);

        let wrong_digest = "0".repeat(64);
        let mismatch_chunks = encode_blob_chunks(&wrong_digest, b"abc").unwrap();
        let err_mismatch = client
            .upload_blob(tokio_stream::iter(mismatch_chunks))
            .await
            .unwrap_err();
        assert_eq!(err_mismatch.code(), Code::InvalidArgument);
    }

    #[tokio::test]
    async fn coordinator_stale_action_cache_deletes_row_on_evicted_output() {
        let coord = spawn_test_coordinator().await;
        let mut client = exec_client(coord.channel.clone());

        let missing_output_digest = "b".repeat(64);
        let req = sample_execute_request(vec![], None);
        let action_key = compute_action_key(&req);
        let stale_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "libfoo.rlib".to_string(),
                digest: missing_output_digest,
                size_bytes: 100,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        coord.state.action_cache.put(&action_key, &stale_result).unwrap();
        assert_eq!(coord.state.action_cache.entry_count().unwrap(), 1);

        let resp = client
            .get_action_result(GetActionResultRequest {
                action_key: action_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!resp.hit);
        assert!(resp.result.is_none());

        assert_eq!(coord.state.action_cache.entry_count().unwrap(), 0);
        let status = client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.action_cache_entries, 0);
        assert_eq!(status.action_cache_hits, 0);
        assert_eq!(status.action_cache_misses, 1);
    }

    #[tokio::test]
    async fn coordinator_execute_emits_missing_blobs() {
        let coord = spawn_test_coordinator().await;
        let mut client = exec_client(coord.channel.clone());

        let missing_digest = "c".repeat(64);
        let req = sample_execute_request(
            vec![
                InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: missing_digest.clone(),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src/lib_dup.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: missing_digest.clone(),
                    symlink_target: String::new(),
                },
            ],
            None,
        );

        let mut stream = client.execute(req).await.unwrap().into_inner();
        let ev = stream.message().await.unwrap().unwrap();
        match ev.event {
            Some(execute_event::Event::MissingBlobs(mb)) => {
                assert_eq!(mb.digests, vec![missing_digest]);
            }
            other => panic!("expected MissingBlobsEvent, got {other:?}"),
        }
        assert!(stream.message().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn coordinator_execute_glibc_matching() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let rs_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"pub fn f() {}", Duration::from_secs(60))
            .unwrap();
        let so_digest = coord
            .state
            .cas
            .put_bytes(None, true, b"\x7fELF", Duration::from_secs(60))
            .unwrap();

        let (worker_tx, mut worker_rx) = connect_mock_worker(
            coord.channel.clone(),
            "worker-glibc-235",
            Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
        )
        .await;

        // 1. Job with .so requiring glibc 2.40 is rejected with Unavailable.
        let req_so = sample_execute_request(
            vec![
                InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: rs_digest.clone(),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "deps/0/libproc.so".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: true,
                    digest: so_digest,
                    symlink_target: String::new(),
                },
            ],
            Some(GlibcVersion {
                major: 2,
                minor: 40,
            }),
        );
        let mut stream_so = exec.execute(req_so).await.unwrap().into_inner();
        let ev_so = stream_so.message().await.unwrap().unwrap();
        assert!(matches!(
            ev_so.event,
            Some(execute_event::Event::UnavailableReason(_))
        ));
        assert!(stream_so.message().await.unwrap().is_none());

        // 2. Job without .so is accepted even with client glibc 2.40.
        let req_no_so = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: rs_digest,
                symlink_target: String::new(),
            }],
            Some(GlibcVersion {
                major: 2,
                minor: 40,
            }),
        );
        let mut stream_ok = exec.execute(req_no_so).await.unwrap().into_inner();
        let ev1 = stream_ok.message().await.unwrap().unwrap();
        let job_id = match ev1.event {
            Some(execute_event::Event::AcceptedJobId(id)) => id,
            other => panic!("expected AcceptedJobId, got {other:?}"),
        };

        let assign = worker_rx.message().await.unwrap().unwrap();
        match assign.msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => {
                assert_eq!(aj.job_id, job_id);
            }
            other => panic!("expected AssignJob, got {other:?}"),
        }

        let out_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"rlib-bytes", Duration::from_secs(60))
            .unwrap();
        worker_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libfoo.rlib".to_string(),
                            digest: out_digest,
                            size_bytes: 10,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();

        let ev2 = stream_ok.message().await.unwrap().unwrap();
        match ev2.event {
            Some(execute_event::Event::Completed(res)) => {
                assert_eq!(res.exit_code, 0);
                assert_eq!(res.outputs.len(), 1);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn coordinator_duplicate_worker_id_replaces_stale_session() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let rs_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"pub fn dup() {}", Duration::from_secs(60))
            .unwrap();

        let (w1_tx, mut w1_rx) = connect_mock_worker(coord.channel.clone(), "w1", None).await;

        let req1 = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: rs_digest.clone(),
                symlink_target: String::new(),
            }],
            None,
        );
        let mut s1 = exec.execute(req1).await.unwrap().into_inner();
        let _accepted1 = s1.message().await.unwrap().unwrap();
        let _assign1 = w1_rx.message().await.unwrap().unwrap();

        // Reconnect with same worker_id "w1".
        let (_w2_tx, _w2_rx) = connect_mock_worker(coord.channel.clone(), "w1", None).await;

        // Orphaned job on old session must fail with Unavailable.
        let ev_old = s1.message().await.unwrap().unwrap();
        assert!(matches!(
            ev_old.event,
            Some(execute_event::Event::UnavailableReason(_))
        ));

        // Closing old session stream must NOT remove the newly registered session.
        drop(w1_tx);
        drop(w1_rx);
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.workers.len(), 1);
        assert_eq!(status.workers[0].worker_id, "w1");
        assert_eq!(status.workers[0].active_jobs, 0);
        assert_eq!(status.total_active_jobs, 0);
    }

    #[tokio::test]
    async fn coordinator_client_disconnect_sends_cancel_job() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let rs_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"pub fn cancel() {}", Duration::from_secs(60))
            .unwrap();

        let (_w_tx, mut w_rx) = connect_mock_worker(coord.channel.clone(), "w-cancel", None).await;

        let req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: rs_digest,
                symlink_target: String::new(),
            }],
            None,
        );
        let mut exec_stream = exec.execute(req).await.unwrap().into_inner();
        let ev1 = exec_stream.message().await.unwrap().unwrap();
        let job_id = match ev1.event {
            Some(execute_event::Event::AcceptedJobId(id)) => id,
            other => panic!("expected AcceptedJobId, got {other:?}"),
        };
        let assign = w_rx.message().await.unwrap().unwrap();
        assert!(matches!(
            assign.msg,
            Some(coordinator_to_worker::Msg::AssignJob(_))
        ));

        // Drop client response stream to trigger cancellation.
        drop(exec_stream);

        let cancel_msg = tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match cancel_msg.msg {
            Some(coordinator_to_worker::Msg::CancelJob(cj)) => {
                assert_eq!(cj.job_id, job_id);
            }
            other => panic!("expected CancelJob, got {other:?}"),
        }

        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.workers.len(), 1);
        assert_eq!(status.workers[0].active_jobs, 0);
        assert_eq!(status.total_active_jobs, 0);
    }

    fn make_rs_request(coord: &TestCoordinator, code: &[u8], no_cache: bool) -> ExecuteRequest {
        let rs_digest = coord
            .state
            .cas
            .put_bytes(None, false, code, Duration::from_secs(60))
            .unwrap();
        let mut req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: rs_digest,
                symlink_target: String::new(),
            }],
            None,
        );
        req.no_cache = no_cache;
        req
    }

    async fn recv_terminal_event(
        stream: &mut tonic::Streaming<ExecuteEvent>,
    ) -> execute_event::Event {
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(5), stream.message())
                .await
                .expect("timed out waiting for ExecuteEvent")
                .expect("Execute stream gRPC error")
                .expect("Execute stream ended without terminal event");
            match ev.event {
                Some(
                    execute_event::Event::AcceptedJobId(_)
                    | execute_event::Event::InstallingToolchain(_),
                ) => continue,
                Some(other) => return other,
                None => panic!("ExecuteEvent with None"),
            }
        }
    }

    async fn send_success_completion(
        coord: &TestCoordinator,
        worker_tx: &mpsc::Sender<WorkerToCoordinator>,
        job_id: String,
    ) {
        let out_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"rlib-out", Duration::from_secs(60))
            .unwrap();
        worker_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libfoo.rlib".to_string(),
                            digest: out_digest,
                            size_bytes: 8,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn coordinator_scheduler_prioritizes_faster_worker_and_spreads_load() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let (wa_tx, mut wa_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-a",
            2,
            0.5,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;
        let (wb_tx, mut wb_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-b",
            2,
            4.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;

        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.workers.len(), 2);
        assert_eq!(status.workers[0].worker_id, "w-a");
        assert!((status.workers[0].speed_score - 0.5).abs() < f64::EPSILON);
        assert_eq!(status.workers[1].worker_id, "w-b");
        assert!((status.workers[1].speed_score - 4.0).abs() < f64::EPSILON);

        // Job 1 lands on w-b (8x faster: 1000ms predicted vs w-a's 8000ms).
        let mut s1 = exec
            .execute(make_rs_request(&coord, b"pub fn j1() {}", true))
            .await
            .unwrap()
            .into_inner();
        let j1 = match wb_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob on w-b, got {other:?}"),
        };

        // Job 2 lands on w-b (1250ms predicted at 1/2 load < w-a's 8000ms).
        let mut s2 = exec
            .execute(make_rs_request(&coord, b"pub fn j2() {}", true))
            .await
            .unwrap()
            .into_inner();
        let j2 = match wb_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected 2nd AssignJob on w-b, got {other:?}"),
        };

        // Job 3 overflows to w-a once w-b is full (2/2 active).
        let mut s3 = exec
            .execute(make_rs_request(&coord, b"pub fn j3() {}", true))
            .await
            .unwrap()
            .into_inner();
        let j3 = match wa_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected 3rd AssignJob on w-a, got {other:?}"),
        };

        send_success_completion(&coord, &wb_tx, j1).await;
        send_success_completion(&coord, &wb_tx, j2).await;
        send_success_completion(&coord, &wa_tx, j3).await;

        assert!(matches!(
            recv_terminal_event(&mut s1).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert!(matches!(
            recv_terminal_event(&mut s2).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert!(matches!(
            recv_terminal_event(&mut s3).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
    }

    #[tokio::test]
    async fn coordinator_try_local_when_busy_and_local_idle_else_queues() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.queue_wait_ms = 2000;
        })
        .await;
        let mut exec = exec_client(coord.channel.clone());

        let (w_tx, mut w_rx) = connect_mock_worker(coord.channel.clone(), "w-busy", None).await;

        // Hold the only slot on w-busy.
        let mut s1 = exec
            .execute(make_rs_request(&coord, b"pub fn hold() {}", true))
            .await
            .unwrap()
            .into_inner();
        let j1 = match w_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob, got {other:?}"),
        };

        // With local_idle_slots > 0, coordinator immediately emits TryLocalReason.
        let mut req_try_local = make_rs_request(&coord, b"pub fn local() {}", true);
        req_try_local.local_idle_slots = 2;
        let mut s_local = exec.execute(req_try_local).await.unwrap().into_inner();
        let ev_local = tokio::time::timeout(Duration::from_millis(500), s_local.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            ev_local.event,
            Some(execute_event::Event::TryLocalReason(_))
        ));

        // With local_idle_slots == 0, coordinator queues and wakes as soon as j1 finishes.
        let mut req_queue = make_rs_request(&coord, b"pub fn queued() {}", true);
        req_queue.local_idle_slots = 0;
        let mut s_queued = exec.execute(req_queue).await.unwrap().into_inner();

        tokio::time::sleep(Duration::from_millis(80)).await;
        send_success_completion(&coord, &w_tx, j1).await;
        assert!(matches!(
            recv_terminal_event(&mut s1).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        let j_queued = match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected queued AssignJob, got {other:?}"),
        };
        send_success_completion(&coord, &w_tx, j_queued).await;
        assert!(matches!(
            recv_terminal_event(&mut s_queued).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // Also verify queue timeout emits UnavailableReason when worker stays busy.
        let coord_short = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.queue_wait_ms = 120;
        })
        .await;
        let mut exec_short = exec_client(coord_short.channel.clone());
        let (_w2_tx, mut w2_rx) =
            connect_mock_worker(coord_short.channel.clone(), "w-full", None).await;
        let _hold = exec_short
            .execute(make_rs_request(&coord_short, b"pub fn block() {}", true))
            .await
            .unwrap()
            .into_inner();
        let _aj = w2_rx.message().await.unwrap().unwrap();

        let mut s_timeout = exec_short
            .execute(make_rs_request(&coord_short, b"pub fn wait_timeout() {}", true))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            recv_terminal_event(&mut s_timeout).await,
            execute_event::Event::UnavailableReason(_)
        ));
    }

    #[tokio::test]
    async fn coordinator_retries_once_on_different_worker_and_never_retries_compile_error() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let (w1_tx, mut w1_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w1",
            1,
            5.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;
        let (w2_tx, mut w2_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w2",
            1,
            1.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;

        // 1. Disconnect failover: w1 drops right after receiving AssignJob -> w2 completes it.
        let mut s_disc = exec
            .execute(make_rs_request(&coord, b"pub fn disc() {}", true))
            .await
            .unwrap()
            .into_inner();
        let _aj_disc = w1_rx.message().await.unwrap().unwrap();
        drop(w1_tx);
        drop(w1_rx);

        let j_disc_w2 = match tokio::time::timeout(Duration::from_secs(2), w2_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected failover AssignJob on w2, got {other:?}"),
        };
        send_success_completion(&coord, &w2_tx, j_disc_w2).await;
        assert!(matches!(
            recv_terminal_event(&mut s_disc).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // Reconnect w1 (higher speed_score) so it is picked first again.
        let (w1_tx, mut w1_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w1",
            1,
            5.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;

        // 2. JobExecutionError failover: w1 sends JobError -> retries on w2 -> succeeds.
        let mut s_err = exec
            .execute(make_rs_request(&coord, b"pub fn jerr() {}", true))
            .await
            .unwrap()
            .into_inner();
        let j_err_w1 = match w1_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob on w1, got {other:?}"),
        };
        w1_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                    job_id: j_err_w1,
                    reason: "OOM killed".to_string(),
                })),
            })
            .await
            .unwrap();
        let j_err_w2 = match tokio::time::timeout(Duration::from_secs(2), w2_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected failover AssignJob on w2, got {other:?}"),
        };
        send_success_completion(&coord, &w2_tx, j_err_w2).await;
        assert!(matches!(
            recv_terminal_event(&mut s_err).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // 3. Normal compile error (exit_code != 0) is NEVER retried.
        let mut s_compile = exec
            .execute(make_rs_request(&coord, b"pub fn bad_rust() {}", true))
            .await
            .unwrap()
            .into_inner();
        let j_compile_w1 = match w1_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob on w1, got {other:?}"),
        };
        w1_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: j_compile_w1,
                    result: Some(ActionResult {
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: b"error[E0308]: mismatched types".to_vec(),
                        outputs: Vec::new(),
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 4,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_compile).await,
            execute_event::Event::Completed(r) if r.exit_code == 1
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), w2_rx.message())
                .await
                .is_err(),
            "w2 must not receive a retry for normal compile error"
        );
    }

    #[tokio::test]
    async fn coordinator_heartbeat_lease_expiration_evicts_and_fails_over() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.lease_ttl_secs = 1;
        })
        .await;
        let mut exec = exec_client(coord.channel.clone());

        let (_stall_tx, mut stall_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-stall",
            2,
            5.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;
        let (healthy_tx, mut healthy_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-healthy",
            1,
            1.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;

        let hb_tx = healthy_tx.clone();
        let hb_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(150));
            loop {
                tick.tick().await;
                if hb_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                            active_jobs: 0,
                            speed_score: 1.0,
                            rtt_ms: 0.0,
                            ping_seq: 0,
                            warm_tenants: Vec::new(),
                        })),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let mut stream = exec
            .execute(make_rs_request(&coord, b"pub fn lease() {}", true))
            .await
            .unwrap()
            .into_inner();

        // w-stall accepts the job and hangs (never replies or sends heartbeats).
        let _stall_aj = match stall_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on w-stall, got {other:?}"),
        };

        // Reaper evicts w-stall after 1s lease TTL and fails over the job to w-healthy.
        let healthy_job_id = match tokio::time::timeout(Duration::from_secs(4), healthy_rx.message())
            .await
            .expect("timed out waiting for failover AssignJob on w-healthy")
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected failover AssignJob on w-healthy, got {other:?}"),
        };

        send_success_completion(&coord, &healthy_tx, healthy_job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut stream).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.workers.len(), 1);
        assert_eq!(status.workers[0].worker_id, "w-healthy");

        hb_task.abort();
    }

    #[tokio::test]
    async fn coordinator_auto_install_trigger_dedup_and_update_toolchains() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let (auto_tx, mut auto_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-auto",
            1,
            2.0,
            true,
            Vec::new(),
            None,
        )
        .await;
        let (_no_auto_tx, mut no_auto_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-no-auto",
            1,
            2.0,
            false,
            Vec::new(),
            None,
        )
        .await;

        let mut req = make_rs_request(&coord, b"pub fn auto_install() {}", false);
        req.rustup_toolchain_hint = Some("1.85.0".to_string());

        // First request: missing toolchain -> triggers InstallToolchain on w-auto and WAITS
        // (does NOT immediately fall back locally while install is in flight).
        let mut s1 = exec.execute(req.clone()).await.unwrap().into_inner();

        let install_msg = tokio::time::timeout(Duration::from_secs(2), auto_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match install_msg.msg {
            Some(coordinator_to_worker::Msg::InstallToolchain(inst)) => {
                assert_eq!(inst.rustc_release, "1.85.0");
                assert_eq!(inst.commit_hash, req.rustc_commit_hash);
                assert_eq!(inst.commit_date, "2025-02-17");
                assert_eq!(inst.host_triple, "x86_64-unknown-linux-gnu");
                assert_eq!(inst.target_triple, "x86_64-unknown-linux-gnu");
                assert_eq!(inst.rustup_toolchain_hint.as_deref(), Some("1.85.0"));
            }
            other => panic!("expected InstallToolchain, got {other:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(80), no_auto_rx.message())
                .await
                .is_err(),
            "worker with auto_install_toolchains=false must not receive InstallToolchain"
        );
        match tokio::time::timeout(Duration::from_secs(2), s1.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .event
        {
            Some(execute_event::Event::InstallingToolchain(ev)) => {
                assert_eq!(ev.rustc_release, "1.85.0");
                assert_eq!(ev.target_triple, "x86_64-unknown-linux-gnu");
            }
            other => panic!("expected InstallingToolchain notice on s1, got {other:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(80), s1.message())
                .await
                .is_err(),
            "client must wait while toolchain auto-install is in flight"
        );

        // Second request within cooldown: deduplicated (no second InstallToolchain) and also waits.
        let mut s2 = exec.execute(req.clone()).await.unwrap().into_inner();
        assert!(
            tokio::time::timeout(Duration::from_millis(80), auto_rx.message())
                .await
                .is_err(),
            "InstallToolchain must be deduplicated during cooldown"
        );
        match tokio::time::timeout(Duration::from_secs(2), s2.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .event
        {
            Some(execute_event::Event::InstallingToolchain(ev)) => {
                assert_eq!(ev.rustc_release, "1.85.0");
                assert_eq!(ev.target_triple, "x86_64-unknown-linux-gnu");
            }
            other => panic!("expected InstallingToolchain notice on s2, got {other:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(80), s2.message())
                .await
                .is_err(),
            "second concurrent client must also wait for in-flight auto-install"
        );

        // Worker finishes install and sends UpdateToolchains -> waiting requests wake up and dispatch!
        auto_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::UpdateToolchains(
                    UpdateToolchains {
                        toolchains: vec![sample_toolchain()],
                    },
                )),
            })
            .await
            .unwrap();

        let job1 = match tokio::time::timeout(Duration::from_secs(2), auto_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for waiting s1 after UpdateToolchains, got {other:?}"),
        };
        send_success_completion(&coord, &auto_tx, job1.job_id).await;
        // s2 hits Action Cache or dispatches next once job1 completes!
        let job2_opt = tokio::time::timeout(Duration::from_millis(150), auto_rx.message()).await;
        if let Ok(Ok(Some(msg))) = job2_opt
            && let Some(coordinator_to_worker::Msg::AssignJob(aj)) = msg.msg
        {
            send_success_completion(&coord, &auto_tx, aj.job_id).await;
        }
        assert!(matches!(
            recv_terminal_event(&mut s1).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert!(matches!(
            recv_terminal_event(&mut s2).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // Poll GetClusterStatus until the newly added toolchain is visible.
        let mut visible = false;
        for _ in 0..40 {
            let status = exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap()
                .into_inner();
            if status
                .workers
                .iter()
                .any(|w| w.worker_id == "w-auto" && !w.toolchains.is_empty())
            {
                visible = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(visible, "updated toolchain did not appear in cluster status");

        // Follow-up Execute (bypassing Action Cache) now dispatches to w-auto and completes.
        req.no_cache = true;
        let mut s3 = exec.execute(req).await.unwrap().into_inner();
        let job_id = match tokio::time::timeout(Duration::from_secs(2), auto_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob after UpdateToolchains, got {other:?}"),
        };
        send_success_completion(&coord, &auto_tx, job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s3).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
    }

    #[tokio::test]
    async fn coordinator_assigns_high_rtt_worker_even_when_local_cores_idle() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let (wan_tx, mut wan_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-wan",
            1,
            3.2,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;
        wan_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                    active_jobs: 0,
                    speed_score: 3.2,
                    rtt_ms: 2_500.0,
                    ping_seq: 0,
                    warm_tenants: Vec::new(),
                })),
            })
            .await
            .unwrap();

        let mut wan_rtt_visible = false;
        for _ in 0..40 {
            let status = exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap()
                .into_inner();
            if status
                .workers
                .iter()
                .any(|w| w.worker_id == "w-wan" && (w.rtt_ms - 2_500.0).abs() < f64::EPSILON)
            {
                wan_rtt_visible = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(wan_rtt_visible, "w-wan rtt_ms did not appear in cluster status");

        // Even with local_idle_slots > 0 and high RTT, idle worker w-wan is assigned directly.
        let mut req1 = make_rs_request(&coord, b"pub fn wan_assigned() {}", true);
        req1.local_idle_slots = 4;
        req1.local_speed_score = 10.0;
        let mut s1 = exec.execute(req1).await.unwrap().into_inner();
        let j1 = match tokio::time::timeout(Duration::from_secs(2), wan_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob on w-wan, got {other:?}"),
        };

        // While w-wan is 1/1 busy and local_idle_slots > 0, second job immediately returns TryLocalReason.
        let mut req2 = make_rs_request(&coord, b"pub fn local_overflow() {}", true);
        req2.local_idle_slots = 4;
        req2.local_speed_score = 10.0;
        let mut s2 = exec.execute(req2).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut s2).await,
            execute_event::Event::TryLocalReason(_)
        ));

        send_success_completion(&coord, &wan_tx, j1).await;
        assert!(matches!(
            recv_terminal_event(&mut s1).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
    }

    #[tokio::test]
    async fn coordinator_inline_inputs_and_outputs_and_hot_cache_hit() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.cas_max_bytes = 200;
            cfg.coordinator.hot_cache_max_bytes = 4096;
        })
        .await;
        let mut cas = cas_client(coord.channel.clone());

        // 1. HotChunkCache populated on UploadBlob, hit on DownloadBlob, and cleaned on CAS eviction.
        let blob1 = vec![0x11u8; 150];
        let d1 = blake3::hash(&blob1).to_hex().to_string();
        let chunks1 = encode_blob_chunks(&d1, &blob1).unwrap();
        cas.upload_blob(tokio_stream::iter(chunks1)).await.unwrap();
        assert_eq!(coord.state.hot_cache.stats().entries, 1);

        let mut dl1 = cas
            .download_blob(DownloadBlobRequest {
                digest: d1.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut got1 = Vec::new();
        while let Some(c) = dl1.message().await.unwrap() {
            got1.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got1, blob1);
        assert!(coord.state.hot_cache.stats().hits >= 1);

        // Put a second blob directly in CAS with 0 grace so d1 (unpinned, grace expired) gets evicted.
        // First wait past CAS_PIN_GRACE? Instead, test eviction directly via a smaller store or remove/evict:
        // Put two blobs via CasStore::put_bytes with Duration::ZERO, or reset grace:
        // Upload a second 150-byte blob after expiring d1's grace won't wait 60s, so let's remove d1 from CAS
        // or use cas_max_bytes with put_bytes(Duration::ZERO):
        let blob_a = vec![0x22u8; 150];
        let da = coord
            .state
            .cas
            .put_bytes(None, false, &blob_a, Duration::ZERO)
            .unwrap();
        // Download da to populate hot_cache on miss.
        let mut dl_a = cas
            .download_blob(DownloadBlobRequest {
                digest: da.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        while dl_a.message().await.unwrap().is_some() {}
        assert!(coord.state.hot_cache.get(&da).is_some());

        // Put blob_b (150 bytes) with Duration::ZERO -> total > 200 bytes, evicting da from disk CAS.
        let blob_b = vec![0x33u8; 150];
        let _db = coord
            .state
            .cas
            .put_bytes(None, false, &blob_b, Duration::ZERO)
            .unwrap();
        assert!(!coord.state.cas.contains_and_touch(&CasBlobKey::new(&da, false)));

        // DownloadBlob for evicted da must detect stale hot_cache, remove it, and return NotFound
        // without incrementing hot_cache hits.
        let hits_before_evicted = coord.state.hot_cache.stats().hits;
        let err = cas
            .download_blob(DownloadBlobRequest {
                digest: da.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::NotFound);
        assert_eq!(coord.state.hot_cache.stats().hits, hits_before_evicted);
        assert!(coord.state.hot_cache.get(&da).is_none());

        // 2. Inline inputs & inline outputs end-to-end on Execute + GetActionResult.
        let coord2 = spawn_test_coordinator().await;
        let mut exec2 = exec_client(coord2.channel.clone());
        let (w_tx, mut w_rx) = connect_mock_worker(coord2.channel.clone(), "w-inline", None).await;

        let src_bytes = b"pub fn inline_me() -> i32 { 42 }\n".to_vec();
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();

        // Corrupt inline input is rejected before reaching worker.
        let mut bad_req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest.clone(),
                symlink_target: String::new(),
            }],
            None,
        );
        bad_req.inline_inputs = vec![InlineBlob {
            digest: src_digest.clone(),
            data: b"tampered".to_vec(),
            is_zstd: false,
            raw_len: 0,
        }];
        let mut s_bad = exec2.execute(bad_req).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut s_bad).await,
            execute_event::Event::UnavailableReason(r) if r.contains("invalid inline input blob")
        ));

        // Valid inline input is ingested into CAS and forwarded to worker.
        let mut good_req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest.clone(),
                symlink_target: String::new(),
            }],
            None,
        );
        good_req.inline_inputs = vec![encode_inline_blob(src_digest.clone(), src_bytes.clone())];
        let action_key = compute_action_key(&good_req);

        let mut s_good = exec2.execute(good_req).await.unwrap().into_inner();
        let assign = match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob, got {other:?}"),
        };
        let req_on_worker = assign.request.unwrap();
        assert_eq!(req_on_worker.inline_inputs.len(), 1);
        let (in_digest, in_decoded) = decode_inline_blob(
            req_on_worker.inline_inputs[0].clone(),
            MAX_INLINE_OUTPUT_TOTAL_BYTES,
        )
        .unwrap();
        assert_eq!(in_digest, src_digest);
        assert_eq!(in_decoded, src_bytes);

        let out_bytes = b"inline-rlib-bytes".to_vec();
        let out_digest = blake3::hash(&out_bytes).to_hex().to_string();
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libinline.rlib".to_string(),
                        digest: out_digest.clone(),
                        size_bytes: out_bytes.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 3,
                inline_outputs: vec![encode_inline_blob(out_digest.clone(), out_bytes.clone())],
            })),
        })
        .await
        .unwrap();

        let mut completed_ev = None;
        while let Some(ev) = s_good.message().await.unwrap() {
            if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                completed_ev = Some(ev);
                break;
            }
        }
        let completed_ev = completed_ev.expect("expected Completed event");
        assert_eq!(completed_ev.inline_blobs.len(), 1);
        let (comp_digest, comp_decoded) = decode_inline_blob(
            completed_ev.inline_blobs[0].clone(),
            MAX_INLINE_OUTPUT_TOTAL_BYTES,
        )
        .unwrap();
        assert_eq!(comp_digest, out_digest);
        assert_eq!(comp_decoded, out_bytes);

        // Subsequent GetActionResult hit also returns inline_blobs.
        let gar = exec2
            .get_action_result(GetActionResultRequest {
                action_key,
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(gar.hit);
        assert_eq!(gar.inline_blobs.len(), 1);
        let (gar_digest, gar_decoded) = decode_inline_blob(
            gar.inline_blobs[0].clone(),
            MAX_INLINE_OUTPUT_TOTAL_BYTES,
        )
        .unwrap();
        assert_eq!(gar_digest, out_digest);
        assert_eq!(gar_decoded, out_bytes);
    }

    #[tokio::test]
    async fn coordinator_forwards_pipelined_metadata_before_completed() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let (w_tx, mut w_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-pipe",
            2,
            4.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;

        let req = sample_execute_request(Vec::new(), None);
        let mut exec_stream = exec.execute(req).await.unwrap().into_inner();

        let assign = match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob, got {other:?}"),
        };

        let rmeta_bytes = b"pipelined-rmeta-bytes-".repeat(64);
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();
        let json_line = b"{\"$message_type\":\"artifact\",\"artifact\":\"/__shardc__/emit/libpipe.rmeta\",\"emit\":\"metadata\"}\n".to_vec();

        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                JobPipelinedMetadata {
                    job_id: assign.job_id.clone(),
                    metadata: Some(OutputFile {
                        rel_path: "libpipe.rmeta".to_string(),
                        digest: rmeta_digest.clone(),
                        size_bytes: rmeta_bytes.len() as u64,
                        is_executable: false,
                    }),
                    json_artifact_line: json_line.clone(),
                    inline_blob: Some(encode_inline_blob(
                        rmeta_digest.clone(),
                        rmeta_bytes.clone(),
                    )),
                },
            )),
        })
        .await
        .unwrap();

        // Client receives PipelinedMetadata BEFORE JobCompleted is sent.
        let mut got_pipelined = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), exec_stream.message())
            .await
            .unwrap()
            .unwrap()
        {
            match ev.event {
                Some(execute_event::Event::AcceptedJobId(_)) => continue,
                Some(execute_event::Event::PipelinedMetadata(pm)) => {
                    got_pipelined = Some((pm, ev.inline_blobs));
                    break;
                }
                other => panic!("expected PipelinedMetadata before Completed, got {other:?}"),
            }
        }
        let (pm, pm_blobs) = got_pipelined.expect("expected PipelinedMetadata event");
        let pm_meta = pm.metadata.unwrap();
        assert_eq!(pm_meta.rel_path, "libpipe.rmeta");
        assert_eq!(pm_meta.digest, rmeta_digest);
        assert_eq!(pm.json_artifact_line, json_line);
        assert_eq!(pm_blobs.len(), 1);
        assert!(pm_blobs[0].is_zstd);
        let (pm_blob_digest, pm_blob_bytes) =
            decode_inline_blob(pm_blobs[0].clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES).unwrap();
        assert_eq!(pm_blob_digest, rmeta_digest);
        assert_eq!(pm_blob_bytes, rmeta_bytes);

        let rlib_bytes = b"final-rlib-bytes".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: json_line,
                    outputs: vec![
                        OutputFile {
                            rel_path: "libpipe.rmeta".to_string(),
                            digest: rmeta_digest.clone(),
                            size_bytes: rmeta_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "libpipe.rlib".to_string(),
                            digest: rlib_digest.clone(),
                            size_bytes: rlib_bytes.len() as u64,
                            is_executable: false,
                        },
                    ],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 5,
                inline_outputs: vec![encode_inline_blob(
                    rlib_digest.clone(),
                    rlib_bytes.clone(),
                )],
            })),
        })
        .await
        .unwrap();

        let mut completed_ev = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), exec_stream.message())
            .await
            .unwrap()
            .unwrap()
        {
            if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                completed_ev = Some(ev);
                break;
            }
        }
        let completed_ev = completed_ev.expect("expected Completed event");
        let res = match completed_ev.event {
            Some(execute_event::Event::Completed(res)) => res,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.outputs.len(), 2);
        assert!(res.outputs.iter().any(|o| o.digest == rmeta_digest));
        assert!(
            !completed_ev
                .inline_blobs
                .iter()
                .any(|b| b.digest == rmeta_digest),
            "already-pipelined .rmeta must not be re-inlined on Completed"
        );
        assert_eq!(completed_ev.inline_blobs.len(), 1);
        let (comp_rlib_digest, comp_rlib_bytes) = decode_inline_blob(
            completed_ev.inline_blobs[0].clone(),
            MAX_INLINE_OUTPUT_TOTAL_BYTES,
        )
        .unwrap();
        assert_eq!(comp_rlib_digest, rlib_digest);
        assert_eq!(comp_rlib_bytes, rlib_bytes);
    }

    #[tokio::test]
    async fn omit_output_blobs_omits_stub_eligible_but_inlines_dep_info_on_execute_and_cache() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let (w_tx, mut w_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-bwob-omit",
            2,
            4.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;

        let mut req = sample_execute_request(Vec::new(), None);
        req.omit_output_blobs = true;
        let action_key = compute_action_key(&req);

        let mut exec_stream = exec.execute(req.clone()).await.unwrap().into_inner();
        let assign = match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob, got {other:?}"),
        };

        let rmeta_bytes = b"bwob-pipelined-rmeta-bytes-".repeat(64);
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();
        let json_line = b"{\"$message_type\":\"artifact\",\"artifact\":\"/__shardc__/emit/libbwob.rmeta\",\"emit\":\"metadata\"}\n".to_vec();

        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                JobPipelinedMetadata {
                    job_id: assign.job_id.clone(),
                    metadata: Some(OutputFile {
                        rel_path: "libbwob.rmeta".to_string(),
                        digest: rmeta_digest.clone(),
                        size_bytes: rmeta_bytes.len() as u64,
                        is_executable: false,
                    }),
                    json_artifact_line: json_line.clone(),
                    inline_blob: Some(encode_inline_blob(
                        rmeta_digest.clone(),
                        rmeta_bytes.clone(),
                    )),
                },
            )),
        })
        .await
        .unwrap();

        let mut got_pipelined = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), exec_stream.message())
            .await
            .unwrap()
            .unwrap()
        {
            match ev.event {
                Some(execute_event::Event::AcceptedJobId(_)) => continue,
                Some(execute_event::Event::PipelinedMetadata(pm)) => {
                    got_pipelined = Some((pm, ev.inline_blobs));
                    break;
                }
                other => panic!("expected PipelinedMetadata before Completed, got {other:?}"),
            }
        }
        let (pm, pm_blobs) = got_pipelined.expect("expected PipelinedMetadata event");
        let pm_meta = pm.metadata.unwrap();
        assert_eq!(pm_meta.rel_path, "libbwob.rmeta");
        assert_eq!(pm_meta.digest, rmeta_digest);
        assert_eq!(pm_meta.size_bytes, rmeta_bytes.len() as u64);
        assert_eq!(pm.json_artifact_line, json_line);
        assert!(
            pm_blobs.is_empty(),
            "omit_output_blobs=true must omit stub-eligible .rmeta inline blob from PipelinedMetadata"
        );
        // Metadata must still be ingested into CAS and hot_cache for non-BwoB cache hits.
        assert_eq!(
            coord
                .state
                .cas
                .read_bytes(&CasBlobKey::new(rmeta_digest.clone(), false))
                .unwrap(),
            rmeta_bytes
        );
        assert!(coord.state.hot_cache.get(&rmeta_digest).is_some());

        let rlib_bytes = b"bwob-final-rlib-bytes".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        let dep_bytes = b"/__shardc__/emit/libbwob.rlib: src/lib.rs\n".to_vec();
        let dep_digest = blake3::hash(&dep_bytes).to_hex().to_string();

        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: json_line,
                    outputs: vec![
                        OutputFile {
                            rel_path: "libbwob.rmeta".to_string(),
                            digest: rmeta_digest.clone(),
                            size_bytes: rmeta_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "libbwob.rlib".to_string(),
                            digest: rlib_digest.clone(),
                            size_bytes: rlib_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "libbwob.d".to_string(),
                            digest: dep_digest.clone(),
                            size_bytes: dep_bytes.len() as u64,
                            is_executable: false,
                        },
                    ],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 5,
                inline_outputs: vec![
                    encode_inline_blob(rlib_digest.clone(), rlib_bytes.clone()),
                    encode_inline_blob(dep_digest.clone(), dep_bytes.clone()),
                ],
            })),
        })
        .await
        .unwrap();

        let mut completed_ev = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), exec_stream.message())
            .await
            .unwrap()
            .unwrap()
        {
            if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                completed_ev = Some(ev);
                break;
            }
        }
        let completed_ev = completed_ev.expect("expected Completed event");
        let res = match completed_ev.event {
            Some(execute_event::Event::Completed(res)) => res,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.outputs.len(), 3);
        assert_eq!(completed_ev.inline_blobs.len(), 1);
        let (comp_dep_digest, comp_dep_bytes) = decode_inline_blob(
            completed_ev.inline_blobs[0].clone(),
            MAX_INLINE_OUTPUT_TOTAL_BYTES,
        )
        .unwrap();
        assert_eq!(comp_dep_digest, dep_digest);
        assert_eq!(comp_dep_bytes, dep_bytes);

        // All outputs must be stored in Coordinator CAS and Action Cache.
        assert_eq!(
            coord
                .state
                .cas
                .read_bytes(&CasBlobKey::new(rlib_digest.clone(), false))
                .unwrap(),
            rlib_bytes
        );
        assert_eq!(
            coord
                .state
                .cas
                .read_bytes(&CasBlobKey::new(dep_digest.clone(), false))
                .unwrap(),
            dep_bytes
        );
        assert!(coord.state.action_cache.get(&action_key).unwrap().is_some());

        // GetActionResult with omit_output_blobs = true returns ONLY .d inline blob.
        let gar_omit = exec
            .get_action_result(GetActionResultRequest {
                action_key: action_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: true,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(gar_omit.hit);
        assert_eq!(gar_omit.result.as_ref().unwrap().outputs.len(), 3);
        assert_eq!(gar_omit.inline_blobs.len(), 1);
        let (gar_omit_digest, gar_omit_bytes) = decode_inline_blob(
            gar_omit.inline_blobs[0].clone(),
            MAX_INLINE_OUTPUT_TOTAL_BYTES,
        )
        .unwrap();
        assert_eq!(gar_omit_digest, dep_digest);
        assert_eq!(gar_omit_bytes, dep_bytes);

        // GetActionResult with omit_output_blobs = false on the exact same action_key returns all 3 blobs.
        let gar_full = exec
            .get_action_result(GetActionResultRequest {
                action_key: action_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(gar_full.hit);
        assert_eq!(gar_full.inline_blobs.len(), 3);
        let mut full_blobs: HashMap<String, Vec<u8>> = HashMap::new();
        for blob in gar_full.inline_blobs {
            let (d, bytes) = decode_inline_blob(blob, MAX_INLINE_OUTPUT_TOTAL_BYTES).unwrap();
            full_blobs.insert(d, bytes);
        }
        assert_eq!(full_blobs.get(&rmeta_digest), Some(&rmeta_bytes));
        assert_eq!(full_blobs.get(&rlib_digest), Some(&rlib_bytes));
        assert_eq!(full_blobs.get(&dep_digest), Some(&dep_bytes));

        // Second Execute with omit_output_blobs = true and no_cache = false hits Action Cache directly.
        req.no_cache = false;
        let mut cached_stream = exec.execute(req).await.unwrap().into_inner();
        let cached_ev = tokio::time::timeout(Duration::from_secs(2), cached_stream.message())
            .await
            .unwrap()
            .unwrap()
            .expect("expected cached Completed event");
        assert!(matches!(
            cached_ev.event,
            Some(execute_event::Event::Completed(ref r)) if r.exit_code == 0 && r.outputs.len() == 3
        ));
        assert_eq!(cached_ev.inline_blobs.len(), 1);
        let (cached_dep_digest, cached_dep_bytes) = decode_inline_blob(
            cached_ev.inline_blobs[0].clone(),
            MAX_INLINE_OUTPUT_TOTAL_BYTES,
        )
        .unwrap();
        assert_eq!(cached_dep_digest, dep_digest);
        assert_eq!(cached_dep_bytes, dep_bytes);
    }

    #[tokio::test]
    async fn coordinator_heartbeat_ack_echoes_ping_seq() {
        let coord = spawn_test_coordinator().await;
        let (w_tx, mut w_rx) = connect_mock_worker(coord.channel.clone(), "w-hb-ack", None).await;

        // ping_seq == 0 must not generate HeartbeatAck; subsequent ping_seq > 0 must echo.
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 2.5,
                rtt_ms: 1.0,
                ping_seq: 0,
                warm_tenants: Vec::new(),
            })),
        })
        .await
        .unwrap();

        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 2.5,
                rtt_ms: 1.0,
                ping_seq: 42,
                warm_tenants: Vec::new(),
            })),
        })
        .await
        .unwrap();

        let ack1 = tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack1.msg,
            Some(coordinator_to_worker::Msg::HeartbeatAck(HeartbeatAck {
                ping_seq: 42,
                other_tenants_queued: false,
            }))
        ));

        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                active_jobs: 1,
                speed_score: 2.5,
                rtt_ms: 2.0,
                ping_seq: 99,
                warm_tenants: Vec::new(),
            })),
        })
        .await
        .unwrap();

        let ack2 = tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack2.msg,
            Some(coordinator_to_worker::Msg::HeartbeatAck(HeartbeatAck {
                ping_seq: 99,
                other_tenants_queued: false,
            }))
        ));
    }

    async fn send_success_completion_with_duration(
        coord: &TestCoordinator,
        worker_tx: &mpsc::Sender<WorkerToCoordinator>,
        job_id: String,
        duration_ms: u64,
    ) {
        let out_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"rlib-out", Duration::from_secs(60))
            .unwrap();
        worker_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libfoo.rlib".to_string(),
                            digest: out_digest,
                            size_bytes: 8,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn coordinator_keeps_reported_speed_score_stable_and_enables_pipelining() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let (wa_tx, mut wa_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-a",
            2,
            1.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;
        let (wb_tx, mut wb_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-b",
            2,
            4.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;

        // Fill all 4 cluster slots (2 on w-a, 2 on w-b) and verify pipelining is never disabled
        // and slow_spillover is never set.
        let mut streams = Vec::new();
        for idx in 0..4usize {
            let mut req = make_rs_request(&coord, format!("pub fn multi_{idx}() {{}}").as_bytes(), true);
            req.local_idle_slots = 0;
            req.local_speed_score = 10.0;
            streams.push(exec.execute(req).await.unwrap().into_inner());
        }

        let mut wa_jobs = Vec::new();
        let mut wb_jobs = Vec::new();
        for _ in 0..2 {
            match tokio::time::timeout(Duration::from_secs(2), wa_rx.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .msg
            {
                Some(coordinator_to_worker::Msg::AssignJob(aj)) => {
                    assert!(!aj.disable_pipelining);
                    wa_jobs.push(aj.job_id);
                }
                other => panic!("expected AssignJob on w-a, got {other:?}"),
            }
            match tokio::time::timeout(Duration::from_secs(2), wb_rx.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .msg
            {
                Some(coordinator_to_worker::Msg::AssignJob(aj)) => {
                    assert!(!aj.disable_pipelining);
                    wb_jobs.push(aj.job_id);
                }
                other => panic!("expected AssignJob on w-b, got {other:?}"),
            }
        }

        // Complete with very different durations: speed_score must stay untouched (no throughput_factor distortion).
        for j in wa_jobs {
            send_success_completion_with_duration(&coord, &wa_tx, j, 4000).await;
        }
        for j in wb_jobs {
            send_success_completion_with_duration(&coord, &wb_tx, j, 100).await;
        }
        for s in &mut streams {
            let mut saw_completed = false;
            while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), s.message())
                .await
                .unwrap()
                .unwrap()
            {
                assert!(!ev.slow_spillover);
                if let Some(execute_event::Event::Completed(r)) = ev.event {
                    assert_eq!(r.exit_code, 0);
                    saw_completed = true;
                    break;
                }
            }
            assert!(saw_completed);
        }

        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        let wa_summary = status.workers.iter().find(|w| w.worker_id == "w-a").unwrap();
        let wb_summary = status.workers.iter().find(|w| w.worker_id == "w-b").unwrap();
        assert!((wa_summary.speed_score - 1.0).abs() < 1e-9);
        assert!((wb_summary.speed_score - 4.0).abs() < 1e-9);
        drop(wa_tx);
        drop(wb_tx);
    }

    #[tokio::test]
    async fn coordinator_warm_inline_output_hits_hot_cache_without_disk_read() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.hot_cache_max_bytes = 64 * 1024;
        })
        .await;
        let mut exec = exec_client(coord.channel.clone());

        let out_bytes = vec![0x5Au8; 4096];
        let out_digest = coord
            .state
            .cas
            .put_bytes(None, false, &out_bytes, Duration::from_secs(60))
            .unwrap();

        let action_key = "warm-inline-hot-cache-test-key".to_string();
        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "libwarm.rlib".to_string(),
                digest: out_digest.clone(),
                size_bytes: out_bytes.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        coord.state.action_cache.put(&action_key, &result).unwrap();

        // 1. Cold GetActionResult misses hot_cache, reads disk, and populates hot_cache.
        assert_eq!(coord.state.hot_cache.stats().entries, 0);
        let gar1 = exec
            .get_action_result(GetActionResultRequest {
                action_key: action_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(gar1.hit);
        assert_eq!(gar1.inline_blobs.len(), 1);
        let (d1, raw1) =
            decode_inline_blob(gar1.inline_blobs[0].clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
                .unwrap();
        assert_eq!(d1, out_digest);
        assert_eq!(raw1, out_bytes);

        let stats_after_cold = coord.state.hot_cache.stats();
        assert_eq!(stats_after_cold.entries, 1);
        assert_eq!(stats_after_cold.misses, 1);
        assert_eq!(stats_after_cold.hits, 0);

        // 2. Warm GetActionResult hits hot_cache directly without incrementing misses.
        let gar2 = exec
            .get_action_result(GetActionResultRequest {
                action_key: action_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(gar2.hit);
        assert_eq!(gar2.inline_blobs.len(), 1);
        assert_eq!(gar2.inline_blobs[0].data, gar1.inline_blobs[0].data);
        let (d2, raw2) =
            decode_inline_blob(gar2.inline_blobs[0].clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
                .unwrap();
        assert_eq!(d2, out_digest);
        assert_eq!(raw2, out_bytes);

        let stats_after_warm = coord.state.hot_cache.stats();
        assert_eq!(stats_after_warm.hits, 1);
        assert_eq!(stats_after_warm.misses, 1);
    }

    #[tokio::test]
    async fn coordinator_offloads_crates_and_reports_remote_duration_ms() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let (wan_tx, mut wan_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-wan-short",
            2,
            10.0,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;
        wan_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                    active_jobs: 0,
                    speed_score: 10.0,
                    rtt_ms: 50.0,
                    ping_seq: 0,
                    warm_tenants: Vec::new(),
                })),
            })
            .await
            .unwrap();

        // 1. Short crate still dispatches to idle remote worker (no PreferLocal rejection).
        let mut req_short = make_rs_request(&coord, b"pub fn short_crate() {}", false);
        req_short.local_idle_slots = 4;
        req_short.local_speed_score = 4.0;
        req_short.estimated_duration_ms = 80;
        let mut s_short = exec.execute(req_short).await.unwrap().into_inner();
        let j_short = match tokio::time::timeout(Duration::from_secs(2), wan_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob for short crate, got {other:?}"),
        };
        send_success_completion_with_duration(&coord, &wan_tx, j_short, 42).await;
        assert!(matches!(
            recv_terminal_event(&mut s_short).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // 2. Heavy crate offloads to w-wan-short and Completed ExecuteEvent carries remote_duration_ms.
        let mut req_heavy = make_rs_request(&coord, b"pub fn heavy_crate() {}", false);
        req_heavy.local_idle_slots = 4;
        req_heavy.local_speed_score = 4.0;
        req_heavy.estimated_duration_ms = 150;
        let mut s_heavy = exec.execute(req_heavy.clone()).await.unwrap().into_inner();
        let j_heavy = match tokio::time::timeout(Duration::from_secs(2), wan_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob for heavy crate, got {other:?}"),
        };
        send_success_completion_with_duration(&coord, &wan_tx, j_heavy, 245).await;

        let mut completed_remote_ms = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), s_heavy.message())
            .await
            .unwrap()
            .unwrap()
        {
            if let Some(execute_event::Event::Completed(res)) = ev.event {
                assert_eq!(res.exit_code, 0);
                completed_remote_ms = Some(ev.remote_duration_ms);
                break;
            }
        }
        assert_eq!(completed_remote_ms, Some(245));

        // 3. Action Cache hit on Execute returns remote_duration_ms = 0.
        let mut s_cached = exec.execute(req_heavy).await.unwrap().into_inner();
        let mut cached_remote_ms = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), s_cached.message())
            .await
            .unwrap()
            .unwrap()
        {
            if let Some(execute_event::Event::Completed(res)) = ev.event {
                assert_eq!(res.exit_code, 0);
                cached_remote_ms = Some(ev.remote_duration_ms);
                break;
            }
        }
        assert_eq!(cached_remote_ms, Some(0));
    }

    #[tokio::test]
    async fn coordinator_lpt_queue_dispatches_heaviest_job_first_and_handles_disconnect() {
        async fn wait_for_queued_count(state: &CoordinatorState, expected: usize) {
            for _ in 0..100 {
                if state.queued_waiter_count() == expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!(
                "timed out waiting for queued_waiter_count == {expected} (got {})",
                state.queued_waiter_count()
            );
        }

        async fn recv_assign_job(
            w_rx: &mut tonic::Streaming<CoordinatorToWorker>,
        ) -> AssignJob {
            match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .msg
            {
                Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
                other => panic!("expected AssignJob, got {other:?}"),
            }
        }

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.queue_wait_ms = 5_000;
        })
        .await;
        let mut exec = exec_client(coord.channel.clone());

        let (w_tx, mut w_rx) = connect_mock_worker(coord.channel.clone(), "w-lpt", None).await;

        // 1. Hold the single slot on w-lpt.
        let mut s_hold = exec
            .execute(make_rs_request(&coord, b"pub fn hold() {}", true))
            .await
            .unwrap()
            .into_inner();
        let j_hold = recv_assign_job(&mut w_rx).await.job_id;

        // Enqueue light (100ms), heavy (2000ms), med_1 (500ms), med_2 (500ms) in order.
        let mut req_light = make_rs_request(&coord, b"pub fn light() {}", true);
        req_light.estimated_duration_ms = 100;
        let mut s_light = exec.execute(req_light.clone()).await.unwrap().into_inner();
        wait_for_queued_count(&coord.state, 1).await;

        let mut req_heavy = make_rs_request(&coord, b"pub fn heavy() {}", true);
        req_heavy.estimated_duration_ms = 2_000;
        let mut s_heavy = exec.execute(req_heavy.clone()).await.unwrap().into_inner();
        wait_for_queued_count(&coord.state, 2).await;

        let mut req_med_1 = make_rs_request(&coord, b"pub fn med_1() {}", true);
        req_med_1.estimated_duration_ms = 500;
        let med_1_digest = req_med_1.input_manifest[0].digest.clone();
        let mut s_med_1 = exec.execute(req_med_1).await.unwrap().into_inner();
        wait_for_queued_count(&coord.state, 3).await;

        let mut req_med_2 = make_rs_request(&coord, b"pub fn med_2() {}", true);
        req_med_2.estimated_duration_ms = 500;
        let med_2_digest = req_med_2.input_manifest[0].digest.clone();
        let mut s_med_2 = exec.execute(req_med_2).await.unwrap().into_inner();
        wait_for_queued_count(&coord.state, 4).await;

        // Also verify anti-stealing: a brand-new arrival with est=300ms cannot steal the freed slot
        // once j_hold finishes if checked before queued heavy/med jobs, and queued jobs drain in
        // strict LPT + FIFO order: heavy (2000) -> med_1 (500) -> med_2 (500) -> light (100).
        send_success_completion(&coord, &w_tx, j_hold).await;
        assert!(matches!(
            recv_terminal_event(&mut s_hold).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        let aj_1 = recv_assign_job(&mut w_rx).await;
        assert_eq!(
            aj_1.request.as_ref().unwrap().estimated_duration_ms,
            2_000
        );
        send_success_completion(&coord, &w_tx, aj_1.job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s_heavy).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        let aj_2 = recv_assign_job(&mut w_rx).await;
        let aj_2_req = aj_2.request.as_ref().unwrap();
        assert_eq!(aj_2_req.estimated_duration_ms, 500);
        assert_eq!(aj_2_req.input_manifest[0].digest, med_1_digest);
        send_success_completion(&coord, &w_tx, aj_2.job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s_med_1).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        let aj_3 = recv_assign_job(&mut w_rx).await;
        let aj_3_req = aj_3.request.as_ref().unwrap();
        assert_eq!(aj_3_req.estimated_duration_ms, 500);
        assert_eq!(aj_3_req.input_manifest[0].digest, med_2_digest);
        send_success_completion(&coord, &w_tx, aj_3.job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s_med_2).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        let aj_4 = recv_assign_job(&mut w_rx).await;
        assert_eq!(aj_4.request.as_ref().unwrap().estimated_duration_ms, 100);
        send_success_completion(&coord, &w_tx, aj_4.job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s_light).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert_eq!(coord.state.queued_waiter_count(), 0);

        // 2. Disconnect of a woken top waiter immediately wakes the next waiter (QueueWaiterGuard::drop).
        let mut hold_req = make_rs_request(&coord, b"pub fn hold_drop() {}", true);
        hold_req.estimated_duration_ms = 100;
        let mut s_hold2 = exec.execute(hold_req).await.unwrap().into_inner();
        let j_hold2 = recv_assign_job(&mut w_rx).await.job_id;

        let mut req_top = make_rs_request(&coord, b"pub fn top_drop() {}", true);
        req_top.estimated_duration_ms = 3_000;
        let mut req_next = make_rs_request(&coord, b"pub fn next_wake() {}", true);
        req_next.estimated_duration_ms = 400;

        let g_top = coord.state.register_queue_waiter(&req_top, None);
        let g_next = coord.state.register_queue_waiter(&req_next, None);
        let mut n_next = Box::pin(g_next.notified_owned());
        n_next.as_mut().enable();
        assert_eq!(coord.state.queued_waiter_count(), 2);

        // Complete hold_2 -> wakes ONLY g_top (not g_next).
        send_success_completion(&coord, &w_tx, j_hold2).await;
        assert!(matches!(
            recv_terminal_event(&mut s_hold2).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut n_next)
                .await
                .is_err(),
            "g_next must not be woken while higher-priority g_top holds the virtual slot"
        );
        // Brand-new lower-priority arrival cannot steal the slot virtually reserved for g_top.
        assert!(matches!(
            coord.state.try_assign_job(&req_next, None),
            AssignDecision::Busy
        ));

        // Dropping woken g_top immediately wakes g_next!
        drop(g_top);
        tokio::time::timeout(Duration::from_millis(200), n_next)
            .await
            .expect("dropping woken top waiter must immediately wake next LPT waiter");
        drop(g_next);
        assert_eq!(coord.state.queued_waiter_count(), 0);

        // 3. Disconnecting the last eligible worker immediately wakes all queued waiters with UnavailableReason.
        let mut s_hold3 = exec
            .execute(make_rs_request(&coord, b"pub fn hold_dc() {}", true))
            .await
            .unwrap()
            .into_inner();
        let _j_hold3 = recv_assign_job(&mut w_rx).await.job_id;

        let mut req_wait_a = make_rs_request(&coord, b"pub fn wait_a() {}", true);
        req_wait_a.estimated_duration_ms = 1_000;
        let mut s_wait_a = exec.execute(req_wait_a).await.unwrap().into_inner();
        wait_for_queued_count(&coord.state, 1).await;

        let mut req_wait_b = make_rs_request(&coord, b"pub fn wait_b() {}", true);
        req_wait_b.estimated_duration_ms = 200;
        let mut s_wait_b = exec.execute(req_wait_b).await.unwrap().into_inner();
        wait_for_queued_count(&coord.state, 2).await;

        // Disconnect w-lpt (last eligible worker).
        drop(w_tx);
        drop(w_rx);

        // Both queued waiters must immediately wake (well under queue_wait_ms=5000ms) with UnavailableReason.
        let _ = recv_terminal_event(&mut s_hold3).await;
        let ev_a = tokio::time::timeout(Duration::from_millis(500), recv_terminal_event(&mut s_wait_a))
            .await
            .expect("queued waiter A did not wake immediately on worker disconnect");
        assert!(matches!(ev_a, execute_event::Event::UnavailableReason(_)));
        let ev_b = tokio::time::timeout(Duration::from_millis(500), recv_terminal_event(&mut s_wait_b))
            .await
            .expect("queued waiter B did not wake immediately on worker disconnect");
        assert!(matches!(ev_b, execute_event::Event::UnavailableReason(_)));
        wait_for_queued_count(&coord.state, 0).await;
    }

    #[tokio::test]
    async fn coordinator_routes_cross_host_pure_rust_and_isolates_dylib_and_so() {
        async fn recv_assign_job(w_rx: &mut tonic::Streaming<CoordinatorToWorker>) -> AssignJob {
            match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .msg
            {
                Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
                other => panic!("expected AssignJob, got {other:?}"),
            }
        }

        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let linux_cross_tc = ToolchainInfo {
            rustc_release: "1.85.0".to_string(),
            commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
            commit_date: "2025-02-17".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "19.1".to_string(),
            target_triples: vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-apple-darwin".to_string(),
            ],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
        };
        let (linux_tx, mut linux_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-linux",
            1,
            2.0,
            true,
            vec![linux_cross_tc],
            Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
        )
        .await;

        let dylib_digest = coord
            .state
            .cas
            .put_bytes(None, true, b"macho-dylib", Duration::from_secs(60))
            .unwrap();
        let so_digest = coord
            .state
            .cas
            .put_bytes(None, true, b"\x7fELF-so", Duration::from_secs(60))
            .unwrap();

        // 1. Pure-Rust request from macOS client (target=aarch64-apple-darwin) runs on Linux worker.
        let mut pure_mac_req = make_rs_request(&coord, b"pub fn pure_mac() {}", false);
        pure_mac_req.host_triple = "aarch64-apple-darwin".to_string();
        pure_mac_req.target_triple = "aarch64-apple-darwin".to_string();
        pure_mac_req.client_glibc = None;

        let mut s_pure = exec.execute(pure_mac_req.clone()).await.unwrap().into_inner();
        let aj_pure = recv_assign_job(&mut linux_rx).await;
        send_success_completion(&coord, &linux_tx, aj_pure.job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s_pure).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // 2. Request with deps/0/libpm.dylib is rejected on Linux worker (NoEligibleWorker, no InstallToolchain).
        let mut dylib_req = pure_mac_req.clone();
        dylib_req.no_cache = true;
        dylib_req.input_manifest.push(InputFile {
            canonical_path: "deps/0/libpm.dylib".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: dylib_digest,
            symlink_target: String::new(),
        });
        assert!(matches!(
            coord.state.try_assign_job(&dylib_req, None),
            AssignDecision::NoEligibleWorker { ref auto_install_targets } if auto_install_targets.is_empty()
        ));
        let mut s_dylib_miss = exec.execute(dylib_req.clone()).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut s_dylib_miss).await,
            execute_event::Event::UnavailableReason(_)
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(80), linux_rx.message())
                .await
                .is_err(),
            "Linux worker must not receive InstallToolchain for .dylib host-ABI request"
        );

        // 3. Connecting a matching macOS worker (client_glibc = None) accepts the .dylib request.
        let mac_tc = ToolchainInfo {
            rustc_release: "1.85.0".to_string(),
            commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
            commit_date: "2025-02-17".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            llvm_version: "19.1".to_string(),
            target_triples: vec!["aarch64-apple-darwin".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
        };
        let (mac_tx, mut mac_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-mac",
            1,
            2.0,
            false,
            vec![mac_tc],
            None,
        )
        .await;
        let mut s_dylib_ok = exec.execute(dylib_req).await.unwrap().into_inner();
        let aj_dylib = recv_assign_job(&mut mac_rx).await;
        send_success_completion(&coord, &mac_tx, aj_dylib.job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s_dylib_ok).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // 4. Request with deps/0/libpm.so from Linux host requires both host_triple and glibc >= client_glibc.
        let mut so_req = make_rs_request(&coord, b"pub fn linux_so() {}", true);
        so_req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        so_req.target_triple = "aarch64-apple-darwin".to_string();
        so_req.client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 39,
        });
        so_req.input_manifest.push(InputFile {
            canonical_path: "deps/0/libpm.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: so_digest,
            symlink_target: String::new(),
        });
        assert!(matches!(
            coord.state.try_assign_job(&so_req, None),
            AssignDecision::NoEligibleWorker { ref auto_install_targets } if auto_install_targets.is_empty()
        ));

        // 5. Pure-Rust request targeting a missing target_triple emits InstallToolchain { requires_host_abi: false, target_triple }.
        // Remove w-mac and switch w-linux to only host target so w-linux lacks wasm32-unknown-unknown.
        drop(mac_tx);
        drop(mac_rx);
        let linux_host_only_tc = ToolchainInfo {
            rustc_release: "1.85.0".to_string(),
            commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
            commit_date: "2025-02-17".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "19.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
        };
        linux_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::UpdateToolchains(
                    UpdateToolchains {
                        toolchains: vec![linux_host_only_tc],
                    },
                )),
            })
            .await
            .unwrap();
        // Wait until w-linux update is reflected.
        for _ in 0..40 {
            let status = exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap()
                .into_inner();
            if status
                .workers
                .iter()
                .find(|w| w.worker_id == "w-linux")
                .is_some_and(|w| {
                    w.toolchains.len() == 1 && w.toolchains[0].target_triples.len() == 1
                })
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut install_req = make_rs_request(&coord, b"pub fn cross_install() {}", true);
        install_req.host_triple = "aarch64-apple-darwin".to_string();
        install_req.target_triple = "aarch64-apple-darwin".to_string();
        install_req.rustup_toolchain_hint = Some("1.85.0-aarch64-apple-darwin".to_string());
        let mut s_inst = exec.execute(install_req).await.unwrap().into_inner();
        let install_msg = tokio::time::timeout(Duration::from_secs(2), linux_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let inst = match install_msg.msg {
            Some(coordinator_to_worker::Msg::InstallToolchain(inst)) => {
                assert!(!inst.requires_host_abi);
                assert_eq!(inst.host_triple, "aarch64-apple-darwin");
                assert_eq!(inst.target_triple, "aarch64-apple-darwin");
                assert_eq!(
                    inst.rustup_toolchain_hint.as_deref(),
                    Some("1.85.0-aarch64-apple-darwin")
                );
                inst
            }
            other => panic!("expected InstallToolchain, got {other:?}"),
        };
        linux_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::InstallToolchainFailed(
                    crate::proto::InstallToolchainFailed {
                        commit_hash: inst.commit_hash,
                        target_triple: inst.target_triple,
                        require_cranelift: inst.require_cranelift,
                        require_clippy: inst.require_clippy,
                        reason: "test failure".to_string(),
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_inst).await,
            execute_event::Event::UnavailableReason(_)
        ));
    }

    #[tokio::test]
    async fn coordinator_dual_action_cache_lookup_prefers_k_normal_then_k_sharded() {
        let coord = spawn_test_coordinator().await;
        let mut client = exec_client(coord.channel.clone());

        let normal_bytes = b"normal-rlib-bytes";
        let sharded_bytes = b"sharded-lto-off-rlib-bytes";
        let normal_digest = blake3::hash(normal_bytes).to_hex().to_string();
        let sharded_digest = blake3::hash(sharded_bytes).to_hex().to_string();
        coord
            .state
            .cas
            .put_bytes(Some(&normal_digest), false, normal_bytes, CAS_PIN_GRACE)
            .unwrap();
        coord
            .state
            .cas
            .put_bytes(Some(&sharded_digest), false, sharded_bytes, CAS_PIN_GRACE)
            .unwrap();

        let k_normal = "1".repeat(64);
        let k_sharded = "2".repeat(64);
        let k_missing = "3".repeat(64);

        let sharded_result = ActionResult {
            exit_code: 0,
            stdout: b"sharded-out".to_vec(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "libfoo.rlib".to_string(),
                digest: sharded_digest.clone(),
                size_bytes: sharded_bytes.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let normal_result = ActionResult {
            exit_code: 0,
            stdout: b"normal-out".to_vec(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "libfoo.rlib".to_string(),
                digest: normal_digest.clone(),
                size_bytes: normal_bytes.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        // 1. Both missing -> miss recorded once.
        let miss_resp = client
            .get_action_result(GetActionResultRequest {
                action_key: k_missing.clone(),
                secondary_action_key: Some(k_sharded.clone()),
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!miss_resp.hit);
        assert!(miss_resp.result.is_none());
        assert_eq!(coord.state.cache_hits(), 0);
        assert_eq!(coord.state.cache_misses(), 1);

        // 2. Only K_sharded populated -> dual lookup hits K_sharded, records 1 hit.
        coord
            .state
            .action_cache
            .put(&k_sharded, &sharded_result)
            .unwrap();
        let sec_hit = client
            .get_action_result(GetActionResultRequest {
                action_key: k_normal.clone(),
                secondary_action_key: Some(k_sharded.clone()),
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(sec_hit.hit);
        assert_eq!(sec_hit.result.unwrap().stdout, b"sharded-out");
        assert_eq!(sec_hit.inline_blobs.len(), 1);
        assert_eq!(sec_hit.inline_blobs[0].digest, sharded_digest);
        assert_eq!(coord.state.cache_hits(), 1);
        assert_eq!(coord.state.cache_misses(), 1);

        // 3. Both K_normal and K_sharded populated -> prefers K_normal, records 1 hit.
        coord
            .state
            .action_cache
            .put(&k_normal, &normal_result)
            .unwrap();
        let pri_hit = client
            .get_action_result(GetActionResultRequest {
                action_key: k_normal.clone(),
                secondary_action_key: Some(k_sharded.clone()),
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(pri_hit.hit);
        assert_eq!(pri_hit.result.unwrap().stdout, b"normal-out");
        assert_eq!(pri_hit.inline_blobs.len(), 1);
        assert_eq!(pri_hit.inline_blobs[0].digest, normal_digest);
        assert_eq!(coord.state.cache_hits(), 2);
        assert_eq!(coord.state.cache_misses(), 1);
    }

    #[tokio::test]
    async fn coordinator_execute_shards_streams_missing_blobs_accepted_objects_compile_error_and_cancel()
     {
        use crate::proto::{RemapOverride, ShardCompileError, ShardCompleted};

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.cgu_shard_min_duration_ms = 500;
        })
        .await;
        let mut client = exec_client(coord.channel.clone());

        let src_bytes = b"fn main() {}\n";
        let src_digest = blake3::hash(src_bytes).to_hex().to_string();
        let mut base_req = sample_execute_request(
            vec![InputFile {
                canonical_path: "/__shardc__/src/main.rs".to_string(),
                digest: src_digest.clone(),
                is_executable: false,
                kind: InputKind::Regular as i32,
                symlink_target: String::new(),
            }],
            None,
        );
        base_req.local_speed_score = 10.0;
        base_req.estimated_duration_ms = 200;

        // 1. Pre-upload eligibility guard: estimated_duration_ms < cgu_shard_min_duration_ms
        // emits UnavailableReason BEFORE MissingBlobs even though src_digest is absent.
        let mut guard_stream = client
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(base_req.clone()),
                exclude_worker_id: Some("w-local".to_string()),
                max_remote_shards: 4,
                explicit_codegen_units: None,
                inject_lto_off: true,
                remap_overrides: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        let guard_ev = guard_stream.message().await.unwrap().unwrap();
        match guard_ev.event {
            Some(execute_shards_event::Event::UnavailableReason(reason)) => {
                assert!(
                    reason.contains("cgu_shard_min_duration_ms"),
                    "unexpected guard reason: {reason}"
                );
            }
            other => panic!("expected UnavailableReason, got {other:?}"),
        }
        assert!(guard_stream.message().await.unwrap().is_none());

        // 2. MissingBlobsEvent when input blob is absent and guards pass.
        base_req.estimated_duration_ms = 5000;
        let mut missing_stream = client
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(base_req.clone()),
                exclude_worker_id: Some("w-local".to_string()),
                max_remote_shards: 4,
                explicit_codegen_units: None,
                inject_lto_off: true,
                remap_overrides: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        let missing_ev = missing_stream.message().await.unwrap().unwrap();
        match missing_ev.event {
            Some(execute_shards_event::Event::MissingBlobs(mb)) => {
                assert_eq!(mb.digests, vec![src_digest.clone()]);
            }
            other => panic!("expected MissingBlobs, got {other:?}"),
        }
        assert!(missing_stream.message().await.unwrap().is_none());

        // Upload the input blob and connect 1 excluded co-located worker + 2 eligible remote workers.
        coord
            .state
            .cas
            .put_bytes(Some(&src_digest), false, src_bytes, CAS_PIN_GRACE)
            .unwrap();
        let mut sharding_tc = sample_toolchain();
        sharding_tc.cgu_sharding_supported = true;

        let (_wlocal_tx, mut wlocal_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-local",
            4,
            20.0,
            false,
            vec![sharding_tc.clone()],
            None,
        )
        .await;
        let (w1_tx, mut w1_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w1",
            4,
            12.0,
            false,
            vec![sharding_tc.clone()],
            None,
        )
        .await;
        let (w2_tx, mut w2_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w2",
            4,
            12.0,
            false,
            vec![sharding_tc],
            None,
        )
        .await;

        let remap_overrides = vec![RemapOverride {
            from_canonical: "/__shardc__/src".to_string(),
            to: "/client/src".to_string(),
        }];

        // 3. Happy path: ShardsAccepted + ShardObjectsEvent forwarding env_dep_lines and inline outputs.
        let mut ok_stream = client
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(base_req.clone()),
                exclude_worker_id: Some("w-local".to_string()),
                max_remote_shards: 4,
                explicit_codegen_units: None,
                inject_lto_off: true,
                remap_overrides: remap_overrides.clone(),
            })
            .await
            .unwrap()
            .into_inner();

        let accepted = ok_stream.message().await.unwrap().unwrap();
        match accepted.event {
            Some(execute_shards_event::Event::ShardsAccepted(sa)) => {
                assert_eq!(sa.shard_total, 3);
            }
            other => panic!("expected ShardsAccepted, got {other:?}"),
        }

        // Verify w-local was excluded and w1/w2 got AssignJob with ShardRole::Shard + collect_env_deps=true.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), wlocal_rx.message())
                .await
                .is_err(),
            "excluded worker w-local must not receive AssignJob"
        );
        let assign_1 = match w1_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for w1, got {other:?}"),
        };
        let assign_2 = match w2_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for w2, got {other:?}"),
        };
        for aj in [&assign_1, &assign_2] {
            assert!(aj.disable_pipelining);
            let spec = aj.shard_spec.as_ref().unwrap();
            assert_eq!(spec.role, ShardRole::Shard as i32);
            assert_eq!(spec.shard_total, 3);
            assert!(spec.inject_lto_off);
            assert!(spec.collect_env_deps);
            assert_eq!(spec.remap_overrides, remap_overrides);
        }

        let obj1_bytes = b"elf-object-shard-1".to_vec();
        let obj1_digest = blake3::hash(&obj1_bytes).to_hex().to_string();
        let obj2_bytes = b"elf-object-shard-2".to_vec();
        let obj2_digest = blake3::hash(&obj2_bytes).to_hex().to_string();

        let spec_1 = assign_1.shard_spec.unwrap();
        let spec_2 = assign_2.shard_spec.unwrap();
        w1_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ShardCompleted(ShardCompleted {
                    job_id: assign_1.job_id.clone(),
                    shard_index: spec_1.shard_index,
                    all_cgu_names: vec!["cgu.0".to_string(), "cgu.1".to_string()],
                    artifacts: vec![ShardCguArtifact {
                        cgu_name: "cgu.1.rcgu.o".to_string(),
                        object: Some(OutputFile {
                            rel_path: "cgu.1.rcgu.o".to_string(),
                            digest: obj1_digest.clone(),
                            size_bytes: obj1_bytes.len() as u64,
                            is_executable: false,
                        }),
                        global_asm_object: None,
                        dwarf_object: None,
                    }],
                    inline_outputs: vec![encode_inline_blob(obj1_digest.clone(), obj1_bytes.clone())],
                    duration_ms: 150,
                    env_dep_lines: vec!["# env-dep:FOO=bar".to_string()],
                })),
            })
            .await
            .unwrap();
        w2_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ShardCompleted(ShardCompleted {
                    job_id: assign_2.job_id.clone(),
                    shard_index: spec_2.shard_index,
                    all_cgu_names: vec!["cgu.0".to_string(), "cgu.1".to_string()],
                    artifacts: vec![ShardCguArtifact {
                        cgu_name: "cgu.2.rcgu.o".to_string(),
                        object: Some(OutputFile {
                            rel_path: "cgu.2.rcgu.o".to_string(),
                            digest: obj2_digest.clone(),
                            size_bytes: obj2_bytes.len() as u64,
                            is_executable: false,
                        }),
                        global_asm_object: None,
                        dwarf_object: None,
                    }],
                    inline_outputs: vec![encode_inline_blob(obj2_digest.clone(), obj2_bytes.clone())],
                    duration_ms: 160,
                    env_dep_lines: vec!["# env-dep:BAR=baz".to_string()],
                })),
            })
            .await
            .unwrap();

        let mut received_shards = HashMap::new();
        for _ in 0..2 {
            let ev = ok_stream.message().await.unwrap().unwrap();
            match ev.event {
                Some(execute_shards_event::Event::ShardObjects(so)) => {
                    assert_eq!(so.inline_outputs.len(), 1);
                    let (decoded_digest, decoded_bytes) =
                        decode_inline_blob(so.inline_outputs[0].clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
                            .unwrap();
                    received_shards.insert(so.shard_index, (so.env_dep_lines, decoded_digest, decoded_bytes));
                }
                other => panic!("expected ShardObjects, got {other:?}"),
            }
        }
        assert!(ok_stream.message().await.unwrap().is_none());
        assert_eq!(
            received_shards.get(&spec_1.shard_index),
            Some(&(vec!["# env-dep:FOO=bar".to_string()], obj1_digest, obj1_bytes))
        );
        assert_eq!(
            received_shards.get(&spec_2.shard_index),
            Some(&(vec!["# env-dep:BAR=baz".to_string()], obj2_digest, obj2_bytes))
        );

        // 4. ShardCompileError cancels sibling shard and terminates stream (exit_code 0 -> 1).
        let mut err_stream = client
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(base_req.clone()),
                exclude_worker_id: Some("w-local".to_string()),
                max_remote_shards: 4,
                explicit_codegen_units: None,
                inject_lto_off: true,
                remap_overrides: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        match err_stream.message().await.unwrap().unwrap().event {
            Some(execute_shards_event::Event::ShardsAccepted(_)) => {}
            other => panic!("expected ShardsAccepted, got {other:?}"),
        }
        let err_assign_1 = match w1_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for w1, got {other:?}"),
        };
        let err_assign_2 = match w2_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for w2, got {other:?}"),
        };
        w1_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ShardCompileError(
                    ShardCompileError {
                        job_id: err_assign_1.job_id.clone(),
                        shard_index: err_assign_1.shard_spec.unwrap().shard_index,
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: b"error[E0308]: mismatched types".to_vec(),
                    },
                )),
            })
            .await
            .unwrap();

        match err_stream.message().await.unwrap().unwrap().event {
            Some(execute_shards_event::Event::ShardCompileError(ce)) => {
                assert_eq!(ce.exit_code, 1);
                assert_eq!(ce.stderr, b"error[E0308]: mismatched types");
            }
            other => panic!("expected ShardCompileError, got {other:?}"),
        }
        assert!(err_stream.message().await.unwrap().is_none());
        let w2_cancel = tokio::time::timeout(Duration::from_secs(2), w2_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match w2_cancel.msg {
            Some(coordinator_to_worker::Msg::CancelJob(cj)) => {
                assert_eq!(cj.job_id, err_assign_2.job_id);
            }
            other => panic!("expected CancelJob on sibling w2, got {other:?}"),
        }

        // 5. Client stream drop cancels all in-flight remote shards cleanly.
        let mut drop_stream = client
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(base_req),
                exclude_worker_id: Some("w-local".to_string()),
                max_remote_shards: 4,
                explicit_codegen_units: None,
                inject_lto_off: true,
                remap_overrides: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        match drop_stream.message().await.unwrap().unwrap().event {
            Some(execute_shards_event::Event::ShardsAccepted(_)) => {}
            other => panic!("expected ShardsAccepted, got {other:?}"),
        }
        let drop_assign_1 = match w1_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for w1, got {other:?}"),
        };
        let drop_assign_2 = match w2_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for w2, got {other:?}"),
        };
        drop(drop_stream);

        let cancel_1 = tokio::time::timeout(Duration::from_secs(2), w1_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match cancel_1.msg {
            Some(coordinator_to_worker::Msg::CancelJob(cj)) => {
                assert_eq!(cj.job_id, drop_assign_1.job_id);
            }
            other => panic!("expected CancelJob on w1 after drop, got {other:?}"),
        }
        let cancel_2 = tokio::time::timeout(Duration::from_secs(2), w2_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match cancel_2.msg {
            Some(coordinator_to_worker::Msg::CancelJob(cj)) => {
                assert_eq!(cj.job_id, drop_assign_2.job_id);
            }
            other => panic!("expected CancelJob on w2 after drop, got {other:?}"),
        }
    }

    async fn connect_mock_worker_with_bundles(
        ch: Channel,
        worker_id: &str,
        supports_tree_bundles: bool,
    ) -> (
        mpsc::Sender<WorkerToCoordinator>,
        tonic::Streaming<CoordinatorToWorker>,
    ) {
        let mut client = worker_client(ch);
        let (tx, rx) = mpsc::channel(32);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores: 2,
                max_concurrent_jobs: 2,
                toolchains: vec![sample_toolchain()],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 10.0,
                rtt_ms: 0.0,
                supports_tree_bundles,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            })),
        })
        .await
        .unwrap();

        let mut resp_stream = client
            .worker_session(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        let first = resp_stream.message().await.unwrap().unwrap();
        match first.msg {
            Some(coordinator_to_worker::Msg::Registered(reg)) => {
                assert_eq!(reg.worker_id, worker_id);
            }
            other => panic!("expected WorkerRegistered, got {other:?}"),
        }
        (tx, resp_stream)
    }

    async fn collect_batch_download_events(
        stream: &mut tonic::Streaming<BatchDownloadBlobEvent>,
    ) -> Vec<(Option<String>, Vec<u8>)> {
        let mut results: Vec<(Option<String>, Vec<u8>)> = Vec::new();
        let mut cur_digest: Option<String> = None;
        let mut cur_total: u64 = 0;
        let mut cur_buf: Vec<u8> = Vec::new();

        while let Some(ev) = stream.message().await.unwrap() {
            match ev.event {
                Some(batch_download_blob_event::Event::NotFoundDigest(d)) => {
                    assert!(cur_digest.is_none(), "not_found inside open blob stream");
                    results.push((Some(d), Vec::new()));
                }
                Some(batch_download_blob_event::Event::Chunk(chunk)) => {
                    if chunk.offset == 0 {
                        assert!(cur_digest.is_none(), "previous blob did not finish");
                        cur_digest = Some(chunk.digest.clone());
                        cur_total = chunk.total_size;
                        cur_buf.clear();
                    }
                    assert_eq!(chunk.offset, cur_buf.len() as u64);
                    let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
                    cur_buf.extend_from_slice(&raw);
                    if cur_buf.len() as u64 == cur_total {
                        results.push((cur_digest.take(), std::mem::take(&mut cur_buf)));
                    }
                }
                None => panic!("empty BatchDownloadBlobEvent"),
            }
        }
        assert!(cur_digest.is_none(), "truncated blob in batch download");
        results
    }

    #[tokio::test]
    async fn coordinator_batch_upload_and_download_blobs_roundtrip_and_zero_byte() {
        let coord = spawn_test_coordinator().await;
        let mut client = cas_client(coord.channel.clone());

        // Empty batch upload -> empty uploaded list; empty batch download -> empty stream.
        let empty_up = client
            .batch_upload_blobs(tokio_stream::iter(Vec::<BlobChunk>::new()))
            .await
            .unwrap()
            .into_inner();
        assert!(empty_up.uploaded.is_empty());

        let mut empty_dl = client
            .batch_download_blobs(BatchDownloadBlobsRequest {
                digests: Vec::new(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(empty_dl.message().await.unwrap().is_none());

        let small_payload = b"hello tree bundle batch cas".to_vec();
        let small_digest = blake3::hash(&small_payload).to_hex().to_string();

        let multi_len = 2 * 1024 * 1024 + 96 * 1024;
        let multi_payload: Vec<u8> = (0..multi_len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let multi_digest = blake3::hash(&multi_payload).to_hex().to_string();

        let mut chunks = Vec::new();
        chunks.extend(encode_blob_chunks(EMPTY_BLAKE3_HEX, b"").unwrap());
        chunks.extend(encode_blob_chunks(&small_digest, &small_payload).unwrap());
        let multi_chunks = encode_blob_chunks(&multi_digest, &multi_payload).unwrap();
        assert!(multi_chunks.len() > 1);
        chunks.extend(multi_chunks);

        let up_resp = client
            .batch_upload_blobs(tokio_stream::iter(chunks))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(up_resp.uploaded.len(), 3);
        assert_eq!(up_resp.uploaded[0].digest, EMPTY_BLAKE3_HEX);
        assert_eq!(up_resp.uploaded[0].committed_bytes, 0);
        assert_eq!(up_resp.uploaded[1].digest, small_digest);
        assert_eq!(up_resp.uploaded[1].committed_bytes, small_payload.len() as u64);
        assert_eq!(up_resp.uploaded[2].digest, multi_digest);
        assert_eq!(up_resp.uploaded[2].committed_bytes, multi_payload.len() as u64);

        // HotChunkCache populated on upload for small/zero-byte entries.
        assert!(coord.state.hot_cache.get(EMPTY_BLAKE3_HEX).is_some());
        assert!(coord.state.hot_cache.get(&small_digest).is_some());

        // Download all three in a different order via BatchDownloadBlobs.
        let mut dl_stream = client
            .batch_download_blobs(BatchDownloadBlobsRequest {
                digests: vec![
                    multi_digest.clone(),
                    EMPTY_BLAKE3_HEX.to_string(),
                    small_digest.clone(),
                ],
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let downloaded = collect_batch_download_events(&mut dl_stream).await;
        assert_eq!(downloaded.len(), 3);
        assert_eq!(downloaded[0].0.as_deref(), Some(multi_digest.as_str()));
        assert_eq!(downloaded[0].1, multi_payload);
        assert_eq!(downloaded[1].0.as_deref(), Some(EMPTY_BLAKE3_HEX));
        assert!(downloaded[1].1.is_empty());
        assert_eq!(downloaded[2].0.as_deref(), Some(small_digest.as_str()));
        assert_eq!(downloaded[2].1, small_payload);
    }

    #[tokio::test]
    async fn coordinator_batch_download_emits_not_found_without_aborting_stream() {
        let coord = spawn_test_coordinator().await;
        let mut client = cas_client(coord.channel.clone());

        let p1 = b"first present blob".to_vec();
        let d1 = blake3::hash(&p1).to_hex().to_string();
        let p2 = b"second present blob".to_vec();
        let d2 = blake3::hash(&p2).to_hex().to_string();
        let missing = "e".repeat(64);

        let mut chunks = encode_blob_chunks(&d1, &p1).unwrap();
        chunks.extend(encode_blob_chunks(&d2, &p2).unwrap());
        client
            .batch_upload_blobs(tokio_stream::iter(chunks))
            .await
            .unwrap();

        let mut dl_stream = client
            .batch_download_blobs(BatchDownloadBlobsRequest {
                digests: vec![d1.clone(), missing.clone(), d2.clone()],
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let events = collect_batch_download_events(&mut dl_stream).await;
        assert_eq!(events.len(), 3);
        assert_eq!(events[0], (Some(d1.clone()), p1));
        assert_eq!(events[1], (Some(missing), Vec::new()));
        assert_eq!(events[2], (Some(d2), p2));

        // Syntactically invalid digest fails up front with InvalidArgument.
        let err = client
            .batch_download_blobs(BatchDownloadBlobsRequest {
                digests: vec![d1, "bad-digest".to_string()],
                preferred_zstd_level: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }

    #[tokio::test]
    async fn coordinator_batch_upload_rejects_incomplete_zero_progress_or_bad_digest() {
        let coord = spawn_test_coordinator().await;
        let mut client = cas_client(coord.channel.clone());

        // 1. Digest mismatch.
        let wrong_digest = "0".repeat(64);
        let mismatch = encode_blob_chunks(&wrong_digest, b"abc").unwrap();
        let err = client
            .batch_upload_blobs(tokio_stream::iter(mismatch))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // 2. Bad initial offset.
        let mut bad_offset = encode_blob_chunks(EMPTY_BLAKE3_HEX, b"").unwrap();
        bad_offset[0].offset = 4;
        let err = client
            .batch_upload_blobs(tokio_stream::iter(bad_offset))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // 3. Zero-length chunk for non-empty blob at chunk_idx == 0.
        let non_empty_digest = blake3::hash(b"0123456789").to_hex().to_string();
        let zero_prog = vec![BlobChunk {
            digest: non_empty_digest,
            total_size: 10,
            offset: 0,
            zstd_data: Vec::new(),
            raw_len: 0,
            session_id: String::new(),
        }];
        let err = client
            .batch_upload_blobs(tokio_stream::iter(zero_prog))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // 4. Truncated stream mid-blob after an earlier complete blob: rejects with InvalidArgument,
        // while the earlier committed blob remains in CAS.
        let ok_bytes = b"committed earlier".to_vec();
        let ok_digest = blake3::hash(&ok_bytes).to_hex().to_string();
        let mut partial_payload = vec![0u8; 1024 * 1024 + 64];
        partial_payload[0] = 42;
        let partial_digest = blake3::hash(&partial_payload).to_hex().to_string();
        let partial_chunks = encode_blob_chunks(&partial_digest, &partial_payload).unwrap();
        assert!(partial_chunks.len() > 1);

        let mut mixed = encode_blob_chunks(&ok_digest, &ok_bytes).unwrap();
        mixed.push(partial_chunks[0].clone()); // truncate before remaining chunks
        let err = client
            .batch_upload_blobs(tokio_stream::iter(mixed))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        let missing_after = client
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![ok_digest, partial_digest],
                crates_io_hints: Vec::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(missing_after.missing_digests.len(), 1);
    }

    #[tokio::test]
    async fn coordinator_execute_validates_and_pins_tree_bundle_inputs() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());
        let mut cas = cas_client(coord.channel.clone());

        let src_bundle = b"MRTB0001-fake-src-bundle".to_vec();
        let src_digest = blake3::hash(&src_bundle).to_hex().to_string();
        let out_bundle = b"MRTB0001-fake-out-bundle".to_vec();
        let out_digest = blake3::hash(&out_bundle).to_hex().to_string();

        // 1. Validation rejections on execute() and execute_shards().
        let bad_path_req = sample_execute_request(
            vec![InputFile {
                canonical_path: "deps/0".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: src_digest.clone(),
                symlink_target: String::new(),
            }],
            None,
        );
        assert_eq!(
            exec.execute(bad_path_req.clone())
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            exec.execute_shards(ExecuteShardsRequest {
                base_request: Some(bad_path_req),
                exclude_worker_id: None,
                max_remote_shards: 1,
                explicit_codegen_units: None,
                inject_lto_off: false,
                remap_overrides: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        let dup_src_req = sample_execute_request(
            vec![
                InputFile {
                    canonical_path: "src".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: src_digest.clone(),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: out_digest.clone(),
                    symlink_target: String::new(),
                },
            ],
            None,
        );
        assert_eq!(
            exec.execute(dup_src_req).await.unwrap_err().code(),
            Code::InvalidArgument
        );

        let bad_symlink_req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: src_digest.clone(),
                symlink_target: "../foo".to_string(),
            }],
            None,
        );
        assert_eq!(
            exec.execute(bad_symlink_req).await.unwrap_err().code(),
            Code::InvalidArgument
        );

        let bad_exec_req = sample_execute_request(
            vec![InputFile {
                canonical_path: "out".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: true,
                digest: out_digest.clone(),
                symlink_target: String::new(),
            }],
            None,
        );
        assert_eq!(
            exec.execute(bad_exec_req).await.unwrap_err().code(),
            Code::InvalidArgument
        );

        let overlap_before_req = sample_execute_request(
            vec![
                InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: out_digest.clone(),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: src_digest.clone(),
                    symlink_target: String::new(),
                },
            ],
            None,
        );
        assert_eq!(
            exec.execute(overlap_before_req).await.unwrap_err().code(),
            Code::InvalidArgument
        );

        // 2. Connect a legacy worker (supports_tree_bundles = false) and a bundle-capable worker.
        let (_w_legacy_tx, mut w_legacy_rx) =
            connect_mock_worker_with_bundles(coord.channel.clone(), "w-legacy", false).await;
        let (w_bundle_tx, mut w_bundle_rx) =
            connect_mock_worker_with_bundles(coord.channel.clone(), "w-bundle", true).await;

        // 3. Missing TreeBundle digest emits MissingBlobs.
        let valid_req = sample_execute_request(
            vec![
                InputFile {
                    canonical_path: "src".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: src_digest.clone(),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "out".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: out_digest.clone(),
                    symlink_target: String::new(),
                },
            ],
            None,
        );
        let mut s_missing = exec.execute(valid_req.clone()).await.unwrap().into_inner();
        match s_missing.message().await.unwrap().unwrap().event {
            Some(execute_event::Event::MissingBlobs(mb)) => {
                assert_eq!(mb.digests, vec![src_digest.clone(), out_digest.clone()]);
            }
            other => panic!("expected MissingBlobs, got {other:?}"),
        }

        // 4. Upload src bundle via BatchUploadBlobs and pass out bundle via inline_inputs;
        // coordinator pins both and dispatches strictly to w-bundle (not w-legacy).
        cas.batch_upload_blobs(tokio_stream::iter(
            encode_blob_chunks(&src_digest, &src_bundle).unwrap(),
        ))
        .await
        .unwrap();

        let mut dispatch_req = valid_req.clone();
        dispatch_req.inline_inputs = vec![encode_inline_blob(out_digest.clone(), out_bundle)];
        let mut s_ok = exec.execute(dispatch_req).await.unwrap().into_inner();
        match s_ok.message().await.unwrap().unwrap().event {
            Some(execute_event::Event::AcceptedJobId(_)) => {}
            other => panic!("expected AcceptedJobId, got {other:?}"),
        }
        let assigned = match tokio::time::timeout(Duration::from_secs(2), w_bundle_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on w-bundle, got {other:?}"),
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(50), w_legacy_rx.message())
                .await
                .is_err(),
            "legacy worker must not receive TreeBundle job"
        );
        send_success_completion(&coord, &w_bundle_tx, assigned.job_id).await;
        match recv_terminal_event(&mut s_ok).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed, got {other:?}"),
        }

        // 5. execute_shards also pins TreeBundle inputs (out_digest is now in CAS from inline ingest).
        let mut shards_missing_req = valid_req;
        shards_missing_req.estimated_duration_ms = 60_000;
        shards_missing_req.allow_cgu_sharding = true;
        let missing_tree_digest = "c".repeat(64);
        shards_missing_req.input_manifest[0].digest = missing_tree_digest.clone();
        let mut sh_missing = exec
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(shards_missing_req),
                exclude_worker_id: None,
                max_remote_shards: 2,
                explicit_codegen_units: None,
                inject_lto_off: false,
                remap_overrides: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        match sh_missing.message().await.unwrap().unwrap().event {
            Some(execute_shards_event::Event::MissingBlobs(mb)) => {
                assert_eq!(mb.digests, vec![missing_tree_digest]);
            }
            other => panic!("expected MissingBlobs on execute_shards, got {other:?}"),
        }
    }

    fn build_test_crate_tarball(
        name: &str,
        version: &str,
    ) -> (Vec<u8>, String, String) {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;

        let dir = TempDir::new().unwrap();
        let root = dir.path().join(format!("{name}-{version}"));
        std::fs::create_dir_all(root.join("src")).unwrap();
        let cargo_toml = format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n");
        let lib_rs = format!("pub fn crate_{}() -> &'static str {{ \"{version}\" }}\n", name.replace('-', "_"));
        std::fs::write(root.join("Cargo.toml"), &cargo_toml).unwrap();
        std::fs::write(root.join("src/lib.rs"), &lib_rs).unwrap();

        let packed = crate::tree_bundle::pack_directory(
            &root,
            &crate::tree_bundle::TreePackExclusions {
                skip_standard_dirs: true,
                skip_cargo_markers: true,
                excluded_abs_dirs: Vec::new(),
                ..Default::default()
            },
            None,
            1024 * 1024,
        )
        .unwrap()
        .unwrap();

        let prefix = format!("{name}-{version}");
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (rel, data) in [
            ("Cargo.toml", cargo_toml.as_bytes()),
            ("src/lib.rs", lib_rs.as_bytes()),
        ] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_mode(0o644);
            hdr.set_size(data.len() as u64);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, format!("{prefix}/{rel}"), data)
                .unwrap();
        }
        let tarball_gz = builder.into_inner().unwrap().finish().unwrap();
        let sha_bytes = Sha256::digest(&tarball_gz);
        let mut sha_hex = String::with_capacity(64);
        for b in sha_bytes {
            let _ = write!(sha_hex, "{b:02x}");
        }
        (tarball_gz, sha_hex, packed.digest)
    }

    #[tokio::test]
    async fn find_missing_blobs_execute_and_shards_fetch_crates_io_hints() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Disabled coordinator advertises supports_crates_io_fetch = false.
        let disabled_coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.crates_io_fetch = false;
        })
        .await;
        let mut disabled_exec = exec_client(disabled_coord.channel.clone());
        let disabled_status = disabled_exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert!(!disabled_status.supports_crates_io_fetch);

        // 2. Prepare 3 distinct valid .crate tarballs and start mock mirror HTTP server.
        let (gz1, sha1, dig1) = build_test_crate_tarball("foo", "1.0.0");
        let (gz2, sha2, dig2) = build_test_crate_tarball("bar", "0.2.0");
        let (gz3, sha3, dig3) = build_test_crate_tarball("baz", "0.3.0");

        let mut routes: HashMap<String, Vec<u8>> = HashMap::new();
        routes.insert("/foo/foo-1.0.0.crate".to_string(), gz1);
        routes.insert("/bar/bar-0.2.0.crate".to_string(), gz2);
        routes.insert("/baz/baz-0.3.0.crate".to_string(), gz3);
        let routes = Arc::new(routes);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let routes_srv = Arc::clone(&routes);
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let routes_conn = Arc::clone(&routes_srv);
                let hits_conn = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let mut filled = 0usize;
                    loop {
                        let Ok(Ok(n)) = tokio::time::timeout(
                            Duration::from_secs(2),
                            sock.read(&mut buf[filled..]),
                        )
                        .await
                        else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        filled += n;
                        if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n")
                            || filled == buf.len()
                        {
                            break;
                        }
                    }
                    let req_line = String::from_utf8_lossy(&buf[..filled]);
                    let path = req_line
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    hits_conn.fetch_add(1, Ordering::SeqCst);
                    if let Some(body) = routes_conn.get(path) {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    } else {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        // 3. Enabled coordinator advertises supports_crates_io_fetch = true.
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.crates_io_fetch = true;
            cfg.coordinator.crates_io_base_url = format!("http://{mock_addr}");
        })
        .await;
        let mut exec = exec_client(coord.channel.clone());
        let mut cas = cas_client(coord.channel.clone());
        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert!(status.supports_crates_io_fetch);

        // 4. FindMissingBlobs fetches hinted digest into CAS and omits it from missing_digests.
        let unhinted_digest = "e".repeat(64);
        let hint1 = crate::proto::CratesIoHint {
            bundle_digest: dig1.clone(),
            crate_name: "foo".to_string(),
            crate_version: "1.0.0".to_string(),
            package_sha256: sha1,
        };
        let fmb_resp = cas
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![dig1.clone(), unhinted_digest.clone()],
                crates_io_hints: vec![hint1],
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(fmb_resp.missing_digests, vec![unhinted_digest]);
        assert!(
            coord
                .state
                .cas
                .pin(&CasBlobKey::new(&dig1, false), Duration::from_secs(60))
                .is_ok()
        );

        // 5. Connect a bundle-capable + sharding-capable worker for Execute and ExecuteShards.
        let mut shard_tc = sample_toolchain();
        shard_tc.cgu_sharding_supported = true;
        let mut w_client = worker_client(coord.channel.clone());
        let (w_tx, w_rx) = mpsc::channel(32);
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "w-crates-io".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![shard_tc],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 10.0,
                rtt_ms: 0.0,
                supports_tree_bundles: true,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let mut w_stream = w_client
            .worker_session(ReceiverStream::new(w_rx))
            .await
            .unwrap()
            .into_inner();
        match w_stream.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::Registered(_)) => {}
            other => panic!("expected WorkerRegistered, got {other:?}"),
        }

        // 6. Execute fetches hinted missing TreeBundle before emitting MissingBlobsEvent.
        let hint2 = crate::proto::CratesIoHint {
            bundle_digest: dig2.clone(),
            crate_name: "bar".to_string(),
            crate_version: "0.2.0".to_string(),
            package_sha256: sha2,
        };
        let mut exec_req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: dig2.clone(),
                symlink_target: String::new(),
            }],
            None,
        );
        exec_req.crates_io_hints = vec![hint2];
        let mut exec_stream = exec.execute(exec_req).await.unwrap().into_inner();
        match exec_stream.message().await.unwrap().unwrap().event {
            Some(execute_event::Event::AcceptedJobId(_)) => {}
            other => panic!("expected AcceptedJobId (not MissingBlobs), got {other:?}"),
        }
        let assigned_job = match tokio::time::timeout(Duration::from_secs(2), w_stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob, got {other:?}"),
        };
        send_success_completion(&coord, &w_tx, assigned_job.job_id).await;
        match recv_terminal_event(&mut exec_stream).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed, got {other:?}"),
        }

        // 7. ExecuteShards fetches hinted missing TreeBundle before emitting MissingBlobsEvent.
        let hint3 = crate::proto::CratesIoHint {
            bundle_digest: dig3.clone(),
            crate_name: "baz".to_string(),
            crate_version: "0.3.0".to_string(),
            package_sha256: sha3,
        };
        let mut shards_base = sample_execute_request(
            vec![InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: dig3.clone(),
                symlink_target: String::new(),
            }],
            None,
        );
        shards_base.estimated_duration_ms = 60_000;
        shards_base.allow_cgu_sharding = true;
        shards_base.crates_io_hints = vec![hint3];
        let mut shards_stream = exec
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(shards_base),
                exclude_worker_id: None,
                max_remote_shards: 2,
                explicit_codegen_units: Some(2),
                inject_lto_off: false,
                remap_overrides: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        match shards_stream.message().await.unwrap().unwrap().event {
            Some(execute_shards_event::Event::ShardsAccepted(_)) => {}
            other => panic!("expected ShardsAccepted (not MissingBlobs), got {other:?}"),
        }
        let assigned_shard =
            match tokio::time::timeout(Duration::from_secs(2), w_stream.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .msg
            {
                Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
                other => panic!("expected AssignJob for shard, got {other:?}"),
            };
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ShardCompleted(
                crate::proto::ShardCompleted {
                    job_id: assigned_shard.job_id,
                    shard_index: 1,
                    all_cgu_names: Vec::new(),
                    artifacts: Vec::new(),
                    inline_outputs: Vec::new(),
                    duration_ms: 10,
                    env_dep_lines: Vec::new(),
                },
            )),
        })
        .await
        .unwrap();
        while let Some(ev) = shards_stream.message().await.unwrap() {
            if let Some(execute_shards_event::Event::ShardObjects(_)) = ev.event {
                break;
            }
        }
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        srv_task.abort();
    }

    #[tokio::test]
    async fn session_lease_pins_protect_from_eviction_and_release_or_expire_frees_them() {
        let coord = spawn_test_coordinator().await;
        let mut cas = cas_client(coord.channel.clone());

        // Invalid session IDs are rejected with InvalidArgument.
        for bad in ["", &"x".repeat(129), "bad\nsession"] {
            let err = cas
                .renew_session_lease(RenewSessionLeaseRequest {
                    session_id: bad.to_string(),
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), Code::InvalidArgument);
        }

        // Establish sess-a.
        let renew = cas
            .renew_session_lease(RenewSessionLeaseRequest {
                session_id: "sess-a".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(renew.ttl_secs, coord.state.config.session_lease_ttl_secs);

        // Upload blob1 with session_id; verify HotChunkCache strips session_id.
        let data1 = vec![0x41u8; 4096];
        let digest1 = blake3::hash(&data1).to_hex().to_string();
        let mut chunks1 = encode_blob_chunks(&digest1, &data1).unwrap();
        chunks1[0].session_id = "sess-a".to_string();
        let up1 = cas
            .upload_blob(tokio_stream::iter(chunks1))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(up1.digest, digest1);
        if let Some(hot_chunks) = coord.state.hot_cache.get(&digest1) {
            assert!(hot_chunks.iter().all(|c| c.session_id.is_empty()));
        }

        // Put blob2 directly in CAS and pin it for sess-a via FindMissingBlobs.
        let data2 = vec![0x42u8; 2048];
        let digest2 = coord
            .state
            .cas
            .put_bytes(None, false, &data2, Duration::from_secs(1))
            .unwrap();
        let fmb = cas
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![digest2.clone()],
                crates_io_hints: Vec::new(),
                session_id: "sess-a".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(fmb.missing_digests.is_empty());
        assert_eq!(
            coord.state.session_lease_pinned_bytes(),
            (data1.len() + data2.len()) as u64
        );

        // Advancing past CAS_PIN_GRACE must NOT evict session-pinned blobs.
        let past_grace = std::time::Instant::now() + Duration::from_secs(120);
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 0);
        assert_eq!(coord.state.cas.stats().blob_count, 2);

        // ReleaseSessionLease frees pins so eviction reclaims both blobs.
        cas.release_session_lease(ReleaseSessionLeaseRequest {
            session_id: "sess-a".to_string(),
        })
        .await
        .unwrap();
        assert_eq!(coord.state.session_lease_pinned_bytes(), 0);
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 2);
        assert_eq!(coord.state.cas.stats().blob_count, 0);

        // Establish sess-b, upload blob3, confirm protection, then expire sess-b.
        cas.renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-b".to_string(),
        })
        .await
        .unwrap();
        let data3 = vec![0x43u8; 1024];
        let digest3 = blake3::hash(&data3).to_hex().to_string();
        let mut chunks3 = encode_blob_chunks(&digest3, &data3).unwrap();
        chunks3[0].session_id = "sess-b".to_string();
        cas.upload_blob(tokio_stream::iter(chunks3))
            .await
            .unwrap();
        assert_eq!(
            coord.state.session_lease_pinned_bytes(),
            data3.len() as u64
        );
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 0);

        let future = std::time::Instant::now()
            + Duration::from_secs(coord.state.config.session_lease_ttl_secs + 10);
        assert_eq!(coord.state.expire_stale_session_leases(future), 1);
        assert_eq!(coord.state.session_lease_pinned_bytes(), 0);
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 1);
        assert_eq!(coord.state.cas.stats().blob_count, 0);
    }

    #[tokio::test]
    async fn session_lease_respects_max_fraction_cap_without_deadlock() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.cas_max_bytes = 2000;
            cfg.coordinator.session_lease_max_fraction = 0.50; // 1000-byte session cap
        })
        .await;
        let mut cas = cas_client(coord.channel.clone());

        cas.renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-1".to_string(),
        })
        .await
        .unwrap();

        // First 700-byte blob fits within 1000-byte cap.
        let data1 = vec![0x11u8; 700];
        let digest1 = blake3::hash(&data1).to_hex().to_string();
        let mut chunks1 = encode_blob_chunks(&digest1, &data1).unwrap();
        chunks1[0].session_id = "sess-1".to_string();
        cas.upload_blob(tokio_stream::iter(chunks1))
            .await
            .unwrap();
        assert_eq!(coord.state.session_lease_pinned_bytes(), 700);

        // Second 700-byte blob exceeds 1000-byte cap: upload still succeeds without deadlock,
        // and session_lease_pinned_bytes remains 700.
        let data2 = vec![0x22u8; 700];
        let digest2 = blake3::hash(&data2).to_hex().to_string();
        let mut chunks2 = encode_blob_chunks(&digest2, &data2).unwrap();
        chunks2[0].session_id = "sess-1".to_string();
        cas.upload_blob(tokio_stream::iter(chunks2))
            .await
            .unwrap();
        assert_eq!(coord.state.session_lease_pinned_bytes(), 700);

        // Second session referencing already-pinned digest1 bumps refcount without double counting.
        cas.renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-2".to_string(),
        })
        .await
        .unwrap();
        let fmb = cas
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![digest1.clone()],
                crates_io_hints: Vec::new(),
                session_id: "sess-2".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(fmb.missing_digests.is_empty());
        assert_eq!(coord.state.session_lease_pinned_bytes(), 700);

        // Releasing sess-1 keeps digest1 pinned via sess-2; unpinned digest2 is evictable.
        cas.release_session_lease(ReleaseSessionLeaseRequest {
            session_id: "sess-1".to_string(),
        })
        .await
        .unwrap();
        assert_eq!(coord.state.session_lease_pinned_bytes(), 700);

        let past_grace = std::time::Instant::now() + Duration::from_secs(120);
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 1);
        assert!(
            coord
                .state
                .cas
                .touch_if_present(&CasBlobKey::new(&digest1, false))
        );
        assert!(
            !coord
                .state
                .cas
                .touch_if_present(&CasBlobKey::new(&digest2, false))
        );

        // Releasing sess-2 drops the final refcount and allows digest1 eviction.
        cas.release_session_lease(ReleaseSessionLeaseRequest {
            session_id: "sess-2".to_string(),
        })
        .await
        .unwrap();
        assert_eq!(coord.state.session_lease_pinned_bytes(), 0);
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 1);
        assert_eq!(coord.state.cas.stats().blob_count, 0);
    }

    #[tokio::test]
    async fn prefer_remote_queue_uses_extended_bwob_queue_wait_ms() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.queue_wait_ms = 50;
            cfg.coordinator.bwob_queue_wait_ms = 600;
        })
        .await;
        let mut exec = exec_client(coord.channel.clone());
        let (w_tx, mut w_rx) = connect_mock_worker(coord.channel.clone(), "w-bwob", None).await;

        // Hold the single worker slot with j1.
        let mut s_hold1 = exec
            .execute(make_rs_request(&coord, b"pub fn hold1() {}", true))
            .await
            .unwrap()
            .into_inner();
        let j1 = match w_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob for j1, got {other:?}"),
        };

        // Without prefer_remote_queue, local_idle_slots=0 times out at ~queue_wait_ms (50ms).
        let mut req_short = make_rs_request(&coord, b"pub fn short_wait() {}", true);
        req_short.local_idle_slots = 0;
        req_short.prefer_remote_queue = false;
        let started_short = std::time::Instant::now();
        let mut s_short = exec.execute(req_short).await.unwrap().into_inner();
        match recv_terminal_event(&mut s_short).await {
            execute_event::Event::UnavailableReason(_) => {}
            other => panic!("expected UnavailableReason at ~50ms, got {other:?}"),
        }
        assert!(
            started_short.elapsed() < Duration::from_millis(350),
            "prefer_remote_queue=false should time out near 50ms, took {:?}",
            started_short.elapsed()
        );

        // Drain j1 cleanly before starting the second 200ms hold.
        send_success_completion(&coord, &w_tx, j1).await;
        assert!(matches!(
            recv_terminal_event(&mut s_hold1).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // Hold the single worker slot with j2 for 200ms (> 50ms, < 600ms).
        let mut s_hold2 = exec
            .execute(make_rs_request(&coord, b"pub fn hold2() {}", true))
            .await
            .unwrap()
            .into_inner();
        let j2 = match w_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob for j2, got {other:?}"),
        };

        let mut req_prefer = make_rs_request(&coord, b"pub fn long_wait() {}", true);
        req_prefer.local_idle_slots = 0;
        req_prefer.prefer_remote_queue = true;
        let mut s_prefer = exec.execute(req_prefer).await.unwrap().into_inner();

        tokio::time::sleep(Duration::from_millis(200)).await;
        send_success_completion(&coord, &w_tx, j2).await;
        assert!(matches!(
            recv_terminal_event(&mut s_hold2).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        let j_prefer = match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob for req_prefer, got {other:?}"),
        };
        send_success_completion(&coord, &w_tx, j_prefer).await;
        match recv_terminal_event(&mut s_prefer).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed for prefer_remote_queue=true, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn dual_glibc_matching_assign_wait_queue_and_auto_install() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.queue_wait_ms = 2_000;
        })
        .await;
        let mut exec = exec_client(coord.channel.clone());

        let g235 = GlibcVersion {
            major: 2,
            minor: 35,
        };
        let g239 = GlibcVersion {
            major: 2,
            minor: 39,
        };

        let (w1_tx, mut w1_rx) = connect_mock_worker_native(
            coord.channel.clone(),
            "w1",
            1,
            10.0,
            true,
            vec![sample_toolchain()],
            Some(g235),
            true,
        )
        .await;
        let (_w2_tx, mut w2_rx) = connect_mock_worker_native(
            coord.channel.clone(),
            "w2",
            1,
            20.0,
            true,
            vec![sample_toolchain()],
            Some(g239),
            true,
        )
        .await;
        let (_w3_tx, mut w3_rx) = connect_mock_worker_native(
            coord.channel.clone(),
            "w3",
            1,
            30.0,
            true,
            vec![sample_toolchain()],
            Some(g235),
            false,
        )
        .await;
        // Cross-host sysroot worker (glibc 2.35, supports_native_linking=true, but toolchain host_triple != target_triple)
        let cross_host_tc = ToolchainInfo {
            host_triple: "aarch64-apple-darwin".to_string(),
            ..sample_toolchain()
        };
        let (_w4_tx, mut w4_rx) = connect_mock_worker_native(
            coord.channel.clone(),
            "w4-cross-host",
            1,
            40.0,
            true,
            vec![cross_host_tc],
            Some(g235),
            true,
        )
        .await;

        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        let w1_sum = status.workers.iter().find(|w| w.worker_id == "w1").unwrap();
        let w2_sum = status.workers.iter().find(|w| w.worker_id == "w2").unwrap();
        let w3_sum = status.workers.iter().find(|w| w.worker_id == "w3").unwrap();
        assert!(w1_sum.supports_native_linking);
        assert!(w2_sum.supports_native_linking);
        assert!(!w3_sum.supports_native_linking);

        // 1. WORKER_NATIVE_LIBC with max_worker_glibc = 2.35 matches ONLY w1 (rejects w2=2.39 and w3=!native).
        let mut req_max_235 = make_rs_request(&coord, b"fn main() {}", true);
        req_max_235.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        req_max_235.link_mode = LinkMode::WorkerNativeLibc as i32;
        req_max_235.max_worker_glibc = Some(g235);

        let mut s_hold = exec.execute(req_max_235.clone()).await.unwrap().into_inner();
        let j_hold = match tokio::time::timeout(Duration::from_secs(2), w1_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob on w1, got {other:?}"),
        };

        // 2. wait_queue: while w1 is busy, another max_worker_glibc = 2.35 request waits
        // instead of matching idle w2 (2.39) or w3 (!supports_native_linking), then runs on w1.
        let mut s_wait = exec.execute(req_max_235.clone()).await.unwrap().into_inner();
        assert!(
            tokio::time::timeout(Duration::from_millis(60), w2_rx.message())
                .await
                .is_err(),
            "w2 (glibc 2.39) must not receive max_worker_glibc=2.35 job"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(60), w3_rx.message())
                .await
                .is_err(),
            "w3 (supports_native_linking=false) must not receive native-link job"
        );

        send_success_completion(&coord, &w1_tx, j_hold).await;
        assert!(matches!(
            recv_terminal_event(&mut s_hold).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        let j_waited = match tokio::time::timeout(Duration::from_secs(2), w1_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected queued job to wake and assign to w1, got {other:?}"),
        };
        send_success_completion(&coord, &w1_tx, j_waited).await;
        assert!(matches!(
            recv_terminal_event(&mut s_wait).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // 3. Dual-glibc bounds with deps/0/libpm.so:
        //    - min=2.35, max=2.39 matches both w1 and w2 (never w3)
        //    - min=2.39, max=2.39 matches ONLY w2
        let so_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"\x7fELF-pm", Duration::from_secs(60))
            .unwrap();
        let mut req_dual = req_max_235.clone();
        req_dual.input_manifest.push(InputFile {
            canonical_path: "deps/0/libpm.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: so_digest,
            symlink_target: String::new(),
        });
        req_dual.min_worker_glibc = Some(g235);
        req_dual.max_worker_glibc = Some(g239);

        let a1 = match coord.state.try_assign_job(&req_dual, None) {
            AssignDecision::Assigned(a) => a,
            other => panic!("expected first dual-glibc assign, got {other:?}"),
        };
        assert!(a1.worker_id == "w1" || a1.worker_id == "w2");
        let a2 = match coord.state.try_assign_job(&req_dual, None) {
            AssignDecision::Assigned(a) => a,
            other => panic!("expected second dual-glibc assign, got {other:?}"),
        };
        assert!(a2.worker_id == "w1" || a2.worker_id == "w2");
        assert_ne!(a1.worker_id, a2.worker_id);
        assert!(matches!(
            coord.state.try_assign_job(&req_dual, None),
            AssignDecision::Busy
        ));
        coord
            .state
            .cancel_job(&a1.job_id, "test cleanup")
            .await;
        let rx1 = if a1.worker_id == "w1" {
            &mut w1_rx
        } else {
            &mut w2_rx
        };
        assert!(matches!(
            rx1.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::CancelJob(_))
        ));

        coord
            .state
            .cancel_job(&a2.job_id, "test cleanup")
            .await;
        let rx2 = if a2.worker_id == "w1" {
            &mut w1_rx
        } else {
            &mut w2_rx
        };
        assert!(matches!(
            rx2.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::CancelJob(_))
        ));

        req_dual.min_worker_glibc = Some(g239);
        req_dual.max_worker_glibc = Some(g239);
        let a_only_w2 = match coord.state.try_assign_job(&req_dual, None) {
            AssignDecision::Assigned(a) => a,
            other => panic!("expected min=2.39 max=2.39 assign on w2, got {other:?}"),
        };
        assert_eq!(a_only_w2.worker_id, "w2");
        coord
            .state
            .cancel_job(&a_only_w2.job_id, "test cleanup")
            .await;
        assert!(matches!(
            w2_rx.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::CancelJob(_))
        ));

        // Fail-closed checks: missing max_worker_glibc, cross target, ClientVirtualSysroot (when
        // workers lack supports_tree_bundles/supports_sysroot_lld_linking), unknown i32.
        let mut bad_no_max = req_max_235.clone();
        bad_no_max.max_worker_glibc = None;
        assert!(matches!(
            coord.state.try_assign_job(&bad_no_max, None),
            AssignDecision::NoEligibleWorker { ref auto_install_targets } if auto_install_targets.is_empty()
        ));

        let mut bad_cross = req_max_235.clone();
        bad_cross.target_triple = "aarch64-unknown-linux-gnu".to_string();
        assert!(matches!(
            coord.state.try_assign_job(&bad_cross, None),
            AssignDecision::NoEligibleWorker { ref auto_install_targets } if auto_install_targets.is_empty()
        ));

        let mut bad_sysroot = req_max_235.clone();
        bad_sysroot.link_mode = LinkMode::ClientVirtualSysroot as i32;
        assert!(matches!(
            coord.state.try_assign_job(&bad_sysroot, None),
            AssignDecision::NoEligibleWorker { ref auto_install_targets } if auto_install_targets.is_empty()
        ));

        let mut bad_unknown = req_max_235.clone();
        bad_unknown.link_mode = 999;
        assert!(matches!(
            coord.state.try_assign_job(&bad_unknown, None),
            AssignDecision::NoEligibleWorker { ref auto_install_targets } if auto_install_targets.is_empty()
        ));

        // Positive ClientVirtualSysroot match: a worker with supports_tree_bundles=true and
        // supports_sysroot_lld_linking=true matches even when worker_glibc (2.39) > client_glibc (2.35).
        let mut lld_tc = sample_toolchain();
        lld_tc.supports_sysroot_lld_linking = true;
        let (_w5_tx, _w5_rx) = {
            let mut w_client = worker_client(coord.channel.clone());
            let (tx, rx) = mpsc::channel(32);
            tx.send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: "w5-sysroot-lld".to_string(),
                    cpu_cores: 1,
                    max_concurrent_jobs: 1,
                    toolchains: vec![lld_tc],
                    glibc_version: Some(g239),
                    auto_install_toolchains: false,
                    speed_score: 10.0,
                    rtt_ms: 0.0,
                    supports_tree_bundles: true,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
            let mut resp_stream = w_client
                .worker_session(ReceiverStream::new(rx))
                .await
                .unwrap()
                .into_inner();
            assert!(matches!(
                resp_stream.message().await.unwrap().unwrap().msg,
                Some(coordinator_to_worker::Msg::Registered(_))
            ));
            (tx, resp_stream)
        };
        let mut ok_sysroot = bad_sysroot.clone();
        ok_sysroot.client_glibc = Some(g235);
        ok_sysroot.max_worker_glibc = None;
        let sysroot_assign = match coord.state.try_assign_job(&ok_sysroot, None) {
            AssignDecision::Assigned(a) => a,
            other => panic!("expected ClientVirtualSysroot assign on w5, got {other:?}"),
        };
        assert_eq!(sysroot_assign.worker_id, "w5-sysroot-lld");
        coord
            .state
            .cancel_job(&sysroot_assign.job_id, "test cleanup")
            .await;

        // 4. auto_install_targets: missing commit_hash with max_worker_glibc=2.35 dispatches
        //    InstallToolchain(requires_host_abi=true) ONLY to w1 (never w2 or w3).
        let mut install_req = req_max_235.clone();
        install_req.rustc_commit_hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();
        let mut s_inst = exec.execute(install_req).await.unwrap().into_inner();

        let inst_msg = tokio::time::timeout(Duration::from_secs(2), w1_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let inst = match inst_msg.msg {
            Some(coordinator_to_worker::Msg::InstallToolchain(inst)) => {
                assert!(inst.requires_host_abi);
                assert_eq!(inst.host_triple, "x86_64-unknown-linux-gnu");
                assert_eq!(inst.target_triple, "x86_64-unknown-linux-gnu");
                inst
            }
            other => panic!("expected InstallToolchain on w1, got {other:?}"),
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(60), w2_rx.message())
                .await
                .is_err(),
            "w2 must not receive InstallToolchain for max_worker_glibc=2.35"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(60), w3_rx.message())
                .await
                .is_err(),
            "w3 must not receive InstallToolchain for WORKER_NATIVE_LIBC"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(60), w4_rx.message())
                .await
                .is_err(),
            "w4 (cross-host toolchain) must not receive InstallToolchain for WORKER_NATIVE_LIBC"
        );
        w1_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::InstallToolchainFailed(
                    crate::proto::InstallToolchainFailed {
                        commit_hash: inst.commit_hash,
                        target_triple: inst.target_triple,
                        require_cranelift: inst.require_cranelift,
                        require_clippy: inst.require_clippy,
                        reason: "test failure".to_string(),
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_inst).await,
            execute_event::Event::UnavailableReason(_)
        ));
    }

    #[tokio::test]
    async fn action_cache_verifies_linked_glibc_and_skips_linked_binaries() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let g235 = GlibcVersion {
            major: 2,
            minor: 35,
        };
        let g239 = GlibcVersion {
            major: 2,
            minor: 39,
        };

        let (w_tx, mut w_rx) = connect_mock_worker_native(
            coord.channel.clone(),
            "w-ac",
            1,
            10.0,
            false,
            vec![sample_toolchain()],
            Some(g239),
            true,
        )
        .await;

        let out_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"\x7fELF-bin-out", Duration::from_secs(60))
            .unwrap();

        // 1. Linked bin (WORKER_NATIVE_LIBC, --crate-type bin, no_cache=false) is NEVER cached.
        let mut linked_bin_req = make_rs_request(&coord, b"fn main() {}", false);
        linked_bin_req.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        linked_bin_req.link_mode = LinkMode::WorkerNativeLibc as i32;
        linked_bin_req.max_worker_glibc = Some(g239);

        for _ in 0..2 {
            let mut s = exec.execute(linked_bin_req.clone()).await.unwrap().into_inner();
            let aj = tokio::time::timeout(Duration::from_secs(2), w_rx.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let job_id = match aj.msg {
                Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
                other => panic!("expected AssignJob for linked_bin_req, got {other:?}"),
            };
            w_tx.send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: out_digest.clone(),
                            size_bytes: 12,
                            is_executable: true,
                        }],
                        linked_glibc: Some(g239),
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
            assert!(matches!(
                recv_terminal_event(&mut s).await,
                execute_event::Event::Completed(r) if r.exit_code == 0
            ));
            assert_eq!(coord.state.action_cache.entry_count().unwrap(), 0);
        }

        // 2. Metadata-only bin (LINK_MODE_NONE, --crate-type bin, no_cache=false) IS cached.
        let mut meta_bin_req = linked_bin_req.clone();
        meta_bin_req.link_mode = LinkMode::None as i32;
        meta_bin_req.max_worker_glibc = None;

        let mut s_meta1 = exec.execute(meta_bin_req.clone()).await.unwrap().into_inner();
        let aj_meta = match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for meta_bin_req, got {other:?}"),
        };
        send_success_completion(&coord, &w_tx, aj_meta.job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s_meta1).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert_eq!(coord.state.action_cache.entry_count().unwrap(), 1);

        let mut s_meta2 = exec.execute(meta_bin_req).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut s_meta2).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), w_rx.message())
                .await
                .is_err(),
            "second LINK_MODE_NONE execution should hit ActionCache"
        );

        // 3. Cached proc-macro (linked_glibc = 2.39) misses for max_worker_glibc = 2.35
        //    WITHOUT deleting the AC entry, and hits for max_worker_glibc = 2.39!
        let mut pm_req = make_rs_request(&coord, b"pub fn pm() {}", false);
        pm_req.normalized_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        pm_req.link_mode = LinkMode::WorkerNativeLibc as i32;
        pm_req.max_worker_glibc = Some(g239);

        let pm_key = compute_action_key(&pm_req);
        let mut s_pm = exec.execute(pm_req.clone()).await.unwrap().into_inner();
        let aj_pm = match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for proc-macro, got {other:?}"),
        };
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: aj_pm.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libpm.so".to_string(),
                        digest: out_digest,
                        size_bytes: 12,
                        is_executable: true,
                    }],
                    linked_glibc: Some(g239),
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 5,
                inline_outputs: Vec::new(),
            })),
        })
        .await
        .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_pm).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert_eq!(coord.state.action_cache.entry_count().unwrap(), 2);

        let miss_235 = exec
            .get_action_result(GetActionResultRequest {
                action_key: pm_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: Some(g235),
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            !miss_235.hit,
            "linked_glibc 2.39 must miss for max_worker_glibc 2.35"
        );

        let hit_239 = exec
            .get_action_result(GetActionResultRequest {
                action_key: pm_key,
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: Some(g239),
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            hit_239.hit,
            "entry must NOT be deleted on 2.35 mismatch and must hit for 2.39"
        );
        assert_eq!(hit_239.result.unwrap().linked_glibc, Some(g239));
    }

    #[tokio::test]
    async fn job_link_fallback_is_terminal_without_failover_retry() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let g235 = GlibcVersion {
            major: 2,
            minor: 35,
        };
        let (w1_tx, mut w1_rx) = connect_mock_worker_native(
            coord.channel.clone(),
            "w1",
            1,
            10.0,
            false,
            vec![sample_toolchain()],
            Some(g235),
            true,
        )
        .await;
        let (w2_tx, mut w2_rx) = connect_mock_worker_native(
            coord.channel.clone(),
            "w2",
            1,
            10.0,
            false,
            vec![sample_toolchain()],
            Some(g235),
            true,
        )
        .await;

        let mut req = make_rs_request(&coord, b"fn main() {}", true);
        req.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        req.link_mode = LinkMode::WorkerNativeLibc as i32;
        req.max_worker_glibc = Some(g235);

        let mut stream = exec.execute(req).await.unwrap().into_inner();

        let (chosen_tx, mut other_rx, job_id) = tokio::select! {
            msg1 = w1_rx.message() => {
                let aj = match msg1.unwrap().unwrap().msg {
                    Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
                    other => panic!("expected AssignJob on w1, got {other:?}"),
                };
                (w1_tx, w2_rx, aj.job_id)
            }
            msg2 = w2_rx.message() => {
                let aj = match msg2.unwrap().unwrap().msg {
                    Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
                    other => panic!("expected AssignJob on w2, got {other:?}"),
                };
                (w2_tx, w1_rx, aj.job_id)
            }
        };

        chosen_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobLinkFallback(JobLinkFallback {
                    job_id,
                    reason: "disallowed DT_NEEDED: libssl.so.3".to_string(),
                    missing_native_libs: Vec::new(),
                })),
            })
            .await
            .unwrap();

        match recv_terminal_event(&mut stream).await {
            execute_event::Event::LinkFallback(fb) => {
                assert_eq!(fb.reason, "disallowed DT_NEEDED: libssl.so.3");
                assert!(fb.missing_native_libs.is_empty());
            }
            other => panic!("expected LinkFallback terminal event, got {other:?}"),
        }

        assert!(
            tokio::time::timeout(Duration::from_millis(100), other_rx.message())
                .await
                .is_err(),
            "second eligible worker must receive 0 AssignJobs after JobLinkFallback"
        );
    }

    #[tokio::test]
    async fn client_virtual_sysroot_scheduling_manifest_and_proc_macro_cache() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.queue_wait_ms = 2_000;
        })
        .await;
        let mut exec = exec_client(coord.channel.clone());

        let g231 = GlibcVersion {
            major: 2,
            minor: 31,
        };
        let g299 = GlibcVersion {
            major: 2,
            minor: 99,
        };

        let sysroot_a = b"MRTB0001-sysroot-a".to_vec();
        let sysroot_a_digest = coord
            .state
            .cas
            .put_bytes(None, false, &sysroot_a, Duration::from_secs(60))
            .unwrap();
        let sysroot_b = b"MRTB0001-sysroot-b".to_vec();
        let sysroot_b_digest = coord
            .state
            .cas
            .put_bytes(None, false, &sysroot_b, Duration::from_secs(60))
            .unwrap();
        let out_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"\x7fELF-out", Duration::from_secs(60))
            .unwrap();

        // 1. Manifest validation:
        //    - ClientVirtualSysroot without a "sysroot" TreeBundle is rejected on execute() & execute_shards().
        //    - Overlapping regular file "sysroot/lib/libc.so" with "sysroot" TreeBundle is rejected.
        //    - Valid "sysroot" TreeBundle is accepted.
        let mut missing_sysroot_req = make_rs_request(&coord, b"fn main() {}", false);
        missing_sysroot_req.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        missing_sysroot_req.link_mode = LinkMode::ClientVirtualSysroot as i32;
        missing_sysroot_req.client_glibc = Some(g231);

        let err_missing = exec.execute(missing_sysroot_req.clone()).await.unwrap_err();
        assert_eq!(err_missing.code(), Code::InvalidArgument);
        assert!(
            err_missing
                .message()
                .contains("CLIENT_VIRTUAL_SYSROOT requires a sysroot TreeBundle input"),
            "unexpected message: {}",
            err_missing.message()
        );
        assert_eq!(
            exec.execute_shards(ExecuteShardsRequest {
                base_request: Some(missing_sysroot_req.clone()),
                exclude_worker_id: None,
                max_remote_shards: 1,
                explicit_codegen_units: None,
                inject_lto_off: false,
                remap_overrides: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        let mut overlap_sysroot_req = missing_sysroot_req.clone();
        overlap_sysroot_req.input_manifest.push(InputFile {
            canonical_path: "sysroot".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: sysroot_a_digest.clone(),
            symlink_target: String::new(),
        });
        overlap_sysroot_req.input_manifest.push(InputFile {
            canonical_path: "sysroot/lib/libc.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: out_digest.clone(),
            symlink_target: String::new(),
        });
        assert_eq!(
            exec.execute(overlap_sysroot_req).await.unwrap_err().code(),
            Code::InvalidArgument
        );

        let mut valid_bin_req = missing_sysroot_req;
        valid_bin_req.input_manifest.push(InputFile {
            canonical_path: "sysroot".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: sysroot_a_digest.clone(),
            symlink_target: String::new(),
        });

        // Helper to connect a mock worker with explicit tree-bundle and lld capabilities.
        async fn connect_sysroot_worker(
            ch: Channel,
            worker_id: &str,
            auto_install_toolchains: bool,
            supports_tree_bundles: bool,
            supports_sysroot_lld_linking: bool,
            glibc: Option<GlibcVersion>,
        ) -> (
            mpsc::Sender<WorkerToCoordinator>,
            tonic::Streaming<CoordinatorToWorker>,
        ) {
            let mut tc = sample_toolchain();
            tc.supports_sysroot_lld_linking = supports_sysroot_lld_linking;
            tc.target_triples
                .push("aarch64-unknown-linux-gnu".to_string());
            let mut client = worker_client(ch);
            let (tx, rx) = mpsc::channel(32);
            tx.send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: worker_id.to_string(),
                    cpu_cores: 1,
                    max_concurrent_jobs: 1,
                    toolchains: vec![tc],
                    glibc_version: glibc,
                    auto_install_toolchains,
                    speed_score: 10.0,
                    rtt_ms: 0.0,
                    supports_tree_bundles,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
            let mut resp = client
                .worker_session(ReceiverStream::new(rx))
                .await
                .unwrap()
                .into_inner();
            assert!(matches!(
                resp.message().await.unwrap().unwrap().msg,
                Some(coordinator_to_worker::Msg::Registered(_))
            ));
            (tx, resp)
        }

        // 2. Worker matching & wait_queue:
        //    - w-no-bundle (tree=false, lld=true) must NOT match
        //    - w-no-lld (tree=true, lld=false) must NOT match
        //    - w-lld (tree=true, lld=true, glibc=2.99) MUST match for client_glibc=2.31
        //      even when target_triple != host_triple!
        let (_w_nb_tx, mut w_nb_rx) =
            connect_sysroot_worker(coord.channel.clone(), "w-no-bundle", true, false, true, Some(g231))
                .await;
        let (_w_nl_tx, mut w_nl_rx) =
            connect_sysroot_worker(coord.channel.clone(), "w-no-lld", true, true, false, Some(g231))
                .await;
        let (w_lld_tx, mut w_lld_rx) =
            connect_sysroot_worker(coord.channel.clone(), "w-lld", true, true, true, Some(g299))
                .await;

        let mut cross_bin_req = valid_bin_req.clone();
        cross_bin_req.target_triple = "aarch64-unknown-linux-gnu".to_string();

        // Bin run 1 -> assigned to w-lld (even with glibc 2.99 > 2.31 and cross-target).
        let mut s_bin1 = exec.execute(cross_bin_req.clone()).await.unwrap().into_inner();
        let aj_bin1 = match tokio::time::timeout(Duration::from_secs(2), w_lld_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on w-lld, got {other:?}"),
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(50), w_nb_rx.message())
                .await
                .is_err(),
            "w-no-bundle must not receive ClientVirtualSysroot job"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), w_nl_rx.message())
                .await
                .is_err(),
            "w-no-lld must not receive ClientVirtualSysroot job"
        );

        // 3. While w-lld is busy, a second ClientVirtualSysroot request waits in wait_queue
        //    instead of dispatching to idle w-no-bundle / w-no-lld, then wakes on w-lld!
        let mut s_bin2 = exec.execute(cross_bin_req.clone()).await.unwrap().into_inner();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), w_nb_rx.message())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), w_nl_rx.message())
                .await
                .is_err()
        );

        // Complete bin1 with linked_glibc=2.31; w-lld is a pre-M8b mock worker
        // (supports_conditional_overlapped_upload: false), so its binary completion
        // intentionally skips AC write for mixed-version compatibility (entry_count stays 0).
        w_lld_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: aj_bin1.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: out_digest.clone(),
                            size_bytes: 8,
                            is_executable: true,
                        }],
                        linked_glibc: Some(g231),
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_bin1).await,
            execute_event::Event::Completed(r) if r.exit_code == 0 && r.linked_glibc == Some(g231)
        ));
        // w-lld is a pre-M8b mock worker (`supports_conditional_overlapped_upload: false`),
        // so its binary completion intentionally skips AC write for mixed-version compatibility.
        assert_eq!(coord.state.action_cache.entry_count().unwrap(), 0);

        let aj_bin2 = match tokio::time::timeout(Duration::from_secs(2), w_lld_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected queued ClientVirtualSysroot job on w-lld, got {other:?}"),
        };
        send_success_completion(&coord, &w_lld_tx, aj_bin2.job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s_bin2).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert_eq!(
            coord.state.action_cache.entry_count().unwrap(),
            0,
            "pre-M8b worker binary completion must skip ActionCache write"
        );

        // 4. ClientVirtualSysroot proc-macro IS cacheable and keyed by sysroot digest.
        let mut pm_req = valid_bin_req.clone();
        pm_req.normalized_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        let mut s_pm1 = exec.execute(pm_req.clone()).await.unwrap().into_inner();
        let aj_pm1 = match tokio::time::timeout(Duration::from_secs(2), w_lld_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for proc-macro, got {other:?}"),
        };
        w_lld_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: aj_pm1.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libpm.so".to_string(),
                            digest: out_digest.clone(),
                            size_bytes: 8,
                            is_executable: true,
                        }],
                        linked_glibc: Some(g231),
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_pm1).await,
            execute_event::Event::Completed(r) if r.exit_code == 0 && r.linked_glibc == Some(g231)
        ));
        assert_eq!(coord.state.action_cache.entry_count().unwrap(), 1);

        // Repeat with identical sysroot_a_digest -> AC hit (no worker job).
        let mut s_pm_hit = exec.execute(pm_req.clone()).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut s_pm_hit).await,
            execute_event::Event::Completed(r) if r.exit_code == 0 && r.linked_glibc == Some(g231)
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), w_lld_rx.message())
                .await
                .is_err(),
            "identical sysroot proc-macro must hit ActionCache"
        );

        // Change sysroot digest to sysroot_b_digest -> AC miss (dispatches to w-lld).
        let mut pm_req_b = pm_req;
        for entry in &mut pm_req_b.input_manifest {
            if entry.canonical_path == "sysroot" {
                entry.digest = sysroot_b_digest.clone();
            }
        }
        let mut s_pm_miss = exec.execute(pm_req_b).await.unwrap().into_inner();
        let aj_pm_b = match tokio::time::timeout(Duration::from_secs(2), w_lld_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on AC miss for different sysroot, got {other:?}"),
        };
        send_success_completion(&coord, &w_lld_tx, aj_pm_b.job_id).await;
        assert!(matches!(
            recv_terminal_event(&mut s_pm_miss).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        // 5. auto_install_targets: missing commit_hash dispatches InstallToolchain ONLY to w-lld
        //    (never w-no-bundle or w-no-lld).
        let mut install_req = valid_bin_req;
        install_req.rustc_commit_hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();
        let mut s_inst = exec.execute(install_req).await.unwrap().into_inner();
        let inst = match tokio::time::timeout(Duration::from_secs(2), w_lld_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::InstallToolchain(inst)) => {
                assert!(!inst.requires_host_abi);
                assert_eq!(inst.rustc_release, "1.85.0");
                inst
            }
            other => panic!("expected InstallToolchain on w-lld, got {other:?}"),
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(60), w_nb_rx.message())
                .await
                .is_err(),
            "w-no-bundle must not receive InstallToolchain for ClientVirtualSysroot"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(60), w_nl_rx.message())
                .await
                .is_err(),
            "w-no-lld must not receive InstallToolchain for ClientVirtualSysroot"
        );
        w_lld_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::InstallToolchainFailed(
                    crate::proto::InstallToolchainFailed {
                        commit_hash: inst.commit_hash,
                        target_triple: inst.target_triple,
                        require_cranelift: inst.require_cranelift,
                        require_clippy: inst.require_clippy,
                        reason: "test failure".to_string(),
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_inst).await,
            execute_event::Event::UnavailableReason(_)
        ));
    }

    #[tokio::test]
    async fn coordinator_execute_event_reports_executed_speed_score_on_miss_and_zero_on_ac_hit() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let (w_tx, mut w_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-speed",
            2,
            7.5,
            false,
            vec![sample_toolchain()],
            None,
        )
        .await;

        let req = make_rs_request(&coord, b"pub fn speed_score_test() {}", false);

        let mut s_miss = exec.execute(req.clone()).await.unwrap().into_inner();
        let job_id = match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob on cache miss, got {other:?}"),
        };
        send_success_completion_with_duration(&coord, &w_tx, job_id, 123).await;

        let mut miss_event = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), s_miss.message())
            .await
            .unwrap()
            .unwrap()
        {
            if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                miss_event = Some(ev);
                break;
            }
        }
        let miss_event = miss_event.expect("missing Completed event on cache miss");
        assert!(miss_event.remote_duration_ms > 0);
        assert!((miss_event.executed_speed_score - 7.5).abs() < 1e-9);

        let mut s_hit = exec.execute(req).await.unwrap().into_inner();
        let mut hit_event = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), s_hit.message())
            .await
            .unwrap()
            .unwrap()
        {
            if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                hit_event = Some(ev);
                break;
            }
        }
        let hit_event = hit_event.expect("missing Completed event on AC hit");
        assert_eq!(hit_event.remote_duration_ms, 0);
        assert_eq!(hit_event.executed_speed_score, 0.0);
    }

    #[tokio::test]
    async fn coordinator_streaming_download_bypasses_hot_cache_for_oversized_blob_and_caches_small_blob() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.hot_cache_max_bytes = 2 * 1024 * 1024;
        })
        .await;
        let mut cas = cas_client(coord.channel.clone());

        let small_blob = vec![0x5Au8; 64 * 1024];
        let small_digest = coord
            .state
            .cas
            .put_bytes(None, false, &small_blob, Duration::ZERO)
            .unwrap();

        let large_len = 9 * 1024 * 1024;
        assert!(large_len as u64 > ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES);
        let mut large_blob = vec![0u8; large_len];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for chunk in large_blob.chunks_mut(8) {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
        let large_digest = coord
            .state
            .cas
            .put_bytes(None, false, &large_blob, Duration::ZERO)
            .unwrap();

        // 1st download of small blob: misses hot_cache, streams from disk, populates hot_cache.
        let mut dl1 = cas
            .download_blob(DownloadBlobRequest {
                digest: small_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut got1 = Vec::new();
        while let Some(c) = dl1.message().await.unwrap() {
            got1.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got1, small_blob);
        assert_eq!(blake3::hash(&got1).to_hex().as_str(), small_digest);
        let stats1 = coord.state.hot_cache.stats();
        assert_eq!(stats1.misses, 1);
        assert_eq!(stats1.hits, 0);
        assert_eq!(stats1.entries, 1);

        // 2nd download of small blob: hits hot_cache.
        let mut dl2 = cas
            .download_blob(DownloadBlobRequest {
                digest: small_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut got2 = Vec::new();
        while let Some(c) = dl2.message().await.unwrap() {
            got2.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got2, small_blob);
        assert_eq!(blake3::hash(&got2).to_hex().as_str(), small_digest);
        let stats2 = coord.state.hot_cache.stats();
        assert_eq!(stats2.misses, 1);
        assert_eq!(stats2.hits, 1);

        // Download 9 MiB incompressible blob via DownloadBlob: bypasses hot_cache (exceeds 512 KiB).
        let mut dl_large = cas
            .download_blob(DownloadBlobRequest {
                digest: large_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut got_large = Vec::with_capacity(large_len);
        while let Some(c) = dl_large.message().await.unwrap() {
            got_large.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got_large, large_blob);
        assert_eq!(blake3::hash(&got_large).to_hex().as_str(), large_digest);
        let stats3 = coord.state.hot_cache.stats();
        assert_eq!(stats3.hits, 1);
        assert_eq!(stats3.entries, 1);

        // Download 9 MiB blob via BatchDownloadBlobs: also bypasses hot_cache.
        let mut batch_stream = cas
            .batch_download_blobs(BatchDownloadBlobsRequest {
                digests: vec![large_digest.clone()],
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let batch_events = collect_batch_download_events(&mut batch_stream).await;
        assert_eq!(batch_events.len(), 1);
        assert_eq!(batch_events[0].0.as_deref(), Some(large_digest.as_str()));
        assert_eq!(batch_events[0].1, large_blob);
        assert_eq!(
            blake3::hash(&batch_events[0].1).to_hex().as_str(),
            large_digest
        );
        let stats4 = coord.state.hot_cache.stats();
        assert_eq!(stats4.hits, 1);
        assert_eq!(stats4.entries, 1);
    }

    fn make_incompressible_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut x = seed;
        for chunk in out.chunks_mut(8) {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
        out
    }

    #[tokio::test]
    async fn upload_blob_live_cut_through_disk_failover_zero_byte_and_abort_status() {
        let coord = spawn_test_coordinator().await;
        let mut cas = cas_client(coord.channel.clone());

        // --- Test A: Cut-through streaming across UploadBlobLive -> DownloadBlob ---
        let data_a = make_incompressible_bytes(3 * CHUNK_SIZE_BYTES + 123, 0x1111_2222_3333_4444);
        let digest_a = blake3::hash(&data_a).to_hex().to_string();
        let chunks_a = encode_blob_chunks(&digest_a, &data_a).unwrap();
        assert_eq!(chunks_a.len(), 4);

        let (up_tx_a, up_rx_a) = mpsc::channel::<BlobChunk>(8);
        up_tx_a.send(chunks_a[0].clone()).await.unwrap();
        let mut ack_stream_a = cas
            .upload_blob_live(ReceiverStream::new(up_rx_a))
            .await
            .unwrap()
            .into_inner();
        let ack_reg_a = tokio::time::timeout(Duration::from_secs(2), ack_stream_a.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_reg_a.stage, UploadBlobLiveStage::Registered as i32);
        assert_eq!(ack_reg_a.digest, digest_a);

        // Start DownloadBlob concurrently before chunk 1 is sent; chunk 0 must arrive immediately.
        let mut dl_a = cas
            .download_blob(DownloadBlobRequest {
                digest: digest_a.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let dl_c0 = tokio::time::timeout(Duration::from_secs(2), dl_a.message())
            .await
            .expect("chunk 0 must be cut through immediately before chunk 1")
            .unwrap()
            .unwrap();
        assert_eq!(dl_c0.offset, 0);
        let mut got_a = decompress_chunk(&dl_c0.zstd_data, dl_c0.raw_len as usize).unwrap();

        // Send remaining chunks and close upload stream.
        for chunk in chunks_a.into_iter().skip(1) {
            up_tx_a.send(chunk).await.unwrap();
        }
        drop(up_tx_a);

        let ack_comm_a = tokio::time::timeout(Duration::from_secs(2), ack_stream_a.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_comm_a.stage, UploadBlobLiveStage::Committed as i32);
        assert_eq!(ack_comm_a.committed_bytes, data_a.len() as u64);

        while let Some(c) = tokio::time::timeout(Duration::from_secs(2), dl_a.message())
            .await
            .unwrap()
            .unwrap()
        {
            got_a.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got_a, data_a);
        assert_eq!(blake3::hash(&got_a).to_hex().as_str(), digest_a);

        // --- Test B1: Incompressible 10 MiB disk failover across commit ---
        let data_b1 = make_incompressible_bytes(10 * CHUNK_SIZE_BYTES, 0x5555_6666_7777_8888);
        let digest_b1 = blake3::hash(&data_b1).to_hex().to_string();
        let chunks_b1 = encode_blob_chunks(&digest_b1, &data_b1).unwrap();
        assert_eq!(chunks_b1.len(), 10);

        let (up_tx_b1, up_rx_b1) = mpsc::channel::<BlobChunk>(16);
        up_tx_b1.send(chunks_b1[0].clone()).await.unwrap();
        let mut ack_stream_b1 = cas
            .upload_blob_live(ReceiverStream::new(up_rx_b1))
            .await
            .unwrap()
            .into_inner();
        let ack_reg_b1 = tokio::time::timeout(Duration::from_secs(2), ack_stream_b1.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_reg_b1.stage, UploadBlobLiveStage::Registered as i32);

        let entry_b1 = coord
            .state
            .live_uploads
            .get(&digest_b1)
            .expect("live entry registered");
        // Upload chunks 1..9 (total 9 MiB > 8 MiB ring) while gating chunk 9.
        for chunk in chunks_b1.iter().take(9).skip(1) {
            up_tx_b1.send(chunk.clone()).await.unwrap();
        }
        loop {
            let notified = entry_b1.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let LiveReadStep::FailoverToDisk {
                written_bytes,
                terminal,
            } = entry_b1.poll_chunk_or_state(0, false, false)
                && written_bytes == (9 * CHUNK_SIZE_BYTES) as u64
            {
                assert!(terminal.is_none());
                break;
            }
            tokio::time::timeout(Duration::from_secs(2), notified)
                .await
                .expect("wait for 9 MiB ring eviction");
        }

        // Start DownloadBlob after eviction: must open tmp_path and read [0..9 MiB] while live.
        let mut dl_b1 = cas
            .download_blob(DownloadBlobRequest {
                digest: digest_b1.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut got_b1 = Vec::with_capacity(data_b1.len());
        while got_b1.len() < 9 * CHUNK_SIZE_BYTES {
            let c = tokio::time::timeout(Duration::from_secs(2), dl_b1.message())
                .await
                .unwrap()
                .unwrap()
                .expect("expected failover chunk before commit");
            got_b1.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got_b1.len(), 9 * CHUNK_SIZE_BYTES);

        // Now release chunk 9 so upload commits while reader finishes over the open fd.
        up_tx_b1.send(chunks_b1[9].clone()).await.unwrap();
        drop(up_tx_b1);
        let ack_comm_b1 = tokio::time::timeout(Duration::from_secs(2), ack_stream_b1.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_comm_b1.stage, UploadBlobLiveStage::Committed as i32);

        while let Some(c) = tokio::time::timeout(Duration::from_secs(2), dl_b1.message())
            .await
            .unwrap()
            .unwrap()
        {
            got_b1.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got_b1, data_b1);
        assert_eq!(blake3::hash(&got_b1).to_hex().as_str(), digest_b1);

        // --- Test B2: Deterministic ENOENT committed-CAS fallback ---
        let data_b2 = make_incompressible_bytes(10 * CHUNK_SIZE_BYTES, 0x9999_aaaa_bbbb_cccc);
        let digest_b2 = blake3::hash(&data_b2).to_hex().to_string();
        let chunks_b2 = encode_blob_chunks(&digest_b2, &data_b2).unwrap();
        let (up_tx_b2, up_rx_b2) = mpsc::channel::<BlobChunk>(16);
        up_tx_b2.send(chunks_b2[0].clone()).await.unwrap();
        let mut ack_stream_b2 = cas
            .upload_blob_live(ReceiverStream::new(up_rx_b2))
            .await
            .unwrap()
            .into_inner();
        let ack_reg_b2 = tokio::time::timeout(Duration::from_secs(2), ack_stream_b2.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_reg_b2.stage, UploadBlobLiveStage::Registered as i32);
        let entry_b2 = coord
            .state
            .live_uploads
            .get(&digest_b2)
            .expect("live entry b2 registered");
        for chunk in chunks_b2.iter().take(9).skip(1) {
            up_tx_b2.send(chunk.clone()).await.unwrap();
        }
        loop {
            let notified = entry_b2.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let LiveReadStep::FailoverToDisk { written_bytes, .. } =
                entry_b2.poll_chunk_or_state(0, false, false)
                && written_bytes == (9 * CHUNK_SIZE_BYTES) as u64
            {
                break;
            }
            tokio::time::timeout(Duration::from_secs(2), notified)
                .await
                .expect("wait for b2 ring eviction");
        }
        // Release chunk 9 and wait for COMMITTED before any reader opens tmp_path.
        up_tx_b2.send(chunks_b2[9].clone()).await.unwrap();
        drop(up_tx_b2);
        let ack_comm_b2 = tokio::time::timeout(Duration::from_secs(2), ack_stream_b2.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_comm_b2.stage, UploadBlobLiveStage::Committed as i32);
        assert!(
            !entry_b2.tmp_path.exists(),
            "tmp_path must be removed after commit"
        );

        let (b2_tx, mut b2_rx) = mpsc::channel::<Result<BlobChunk, Status>>(16);
        let state_b2 = Arc::clone(&coord.state);
        let digest_b2_c = digest_b2.clone();
        let b2_task = tokio::spawn(async move {
            let sink = BlobChunkSink::single(&b2_tx);
            stream_blob_source(
                &state_b2,
                digest_b2_c,
                BlobStreamSource::Live(entry_b2),
                &sink,
            )
            .await
        });
        let mut got_b2 = Vec::with_capacity(data_b2.len());
        while let Some(item) = tokio::time::timeout(Duration::from_secs(2), b2_rx.recv())
            .await
            .unwrap()
        {
            let c = item.unwrap();
            got_b2.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert!(b2_task.await.unwrap().unwrap());
        assert_eq!(got_b2, data_b2);
        assert_eq!(blake3::hash(&got_b2).to_hex().as_str(), digest_b2);

        // --- Test C: Mid-stream abort + Status::data_loss sanitization ---
        let data_c = make_incompressible_bytes(2 * CHUNK_SIZE_BYTES, 0x1234_5678_9abc_def0);
        let digest_c = blake3::hash(&data_c).to_hex().to_string();
        let chunks_c = encode_blob_chunks(&digest_c, &data_c).unwrap();
        let (up_tx_c, up_rx_c) = mpsc::channel::<BlobChunk>(4);
        up_tx_c.send(chunks_c[0].clone()).await.unwrap();
        let mut ack_stream_c = cas
            .upload_blob_live(ReceiverStream::new(up_rx_c))
            .await
            .unwrap()
            .into_inner();
        let ack_reg_c = tokio::time::timeout(Duration::from_secs(2), ack_stream_c.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_reg_c.stage, UploadBlobLiveStage::Registered as i32);

        let mut dl_c = cas
            .download_blob(DownloadBlobRequest {
                digest: digest_c.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let dl_c_first = tokio::time::timeout(Duration::from_secs(2), dl_c.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(dl_c_first.offset, 0);

        // Drop uploader request stream prematurely after chunk 0 -> incomplete abort.
        drop(up_tx_c);
        let err_c = loop {
            match tokio::time::timeout(Duration::from_secs(2), dl_c.message())
                .await
                .unwrap()
            {
                Ok(Some(_)) => continue,
                Ok(None) => panic!("aborted live upload must not end with clean EOF"),
                Err(status) => break status,
            }
        };
        assert_eq!(err_c.code(), Code::DataLoss);
        assert_eq!(err_c.message(), format!("live upload aborted for {digest_c}"));
        assert!(
            coord
                .state
                .cas
                .pin(&CasBlobKey::new(&digest_c, false), Duration::ZERO)
                .is_err(),
            "aborted blob must not exist in CAS"
        );

        // Direct sanitization check for all 4 is_transport_status substrings.
        for raw_reason in [
            "upstream connection reset by peer",
            "h2 broken pipe on stream",
            "tonic transport error: EOF",
            "h2 protocol error: stream reset",
        ] {
            let status = live_abort_status(&digest_c, raw_reason);
            assert_eq!(status.code(), Code::DataLoss);
            let msg_lower = status.message().to_ascii_lowercase();
            assert!(!msg_lower.contains("connection reset"));
            assert!(!msg_lower.contains("broken pipe"));
            assert!(!msg_lower.contains("transport error"));
            assert!(!msg_lower.contains("h2 protocol error"));
        }

        // --- Test D: 0-byte live blob (committed and aborted) ---
        let zero_chunk = encode_blob_chunks(EMPTY_BLAKE3_HEX, b"").unwrap().pop().unwrap();
        let (up_tx_z1, up_rx_z1) = mpsc::channel::<BlobChunk>(2);
        up_tx_z1.send(zero_chunk.clone()).await.unwrap();
        let mut ack_stream_z1 = cas
            .upload_blob_live(ReceiverStream::new(up_rx_z1))
            .await
            .unwrap()
            .into_inner();
        let ack_reg_z1 = tokio::time::timeout(Duration::from_secs(2), ack_stream_z1.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_reg_z1.stage, UploadBlobLiveStage::Registered as i32);

        let mut dl_z1 = cas
            .download_blob(DownloadBlobRequest {
                digest: EMPTY_BLAKE3_HEX.to_string(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let z_c0 = tokio::time::timeout(Duration::from_secs(2), dl_z1.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(z_c0.raw_len, 0);
        assert_eq!(z_c0.total_size, 0);
        assert!(z_c0.zstd_data.is_empty());

        // Commit 0-byte blob by closing request stream cleanly.
        drop(up_tx_z1);
        let ack_comm_z1 = tokio::time::timeout(Duration::from_secs(2), ack_stream_z1.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_comm_z1.stage, UploadBlobLiveStage::Committed as i32);
        assert_eq!(ack_comm_z1.committed_bytes, 0);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), dl_z1.message())
                .await
                .unwrap()
                .unwrap()
                .is_none(),
            "0-byte live blob must deliver exactly 1 empty chunk then clean EOF"
        );

        // 0-byte live blob aborted before commit (on a fresh coordinator without 0-byte in CAS).
        let coord_z2 = spawn_test_coordinator().await;
        let mut cas_z2 = cas_client(coord_z2.channel.clone());
        let (up_tx_z2, up_rx_z2) = mpsc::channel::<BlobChunk>(2);
        up_tx_z2.send(zero_chunk).await.unwrap();
        let mut ack_stream_z2 = cas_z2
            .upload_blob_live(ReceiverStream::new(up_rx_z2))
            .await
            .unwrap()
            .into_inner();
        let ack_reg_z2 = tokio::time::timeout(Duration::from_secs(2), ack_stream_z2.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ack_reg_z2.stage, UploadBlobLiveStage::Registered as i32);
        let entry_z2 = coord_z2
            .state
            .live_uploads
            .get(EMPTY_BLAKE3_HEX)
            .expect("0-byte live entry");

        let mut dl_z2 = cas_z2
            .download_blob(DownloadBlobRequest {
                digest: EMPTY_BLAKE3_HEX.to_string(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let _ = tokio::time::timeout(Duration::from_secs(2), dl_z2.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // Abort via entry_z2 (or dropping ack_stream_z2) while downloader waits for commit.
        entry_z2.mark_aborted(&coord_z2.state.live_uploads, "transport error".to_string());
        let z2_err = tokio::time::timeout(Duration::from_secs(2), dl_z2.message())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(z2_err.code(), Code::DataLoss);
        drop(up_tx_z2);

        // --- Test E: Committed CAS first + verify_and_pin_outputs_or_live ---
        let cas_bytes = b"committed cas wins over live".to_vec();
        let cas_digest = coord
            .state
            .cas
            .put_bytes(None, false, &cas_bytes, Duration::from_secs(60))
            .unwrap();
        let shadow_chunk = encode_blob_chunks(&cas_digest, b"wrong live bytes")
            .unwrap()
            .pop()
            .unwrap();
        let _shadow_entry = coord.state.live_uploads.register(
            cas_digest.clone(),
            16,
            PathBuf::from("/tmp/nonexistent-shadow.tmp"),
            shadow_chunk,
        );
        match prepare_blob_stream_source(&coord.state, &AuthPrincipal::Legacy, &cas_digest, 0)
            .unwrap()
        {
            Some(BlobStreamSource::Hot(_)) | Some(BlobStreamSource::Disk { .. }) => {}
            other => panic!(
                "committed CAS must win over live entry, got {}",
                match other {
                    Some(BlobStreamSource::Live(_)) => "Live",
                    None => "None",
                    _ => "Other",
                }
            ),
        }
        let mut dl_shadow = cas
            .download_blob(DownloadBlobRequest {
                digest: cas_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut got_shadow = Vec::new();
        while let Some(c) = dl_shadow.message().await.unwrap() {
            got_shadow.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got_shadow, cas_bytes);

        // verify_and_pin_outputs_or_live checks
        let live_only_bytes = b"live-only output payload".to_vec();
        let live_only_digest = blake3::hash(&live_only_bytes).to_hex().to_string();
        let live_only_chunk = encode_blob_chunks(&live_only_digest, &live_only_bytes)
            .unwrap()
            .pop()
            .unwrap();
        let live_only_entry = coord.state.live_uploads.register(
            live_only_digest.clone(),
            live_only_bytes.len() as u64,
            PathBuf::from("/tmp/live-verify.tmp"),
            live_only_chunk,
        );
        let live_out = OutputFile {
            rel_path: "out.bin".to_string(),
            digest: live_only_digest.clone(),
            size_bytes: live_only_bytes.len() as u64,
            is_executable: false,
        };

        // allow_live = false -> NotFound
        assert!(matches!(
            verify_and_pin_outputs_or_live(
                &coord.state,
                LEGACY_NAMESPACE,
                &[],
                std::slice::from_ref(&live_out),
                false,
            ),
            Err(CasError::NotFound(_))
        ));
        // allow_live = true with matching size -> Ok
        assert!(
            verify_and_pin_outputs_or_live(
                &coord.state,
                LEGACY_NAMESPACE,
                &[],
                std::slice::from_ref(&live_out),
                true,
            )
            .is_ok()
        );
        // allow_live = true with size mismatch -> NotFound
        let mut bad_size_out = live_out.clone();
        bad_size_out.size_bytes += 1;
        assert!(matches!(
            verify_and_pin_outputs_or_live(
                &coord.state,
                LEGACY_NAMESPACE,
                &[],
                &[bad_size_out],
                true,
            ),
            Err(CasError::NotFound(_))
        ));

        // Concurrent commit transition: commit to CAS and mark_committed -> TOCTOU re-check passes.
        coord
            .state
            .cas
            .put_bytes(
                Some(&live_only_digest),
                false,
                &live_only_bytes,
                Duration::from_secs(60),
            )
            .unwrap();
        live_only_entry.mark_committed(&coord.state.live_uploads);
        assert!(coord.state.live_uploads.get(&live_only_digest).is_none());
        let (pins, committed) = verify_and_pin_outputs_or_live(
            &coord.state,
            LEGACY_NAMESPACE,
            &[],
            &[live_out],
            true,
        )
        .unwrap();
        assert_eq!(pins.len(), 1);
        assert_eq!(committed.len(), 1);

        // Aborted live entry (never committed to CAS) -> NotFound.
        let abort_bytes = b"aborted live output".to_vec();
        let abort_digest = blake3::hash(&abort_bytes).to_hex().to_string();
        let abort_chunk = encode_blob_chunks(&abort_digest, &abort_bytes)
            .unwrap()
            .pop()
            .unwrap();
        let abort_entry = coord.state.live_uploads.register(
            abort_digest.clone(),
            abort_bytes.len() as u64,
            PathBuf::from("/tmp/live-abort-verify.tmp"),
            abort_chunk,
        );
        abort_entry.mark_aborted(&coord.state.live_uploads, "aborted".to_string());
        let abort_out = OutputFile {
            rel_path: "aborted.bin".to_string(),
            digest: abort_digest,
            size_bytes: abort_bytes.len() as u64,
            is_executable: false,
        };
        assert!(matches!(
            verify_and_pin_outputs_or_live(
                &coord.state,
                LEGACY_NAMESPACE,
                &[],
                &[abort_out],
                true,
            ),
            Err(CasError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn lookup_action_cache_entry_checks_tertiary_bitcode_action_key() {
        let coord = spawn_test_coordinator().await;
        let mut client = exec_client(coord.channel.clone());

        let rlib_bytes = b"bitcode-cached-rlib".to_vec();
        let rlib_digest = coord
            .state
            .cas
            .put_bytes(None, false, &rlib_bytes, CAS_PIN_GRACE)
            .unwrap();

        let mut req = sample_execute_request(vec![], None);
        req.rustc_release = "1.99.0".to_string();
        req.llvm_version = "21.1".to_string();
        req.allow_cgu_sharding = true;
        req.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        let action_key = compute_action_key(&req);
        let bitcode_key = compute_bitcode_sharded_action_key(&req).expect("bitcode key");

        let cached_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "libfoo.rlib".to_string(),
                digest: rlib_digest,
                size_bytes: rlib_bytes.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        coord
            .state
            .action_cache
            .put(&bitcode_key, &cached_result)
            .unwrap();

        // Primary-only lookup misses.
        let miss = client
            .get_action_result(GetActionResultRequest {
                action_key: action_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!miss.hit);
        assert!(miss.result.is_none());

        // Lookup with tertiary bitcode_action_key hits.
        let hit = client
            .get_action_result(GetActionResultRequest {
                action_key,
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: Some(bitcode_key),
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(hit.hit);
        assert_eq!(hit.result.unwrap().outputs.len(), 1);
    }

    #[tokio::test]
    async fn coordinator_execute_bitcode_sharding_broker_retry_local_fallback_and_ac_isolation() {
        use crate::proto::BitcodeCguEmit;
        use crate::worker::bitcode::compress_bitcode_inline;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
        })
        .await;
        let mut client = exec_client(coord.channel.clone());

        let commit = "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string();
        let llvm_ver = "21.1".to_string();
        let x86_tc = ToolchainInfo {
            rustc_release: "1.99.0".to_string(),
            commit_hash: commit.clone(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: llvm_ver.clone(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
        };
        let arm_tc = ToolchainInfo {
            rustc_release: "1.99.0".to_string(),
            commit_hash: commit.clone(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "aarch64-unknown-linux-gnu".to_string(),
            llvm_version: llvm_ver.clone(),
            target_triples: vec!["aarch64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["aarch64".to_string(), "x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
        };

        let (x86_tx, mut x86_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-x86-s0",
            2,
            5.0,
            false,
            vec![x86_tc],
            Some(GlibcVersion {
                major: 2,
                minor: 39,
            }),
        )
        .await;
        let (arm_fail_tx, mut arm_fail_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-arm-fail",
            4,
            20.0,
            false,
            vec![arm_tc.clone()],
            None,
        )
        .await;
        let (arm_ok_tx, mut arm_ok_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-arm-ok",
            4,
            10.0,
            false,
            vec![arm_tc],
            None,
        )
        .await;

        let mut req = sample_execute_request(vec![], None);
        req.rustc_release = "1.99.0".to_string();
        req.rustc_commit_hash = commit;
        req.llvm_version = llvm_ver;
        req.allow_cgu_sharding = true;
        req.estimated_duration_ms = 5000;
        req.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        let action_key = compute_action_key(&req);
        let bitcode_key = compute_bitcode_sharded_action_key(&req).expect("bitcode key");

        let mut stream = client
            .execute(req.clone())
            .await
            .unwrap()
            .into_inner();

        let accepted = tokio::time::timeout(Duration::from_secs(2), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(accepted.is_sharded);
        let parent_job_id = match accepted.event {
            Some(execute_event::Event::AcceptedJobId(id)) => id,
            other => panic!("expected AcceptedJobId, got {other:?}"),
        };

        let assign = match tokio::time::timeout(Duration::from_secs(2), x86_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on Shard 0, got {other:?}"),
        };
        assert_eq!(assign.job_id, parent_job_id);
        assert!(assign.disable_pipelining);
        assert!(assign.shard_spec.is_none());
        let bc_spec = assign.bitcode_shard_spec.expect("bitcode_shard_spec");
        assert_eq!(bc_spec.parent_job_id, parent_job_id);

        // Emit cgu.0: w-arm-fail fails, retry succeeds on w-arm-ok.
        let bc0 = b"BC\xc0\xde-cgu0-bitcode".to_vec();
        let bc0_digest = blake3::hash(&bc0).to_hex().to_string();
        let bc0_zstd = compress_bitcode_inline(&bc0).unwrap().unwrap();
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::BitcodeCguEmit(BitcodeCguEmit {
                    parent_job_id: parent_job_id.clone(),
                    cgu_id: "cgu.0".to_string(),
                    bc_digest: bc0_digest,
                    bc_raw_size: bc0.len() as u64,
                    bc_zstd_inline: bc0_zstd,
                })),
            })
            .await
            .unwrap();

        let task0_fail = match tokio::time::timeout(Duration::from_secs(2), arm_fail_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::BitcodeCguTask(t)) => t,
            other => panic!("expected BitcodeCguTask on w-arm-fail, got {other:?}"),
        };
        assert_eq!(task0_fail.cgu_id, "cgu.0");
        arm_fail_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                    task_id: task0_fail.task_id,
                    parent_job_id: parent_job_id.clone(),
                    cgu_id: "cgu.0".to_string(),
                    ok: false,
                    error: "simulated failure".to_string(),
                    obj_digest: String::new(),
                    obj_raw_size: 0,
                    obj_zstd_inline: Vec::new(),
                    duration_ms: 5,
                })),
            })
            .await
            .unwrap();

        let task0_ok = match tokio::time::timeout(Duration::from_secs(2), arm_ok_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::BitcodeCguTask(t)) => t,
            other => panic!("expected retry BitcodeCguTask on w-arm-ok, got {other:?}"),
        };
        assert_eq!(task0_ok.cgu_id, "cgu.0");
        let obj0 = b"\x7fELF-cgu0-obj".to_vec();
        let obj0_digest = blake3::hash(&obj0).to_hex().to_string();
        let obj0_zstd = compress_bitcode_inline(&obj0).unwrap().unwrap();
        arm_ok_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                    task_id: task0_ok.task_id,
                    parent_job_id: parent_job_id.clone(),
                    cgu_id: "cgu.0".to_string(),
                    ok: true,
                    error: String::new(),
                    obj_digest: obj0_digest.clone(),
                    obj_raw_size: obj0.len() as u64,
                    obj_zstd_inline: obj0_zstd.clone(),
                    duration_ms: 10,
                })),
            })
            .await
            .unwrap();

        let res0 = match tokio::time::timeout(Duration::from_secs(2), x86_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::BitcodeCguResult(r)) => r,
            other => panic!("expected BitcodeCguResult for cgu.0, got {other:?}"),
        };
        assert_eq!(res0.cgu_id, "cgu.0");
        assert!(!res0.compile_locally);
        assert_eq!(res0.obj_digest, obj0_digest);
        assert_eq!(res0.obj_zstd_inline, obj0_zstd);

        // Emit cgu.1: both remote workers fail -> compile_locally = true.
        let bc1 = b"BC\xc0\xde-cgu1-bitcode".to_vec();
        let bc1_digest = blake3::hash(&bc1).to_hex().to_string();
        let bc1_zstd = compress_bitcode_inline(&bc1).unwrap().unwrap();
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::BitcodeCguEmit(BitcodeCguEmit {
                    parent_job_id: parent_job_id.clone(),
                    cgu_id: "cgu.1".to_string(),
                    bc_digest: bc1_digest,
                    bc_raw_size: bc1.len() as u64,
                    bc_zstd_inline: bc1_zstd,
                })),
            })
            .await
            .unwrap();

        let task1_a = match tokio::time::timeout(Duration::from_secs(2), arm_fail_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::BitcodeCguTask(t)) => t,
            other => panic!("expected first attempt BitcodeCguTask for cgu.1, got {other:?}"),
        };
        arm_fail_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                    task_id: task1_a.task_id,
                    parent_job_id: parent_job_id.clone(),
                    cgu_id: "cgu.1".to_string(),
                    ok: false,
                    error: "fail 1".to_string(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();

        let task1_b = match tokio::time::timeout(Duration::from_secs(2), arm_ok_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::BitcodeCguTask(t)) => t,
            other => panic!("expected second attempt BitcodeCguTask for cgu.1, got {other:?}"),
        };
        arm_ok_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                    task_id: task1_b.task_id,
                    parent_job_id: parent_job_id.clone(),
                    cgu_id: "cgu.1".to_string(),
                    ok: false,
                    error: "fail 2".to_string(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();

        let res1 = match tokio::time::timeout(Duration::from_secs(2), x86_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::BitcodeCguResult(r)) => r,
            other => panic!("expected BitcodeCguResult local fallback for cgu.1, got {other:?}"),
        };
        assert_eq!(res1.cgu_id, "cgu.1");
        assert!(res1.compile_locally);

        // Complete Shard 0 and verify AC isolation (written under bitcode_key, NOT action_key).
        let rlib_bytes = b"final-repacked-rlib".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: parent_job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libfoo.rlib".to_string(),
                            digest: rlib_digest.clone(),
                            size_bytes: rlib_bytes.len() as u64,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    inline_outputs: vec![encode_inline_blob(rlib_digest, rlib_bytes)],
                    duration_ms: 42,
                })),
            })
            .await
            .unwrap();

        let completed = tokio::time::timeout(Duration::from_secs(2), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(completed.was_sharded);
        match completed.event {
            Some(execute_event::Event::Completed(ar)) => assert_eq!(ar.exit_code, 0),
            other => panic!("expected Completed, got {other:?}"),
        }
        assert!(stream.message().await.unwrap().is_none());

        let primary_only = client
            .get_action_result(GetActionResultRequest {
                action_key: action_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!primary_only.hit, "primary key must remain a miss");

        let tertiary_hit = client
            .get_action_result(GetActionResultRequest {
                action_key,
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: Some(bitcode_key),
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(tertiary_hit.hit, "bitcode_action_key must hit");

        // Verify client disconnect cancels both Shard 0 and in-flight BitcodeCguTask.
        let mut req2 = req;
        req2.no_cache = true;
        let mut stream2 = client.execute(req2).await.unwrap().into_inner();
        let accepted2 = tokio::time::timeout(Duration::from_secs(2), stream2.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let parent_job_id2 = match accepted2.event {
            Some(execute_event::Event::AcceptedJobId(id)) => id,
            other => panic!("expected AcceptedJobId, got {other:?}"),
        };
        let _assign2 = match tokio::time::timeout(Duration::from_secs(2), x86_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected second AssignJob on Shard 0, got {other:?}"),
        };

        let bc2 = b"BC\xc0\xde-cgu2-bitcode".to_vec();
        let bc2_digest = blake3::hash(&bc2).to_hex().to_string();
        let bc2_zstd = compress_bitcode_inline(&bc2).unwrap().unwrap();
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::BitcodeCguEmit(BitcodeCguEmit {
                    parent_job_id: parent_job_id2.clone(),
                    cgu_id: "cgu.2".to_string(),
                    bc_digest: bc2_digest,
                    bc_raw_size: bc2.len() as u64,
                    bc_zstd_inline: bc2_zstd,
                })),
            })
            .await
            .unwrap();

        let task2 = match tokio::time::timeout(Duration::from_secs(2), arm_fail_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::BitcodeCguTask(t)) => t,
            other => panic!("expected BitcodeCguTask for cgu.2, got {other:?}"),
        };

        drop(stream2);

        let cancel_s0 = match tokio::time::timeout(Duration::from_secs(2), x86_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::CancelJob(c)) => c,
            other => panic!("expected CancelJob on Shard 0, got {other:?}"),
        };
        assert_eq!(cancel_s0.job_id, parent_job_id2);

        let cancel_cgu = match tokio::time::timeout(Duration::from_secs(2), arm_fail_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::CancelJob(c)) => c,
            other => panic!("expected CancelJob on bitcode CGU worker, got {other:?}"),
        };
        assert_eq!(cancel_cgu.job_id, task2.task_id);
    }

    #[tokio::test]
    async fn coordinator_execute_emits_direct_blob_hints_only_on_worker_exec_never_on_ac_hit() {
        use crate::direct_fetch::{current_unix_secs, verify_direct_fetch_token};

        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        // Connect a worker with a valid cas_advertise_url and inspect WorkerRegistered secret.
        let mut w_client = worker_client(coord.channel.clone());
        let (w_tx, w_in_rx) = mpsc::channel(32);
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "w-direct".to_string(),
                cpu_cores: 2,
                max_concurrent_jobs: 2,
                toolchains: vec![sample_toolchain()],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 5.0,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                cas_advertise_url: "http://192.168.10.20:9900/".to_string(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let mut w_rx = w_client
            .worker_session(ReceiverStream::new(w_in_rx))
            .await
            .unwrap()
            .into_inner();
        let secret_bytes: [u8; 32] = match w_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::Registered(reg)) => {
                assert_eq!(reg.worker_id, "w-direct");
                reg.direct_fetch_hmac_secret
                    .try_into()
                    .expect("WorkerRegistered must include 32-byte direct_fetch_hmac_secret")
            }
            other => panic!("expected WorkerRegistered, got {other:?}"),
        };

        let req = make_rs_request(&coord, b"pub fn direct_hint_test() {}", false);
        let mut s_miss = exec.execute(req.clone()).await.unwrap().into_inner();
        let job_id = match tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob on cache miss, got {other:?}"),
        };

        // Store one large non-inlined output and one small inlined output in coordinator CAS.
        let large_bytes = vec![0xABu8; MAX_INLINE_OUTPUT_FILE_BYTES + 1024];
        let large_digest = coord
            .state
            .cas
            .put_bytes(None, false, &large_bytes, Duration::from_secs(60))
            .unwrap();
        let small_bytes = b"small-inline-rmeta".to_vec();
        let small_digest = coord
            .state
            .cas
            .put_bytes(None, false, &small_bytes, Duration::from_secs(60))
            .unwrap();

        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![
                        OutputFile {
                            rel_path: "libfoo.rlib".to_string(),
                            digest: large_digest.clone(),
                            size_bytes: large_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "libfoo.rmeta".to_string(),
                            digest: small_digest.clone(),
                            size_bytes: small_bytes.len() as u64,
                            is_executable: false,
                        },
                    ],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 55,
                inline_outputs: Vec::new(),
            })),
        })
        .await
        .unwrap();

        let mut miss_event = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), s_miss.message())
            .await
            .unwrap()
            .unwrap()
        {
            if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                miss_event = Some(ev);
                break;
            }
        }
        let miss_event = miss_event.expect("missing Completed event on cache miss");
        assert_eq!(miss_event.inline_blobs.len(), 1);
        assert_eq!(miss_event.inline_blobs[0].digest, small_digest);
        assert_eq!(miss_event.direct_blob_hints.len(), 1);
        let hint = &miss_event.direct_blob_hints[0];
        assert_eq!(hint.digest, large_digest);
        assert_eq!(hint.url, "http://192.168.10.20:9900");
        assert!(verify_direct_fetch_token(
            &secret_bytes,
            "w-direct",
            &large_digest,
            &hint.token,
            current_unix_secs(),
        ));

        // Second execution hits Action Cache: must emit zero DirectBlobHints.
        let mut s_hit = exec.execute(req).await.unwrap().into_inner();
        let mut hit_event = None;
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), s_hit.message())
            .await
            .unwrap()
            .unwrap()
        {
            if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                hit_event = Some(ev);
                break;
            }
        }
        let hit_event = hit_event.expect("missing Completed event on AC hit");
        assert_eq!(hit_event.remote_duration_ms, 0);
        assert!(
            hit_event.direct_blob_hints.is_empty(),
            "Action Cache hit must never emit direct_blob_hints"
        );
    }

    async fn connect_mock_bitcode_virtual_sysroot_worker(
        ch: Channel,
        worker_id: &str,
        speed_score: f64,
        supports_tree_bundles: bool,
        toolchains: Vec<ToolchainInfo>,
        glibc_version: Option<GlibcVersion>,
    ) -> (
        mpsc::Sender<WorkerToCoordinator>,
        tonic::Streaming<CoordinatorToWorker>,
    ) {
        let mut client = worker_client(ch);
        let (tx, rx) = mpsc::channel(32);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains,
                glibc_version,
                auto_install_toolchains: false,
                speed_score,
                rtt_ms: 0.0,
                supports_tree_bundles,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let mut resp_stream = client
            .worker_session(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        match resp_stream.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::Registered(reg)) => {
                assert_eq!(reg.worker_id, worker_id);
            }
            other => panic!("expected WorkerRegistered, got {other:?}"),
        }
        (tx, resp_stream)
    }

    fn sample_virtual_sysroot_bitcode_fixture(
        coord: &TestCoordinator,
    ) -> (ToolchainInfo, ToolchainInfo, ExecuteRequest) {
        let sysroot_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"MRTB0001-sysroot", Duration::from_secs(60))
            .unwrap();
        let commit = "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string();
        let llvm_ver = "21.1".to_string();
        let s0_tc = ToolchainInfo {
            rustc_release: "1.99.0".to_string(),
            commit_hash: commit.clone(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: llvm_ver.clone(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: true,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
        };
        let arm_tc = ToolchainInfo {
            rustc_release: "1.99.0".to_string(),
            commit_hash: commit.clone(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "aarch64-unknown-linux-gnu".to_string(),
            llvm_version: llvm_ver.clone(),
            target_triples: vec!["aarch64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["aarch64".to_string(), "x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
        };
        let glibc = Some(GlibcVersion {
            major: 2,
            minor: 39,
        });
        let mut req = sample_execute_request(
            vec![InputFile {
                canonical_path: "sysroot".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: sysroot_digest,
                symlink_target: String::new(),
            }],
            glibc,
        );
        req.rustc_release = "1.99.0".to_string();
        req.rustc_commit_hash = commit;
        req.llvm_version = llvm_ver;
        req.link_mode = LinkMode::ClientVirtualSysroot as i32;
        req.no_cache = true;
        req.allow_cgu_sharding = true;
        req.estimated_duration_ms = 5000;
        req.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        (s0_tc, arm_tc, req)
    }

    #[tokio::test]
    async fn coordinator_bitcode_sharding_forwards_link_fallback_directly_to_client() {
        use crate::proto::BitcodeCguEmit;
        use crate::worker::bitcode::compress_bitcode_inline;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
        })
        .await;
        let mut client = exec_client(coord.channel.clone());

        let (s0_tc, arm_tc, req) = sample_virtual_sysroot_bitcode_fixture(&coord);
        let backup_tc = ToolchainInfo {
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            ..s0_tc.clone()
        };
        let glibc = req.client_glibc;

        let (x86_tx, mut x86_rx) = connect_mock_bitcode_virtual_sysroot_worker(
            coord.channel.clone(),
            "w-x86-s0",
            20.0,
            true,
            vec![s0_tc],
            glibc,
        )
        .await;
        let (_backup_tx, mut backup_rx) = connect_mock_bitcode_virtual_sysroot_worker(
            coord.channel.clone(),
            "w-x86-backup",
            10.0,
            true,
            vec![backup_tc],
            glibc,
        )
        .await;
        let (_arm_tx, mut arm_rx) = connect_mock_bitcode_virtual_sysroot_worker(
            coord.channel.clone(),
            "w-arm",
            15.0,
            false,
            vec![arm_tc],
            None,
        )
        .await;

        let mut stream = client.execute(req).await.unwrap().into_inner();
        let accepted = tokio::time::timeout(Duration::from_secs(2), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(accepted.is_sharded);
        let parent_job_id = match accepted.event {
            Some(execute_event::Event::AcceptedJobId(id)) => id,
            other => panic!("expected AcceptedJobId, got {other:?}"),
        };

        let assign = match tokio::time::timeout(Duration::from_secs(2), x86_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on Shard 0, got {other:?}"),
        };
        assert_eq!(assign.job_id, parent_job_id);
        assert!(assign.bitcode_shard_spec.is_some());

        // Emit one active bitcode CGU task so we verify LinkFallback cancels it.
        let bc0 = b"BC\xc0\xde-cgu0-bitcode".to_vec();
        let bc0_digest = blake3::hash(&bc0).to_hex().to_string();
        let bc0_zstd = compress_bitcode_inline(&bc0).unwrap().unwrap();
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::BitcodeCguEmit(BitcodeCguEmit {
                    parent_job_id: parent_job_id.clone(),
                    cgu_id: "cgu.0".to_string(),
                    bc_digest: bc0_digest,
                    bc_raw_size: bc0.len() as u64,
                    bc_zstd_inline: bc0_zstd,
                })),
            })
            .await
            .unwrap();

        let task0 = match tokio::time::timeout(Duration::from_secs(2), arm_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::BitcodeCguTask(t)) => t,
            other => panic!("expected BitcodeCguTask on w-arm, got {other:?}"),
        };

        // Shard 0 reports genuine linker LinkFallback while task0 is in-flight.
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobLinkFallback(
                    JobLinkFallback {
                        job_id: parent_job_id,
                        reason: "lld missing native library: libfoo.so.1".to_string(),
                        missing_native_libs: vec!["libfoo.so.1".to_string()],
                    },
                )),
            })
            .await
            .unwrap();

        let cancel_cgu = match tokio::time::timeout(Duration::from_secs(2), arm_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::CancelJob(c)) => c,
            other => panic!("expected CancelJob on bitcode CGU worker, got {other:?}"),
        };
        assert_eq!(cancel_cgu.job_id, task0.task_id);

        match recv_terminal_event(&mut stream).await {
            execute_event::Event::LinkFallback(fb) => {
                assert_eq!(fb.reason, "lld missing native library: libfoo.so.1");
                assert_eq!(fb.missing_native_libs, vec!["libfoo.so.1".to_string()]);
            }
            other => panic!("expected LinkFallback terminal event, got {other:?}"),
        }

        assert!(
            tokio::time::timeout(Duration::from_millis(100), backup_rx.message())
                .await
                .is_err(),
            "backup worker must receive 0 AssignJobs after LinkFallback"
        );
    }

    #[tokio::test]
    async fn coordinator_bitcode_sharding_sole_worker_failure_retries_unsharded_on_same_worker() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
        })
        .await;
        let mut client = exec_client(coord.channel.clone());

        let (s0_tc, arm_tc, req) = sample_virtual_sysroot_bitcode_fixture(&coord);
        let glibc = req.client_glibc;

        let (x86_tx, mut x86_rx) = connect_mock_bitcode_virtual_sysroot_worker(
            coord.channel.clone(),
            "w-x86-sole",
            20.0,
            true,
            vec![s0_tc],
            glibc,
        )
        .await;
        let (_arm_tx, _arm_rx) = connect_mock_bitcode_virtual_sysroot_worker(
            coord.channel.clone(),
            "w-arm",
            15.0,
            false,
            vec![arm_tc],
            None,
        )
        .await;

        let mut stream = client.execute(req).await.unwrap().into_inner();
        let accepted1 = tokio::time::timeout(Duration::from_secs(2), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(accepted1.is_sharded);
        let parent_job_id = match accepted1.event {
            Some(execute_event::Event::AcceptedJobId(id)) => id,
            other => panic!("expected AcceptedJobId, got {other:?}"),
        };

        let assign1 = match tokio::time::timeout(Duration::from_secs(2), x86_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected first AssignJob on Shard 0, got {other:?}"),
        };
        assert_eq!(assign1.job_id, parent_job_id);
        assert!(assign1.bitcode_shard_spec.is_some());

        // Fail Shard 0 with a bitcode infrastructure error -> JobEvent::Failed.
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                    job_id: parent_job_id,
                    reason: "bitcode lld swap failed".to_string(),
                })),
            })
            .await
            .unwrap();

        // Since w-x86-sole is the sole eligible ClientVirtualSysroot worker, coordinator must
        // clear exclude_worker_id and retry unsharded on w-x86-sole rather than failing.
        let accepted2 = tokio::time::timeout(Duration::from_secs(2), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!accepted2.is_sharded);
        let retry_job_id = match accepted2.event {
            Some(execute_event::Event::AcceptedJobId(id)) => id,
            other => panic!("expected second AcceptedJobId, got {other:?}"),
        };

        let assign2 = match tokio::time::timeout(Duration::from_secs(2), x86_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected unsharded retry AssignJob on w-x86-sole, got {other:?}"),
        };
        assert_eq!(assign2.job_id, retry_job_id);
        assert!(assign2.bitcode_shard_spec.is_none());
        assert!(assign2.shard_spec.is_none());

        let bin_bytes = b"\x7fELF-linked-binary".to_vec();
        let bin_digest = blake3::hash(&bin_bytes).to_hex().to_string();
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: retry_job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: bin_digest.clone(),
                            size_bytes: bin_bytes.len() as u64,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    inline_outputs: vec![encode_inline_blob(bin_digest, bin_bytes)],
                    duration_ms: 25,
                })),
            })
            .await
            .unwrap();

        let completed = tokio::time::timeout(Duration::from_secs(2), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!completed.was_sharded);
        match completed.event {
            Some(execute_event::Event::Completed(ar)) => assert_eq!(ar.exit_code, 0),
            other => panic!("expected Completed, got {other:?}"),
        }
        assert!(stream.message().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn m8b_binary_ac_size_cap_live_fallback_and_pre_m8b_worker_compat() {
        async fn spawn_coord_at_dir(
            dir: &std::path::Path,
            max_cached_binary_bytes: u64,
        ) -> (Arc<CoordinatorState>, Channel, JoinHandle<()>) {
            let mut config = Config {
                data_dir: Some(dir.to_path_buf()),
                ..Config::default()
            };
            config.coordinator.queue_wait_ms = 200;
            config.coordinator.max_cached_binary_bytes = max_cached_binary_bytes;
            let state = CoordinatorState::open(&config).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_state = Arc::clone(&state);
            let server_task = tokio::spawn(async move {
                let _ = serve_coordinator_on_listener(listener, server_state).await;
            });
            let channel = Endpoint::from_shared(format!("http://{addr}"))
                .unwrap()
                .connect()
                .await
                .unwrap();
            (state, channel, server_task)
        }

        async fn connect_sysroot_worker_with_m8b(
            ch: Channel,
            worker_id: &str,
            supports_conditional_overlapped_upload: bool,
        ) -> (
            mpsc::Sender<WorkerToCoordinator>,
            tonic::Streaming<CoordinatorToWorker>,
        ) {
            let mut tc = sample_toolchain();
            tc.supports_sysroot_lld_linking = true;
            let mut client = worker_client(ch);
            let (tx, rx) = mpsc::channel(32);
            tx.send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: worker_id.to_string(),
                    cpu_cores: 1,
                    max_concurrent_jobs: 1,
                    toolchains: vec![tc],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    }),
                    auto_install_toolchains: false,
                    speed_score: 10.0,
                    rtt_ms: 0.0,
                    supports_tree_bundles: true,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload,
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
            let mut resp = client
                .worker_session(ReceiverStream::new(rx))
                .await
                .unwrap()
                .into_inner();
            assert!(matches!(
                resp.message().await.unwrap().unwrap().msg,
                Some(coordinator_to_worker::Msg::Registered(_))
            ));
            (tx, resp)
        }

        let dir = TempDir::new().unwrap();
        let (state100, ch100, srv100) = spawn_coord_at_dir(dir.path(), 100).await;
        let mut exec = exec_client(ch100.clone());

        let sysroot_digest = state100
            .cas
            .put_bytes(None, false, b"MRTB0001-sysroot", Duration::from_secs(60))
            .unwrap();
        let src_bin_small = state100
            .cas
            .put_bytes(None, false, b"fn main() { /* small */ }", Duration::from_secs(60))
            .unwrap();
        let src_bin_big = state100
            .cas
            .put_bytes(None, false, b"fn main() { /* big */ }", Duration::from_secs(60))
            .unwrap();
        let src_bin_prem8b = state100
            .cas
            .put_bytes(None, false, b"fn main() { /* prem8b */ }", Duration::from_secs(60))
            .unwrap();
        let src_rlib = state100
            .cas
            .put_bytes(None, false, b"pub fn lib() {}", Duration::from_secs(60))
            .unwrap();
        let src_pm = state100
            .cas
            .put_bytes(None, false, b"pub fn pm() {}", Duration::from_secs(60))
            .unwrap();

        let make_sysroot_bin_req = |src_digest: String| -> ExecuteRequest {
            let mut req = sample_execute_request(
                vec![
                    InputFile {
                        canonical_path: "src/main.rs".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: src_digest,
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: sysroot_digest.clone(),
                        symlink_target: String::new(),
                    },
                ],
                Some(GlibcVersion {
                    major: 2,
                    minor: 31,
                }),
            );
            req.normalized_args = vec![
                "--crate-type".to_string(),
                "bin".to_string(),
                "/__shardc__/src/main.rs".to_string(),
            ];
            req.link_mode = LinkMode::ClientVirtualSysroot as i32;
            req
        };

        let bin_small_req = make_sysroot_bin_req(src_bin_small);
        let bin_small_key = crate::action_key::compute_action_key(&bin_small_req);
        let bin_big_req = make_sysroot_bin_req(src_bin_big);
        let bin_big_key = crate::action_key::compute_action_key(&bin_big_req);
        let bin_prem8b_req = make_sysroot_bin_req(src_bin_prem8b);
        let bin_prem8b_key = crate::action_key::compute_action_key(&bin_prem8b_req);

        // Unit check policy & assignment helpers directly.
        let out_100 = vec![OutputFile {
            rel_path: "app".to_string(),
            digest: "a".repeat(64),
            size_bytes: 100,
            is_executable: true,
        }];
        let out_101 = vec![OutputFile {
            rel_path: "app".to_string(),
            digest: "b".repeat(64),
            size_bytes: 101,
            is_executable: true,
        }];
        assert_eq!(assign_max_cached_binary_bytes(&bin_small_req, true, 100), Some(100));
        assert_eq!(assign_max_cached_binary_bytes(&bin_small_req, false, 100), None);
        assert_eq!(evaluate_completion_cache_policy(&bin_small_req, true, 100, &out_100), (false, true));
        assert_eq!(evaluate_completion_cache_policy(&bin_small_req, true, 100, &out_101), (true, false));
        assert_eq!(evaluate_completion_cache_policy(&bin_small_req, true, 0, &out_100), (true, false));
        assert_eq!(evaluate_completion_cache_policy(&bin_small_req, false, 100, &out_100), (true, false));

        // 1. M8b worker + ClientVirtualSysroot bin <= cap:
        //    - receives max_cached_binary_bytes == Some(100)
        //    - rejects live-only completion
        //    - persists AC on committed CAS
        //    - hits AC on GetActionResult(is_linked_binary: true) and Execute.
        let (w_m8b_tx, mut w_m8b_rx) =
            connect_sysroot_worker_with_m8b(ch100.clone(), "w-m8b", true).await;

        let bin_100_bytes = vec![0x42u8; 100];
        let bin_100_digest = blake3::hash(&bin_100_bytes).to_hex().to_string();
        let bin_100_chunk = encode_blob_chunks(&bin_100_digest, &bin_100_bytes)
            .unwrap()
            .pop()
            .unwrap();
        let _live_100_guard = state100.live_uploads.register(
            bin_100_digest.clone(),
            100,
            dir.path().join("live-100.tmp"),
            bin_100_chunk,
        );

        let mut s_reject = exec.execute(bin_small_req.clone()).await.unwrap().into_inner();
        let aj_reject = match tokio::time::timeout(Duration::from_secs(2), w_m8b_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on w-m8b, got {other:?}"),
        };
        assert_eq!(aj_reject.max_cached_binary_bytes, Some(100));

        w_m8b_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: aj_reject.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: bin_100_digest.clone(),
                            size_bytes: 100,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();

        match recv_terminal_event(&mut s_reject).await {
            execute_event::Event::UnavailableReason(reason) => {
                assert!(
                    reason.contains("missing from CAS"),
                    "expected live-only rejection for <= cap binary, got: {reason}"
                );
            }
            other => panic!("expected UnavailableReason rejecting live-only completion, got {other:?}"),
        }
        assert_eq!(state100.action_cache.entry_count().unwrap(), 0);
        drop(_live_100_guard);

        // Now commit the 100-byte binary to CAS and execute again -> succeeds and writes AC.
        state100
            .cas
            .put_bytes(
                Some(&bin_100_digest),
                true,
                &bin_100_bytes,
                Duration::from_secs(60),
            )
            .unwrap();
        let mut s_commit = exec.execute(bin_small_req.clone()).await.unwrap().into_inner();
        let aj_commit = match tokio::time::timeout(Duration::from_secs(2), w_m8b_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on w-m8b, got {other:?}"),
        };
        assert_eq!(aj_commit.max_cached_binary_bytes, Some(100));
        w_m8b_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: aj_commit.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: bin_100_digest.clone(),
                            size_bytes: 100,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_commit).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert_eq!(state100.action_cache.entry_count().unwrap(), 1);

        let gar_hit = exec
            .get_action_result(GetActionResultRequest {
                action_key: bin_small_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: true,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: true,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(gar_hit.hit);

        let mut s_hit = exec.execute(bin_small_req.clone()).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut s_hit).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), w_m8b_rx.message())
                .await
                .is_err(),
            "AC hit for <= cap binary must not dispatch AssignJob"
        );

        // 2. M8b worker + ClientVirtualSysroot bin > cap (101 > 100):
        //    accepts live-only completion, skips AC write, returns Completed.
        let bin_101_bytes = vec![0x77u8; 101];
        let bin_101_digest = blake3::hash(&bin_101_bytes).to_hex().to_string();
        let bin_101_chunk = encode_blob_chunks(&bin_101_digest, &bin_101_bytes)
            .unwrap()
            .pop()
            .unwrap();
        let _live_101_guard = state100.live_uploads.register(
            bin_101_digest.clone(),
            101,
            dir.path().join("live-101.tmp"),
            bin_101_chunk,
        );

        let mut s_big = exec.execute(bin_big_req.clone()).await.unwrap().into_inner();
        let aj_big = match tokio::time::timeout(Duration::from_secs(2), w_m8b_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for > cap binary, got {other:?}"),
        };
        assert_eq!(aj_big.max_cached_binary_bytes, Some(100));
        w_m8b_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: aj_big.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: bin_101_digest.clone(),
                            size_bytes: 101,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_big).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert_eq!(state100.action_cache.entry_count().unwrap(), 1);
        let gar_big = exec
            .get_action_result(GetActionResultRequest {
                action_key: bin_big_key,
                secondary_action_key: None,
                omit_output_blobs: true,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: true,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!gar_big.hit);
        drop(_live_101_guard);

        // 4. Pre-M8b worker (supports_conditional_overlapped_upload: false) + ClientVirtualSysroot bin
        //    with no_cache: false -> receives None, accepts live-only completion, skips AC write.
        drop(w_m8b_tx);
        drop(w_m8b_rx);
        let (w_old_tx, mut w_old_rx) =
            connect_sysroot_worker_with_m8b(ch100.clone(), "w-prem8b", false).await;

        let bin_50_bytes = vec![0x55u8; 50];
        let bin_50_digest = blake3::hash(&bin_50_bytes).to_hex().to_string();
        let bin_50_chunk = encode_blob_chunks(&bin_50_digest, &bin_50_bytes)
            .unwrap()
            .pop()
            .unwrap();
        let _live_50_guard = state100.live_uploads.register(
            bin_50_digest.clone(),
            50,
            dir.path().join("live-50.tmp"),
            bin_50_chunk,
        );

        let mut s_old = exec.execute(bin_prem8b_req).await.unwrap().into_inner();
        let aj_old = match tokio::time::timeout(Duration::from_secs(2), w_old_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on pre-M8b worker, got {other:?}"),
        };
        assert_eq!(aj_old.max_cached_binary_bytes, None);
        w_old_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: aj_old.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: bin_50_digest,
                            size_bytes: 50,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_old).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        assert_eq!(state100.action_cache.entry_count().unwrap(), 1);
        let gar_old = exec
            .get_action_result(GetActionResultRequest {
                action_key: bin_prem8b_key,
                secondary_action_key: None,
                omit_output_blobs: true,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: true,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!gar_old.hit);
        drop(_live_50_guard);
        drop(w_old_tx);
        drop(w_old_rx);

        // 3. Lookup-side cap enforcement:
        //    Seed a large .rlib (200 bytes) and a ClientVirtualSysroot proc-macro .so (200 bytes)
        //    into the same persisted AC/CAS alongside the 100-byte binary.
        let rlib_req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_rlib,
                symlink_target: String::new(),
            }],
            None,
        );
        let rlib_key = crate::action_key::compute_action_key(&rlib_req);
        let rlib_bytes = vec![0x91u8; 200];
        let rlib_digest = state100
            .cas
            .put_bytes(None, false, &rlib_bytes, Duration::from_secs(60))
            .unwrap();
        state100
            .action_cache
            .put(
                &rlib_key,
                &ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libfoo.rlib".to_string(),
                        digest: rlib_digest,
                        size_bytes: 200,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                },
            )
            .unwrap();

        let mut pm_req = make_sysroot_bin_req(src_pm);
        pm_req.normalized_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        let pm_key = crate::action_key::compute_action_key(&pm_req);
        let pm_bytes = vec![0x92u8; 200];
        let pm_digest = state100
            .cas
            .put_bytes(None, true, &pm_bytes, Duration::from_secs(60))
            .unwrap();
        state100
            .action_cache
            .put(
                &pm_key,
                &ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libpm.so".to_string(),
                        digest: pm_digest,
                        size_bytes: 200,
                        is_executable: true,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                },
            )
            .unwrap();

        srv100.abort();
        drop(exec);
        drop(ch100);
        drop(state100);

        // Lower max_cached_binary_bytes to 50 (< 100): binary misses on both GetActionResult and Execute
        // and increments action_cache_misses.
        let (state50, ch50, srv50) = spawn_coord_at_dir(dir.path(), 50).await;
        let mut exec50 = exec_client(ch50.clone());
        let before_misses_50 = exec50
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner()
            .action_cache_misses;
        let gar_50 = exec50
            .get_action_result(GetActionResultRequest {
                action_key: bin_small_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: true,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: true,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!gar_50.hit);
        let mut exec_50_stream = exec50.execute(bin_small_req.clone()).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut exec_50_stream).await,
            execute_event::Event::UnavailableReason(_)
        ));
        let after_misses_50 = exec50
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner()
            .action_cache_misses;
        assert_eq!(after_misses_50, before_misses_50 + 2);
        srv50.abort();
        drop(exec50);
        drop(ch50);
        drop(state50);

        // Set max_cached_binary_bytes == 0: binary misses on GetActionResult + Execute (with
        // action_cache_misses incremented), while 200-byte rlib and proc-macro .so still hit!
        let (state0, ch0, srv0) = spawn_coord_at_dir(dir.path(), 0).await;
        let mut exec0 = exec_client(ch0.clone());
        let before_misses_0 = exec0
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner()
            .action_cache_misses;
        let gar_0 = exec0
            .get_action_result(GetActionResultRequest {
                action_key: bin_small_key,
                secondary_action_key: None,
                omit_output_blobs: true,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: true,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!gar_0.hit);
        let mut exec_0_stream = exec0.execute(bin_small_req).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut exec_0_stream).await,
            execute_event::Event::UnavailableReason(_)
        ));
        let after_misses_0 = exec0
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner()
            .action_cache_misses;
        assert_eq!(after_misses_0, before_misses_0 + 2);

        let gar_rlib_0 = exec0
            .get_action_result(GetActionResultRequest {
                action_key: rlib_key,
                secondary_action_key: None,
                omit_output_blobs: true,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(gar_rlib_0.hit);

        let gar_pm_0 = exec0
            .get_action_result(GetActionResultRequest {
                action_key: pm_key,
                secondary_action_key: None,
                omit_output_blobs: true,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(gar_pm_0.hit);

        let mut exec_rlib_stream = exec0.execute(rlib_req).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut exec_rlib_stream).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));
        let mut exec_pm_stream = exec0.execute(pm_req).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut exec_pm_stream).await,
            execute_event::Event::Completed(r) if r.exit_code == 0
        ));

        srv0.abort();
        drop(state0);
    }

    async fn recv_assign_job(rx: &mut tonic::Streaming<CoordinatorToWorker>) -> AssignJob {
        match tokio::time::timeout(Duration::from_secs(2), rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn parallel_frontend_ice_101_retries_once_without_z_threads_before_pipelining() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.enable_bitcode_sharding = false;
            cfg.coordinator.parallel_frontend_threads = 4;
        })
        .await;
        let mut client = exec_client(coord.channel.clone());

        let mut tc = sample_toolchain();
        tc.parallel_frontend_supported = true;
        let (w_tx, mut w_rx) =
            connect_mock_worker_opts(coord.channel.clone(), "w-ice", 4, 10.0, false, vec![tc], None)
                .await;

        let mut req = sample_execute_request(Vec::new(), None);
        req.is_workspace_crate = true;
        req.source_bytes = 128 * 1024;
        req.parallel_frontend_threads = 4;

        let mut stream = client.execute(req).await.unwrap().into_inner();
        let assign1 = recv_assign_job(&mut w_rx).await;
        assert_eq!(assign1.parallel_frontend_threads, 4);

        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign1.job_id,
                result: Some(ActionResult {
                    exit_code: 101,
                    stdout: Vec::new(),
                    stderr: b"error: internal compiler error".to_vec(),
                    outputs: Vec::new(),
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: Vec::new(),
                duration_ms: 10,
            })),
        })
        .await
        .unwrap();

        let assign2 = recv_assign_job(&mut w_rx).await;
        assert_eq!(assign2.parallel_frontend_threads, 0);

        let rlib_bytes = b"retried-rlib".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign2.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libfoo.rlib".to_string(),
                        digest: rlib_digest.clone(),
                        size_bytes: rlib_bytes.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: vec![encode_inline_blob(rlib_digest, rlib_bytes)],
                duration_ms: 20,
            })),
        })
        .await
        .unwrap();

        match recv_terminal_event(&mut stream).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn parallel_frontend_ice_101_does_not_retry_after_pipelined_metadata() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.enable_bitcode_sharding = false;
            cfg.coordinator.parallel_frontend_threads = 4;
        })
        .await;
        let mut client = exec_client(coord.channel.clone());

        let mut tc = sample_toolchain();
        tc.parallel_frontend_supported = true;
        let (w_tx, mut w_rx) = connect_mock_worker_opts(
            coord.channel.clone(),
            "w-pipe-ice",
            4,
            10.0,
            false,
            vec![tc],
            None,
        )
        .await;

        let mut req = sample_execute_request(Vec::new(), None);
        req.is_workspace_crate = true;
        req.source_bytes = 128 * 1024;
        req.parallel_frontend_threads = 4;

        let mut stream = client.execute(req).await.unwrap().into_inner();
        let assign1 = recv_assign_job(&mut w_rx).await;
        assert_eq!(assign1.parallel_frontend_threads, 4);

        let rmeta_bytes = b"pipelined-rmeta".to_vec();
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                JobPipelinedMetadata {
                    job_id: assign1.job_id.clone(),
                    metadata: Some(OutputFile {
                        rel_path: "libfoo.rmeta".to_string(),
                        digest: rmeta_digest.clone(),
                        size_bytes: rmeta_bytes.len() as u64,
                        is_executable: false,
                    }),
                    json_artifact_line: Vec::new(),
                    inline_blob: Some(encode_inline_blob(rmeta_digest, rmeta_bytes)),
                },
            )),
        })
        .await
        .unwrap();

        // Wait until PipelinedMetadata is observed on client stream before completing with 101.
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(2), stream.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if matches!(msg.event, Some(execute_event::Event::PipelinedMetadata(_))) {
                break;
            }
        }

        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign1.job_id,
                result: Some(ActionResult {
                    exit_code: 101,
                    stdout: Vec::new(),
                    stderr: b"ice after metadata".to_vec(),
                    outputs: Vec::new(),
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: Vec::new(),
                duration_ms: 15,
            })),
        })
        .await
        .unwrap();

        match recv_terminal_event(&mut stream).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 101),
            other => panic!("expected Completed(101), got {other:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), w_rx.message())
                .await
                .is_err(),
            "coordinator must not retry after pipelined metadata"
        );
    }

    #[tokio::test]
    async fn bitcode_shard0_ice_101_cancels_cgus_and_falls_back_unsharded_without_z_threads() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.parallel_frontend_threads = 4;
        })
        .await;
        let mut client = exec_client(coord.channel.clone());

        let (mut s0_tc, mut arm_tc, mut req) = sample_virtual_sysroot_bitcode_fixture(&coord);
        s0_tc.parallel_frontend_supported = true;
        arm_tc.parallel_frontend_supported = true;
        req.estimated_duration_ms = 0;
        req.is_workspace_crate = true;
        req.source_bytes = 128 * 1024;
        req.parallel_frontend_threads = 4;
        let glibc = req.client_glibc;

        let (x86_tx, mut x86_rx) = connect_mock_bitcode_virtual_sysroot_worker(
            coord.channel.clone(),
            "w-x86-ice",
            20.0,
            true,
            vec![s0_tc],
            glibc,
        )
        .await;
        let (_arm_tx, mut arm_rx) = connect_mock_bitcode_virtual_sysroot_worker(
            coord.channel.clone(),
            "w-arm-cgu",
            15.0,
            false,
            vec![arm_tc],
            None,
        )
        .await;

        let mut stream = client.execute(req).await.unwrap().into_inner();
        let assign1 = recv_assign_job(&mut x86_rx).await;
        assert!(assign1.bitcode_shard_spec.is_some());
        assert_eq!(assign1.parallel_frontend_threads, 4);
        let parent_job_id = assign1.job_id.clone();

        // Emit one CGU so w-arm-cgu receives a BitcodeCguTask before Shard 0 ICEs.
        let bc_bytes = b"BC\xc0\xde".to_vec();
        let bc_digest = coord
            .state
            .cas
            .put_bytes(None, false, &bc_bytes, Duration::from_secs(60))
            .unwrap();
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::BitcodeCguEmit(
                    crate::proto::BitcodeCguEmit {
                        parent_job_id: parent_job_id.clone(),
                        cgu_id: "cgu0".to_string(),
                        bc_digest,
                        bc_raw_size: bc_bytes.len() as u64,
                        bc_zstd_inline: Vec::new(),
                    },
                )),
            })
            .await
            .unwrap();
        let cgu_task_id = match tokio::time::timeout(Duration::from_secs(2), arm_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::BitcodeCguTask(task)) => task.task_id,
            other => panic!("expected BitcodeCguTask, got {other:?}"),
        };

        // Shard 0 exits with 101 under -Z threads.
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: parent_job_id,
                    result: Some(ActionResult {
                        exit_code: 101,
                        stdout: Vec::new(),
                        stderr: b"shard0 ICE".to_vec(),
                        outputs: Vec::new(),
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    inline_outputs: Vec::new(),
                    duration_ms: 20,
                })),
            })
            .await
            .unwrap();

        // In-flight CGU task must be cancelled.
        match tokio::time::timeout(Duration::from_secs(2), arm_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::CancelJob(c)) => assert_eq!(c.job_id, cgu_task_id),
            other => panic!("expected CancelJob for CGU task, got {other:?}"),
        }

        // Fallback unsharded AssignJob must have parallel_frontend_threads == 0.
        let assign2 = recv_assign_job(&mut x86_rx).await;
        assert!(assign2.bitcode_shard_spec.is_none());
        assert_eq!(assign2.parallel_frontend_threads, 0);

        let bin_bytes = b"\x7fELF-unsharded-ok".to_vec();
        let bin_digest = blake3::hash(&bin_bytes).to_hex().to_string();
        x86_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: assign2.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: bin_digest.clone(),
                            size_bytes: bin_bytes.len() as u64,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    inline_outputs: vec![encode_inline_blob(bin_digest, bin_bytes)],
                    duration_ms: 30,
                })),
            })
            .await
            .unwrap();

        match recv_terminal_event(&mut stream).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn prepare_action_hit_short_circuits_find_missing_and_pins_only_outputs() {
        let coord = spawn_test_coordinator().await;
        let mut cas = cas_client(coord.channel.clone());
        let mut exec = exec_client(coord.channel.clone());

        let session_id = "sess-pa-hit".to_string();
        cas.renew_session_lease(RenewSessionLeaseRequest {
            session_id: session_id.clone(),
        })
        .await
        .unwrap();

        let in_bytes = vec![0x11u8; 123];
        let in_digest = coord
            .state
            .cas
            .put_bytes(None, false, &in_bytes, Duration::ZERO)
            .unwrap();
        let out_bytes = vec![0x22u8; 456];
        let out_digest = coord
            .state
            .cas
            .put_bytes(None, false, &out_bytes, Duration::ZERO)
            .unwrap();
        let missing_input_digest = "a".repeat(64);

        let action_key = "prepare-hit-key".to_string();
        coord
            .state
            .action_cache
            .put(
                &action_key,
                &ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libfoo.rlib".to_string(),
                        digest: out_digest.clone(),
                        size_bytes: out_bytes.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                },
            )
            .unwrap();

        let resp = exec
            .prepare_action(PrepareActionRequest {
                skip_action_cache: false,
                action_key,
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id,
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
                digests: vec![in_digest.clone(), missing_input_digest],
                crates_io_hints: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();

        assert!(resp.hit);
        assert!(resp.missing_digests.is_empty());
        assert_eq!(resp.find_missing_ms, 0);
        let result = resp.result.expect("AC hit must carry ActionResult");
        assert_eq!(result.outputs.len(), 1);
        assert_eq!(result.outputs[0].digest, out_digest);

        // Only output digests were pinned to the session; input digest was NOT pinned.
        assert_eq!(
            coord.state.session_lease_pinned_bytes(),
            out_bytes.len() as u64
        );
        let past_grace = std::time::Instant::now() + Duration::from_secs(120);
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 1);
        assert!(
            !coord
                .state
                .cas
                .touch_if_present(&CasBlobKey::new(in_digest, false))
        );
        assert!(
            coord
                .state
                .cas
                .touch_if_present(&CasBlobKey::new(out_digest, false))
        );
    }

    #[tokio::test]
    async fn prepare_action_hit_enforces_max_cached_binary_bytes() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.max_cached_binary_bytes = 100;
        })
        .await;
        let mut exec = exec_client(coord.channel.clone());

        let in_bytes = vec![0x33u8; 50];
        let in_digest = coord
            .state
            .cas
            .put_bytes(None, false, &in_bytes, Duration::from_secs(60))
            .unwrap();
        let big_bin_bytes = vec![0x44u8; 200];
        let big_bin_digest = coord
            .state
            .cas
            .put_bytes(None, false, &big_bin_bytes, Duration::from_secs(60))
            .unwrap();
        let missing_digest = "b".repeat(64);

        let action_key = "prepare-bin-cap-key".to_string();
        coord
            .state
            .action_cache
            .put(
                &action_key,
                &ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "app_bin".to_string(),
                        digest: big_bin_digest,
                        size_bytes: big_bin_bytes.len() as u64,
                        is_executable: true,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                },
            )
            .unwrap();

        let resp_bin = exec
            .prepare_action(PrepareActionRequest {
                skip_action_cache: false,
                action_key: action_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: true,
                digests: vec![in_digest, missing_digest.clone()],
                crates_io_hints: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!resp_bin.hit);
        assert!(resp_bin.result.is_none());
        assert_eq!(resp_bin.missing_digests, vec![missing_digest]);

        // Non-linked-binary query on the same entry still hits.
        let resp_non_bin = exec
            .prepare_action(PrepareActionRequest {
                skip_action_cache: false,
                action_key,
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
                digests: Vec::new(),
                crates_io_hints: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(resp_non_bin.hit);
        assert!(resp_non_bin.result.is_some());
    }

    #[tokio::test]
    async fn prepare_action_miss_returns_missing_digests_and_pins_present_inputs() {
        let coord = spawn_test_coordinator().await;
        let mut cas = cas_client(coord.channel.clone());
        let mut exec = exec_client(coord.channel.clone());

        let session_id = "sess-pa-miss".to_string();
        cas.renew_session_lease(RenewSessionLeaseRequest {
            session_id: session_id.clone(),
        })
        .await
        .unwrap();

        let present_bytes = vec![0x55u8; 321];
        let present_digest = coord
            .state
            .cas
            .put_bytes(None, false, &present_bytes, Duration::ZERO)
            .unwrap();
        let missing_digest = "c".repeat(64);

        let resp = exec
            .prepare_action(PrepareActionRequest {
                skip_action_cache: false,
                action_key: "nonexistent-action-key".to_string(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id,
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
                digests: vec![present_digest.clone(), missing_digest.clone()],
                crates_io_hints: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();

        assert!(!resp.hit);
        assert!(resp.result.is_none());
        assert!(resp.inline_blobs.is_empty());
        assert_eq!(resp.missing_digests, vec![missing_digest]);
        assert_eq!(
            coord.state.session_lease_pinned_bytes(),
            present_bytes.len() as u64
        );

        let past_grace = std::time::Instant::now() + Duration::from_secs(120);
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 0);
        assert!(
            coord
                .state
                .cas
                .touch_if_present(&CasBlobKey::new(present_digest, false))
        );
    }

    #[tokio::test]
    async fn download_blob_preferred_zstd_level_bypasses_lower_hot_cache_and_upgrades() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.hot_cache_max_bytes = 4 * 1024 * 1024;
        })
        .await;
        let mut cas = cas_client(coord.channel.clone());

        // Build a deterministic ~300 KiB structured payload where zstd level 6 compresses strictly
        // smaller than level 1 (many overlapping short/medium matches across varied lines).
        let mut payload = Vec::with_capacity(320 * 1024);
        for i in 0..4000usize {
            let line = format!(
                "fn crate_{}_item_{:04}(x_{}: u64, y_{}: u64) -> u64 {{ x_{}.wrapping_mul({}).wrapping_add(y_{}) }}\n",
                i % 13,
                i,
                i % 7,
                i % 11,
                i % 7,
                (i * 17 + 3) % 997,
                i % 11,
            );
            payload.extend_from_slice(line.as_bytes());
        }
        let digest = coord
            .state
            .cas
            .put_bytes(None, false, &payload, Duration::from_secs(60))
            .unwrap();

        let lvl1_compressed = compress_chunk_level(&payload, 1).unwrap();
        let lvl6_compressed = compress_chunk_level(&payload, 6).unwrap();
        assert!(
            lvl6_compressed.len() < lvl1_compressed.len(),
            "expected level 6 ({}) < level 1 ({})",
            lvl6_compressed.len(),
            lvl1_compressed.len()
        );
        let lvl1_wire_bytes = lvl1_compressed.len();
        let lvl1_chunks = vec![BlobChunk {
            digest: digest.clone(),
            total_size: payload.len() as u64,
            offset: 0,
            zstd_data: lvl1_compressed,
            raw_len: payload.len() as u32,
            session_id: String::new(),
        }];
        coord
            .state
            .hot_cache
            .insert_with_level(digest.clone(), Arc::new(lvl1_chunks), 1);

        // Request level 6: must bypass level-1 hot cache, re-encode at level 6, and upgrade hot cache.
        let mut stream1 = cas
            .download_blob(DownloadBlobRequest {
                digest: digest.clone(),
                preferred_zstd_level: 6,
            })
            .await
            .unwrap()
            .into_inner();
        let mut wire1 = 0usize;
        let mut decoded1 = Vec::new();
        while let Some(chunk) = stream1.message().await.unwrap() {
            wire1 += chunk.zstd_data.len();
            decoded1.extend_from_slice(
                &decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap(),
            );
        }
        assert!(
            wire1 < lvl1_wire_bytes,
            "expected level-6 wire bytes ({wire1}) < level-1 ({lvl1_wire_bytes})"
        );
        assert_eq!(blake3::hash(&decoded1).to_hex().to_string(), digest);
        assert_eq!(decoded1, payload);

        // Hot cache must now satisfy min_zstd_level = 6.
        assert!(
            coord
                .state
                .hot_cache
                .get_with_min_level(&digest, 6)
                .is_some()
        );

        let stats_before_second = coord.state.hot_cache.stats();
        let mut stream2 = cas
            .download_blob(DownloadBlobRequest {
                digest: digest.clone(),
                preferred_zstd_level: 6,
            })
            .await
            .unwrap()
            .into_inner();
        let mut wire2 = 0usize;
        let mut decoded2 = Vec::new();
        while let Some(chunk) = stream2.message().await.unwrap() {
            wire2 += chunk.zstd_data.len();
            decoded2.extend_from_slice(
                &decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap(),
            );
        }
        let stats_after_second = coord.state.hot_cache.stats();
        assert_eq!(stats_after_second.hits, stats_before_second.hits + 1);
        assert_eq!(stats_after_second.misses, stats_before_second.misses);
        assert_eq!(wire2, wire1);
        assert_eq!(decoded2, payload);
    }

    #[tokio::test]
    async fn c_object_cache_roundtrip_inline_and_cas_validation_and_isolation() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.max_cached_c_object_bytes = 512 * 1024;
        })
        .await;
        let mut cas = cas_client(coord.channel.clone());
        let mut exec = exec_client(coord.channel.clone());

        let session_id = "sess-c-cache".to_string();
        cas.renew_session_lease(RenewSessionLeaseRequest {
            session_id: session_id.clone(),
        })
        .await
        .unwrap();

        // 1a. Small uncompressed inline PutCObjectResult (< 1024 B, is_zstd: false, raw_len: 0)
        let small_bytes = b"ELF-small-object-payload".to_vec();
        let small_digest = blake3::hash(&small_bytes).to_hex().to_string();
        let small_key = blake3::hash(b"c-key-small").to_hex().to_string();
        let small_inline = encode_inline_blob(small_digest.clone(), small_bytes.clone());
        assert!(!small_inline.is_zstd);
        assert_eq!(small_inline.raw_len, 0);

        let put_small = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: small_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: b"out".to_vec(),
                    stderr: b"warn: unused".to_vec(),
                    object_file: Some(OutputFile {
                        rel_path: "small.o".to_string(),
                        digest: small_digest.clone(),
                        size_bytes: small_bytes.len() as u64,
                        is_executable: false,
                    }),
                }),
                inline_object: Some(small_inline),
                session_id: session_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(put_small.stored);

        let get_small = exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: small_key.clone(),
                session_id: session_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(get_small.hit);
        let got_small_res = get_small.result.unwrap();
        assert_eq!(got_small_res.exit_code, 0);
        assert_eq!(got_small_res.stdout, b"out");
        assert_eq!(got_small_res.stderr, b"warn: unused");
        assert_eq!(
            got_small_res.object_file.as_ref().unwrap().digest,
            small_digest
        );
        let got_small_inline = get_small.inline_object.unwrap();
        let (_d, decoded_small) =
            decode_inline_blob(got_small_inline, MAX_INLINE_OUTPUT_FILE_BYTES).unwrap();
        assert_eq!(decoded_small, small_bytes);

        // 1b. Compressed inline PutCObjectResult (4 KiB compressible, is_zstd: true)
        let comp_bytes = vec![0x42u8; 4096];
        let comp_digest = blake3::hash(&comp_bytes).to_hex().to_string();
        let comp_key = blake3::hash(b"c-key-comp").to_hex().to_string();
        let comp_inline = encode_inline_blob(comp_digest.clone(), comp_bytes.clone());
        assert!(comp_inline.is_zstd);
        assert_eq!(comp_inline.raw_len, comp_bytes.len() as u64);

        let put_comp = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: comp_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        rel_path: "comp.o".to_string(),
                        digest: comp_digest.clone(),
                        size_bytes: comp_bytes.len() as u64,
                        is_executable: false,
                    }),
                }),
                inline_object: Some(comp_inline),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(put_comp.stored);

        let get_comp = exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: comp_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(get_comp.hit);
        let (_d, decoded_comp) = decode_inline_blob(
            get_comp.inline_object.unwrap(),
            MAX_INLINE_OUTPUT_FILE_BYTES,
        )
        .unwrap();
        assert_eq!(decoded_comp, comp_bytes);

        // Isolation: Rust GetActionResult does NOT see C entries, and Rust AC metrics stay untouched.
        assert_eq!(coord.state.action_cache.entry_count().unwrap(), 0);
        assert_eq!(coord.state.action_cache.c_entry_count().unwrap(), 2);
        let rust_lookup = exec
            .get_action_result(GetActionResultRequest {
                action_key: small_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: None,
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!rust_lookup.hit);
        let status = coord.state.cluster_status(None).unwrap();
        assert_eq!(status.action_cache_entries, 0);
        assert_eq!(status.action_cache_hits, 0);
        // Only the explicit GetActionResult miss above should have incremented action_cache_misses.
        assert_eq!(status.action_cache_misses, 1);

        // 2. Large CAS-backed PutCObjectResult (> 256 KiB pre-uploaded to CAS)
        let large_bytes = vec![0x5Au8; MAX_INLINE_OUTPUT_FILE_BYTES + 4096];
        let large_digest = coord
            .state
            .cas
            .put_bytes(None, false, &large_bytes, CAS_PIN_GRACE)
            .unwrap();
        let large_key = blake3::hash(b"c-key-large").to_hex().to_string();

        let put_large = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: large_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        rel_path: "large.o".to_string(),
                        digest: large_digest.clone(),
                        size_bytes: large_bytes.len() as u64,
                        is_executable: false,
                    }),
                }),
                inline_object: None,
                session_id: session_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(put_large.stored);

        let get_large = exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: large_key.clone(),
                session_id: session_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(get_large.hit);
        assert!(get_large.inline_object.is_none());
        assert_eq!(
            get_large.result.unwrap().object_file.unwrap().digest,
            large_digest
        );
        // Both small_bytes and large_bytes are pinned under the session lease.
        assert_eq!(
            coord.state.session_lease_pinned_bytes(),
            (small_bytes.len() + large_bytes.len()) as u64
        );

        // 3. Validation rejections
        let valid_key = blake3::hash(b"c-key-valid").to_hex().to_string();
        let valid_obj = OutputFile {
            rel_path: "valid.o".to_string(),
            digest: small_digest.clone(),
            size_bytes: small_bytes.len() as u64,
            is_executable: false,
        };

        // Invalid cache_key digest (Get & Put)
        let err = exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: "not-a-digest".to_string(),
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        let err = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: "not-a-digest".to_string(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(valid_obj.clone()),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // Invalid object_file digest
        let err = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: valid_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        digest: "bad".to_string(),
                        ..valid_obj.clone()
                    }),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // is_executable == true
        let err = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: valid_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        is_executable: true,
                        ..valid_obj.clone()
                    }),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // exit_code != 0
        let err = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: valid_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 1,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(valid_obj.clone()),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // stdout > 64 KiB
        let err = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: valid_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: vec![b'a'; MAX_C_OBJECT_STDIO_BYTES + 1],
                    stderr: Vec::new(),
                    object_file: Some(valid_obj.clone()),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // size_bytes > max_cached_c_object_bytes (512 KiB)
        let err = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: valid_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        size_bytes: 512 * 1024 + 1,
                        ..valid_obj.clone()
                    }),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // Missing CAS blob -> FailedPrecondition
        let missing_digest = blake3::hash(b"missing-cas-blob").to_hex().to_string();
        let err = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: valid_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        digest: missing_digest,
                        size_bytes: 123,
                        ..valid_obj.clone()
                    }),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);

        // CAS size mismatch -> InvalidArgument
        let err = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: valid_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        size_bytes: small_bytes.len() as u64 + 1,
                        ..valid_obj.clone()
                    }),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // Unsafe rel_path ("../foo.o") -> InvalidArgument
        let err = exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: valid_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        rel_path: "../foo.o".to_string(),
                        ..valid_obj
                    }),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // 4a. allow_client_c_cache_writes == false returns stored: false without writing
        let no_write_coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.allow_client_c_cache_writes = false;
        })
        .await;
        let mut no_write_exec = exec_client(no_write_coord.channel.clone());
        let no_write_resp = no_write_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: small_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        rel_path: "small.o".to_string(),
                        digest: small_digest.clone(),
                        size_bytes: small_bytes.len() as u64,
                        is_executable: false,
                    }),
                }),
                inline_object: Some(encode_inline_blob(
                    small_digest.clone(),
                    small_bytes.clone(),
                )),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!no_write_resp.stored);
        assert_eq!(no_write_coord.state.action_cache.c_entry_count().unwrap(), 0);

        // 4b. max_cached_c_object_bytes == 0 disables both writes and hits (even for pre-populated rows)
        let disabled_coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.max_cached_c_object_bytes = 0;
        })
        .await;
        disabled_coord
            .state
            .cas
            .put_bytes(Some(&small_digest), false, &small_bytes, CAS_PIN_GRACE)
            .unwrap();
        let pre_res = CObjectResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            object_file: Some(OutputFile {
                rel_path: "small.o".to_string(),
                digest: small_digest.clone(),
                size_bytes: small_bytes.len() as u64,
                is_executable: false,
            }),
        };
        disabled_coord
            .state
            .action_cache
            .put_c_object(&small_key, &pre_res)
            .unwrap();
        let mut disabled_exec = exec_client(disabled_coord.channel.clone());
        let disabled_put = disabled_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: comp_key,
                result: Some(pre_res),
                inline_object: Some(encode_inline_blob(small_digest, small_bytes)),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!disabled_put.stored);
        assert_eq!(disabled_coord.state.action_cache.c_entry_count().unwrap(), 1);
        let disabled_get = disabled_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: small_key,
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!disabled_get.hit);
        assert!(disabled_get.result.is_none());
        assert!(disabled_get.inline_object.is_none());
    }

    #[tokio::test]
    async fn coordinator_enforces_bearer_token_on_all_three_services() {
        use crate::transport::{AuthTokenSecret, BearerAuthInterceptor};
        use tonic::service::interceptor::InterceptedService;

        let token_dir = TempDir::new().unwrap();
        let token_path = token_dir.path().join("cluster.token");
        std::fs::write(&token_path, "expected-cluster-token-abc123\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.auth_token_file = Some(token_path.clone());
        })
        .await;

        let wrong_secret = AuthTokenSecret::new("wrong-cluster-token-xyz".to_string()).unwrap();
        let right_secret = AuthTokenSecret::new("expected-cluster-token-abc123".to_string()).unwrap();

        let no_token_interceptor = BearerAuthInterceptor::none();
        let wrong_token_interceptor =
            BearerAuthInterceptor::from_optional_token(Some(&wrong_secret)).unwrap();
        let right_token_interceptor =
            BearerAuthInterceptor::from_optional_token(Some(&right_secret)).unwrap();

        // 1. No token and wrong token must be rejected with Code::Unauthenticated on all 3 services.
        for (label, interceptor) in [
            ("no-token", no_token_interceptor),
            ("wrong-token", wrong_token_interceptor),
        ] {
            let mut exec = ExecutionServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                interceptor.clone(),
            ));
            let exec_err = exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap_err();
            assert_eq!(
                exec_err.code(),
                Code::Unauthenticated,
                "{label}: ExecutionService should return Unauthenticated"
            );

            let mut cas = CasServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                interceptor.clone(),
            ));
            let cas_err = cas
                .find_missing_blobs(FindMissingBlobsRequest {
                    digests: vec![EMPTY_BLAKE3_HEX.to_string()],
                    crates_io_hints: Vec::new(),
                    session_id: String::new(),
                })
                .await
                .unwrap_err();
            assert_eq!(
                cas_err.code(),
                Code::Unauthenticated,
                "{label}: CasService should return Unauthenticated"
            );

            let mut worker = WorkerServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                interceptor,
            ));
            let (_tx, rx) = mpsc::channel::<WorkerToCoordinator>(4);
            let worker_err = worker
                .worker_session(ReceiverStream::new(rx))
                .await
                .unwrap_err();
            assert_eq!(
                worker_err.code(),
                Code::Unauthenticated,
                "{label}: WorkerService should return Unauthenticated"
            );
        }

        // 2. Matching BearerAuthInterceptor must succeed on all 3 services.
        let mut exec_ok = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            right_token_interceptor.clone(),
        ));
        let status_resp = exec_ok
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("ExecutionService with valid bearer token should succeed")
            .into_inner();
        assert!(status_resp.workers.is_empty());

        let mut cas_ok = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            right_token_interceptor.clone(),
        ));
        let fmb_resp = cas_ok
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![EMPTY_BLAKE3_HEX.to_string()],
                crates_io_hints: Vec::new(),
                session_id: String::new(),
            })
            .await
            .expect("CasService with valid bearer token should succeed")
            .into_inner();
        assert_eq!(
            fmb_resp.missing_digests,
            vec![EMPTY_BLAKE3_HEX.to_string()]
        );

        let mut worker_ok = WorkerServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            right_token_interceptor,
        ));
        let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(4);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "auth-test-worker".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![sample_toolchain()],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 1.0,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: true,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let mut resp_stream = worker_ok
            .worker_session(ReceiverStream::new(rx))
            .await
            .expect("WorkerService with valid bearer token should succeed")
            .into_inner();
        let first = resp_stream.message().await.unwrap().unwrap();
        assert!(matches!(
            first.msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));
        drop(tx);
    }

    #[tokio::test]
    async fn multitenant_role_matrix_and_admin_token_lifecycle() {
        use crate::proto::admin_service_client::AdminServiceClient;
        use crate::proto::identity_service_client::IdentityServiceClient;
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        // 0. Legacy coordinator: WhoAmI reports Legacy/multi_tenant=false, AdminService returns FailedPrecondition.
        let legacy_coord = spawn_test_coordinator().await;
        let mut legacy_id = IdentityServiceClient::new(legacy_coord.channel.clone());
        let legacy_whoami = legacy_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
        assert_eq!(legacy_whoami.role, TokenRole::Legacy as i32);
        assert!(!legacy_whoami.multi_tenant);
        assert_eq!(legacy_whoami.action_key_version, 2);
        let mut legacy_admin = AdminServiceClient::new(legacy_coord.channel.clone());
        let legacy_admin_err = legacy_admin
            .list_tokens(ListTokensRequest {
                include_revoked: false,
                tenant_id: None,
                role: None,
            })
            .await
            .unwrap_err();
        assert_eq!(legacy_admin_err.code(), Code::FailedPrecondition);

        // 1. Multi-tenant coordinator with bootstrapped Admin token.
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let admin_created = store
            .create_token(CreateTokenParams {
                role: AuthRole::Admin,
                tenant_id: None,
                allowed_pools: Vec::new(),
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "bootstrap-admin".to_string(),
            })
            .unwrap();

        let interceptor_for = |secret: &crate::transport::AuthTokenSecret| {
            BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap()
        };
        let admin_ic = interceptor_for(&admin_created.plaintext_token);

        // Live create Tenant, Prewarmer, Worker tokens via AdminService without restart.
        let mut admin_client =
            AdminServiceClient::new(InterceptedService::new(coord.channel.clone(), admin_ic.clone()));
        let tenant_resp = admin_client
            .create_token(CreateTokenRequest {
                role: TokenRole::Tenant as i32,
                tenant_id: "acme".to_string(),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: Some(TenantQuotas::pro().to_proto()),
                expires_at_unix_secs: None,
                label: "acme-ci".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        let tenant_record = tenant_resp.record.unwrap();
        let tenant_secret =
            crate::transport::AuthTokenSecret::new(tenant_resp.plaintext_token).unwrap();

        let prewarmer_resp = admin_client
            .create_token(CreateTokenRequest {
                role: TokenRole::Prewarmer as i32,
                tenant_id: String::new(),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "pw-1".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        let prewarmer_secret =
            crate::transport::AuthTokenSecret::new(prewarmer_resp.plaintext_token).unwrap();

        let worker_resp = admin_client
            .create_token(CreateTokenRequest {
                role: TokenRole::Worker as i32,
                tenant_id: String::new(),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: Some("w-mt-".to_string()),
                quotas: None,
                expires_at_unix_secs: None,
                label: "wrk-1".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        let worker_secret =
            crate::transport::AuthTokenSecret::new(worker_resp.plaintext_token).unwrap();

        let list_all = admin_client
            .list_tokens(ListTokensRequest {
                include_revoked: false,
                tenant_id: None,
                role: None,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(list_all.tokens.len(), 4);
        let list_acme = admin_client
            .list_tokens(ListTokensRequest {
                include_revoked: false,
                tenant_id: Some("acme".to_string()),
                role: Some(TokenRole::Tenant as i32),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(list_acme.tokens.len(), 1);
        assert_eq!(list_acme.tokens[0].token_id, tenant_record.token_id);

        // Register a live worker with the Worker token so GetClusterStatus returns real vs anonymized views.
        let mut worker_client = WorkerServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&worker_secret),
        ));
        let (w_tx, w_rx) = mpsc::channel::<WorkerToCoordinator>(4);
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "w-mt-1".to_string(),
                cpu_cores: 16,
                max_concurrent_jobs: 16,
                toolchains: vec![sample_toolchain()],
                glibc_version: None,
                auto_install_toolchains: true,
                speed_score: 4.0,
                rtt_ms: 5.0,
                supports_tree_bundles: true,
                supports_native_linking: true,
                cas_advertise_url: "http://192.168.1.99:9900".to_string(),
                supports_conditional_overlapped_upload: false,
                tenant_pool: "default".to_string(),
                sandbox_mode: crate::config::SANDBOX_MODE_LINUX_NS.to_string(),
                supports_manifest_dir_mount: false,
                    supports_out_dir_mount: false,
                supports_workspace_layout: false,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
            })),
        })
        .await
        .unwrap();
        let mut w_stream = worker_client
            .worker_session(ReceiverStream::new(w_rx))
            .await
            .unwrap()
            .into_inner();
        match w_stream.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::Registered(reg_ack)) => {
                assert_eq!(reg_ack.worker_id, "w-mt-1");
                assert!(
                    reg_ack.direct_fetch_hmac_secret.is_empty(),
                    "direct_fetch_hmac_secret must be suppressed in multi-tenant mode"
                );
            }
            other => panic!("expected WorkerRegistered, got {other:?}"),
        }

        // WhoAmI across all 4 roles.
        for (expected_role, expected_tenant, secret) in [
            (TokenRole::Admin, "", &admin_created.plaintext_token),
            (TokenRole::Tenant, "acme", &tenant_secret),
            (TokenRole::Prewarmer, "", &prewarmer_secret),
            (TokenRole::Worker, "", &worker_secret),
        ] {
            let mut id_cli = IdentityServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                interceptor_for(secret),
            ));
            let who = id_cli.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
            assert_eq!(who.role, expected_role as i32);
            assert_eq!(who.tenant_id, expected_tenant);
            assert!(who.multi_tenant);
            assert_eq!(who.action_key_version, 2);
            if expected_role == TokenRole::Tenant {
                assert_eq!(who.quotas.unwrap().max_concurrent_jobs, 128);
            }
        }

        // Role matrix verification across all RPCs for Tenant, Prewarmer, Worker, Admin.
        let role_secrets = [
            (AuthRole::Tenant, &tenant_secret),
            (AuthRole::Prewarmer, &prewarmer_secret),
            (AuthRole::Worker, &worker_secret),
            (AuthRole::Admin, &admin_created.plaintext_token),
        ];

        for (role, secret) in role_secrets {
            let ic = interceptor_for(secret);
            let mut cas = CasServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                ic.clone(),
            ));
            let mut exec = ExecutionServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                ic.clone(),
            ));
            let mut wrk = WorkerServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                ic.clone(),
            ));
            let mut adm = AdminServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                ic,
            ));

            let assert_allowed = |res: Result<(), Status>, rpc: &str| {
                if let Err(status) = res {
                    assert_ne!(
                        status.code(),
                        Code::PermissionDenied,
                        "{role:?} must be allowed on {rpc}, got PermissionDenied: {status}"
                    );
                    assert_ne!(
                        status.code(),
                        Code::Unauthenticated,
                        "{role:?} must be authenticated on {rpc}, got Unauthenticated: {status}"
                    );
                }
            };
            let assert_denied = |res: Result<(), Status>, rpc: &str| {
                let err = res.expect_err(&format!("{role:?} should be denied on {rpc}"));
                assert_eq!(
                    err.code(),
                    Code::PermissionDenied,
                    "{role:?} on {rpc} expected PermissionDenied, got {err:?}"
                );
            };

            // CasService
            let fmb = cas
                .find_missing_blobs(FindMissingBlobsRequest {
                    digests: vec![EMPTY_BLAKE3_HEX.to_string()],
                    crates_io_hints: Vec::new(),
                    session_id: String::new(),
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer) {
                assert_allowed(fmb, "FindMissingBlobs");
            } else {
                assert_denied(fmb, "FindMissingBlobs");
            }

            let (ub_tx, ub_rx) = mpsc::channel::<BlobChunk>(1);
            drop(ub_tx);
            let ub = cas.upload_blob(ReceiverStream::new(ub_rx)).await.map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer | AuthRole::Worker) {
                assert_allowed(ub, "UploadBlob");
            } else {
                assert_denied(ub, "UploadBlob");
            }

            let (ubl_tx, ubl_rx) = mpsc::channel::<BlobChunk>(1);
            drop(ubl_tx);
            let ubl = cas
                .upload_blob_live(ReceiverStream::new(ubl_rx))
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Worker) {
                assert_allowed(ubl, "UploadBlobLive");
            } else {
                assert_denied(ubl, "UploadBlobLive");
            }

            let db = cas
                .download_blob(DownloadBlobRequest {
                    digest: EMPTY_BLAKE3_HEX.to_string(),
                    preferred_zstd_level: 0,
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer | AuthRole::Worker) {
                assert_allowed(db, "DownloadBlob");
            } else {
                assert_denied(db, "DownloadBlob");
            }

            let (bub_tx, bub_rx) = mpsc::channel::<BlobChunk>(1);
            drop(bub_tx);
            let bub = cas
                .batch_upload_blobs(ReceiverStream::new(bub_rx))
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer) {
                assert_allowed(bub, "BatchUploadBlobs");
            } else {
                assert_denied(bub, "BatchUploadBlobs");
            }

            let bdb = cas
                .batch_download_blobs(BatchDownloadBlobsRequest {
                    digests: Vec::new(),
                    preferred_zstd_level: 0,
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer | AuthRole::Worker) {
                assert_allowed(bdb, "BatchDownloadBlobs");
            } else {
                assert_denied(bdb, "BatchDownloadBlobs");
            }

            let rsl = cas
                .renew_session_lease(RenewSessionLeaseRequest {
                    session_id: "sess-1".to_string(),
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer) {
                assert_allowed(rsl, "RenewSessionLease");
            } else {
                assert_denied(rsl, "RenewSessionLease");
            }

            let rel = cas
                .release_session_lease(ReleaseSessionLeaseRequest {
                    session_id: "sess-1".to_string(),
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer) {
                assert_allowed(rel, "ReleaseSessionLease");
            } else {
                assert_denied(rel, "ReleaseSessionLease");
            }

            // ExecutionService
            let gcs = exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await;
            match role {
                AuthRole::Tenant | AuthRole::Prewarmer => {
                    let st = gcs.unwrap().into_inner();
                    assert_eq!(st.workers.len(), 1);
                    assert_eq!(st.workers[0].worker_id, "pool-0");
                    assert!(!st.workers[0].auto_install_toolchains);
                }
                AuthRole::Admin => {
                    let st = gcs.unwrap().into_inner();
                    assert_eq!(st.workers.len(), 1);
                    assert_eq!(st.workers[0].worker_id, "w-mt-1");
                }
                AuthRole::Worker => assert_denied(gcs.map(|_| ()), "GetClusterStatus"),
                AuthRole::Legacy => unreachable!(),
            }

            let gar = exec
                .get_action_result(GetActionResultRequest {
                    action_key: "k".to_string(),
                    ..Default::default()
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer) {
                assert_allowed(gar, "GetActionResult");
            } else {
                assert_denied(gar, "GetActionResult");
            }

            let pa = exec
                .prepare_action(PrepareActionRequest {
                    action_key: String::new(),
                    ..Default::default()
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer) {
                assert_allowed(pa, "PrepareAction");
            } else {
                assert_denied(pa, "PrepareAction");
            }

            let gco = exec
                .get_c_object_result(GetCObjectResultRequest {
                    cache_key: EMPTY_BLAKE3_HEX.to_string(),
                    session_id: String::new(),
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer) {
                assert_allowed(gco, "GetCObjectResult");
            } else {
                assert_denied(gco, "GetCObjectResult");
            }

            let pco = exec
                .put_c_object_result(PutCObjectResultRequest {
                    cache_key: EMPTY_BLAKE3_HEX.to_string(),
                    result: None,
                    inline_object: None,
                    session_id: String::new(),
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer) {
                assert_allowed(pco, "PutCObjectResult");
            } else {
                assert_denied(pco, "PutCObjectResult");
            }

            let ex = exec
                .execute(ExecuteRequest {
                    protocol_version: PROTOCOL_VERSION + 99,
                    ..Default::default()
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer) {
                assert_allowed(ex, "Execute");
            } else {
                assert_denied(ex, "Execute");
            }

            let exs = exec
                .execute_shards(ExecuteShardsRequest {
                    base_request: None,
                    ..Default::default()
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Tenant) {
                assert_allowed(exs, "ExecuteShards");
            } else {
                assert_denied(exs, "ExecuteShards");
            }

            // WorkerService
            let (ws_tx, ws_rx) = mpsc::channel::<WorkerToCoordinator>(1);
            drop(ws_tx);
            let ws = wrk.worker_session(ReceiverStream::new(ws_rx)).await.map(|_| ());
            if matches!(role, AuthRole::Worker) {
                assert_allowed(ws, "WorkerSession");
            } else {
                assert_denied(ws, "WorkerSession");
            }

            // AdminService (non-Admin denied; Admin checked below for rotate/revoke too)
            let lt = adm
                .list_tokens(ListTokensRequest {
                    include_revoked: false,
                    tenant_id: None,
                    role: None,
                })
                .await
                .map(|_| ());
            let ct = adm
                .create_token(CreateTokenRequest {
                    role: TokenRole::Unspecified as i32,
                    ..Default::default()
                })
                .await
                .map(|_| ());
            let rvt = adm
                .revoke_token(RevokeTokenRequest {
                    token_id: String::new(),
                })
                .await
                .map(|_| ());
            let rtt = adm
                .rotate_token(RotateTokenRequest {
                    token_id: String::new(),
                    expires_at_unix_secs: None,
                })
                .await
                .map(|_| ());
            if matches!(role, AuthRole::Admin) {
                assert_allowed(lt, "ListTokens");
                assert_allowed(ct, "CreateToken");
                assert_allowed(rvt, "RevokeToken");
                assert_allowed(rtt, "RotateToken");
            } else {
                assert_denied(lt, "ListTokens");
                assert_denied(ct, "CreateToken");
                assert_denied(rvt, "RevokeToken");
                assert_denied(rtt, "RotateToken");
            }
        }

        // Live rotation of Tenant token: old immediately fails, new immediately succeeds.
        let rotated = admin_client
            .rotate_token(RotateTokenRequest {
                token_id: tenant_record.token_id.clone(),
                expires_at_unix_secs: None,
            })
            .await
            .unwrap()
            .into_inner();
        let rotated_record = rotated.record.unwrap();
        let rotated_secret =
            crate::transport::AuthTokenSecret::new(rotated.plaintext_token).unwrap();

        let mut old_tenant_id = IdentityServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&tenant_secret),
        ));
        assert_eq!(
            old_tenant_id
                .who_am_i(WhoAmIRequest {})
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated
        );

        let mut new_tenant_id = IdentityServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&rotated_secret),
        ));
        let new_who = new_tenant_id
            .who_am_i(WhoAmIRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(new_who.token_id, rotated_record.token_id);
        assert_eq!(new_who.tenant_id, "acme");
        assert_eq!(new_who.quotas.unwrap().max_concurrent_jobs, 128);

        // Live revocation of rotated token: immediately returns Unauthenticated without restart.
        let rev = admin_client
            .revoke_token(RevokeTokenRequest {
                token_id: rotated_record.token_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(rev.revoked);
        assert_eq!(
            new_tenant_id
                .who_am_i(WhoAmIRequest {})
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated
        );

        drop(w_tx);
    }

    #[tokio::test]
    async fn multitenant_cas_pop_c_ac_oracle_and_provenance() {
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.queue_wait_ms = 500;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();
        let globex_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("globex".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "globex".to_string(),
            })
            .unwrap();
        let pw_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "pw".to_string(),
            })
            .unwrap();
        let w1_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: Some("w1-".to_string()),
                quotas: None,
                expires_at_unix_secs: None,
                label: "w1".to_string(),
            })
            .unwrap();
        let w2_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: Some("w2-".to_string()),
                quotas: None,
                expires_at_unix_secs: None,
                label: "w2".to_string(),
            })
            .unwrap();

        let interceptor_for = |secret: &crate::transport::AuthTokenSecret| {
            BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap()
        };
        let mut acme_cas = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&acme_tok.plaintext_token),
        ));
        let mut acme_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&acme_tok.plaintext_token),
        ));
        let mut globex_cas = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&globex_tok.plaintext_token),
        ));
        let mut globex_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&globex_tok.plaintext_token),
        ));
        let mut pw_cas = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&pw_tok.plaintext_token),
        ));
        let mut w1_cas = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&w1_tok.plaintext_token),
        ));
        let mut w1_wrk = WorkerServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&w1_tok.plaintext_token),
        ));
        let mut w2_cas = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&w2_tok.plaintext_token),
        ));
        let mut w2_wrk = WorkerServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&w2_tok.plaintext_token),
        ));

        // 1. Tenant A uploads private blob D_secret.
        let secret_bytes = b"tenant-a-confidential-payload-data".to_vec();
        let secret_digest = blake3::hash(&secret_bytes).to_hex().to_string();
        let secret_chunks = encode_blob_chunks(&secret_digest, &secret_bytes).unwrap();
        acme_cas
            .upload_blob(tokio_stream::iter(secret_chunks.clone()))
            .await
            .unwrap();
        let missing_digest = blake3::hash(b"never-uploaded-blob").to_hex().to_string();

        // 2. FindMissingBlobs isolation.
        let acme_fmb = acme_cas
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![secret_digest.clone()],
                crates_io_hints: Vec::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(acme_fmb.missing_digests.is_empty());

        let globex_fmb = globex_cas
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![secret_digest.clone()],
                crates_io_hints: Vec::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(globex_fmb.missing_digests, vec![secret_digest.clone()]);

        // 3. DownloadBlob & BatchDownloadBlobs isolation.
        let dl_err = globex_cas
            .download_blob(DownloadBlobRequest {
                digest: secret_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(dl_err.code(), Code::NotFound);

        let mut bdl = globex_cas
            .batch_download_blobs(BatchDownloadBlobsRequest {
                digests: vec![secret_digest.clone()],
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let bev = bdl.message().await.unwrap().unwrap();
        assert!(matches!(
            bev.event,
            Some(batch_download_blob_event::Event::NotFoundDigest(ref d)) if d == &secret_digest
        ));

        let pw_dl_err = pw_cas
            .download_blob(DownloadBlobRequest {
                digest: secret_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(pw_dl_err.code(), Code::NotFound);

        // 4. PutCObjectResult anti-oracle & GetCObjectResult stale/invisible eviction.
        let c_key = blake3::hash(b"c-object-key-1").to_hex().to_string();
        let acme_obj_result = CObjectResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            object_file: Some(OutputFile {
                rel_path: "foo.o".to_string(),
                digest: secret_digest.clone(),
                size_bytes: secret_bytes.len() as u64,
                is_executable: false,
            }),
        };
        assert!(
            acme_exec
                .put_c_object_result(PutCObjectResultRequest {
                    cache_key: c_key.clone(),
                    result: Some(acme_obj_result.clone()),
                    inline_object: None,
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );

        let err_missing = globex_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: c_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        rel_path: "foo.o".to_string(),
                        digest: missing_digest.clone(),
                        size_bytes: 123,
                        is_executable: false,
                    }),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        let err_wrong_size = globex_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: c_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        rel_path: "foo.o".to_string(),
                        digest: secret_digest.clone(),
                        size_bytes: secret_bytes.len() as u64 + 99,
                        is_executable: false,
                    }),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        let err_exact_size = globex_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: c_key.clone(),
                result: Some(acme_obj_result.clone()),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err_missing.code(), Code::FailedPrecondition);
        assert_eq!(err_missing.message(), "object blob missing from CAS");
        assert_eq!(err_wrong_size.code(), err_missing.code());
        assert_eq!(err_wrong_size.message(), err_missing.message());
        assert_eq!(err_exact_size.code(), err_missing.code());
        assert_eq!(err_exact_size.message(), err_missing.message());

        let gco_miss = globex_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!gco_miss.hit);

        // Stale/invisible C-AC row in globex's partition is evicted on GetCObjectResult.
        coord
            .state
            .action_cache
            .put_c_object_in("globex", &c_key, &acme_obj_result)
            .unwrap();
        let gco_stale = globex_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!gco_stale.hit);
        assert!(
            coord
                .state
                .action_cache
                .get_c_object_in("globex", &c_key)
                .unwrap()
                .is_none()
        );

        // 5. Execute missing-blob enforcement for invisible digest.
        let mut req_missing = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                digest: secret_digest.clone(),
                is_executable: false,
                symlink_target: String::new(),
            }],
            None,
        );
        req_missing.rustc_commit_hash = "commit-w2".to_string();
        let mut ex_missing_stream = globex_exec.execute(req_missing).await.unwrap().into_inner();
        let ev_missing = ex_missing_stream.message().await.unwrap().unwrap();
        assert!(matches!(
            ev_missing.event,
            Some(execute_event::Event::MissingBlobs(MissingBlobsEvent { ref digests }))
                if digests == &vec![secret_digest.clone()]
        ));

        // 6. Worker download scoping & output provenance attacks.
        let mut w2_tc = sample_toolchain();
        w2_tc.commit_hash = "commit-w2".to_string();
        let (w2_tx, w2_rx) = mpsc::channel::<WorkerToCoordinator>(16);
        w2_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: "w2-1".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![w2_tc],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    }),
                    auto_install_toolchains: false,
                    speed_score: 1.0,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: true,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: crate::config::SANDBOX_MODE_LINUX_NS.to_string(),
                    supports_manifest_dir_mount: false,
                    supports_out_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                })),
            })
            .await
            .unwrap();
        let mut w2_in = w2_wrk
            .worker_session(ReceiverStream::new(w2_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            w2_in.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));

        // Idle worker cannot download Tenant A's private blob, but can download "public" blobs.
        let w2_priv_err = w2_cas
            .download_blob(DownloadBlobRequest {
                digest: secret_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(w2_priv_err.code(), Code::NotFound);

        let pub_bytes = b"public-shared-blob".to_vec();
        let pub_digest = blake3::hash(&pub_bytes).to_hex().to_string();
        pw_cas
            .upload_blob(tokio_stream::iter(
                encode_blob_chunks(&pub_digest, &pub_bytes).unwrap(),
            ))
            .await
            .unwrap();
        let mut w2_pub_dl = w2_cas
            .download_blob(DownloadBlobRequest {
                digest: pub_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut got_pub = Vec::new();
        while let Some(c) = w2_pub_dl.message().await.unwrap() {
            got_pub.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got_pub, pub_bytes);

        let make_bin_req = |commit: &str| {
            let mut req = sample_execute_request(Vec::new(), None);
            req.rustc_commit_hash = commit.to_string();
            req.link_mode = LinkMode::WorkerNativeLibc as i32;
            req.max_worker_glibc = Some(GlibcVersion {
                major: 2,
                minor: 39,
            });
            req.normalized_args = vec![
                "--crate-type".to_string(),
                "bin".to_string(),
                "/__shardc__/src/main.rs".to_string(),
            ];
            req
        };
        let make_garbage_chunk0 = |digest: &str, total_size: u64, byte: u8| BlobChunk {
            digest: digest.to_string(),
            total_size,
            offset: 0,
            zstd_data: zstd::bulk::compress(&[byte], 1).unwrap(),
            raw_len: 1,
            session_id: String::new(),
        };

        // 6a. Aborted UploadBlobLive attack must NOT grant output provenance.
        let (abort_up_tx, abort_up_rx) = mpsc::channel::<BlobChunk>(4);
        abort_up_tx
            .send(make_garbage_chunk0(
                &secret_digest,
                secret_bytes.len() as u64,
                0xFF,
            ))
            .await
            .unwrap();
        let mut abort_ack = w2_cas
            .upload_blob_live(ReceiverStream::new(abort_up_rx))
            .await
            .unwrap()
            .into_inner();
        let reg_ack = abort_ack.message().await.unwrap().unwrap();
        assert_eq!(reg_ack.stage, UploadBlobLiveStage::Registered as i32);
        drop(abort_up_tx);
        while matches!(abort_ack.message().await, Ok(Some(_))) {}
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut ex_abort_stream = globex_exec
            .execute(make_bin_req("commit-w2"))
            .await
            .unwrap()
            .into_inner();
        let job_id_abort = match tokio::time::timeout(Duration::from_secs(5), w2_in.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob, got {other:?}"),
        };
        w2_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: job_id_abort,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: secret_digest.clone(),
                            size_bytes: secret_bytes.len() as u64,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    inline_outputs: Vec::new(),
                    duration_ms: 10,
                })),
            })
            .await
            .unwrap();
        let mut saw_unavailable = false;
        while let Some(ev) = ex_abort_stream.message().await.unwrap() {
            match ev.event {
                Some(execute_event::Event::AcceptedJobId(_)) => {}
                Some(execute_event::Event::UnavailableReason(_)) => {
                    saw_unavailable = true;
                    break;
                }
                other => panic!("expected UnavailableReason on aborted live attack, got {other:?}"),
            }
        }
        assert!(saw_unavailable);
        assert_eq!(
            globex_cas
                .download_blob(DownloadBlobRequest {
                    digest: secret_digest.clone(),
                    preferred_zstd_level: 0,
                })
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );

        // 6b. Open garbage UploadBlobLive (supports_conditional_overlapped_upload = false)
        // must NOT exfiltrate <= 4 MiB Tenant-A blob via ExecuteEvent.inline_blobs.
        let (open_up_tx, open_up_rx) = mpsc::channel::<BlobChunk>(4);
        open_up_tx
            .send(make_garbage_chunk0(
                &secret_digest,
                secret_bytes.len() as u64,
                0xAA,
            ))
            .await
            .unwrap();
        let mut open_ack = w2_cas
            .upload_blob_live(ReceiverStream::new(open_up_rx))
            .await
            .unwrap()
            .into_inner();
        let open_reg = open_ack.message().await.unwrap().unwrap();
        assert_eq!(open_reg.stage, UploadBlobLiveStage::Registered as i32);

        let exfil_req = make_bin_req("commit-w2");
        let exfil_key = compute_action_key(&exfil_req);
        let mut ex_exfil_stream = globex_exec.execute(exfil_req).await.unwrap().into_inner();
        let job_id_exfil = match w2_in.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob, got {other:?}"),
        };
        w2_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: job_id_exfil,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: secret_digest.clone(),
                            size_bytes: secret_bytes.len() as u64,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    inline_outputs: Vec::new(),
                    duration_ms: 10,
                })),
            })
            .await
            .unwrap();
        let mut saw_completed_exfil = false;
        while let Some(ev) = ex_exfil_stream.message().await.unwrap() {
            match ev.event {
                Some(execute_event::Event::AcceptedJobId(_)) => {}
                Some(execute_event::Event::Completed(_)) => {
                    assert!(
                        ev.inline_blobs.is_empty(),
                        "open live-only output must NOT be inlined from CAS: {:?}",
                        ev.inline_blobs
                    );
                    saw_completed_exfil = true;
                    break;
                }
                other => panic!("unexpected event during open-live exfil test: {other:?}"),
            }
        }
        assert!(saw_completed_exfil);
        drop(open_up_tx);
        while matches!(open_ack.message().await, Ok(Some(_))) {}
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            globex_cas
                .download_blob(DownloadBlobRequest {
                    digest: secret_digest.clone(),
                    preferred_zstd_level: 0,
                })
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert!(
            !globex_exec
                .get_action_result(GetActionResultRequest {
                    action_key: exfil_key,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .hit
        );

        // 6c. Concurrent W2 live-upload piggyback onto W1's legitimate live upload.
        let mut w1_tc = sample_toolchain();
        w1_tc.commit_hash = "commit-w1".to_string();
        let (w1_tx, w1_rx) = mpsc::channel::<WorkerToCoordinator>(16);
        w1_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: "w1-1".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![w1_tc],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    }),
                    auto_install_toolchains: false,
                    speed_score: 1.0,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: true,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: crate::config::SANDBOX_MODE_LINUX_NS.to_string(),
                    supports_manifest_dir_mount: false,
                    supports_out_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                })),
            })
            .await
            .unwrap();
        let mut w1_in = w1_wrk
            .worker_session(ReceiverStream::new(w1_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            w1_in.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));

        let live_bytes = b"legitimate-w1-live-payload-12345".to_vec();
        let live_digest = blake3::hash(&live_bytes).to_hex().to_string();
        let w1_chunk0 = BlobChunk {
            digest: live_digest.clone(),
            total_size: live_bytes.len() as u64,
            offset: 0,
            zstd_data: zstd::bulk::compress(&live_bytes[..8], 1).unwrap(),
            raw_len: 8,
            session_id: String::new(),
        };
        let w1_chunk1 = BlobChunk {
            digest: live_digest.clone(),
            total_size: live_bytes.len() as u64,
            offset: 8,
            zstd_data: zstd::bulk::compress(&live_bytes[8..], 1).unwrap(),
            raw_len: (live_bytes.len() - 8) as u32,
            session_id: String::new(),
        };
        let (w1_live_tx, w1_live_rx) = mpsc::channel::<BlobChunk>(4);
        w1_live_tx.send(w1_chunk0).await.unwrap();
        let mut w1_live_ack = w1_cas
            .upload_blob_live(ReceiverStream::new(w1_live_rx))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            w1_live_ack.message().await.unwrap().unwrap().stage,
            UploadBlobLiveStage::Registered as i32
        );

        let (w2_piggy_tx, w2_piggy_rx) = mpsc::channel::<BlobChunk>(4);
        w2_piggy_tx
            .send(make_garbage_chunk0(
                &live_digest,
                live_bytes.len() as u64,
                0x55,
            ))
            .await
            .unwrap();
        let mut w2_piggy_ack = w2_cas
            .upload_blob_live(ReceiverStream::new(w2_piggy_rx))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            w2_piggy_ack.message().await.unwrap().unwrap().stage,
            UploadBlobLiveStage::Registered as i32
        );

        let mut globex_piggy_stream = globex_exec
            .execute(make_bin_req("commit-w2"))
            .await
            .unwrap()
            .into_inner();
        let job_id_piggy = match w2_in.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob, got {other:?}"),
        };
        w2_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: job_id_piggy,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: live_digest.clone(),
                            size_bytes: live_bytes.len() as u64,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    inline_outputs: Vec::new(),
                    duration_ms: 10,
                })),
            })
            .await
            .unwrap();
        while let Some(ev) = globex_piggy_stream.message().await.unwrap() {
            if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                break;
            }
        }
        // W2 aborts; Tenant B cannot piggyback on W1's still-open or later-committed stream.
        drop(w2_piggy_tx);
        while matches!(w2_piggy_ack.message().await, Ok(Some(_))) {}
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            globex_cas
                .download_blob(DownloadBlobRequest {
                    digest: live_digest.clone(),
                    preferred_zstd_level: 0,
                })
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );

        // Tenant A uses W1's legitimate live upload to completion.
        let mut acme_live_stream = acme_exec
            .execute(make_bin_req("commit-w1"))
            .await
            .unwrap()
            .into_inner();
        let job_id_w1 = match w1_in.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
            other => panic!("expected AssignJob on W1, got {other:?}"),
        };
        w1_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: job_id_w1,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "app".to_string(),
                            digest: live_digest.clone(),
                            size_bytes: live_bytes.len() as u64,
                            is_executable: true,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    inline_outputs: Vec::new(),
                    duration_ms: 10,
                })),
            })
            .await
            .unwrap();
        while let Some(ev) = acme_live_stream.message().await.unwrap() {
            if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                break;
            }
        }
        w1_live_tx.send(w1_chunk1).await.unwrap();
        drop(w1_live_tx);
        let w1_commit_ack = w1_live_ack.message().await.unwrap().unwrap();
        assert_eq!(w1_commit_ack.stage, UploadBlobLiveStage::Committed as i32);

        let mut acme_dl = acme_cas
            .download_blob(DownloadBlobRequest {
                digest: live_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut got_live = Vec::new();
        while let Some(c) = acme_dl.message().await.unwrap() {
            got_live.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got_live, live_bytes);
        assert_eq!(
            globex_cas
                .download_blob(DownloadBlobRequest {
                    digest: live_digest.clone(),
                    preferred_zstd_level: 0,
                })
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );

        // 7. Proof-of-Possession deduplication: Tenant B uploads real bytes of D_secret, then can download it.
        globex_cas
            .upload_blob(tokio_stream::iter(secret_chunks))
            .await
            .unwrap();
        let mut globex_dl_ok = globex_cas
            .download_blob(DownloadBlobRequest {
                digest: secret_digest.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let mut got_secret = Vec::new();
        while let Some(c) = globex_dl_ok.message().await.unwrap() {
            got_secret.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(got_secret, secret_bytes);

        drop(w1_tx);
        drop(w2_tx);
    }

    #[tokio::test]
    async fn multitenant_request_validation_and_sandbox_pool_enforcement() {
        use crate::proto::{EnvVar, RemapOverride};
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.queue_wait_ms = 50;
            cfg.coordinator.tenant_auto_install_max_per_day = 0;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let tenant_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();
        let pw_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "pw".to_string(),
            })
            .unwrap();
        let w_def_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "w-def".to_string(),
            })
            .unwrap();
        let w_ent_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["enterprise".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "w-ent".to_string(),
            })
            .unwrap();

        let ic = |secret: &crate::transport::AuthTokenSecret| {
            BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap()
        };
        let mut tenant_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&tenant_tok.plaintext_token),
        ));
        let mut pw_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&pw_tok.plaintext_token),
        ));

        let connect_worker = |secret: &crate::transport::AuthTokenSecret,
                              id: &str,
                              pool: &str,
                              sandbox_mode: &str,
                              commit: &str| {
            let ch = coord.channel.clone();
            let interceptor = ic(secret);
            let id = id.to_string();
            let pool = pool.to_string();
            let sandbox_mode = sandbox_mode.to_string();
            let mut tc = sample_toolchain();
            tc.commit_hash = commit.to_string();
            async move {
                let mut wrk = WorkerServiceClient::new(InterceptedService::new(ch, interceptor));
                let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
                tx.send(WorkerToCoordinator {
                    msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                        worker_id: id,
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc],
                        auto_install_toolchains: true,
                        speed_score: 2.0,
                        tenant_pool: pool,
                        sandbox_mode,
                        ..Default::default()
                    })),
                })
                .await
                .unwrap();
                let mut stream = wrk
                    .worker_session(ReceiverStream::new(rx))
                    .await
                    .unwrap()
                    .into_inner();
                assert!(matches!(
                    stream.message().await.unwrap().unwrap().msg,
                    Some(coordinator_to_worker::Msg::Registered(_))
                ));
                (tx, stream)
            }
        };

        let (_w_none_tx, mut w_none_rx) =
            connect_worker(&w_def_tok.plaintext_token, "w-def-none", "default", "none", "c-ok")
                .await;
        let (_w_ent_tx, mut w_ent_rx) = connect_worker(
            &w_ent_tok.plaintext_token,
            "w-ent-ns",
            "enterprise",
            "linux-ns",
            "c-ok",
        )
        .await;
        let (w_def_ns_tx, mut w_def_ns_rx) = connect_worker(
            &w_def_tok.plaintext_token,
            "w-def-ns",
            "default",
            "linux-ns",
            "c-other",
        )
        .await;

        // 1. GetClusterStatus hides w-def-none ("none") and w-ent-ns ("enterprise"), showing only w-def-ns.
        let status = tenant_exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.workers.len(), 1);
        assert_eq!(status.workers[0].toolchains[0].commit_hash, "c-other");

        // 2. Malicious args/env/remap_overrides are rejected with InvalidArgument before dispatch.
        let mut bad_arg_req = sample_execute_request(Vec::new(), None);
        bad_arg_req.rustc_commit_hash = "c-other".to_string();
        bad_arg_req.normalized_args = vec![
            "-C".to_string(),
            "linker=/bin/sh".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        assert_eq!(
            tenant_exec.execute(bad_arg_req).await.unwrap_err().code(),
            Code::InvalidArgument
        );

        let mut bad_env_req = sample_execute_request(Vec::new(), None);
        bad_env_req.rustc_commit_hash = "c-other".to_string();
        bad_env_req.normalized_env = vec![EnvVar {
            key: "LD_PRELOAD".to_string(),
            value: "/tmp/evil.so".to_string(),
        }];
        assert_eq!(
            tenant_exec.execute(bad_env_req).await.unwrap_err().code(),
            Code::InvalidArgument
        );

        let mut ok_base = sample_execute_request(Vec::new(), None);
        ok_base.rustc_commit_hash = "c-other".to_string();
        let bad_shards_err = tenant_exec
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(ok_base),
                max_remote_shards: 1,
                remap_overrides: vec![RemapOverride {
                    from_canonical: "/etc".to_string(),
                    to: "/client".to_string(),
                }],
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(bad_shards_err.code(), Code::InvalidArgument);

        // 3. Tenant request for commit "c-ok" cannot dispatch to w-def-none or w-ent-ns and does NOT
        //    trigger InstallToolchain on w-def-ns; Prewarmer request DOES trigger InstallToolchain on w-def-ns!
        let mut c_ok_req = sample_execute_request(Vec::new(), None);
        c_ok_req.rustc_commit_hash = "c-ok".to_string();
        let mut t_stream = tenant_exec.execute(c_ok_req.clone()).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut t_stream).await,
            execute_event::Event::UnavailableReason(_)
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), w_none_rx.message())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(40), w_ent_rx.message())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(40), w_def_ns_rx.message())
                .await
                .is_err(),
            "Tenant must NOT trigger InstallToolchain on w-def-ns"
        );

        let mut pw_stream = pw_exec.execute(c_ok_req).await.unwrap().into_inner();
        let install_msg = tokio::time::timeout(Duration::from_secs(2), w_def_ns_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let inst = match install_msg.msg {
            Some(coordinator_to_worker::Msg::InstallToolchain(inst)) => inst,
            other => panic!("expected InstallToolchain on w-def-ns, got {other:?}"),
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(40), w_none_rx.message())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(40), w_ent_rx.message())
                .await
                .is_err()
        );
        w_def_ns_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::InstallToolchainFailed(
                    crate::proto::InstallToolchainFailed {
                        commit_hash: inst.commit_hash,
                        target_triple: inst.target_triple,
                        require_cranelift: inst.require_cranelift,
                        require_clippy: inst.require_clippy,
                        reason: "test failure".to_string(),
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut pw_stream).await,
            execute_event::Event::UnavailableReason(_)
        ));
    }

    #[tokio::test]
    async fn usage_service_role_scoping_and_metering_counters() {
        use crate::proto::usage_service_client::UsageServiceClient;
        use crate::proto::{
            GetUsageRequest, OutputFile, PutCObjectResultRequest, batch_download_blob_event,
        };
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.queue_wait_ms = 50;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();

        let acme_quotas = TenantQuotas {
            fair_share_weight: 4,
            max_concurrent_jobs: 16,
            max_private_cas_bytes: 1024 * 1024,
            max_session_pin_bytes: 512 * 1024,
            max_active_compile_ms: None,
            trial_expires_at_unix_secs: None,
        };
        // Expired token with different quotas must be ignored by Admin quota lookup!
        let _acme_expired = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: Some(TenantQuotas {
                    fair_share_weight: 99,
                    max_concurrent_jobs: 99,
                    max_private_cas_bytes: 99,
                    max_session_pin_bytes: 99,
                    max_active_compile_ms: None,
                    trial_expires_at_unix_secs: None,
                }),
                expires_at_unix_secs: Some(1),
                label: "acme-expired".to_string(),
            })
            .unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: Some(acme_quotas),
                expires_at_unix_secs: None,
                label: "acme-active".to_string(),
            })
            .unwrap();
        let globex_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("globex".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "globex".to_string(),
            })
            .unwrap();
        let pw_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "pw".to_string(),
            })
            .unwrap();
        let wrk_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "wrk".to_string(),
            })
            .unwrap();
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
            .unwrap();

        let ic = |secret: &crate::transport::AuthTokenSecret| {
            BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap()
        };

        let mut acme_usage = UsageServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&acme_tok.plaintext_token),
        ));
        let mut pw_usage = UsageServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&pw_tok.plaintext_token),
        ));
        let mut wrk_usage = UsageServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&wrk_tok.plaintext_token),
        ));
        let mut admin_usage = UsageServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&admin_tok.plaintext_token),
        ));

        // Role scoping & validation checks.
        assert_eq!(
            pw_usage
                .get_usage(GetUsageRequest::default())
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            wrk_usage
                .get_usage(GetUsageRequest::default())
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            acme_usage
                .get_usage(GetUsageRequest {
                    tenant_id: Some("globex".to_string()),
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            admin_usage
                .get_usage(GetUsageRequest::default())
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            admin_usage
                .get_usage(GetUsageRequest {
                    tenant_id: Some("   \t\n ".to_string()),
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            acme_usage
                .get_usage(GetUsageRequest {
                    from_unix_secs: Some((i64::MAX as u64) + 1),
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            acme_usage
                .get_usage(GetUsageRequest {
                    to_unix_secs: Some((i64::MAX as u64) + 1),
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );

        let mut acme_cas = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&acme_tok.plaintext_token),
        ));
        let mut acme_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&acme_tok.plaintext_token),
        ));
        let mut wrk_cas = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&wrk_tok.plaintext_token),
        ));
        let mut wrk_client = WorkerServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&wrk_tok.plaintext_token),
        ));
        let mut pw_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&pw_tok.plaintext_token),
        ));

        // Connect one sandboxed worker so Execute runs cleanly.
        let (w_tx, w_rx) = mpsc::channel::<WorkerToCoordinator>(16);
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "w-usage".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![sample_toolchain()],
                auto_install_toolchains: false,
                speed_score: 2.0,
                tenant_pool: "default".to_string(),
                sandbox_mode: "linux-ns".to_string(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let mut w_stream = wrk_client
            .worker_session(ReceiverStream::new(w_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            w_stream.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));

        // 1. CAS upload + download + batch download for acme, plus worker upload/download (must NOT bill acme).
        let payload_a = b"acme-usage-blob-payload-alpha-0123456789".to_vec();
        let digest_a = blake3::hash(&payload_a).to_hex().to_string();
        let chunks_a = encode_blob_chunks(&digest_a, &payload_a).unwrap();
        acme_cas
            .upload_blob(tokio_stream::iter(chunks_a))
            .await
            .unwrap();

        let payload_b = b"acme-usage-blob-payload-beta-9876543210".to_vec();
        let digest_b = blake3::hash(&payload_b).to_hex().to_string();
        let chunks_b = encode_blob_chunks(&digest_b, &payload_b).unwrap();
        acme_cas
            .batch_upload_blobs(tokio_stream::iter(chunks_b))
            .await
            .unwrap();

        let mut dl_stream = acme_cas
            .download_blob(DownloadBlobRequest {
                digest: digest_a.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        while dl_stream.message().await.unwrap().is_some() {}

        let mut bdl_stream = acme_cas
            .batch_download_blobs(BatchDownloadBlobsRequest {
                digests: vec![digest_b.clone()],
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        while let Some(ev) = bdl_stream.message().await.unwrap() {
            assert!(!matches!(
                ev.event,
                Some(batch_download_blob_event::Event::NotFoundDigest(_))
            ));
        }

        // 2. C-object Put (inline) + Get (hit).
        let c_obj_bytes = b"c-object-elf-bytes".to_vec();
        let c_obj_digest = blake3::hash(&c_obj_bytes).to_hex().to_string();
        let c_cache_key = blake3::hash(b"cc-cache-key-usage").to_hex().to_string();
        acme_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: c_cache_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        rel_path: "foo.o".to_string(),
                        digest: c_obj_digest.clone(),
                        size_bytes: c_obj_bytes.len() as u64,
                        is_executable: false,
                    }),
                }),
                inline_object: Some(encode_inline_blob(c_obj_digest, c_obj_bytes.clone())),
                session_id: String::new(),
            })
            .await
            .unwrap();
        let c_get = acme_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_cache_key,
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(c_get.hit);

        // 3. Execute cold build (AC miss) -> worker downloads input (must NOT count as acme download!)
        //    and uploads output (must NOT count as acme upload!) and completes in 250ms.
        let mut req1 = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                digest: digest_a.clone(),
                is_executable: false,
                kind: InputKind::Regular as i32,
                symlink_target: String::new(),
            }],
            None,
        );
        req1.omit_output_blobs = true;
        let mut exec_stream = acme_exec.execute(req1.clone()).await.unwrap().into_inner();

        let assign = match w_stream.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(a)) => a,
            other => panic!("expected AssignJob, got {other:?}"),
        };
        // Worker downloads input digest_a: must NOT increment acme's cas_download_bytes!
        let mut w_dl = wrk_cas
            .download_blob(DownloadBlobRequest {
                digest: digest_a.clone(),
                preferred_zstd_level: 0,
            })
            .await
            .unwrap()
            .into_inner();
        while w_dl.message().await.unwrap().is_some() {}

        let out_bytes = b"compiled-rlib-output".to_vec();
        let out_digest = blake3::hash(&out_bytes).to_hex().to_string();
        let out_chunks = encode_blob_chunks(&out_digest, &out_bytes).unwrap();
        wrk_cas
            .upload_blob(tokio_stream::iter(out_chunks))
            .await
            .unwrap();

        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libfoo.rlib".to_string(),
                        digest: out_digest,
                        size_bytes: out_bytes.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: Vec::new(),
                duration_ms: 250,
            })),
        })
        .await
        .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut exec_stream).await,
            execute_event::Event::Completed(_)
        ));

        // 4. Warm Execute -> private AC hit (must NOT increment jobs_executed).
        let mut warm_stream = acme_exec.execute(req1).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut warm_stream).await,
            execute_event::Event::Completed(_)
        ));

        // 5. Prewarmer populates a public AC entry -> acme hits it as public_ac_hit.
        let mut req_pub = sample_execute_request(Vec::new(), None);
        req_pub.normalized_args.push("--cfg=public_usage_test".to_string());
        req_pub.omit_output_blobs = true;
        let mut pw_stream = pw_exec.execute(req_pub.clone()).await.unwrap().into_inner();
        let pw_assign = match w_stream.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(a)) => a,
            other => panic!("expected AssignJob for prewarmer, got {other:?}"),
        };
        let pub_out_bytes = b"public-prewarmed-rlib".to_vec();
        let pub_out_digest = blake3::hash(&pub_out_bytes).to_hex().to_string();
        let pub_out_chunks = encode_blob_chunks(&pub_out_digest, &pub_out_bytes).unwrap();
        wrk_cas
            .upload_blob(tokio_stream::iter(pub_out_chunks))
            .await
            .unwrap();
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: pw_assign.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libpub.rlib".to_string(),
                        digest: pub_out_digest,
                        size_bytes: pub_out_bytes.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: Vec::new(),
                duration_ms: 100,
            })),
        })
        .await
        .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut pw_stream).await,
            execute_event::Event::Completed(_)
        ));
        let mut acme_pub_hit = acme_exec.execute(req_pub).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut acme_pub_hit).await,
            execute_event::Event::Completed(_)
        ));

        // Verify Tenant self-query and Admin query (with active non-expired token quotas).
        let tenant_resp = acme_usage
            .get_usage(GetUsageRequest::default())
            .await
            .unwrap()
            .into_inner();
        let admin_resp = admin_usage
            .get_usage(GetUsageRequest {
                tenant_id: Some("acme".to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(tenant_resp.tenant_id, "acme");
        assert_eq!(admin_resp.tenant_id, "acme");
        assert_eq!(tenant_resp.quotas, Some(acme_quotas.to_proto()));
        assert_eq!(admin_resp.quotas, Some(acme_quotas.to_proto()));

        let t = tenant_resp.totals.as_ref().unwrap();
        assert_eq!(t.jobs_executed, 1);
        assert_eq!(t.jobs_failed, 0);
        assert_eq!(t.remote_cpu_ms, 250);
        assert_eq!(t.remote_wall_ms, 250);
        assert_eq!(t.private_ac_hits, 1);
        assert_eq!(t.public_ac_hits, 1);
        assert_eq!(t.ac_misses, 1);
        assert_eq!(t.c_ac_hits, 1);
        let expected_upload_bytes =
            (payload_a.len() + payload_b.len() + c_obj_bytes.len()) as u64;
        let expected_download_bytes = (payload_a.len() + payload_b.len()) as u64;
        assert_eq!(t.cas_upload_bytes, expected_upload_bytes);
        assert_eq!(t.cas_download_bytes, expected_download_bytes);
        assert_eq!(admin_resp.totals, tenant_resp.totals);
        assert!(!tenant_resp.buckets.is_empty());
        assert!(tenant_resp.current_private_cas_blobs >= 3);
        assert!(tenant_resp.current_private_cas_bytes >= expected_upload_bytes);
        assert_eq!(tenant_resp.current_active_jobs, 0);

        // Globex remains isolated with zero usage.
        let mut globex_usage = UsageServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&globex_tok.plaintext_token),
        ));
        let globex_resp = globex_usage
            .get_usage(GetUsageRequest::default())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(globex_resp.totals.unwrap().jobs_executed, 0);
        assert!(globex_resp.buckets.is_empty());

        drop(w_tx);
    }

    #[tokio::test]
    async fn suspended_tenant_rejected_on_compute_rpcs_but_whoami_succeeds() {
        use crate::proto::admin_service_client::AdminServiceClient;
        use crate::proto::identity_service_client::IdentityServiceClient;
        use crate::proto::usage_service_client::UsageServiceClient;
        use crate::transport::BearerAuthInterceptor;
        use tonic::Code;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.queue_wait_ms = 5_000;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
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
            .unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();

        let ic = |secret: &crate::transport::AuthTokenSecret| {
            BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap()
        };

        let mut admin_cli = AdminServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&admin_tok.plaintext_token),
        ));
        let mut admin_usage = UsageServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&admin_tok.plaintext_token),
        ));
        let mut acme_id = IdentityServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&acme_tok.plaintext_token),
        ));
        let mut acme_usage = UsageServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&acme_tok.plaintext_token),
        ));
        let mut acme_cas = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&acme_tok.plaintext_token),
        ));
        let mut acme_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            ic(&acme_tok.plaintext_token),
        ));

        // 1. Live UpdateTenantQuotas updates active tokens + WhoAmI + Admin GetUsage.
        let pro = TenantQuotas::pro();
        let quota_resp = admin_cli
            .update_tenant_quotas(UpdateTenantQuotasRequest {
                tenant_id: "acme".to_string(),
                quotas: Some(pro.to_proto()),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(quota_resp.tenant_id, "acme");
        assert_eq!(quota_resp.updated_active_tokens, 1);
        assert!(!quota_resp.suspended);

        let who_before = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
        assert!(!who_before.suspended);
        assert_eq!(who_before.quotas, Some(pro.to_proto()));

        // Record a C-AC miss and renew a session lease before suspension.
        let c_key = blake3::hash(b"missing-c-key").to_hex().to_string();
        let c_miss = acme_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_key.clone(),
                session_id: "sess-1".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!c_miss.hit);

        acme_cas
            .renew_session_lease(RenewSessionLeaseRequest {
                session_id: "sess-1".to_string(),
            })
            .await
            .unwrap();

        // 2. Suspend acme.
        let susp_resp = admin_cli
            .set_tenant_suspended(SetTenantSuspendedRequest {
                tenant_id: "acme".to_string(),
                suspended: true,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(susp_resp.tenant_id, "acme");
        assert!(susp_resp.suspended);
        assert_eq!(susp_resp.released_session_leases, 1);

        // 3. WhoAmI and UsageService still succeed; WhoAmI surfaces suspended: true.
        let who_susp = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
        assert!(who_susp.suspended);

        let acme_usage_resp = acme_usage
            .get_usage(GetUsageRequest::default())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(acme_usage_resp.totals.as_ref().unwrap().c_ac_misses, 1);
        let admin_usage_resp = admin_usage
            .get_usage(GetUsageRequest {
                tenant_id: Some("acme".to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(admin_usage_resp.quotas, Some(pro.to_proto()));

        // 4. All 7 CasService + 7 ExecutionService RPCs reject suspended tenant with PermissionDenied.
        let assert_suspended_err = |res: Result<(), tonic::Status>, rpc: &str| {
            let status = res.expect_err(&format!("{rpc} should reject suspended tenant"));
            assert_eq!(status.code(), Code::PermissionDenied, "{rpc}: {status}");
            assert!(
                status.message().contains("suspended"),
                "{rpc} message: {}",
                status.message()
            );
        };

        assert_suspended_err(
            acme_cas
                .find_missing_blobs(FindMissingBlobsRequest {
                    digests: Vec::new(),
                    crates_io_hints: Vec::new(),
                    session_id: String::new(),
                })
                .await
                .map(|_| ()),
            "FindMissingBlobs",
        );
        let (ub_tx, ub_rx) = mpsc::channel::<BlobChunk>(1);
        drop(ub_tx);
        assert_suspended_err(
            acme_cas
                .upload_blob(ReceiverStream::new(ub_rx))
                .await
                .map(|_| ()),
            "UploadBlob",
        );
        assert_suspended_err(
            acme_cas
                .download_blob(DownloadBlobRequest {
                    digest: EMPTY_BLAKE3_HEX.to_string(),
                    preferred_zstd_level: 0,
                })
                .await
                .map(|_| ()),
            "DownloadBlob",
        );
        let (bub_tx, bub_rx) = mpsc::channel::<BlobChunk>(1);
        drop(bub_tx);
        assert_suspended_err(
            acme_cas
                .batch_upload_blobs(ReceiverStream::new(bub_rx))
                .await
                .map(|_| ()),
            "BatchUploadBlobs",
        );
        assert_suspended_err(
            acme_cas
                .batch_download_blobs(BatchDownloadBlobsRequest {
                    digests: Vec::new(),
                    preferred_zstd_level: 0,
                })
                .await
                .map(|_| ()),
            "BatchDownloadBlobs",
        );
        assert_suspended_err(
            acme_cas
                .renew_session_lease(RenewSessionLeaseRequest {
                    session_id: "sess-1".to_string(),
                })
                .await
                .map(|_| ()),
            "RenewSessionLease",
        );
        assert_suspended_err(
            acme_cas
                .release_session_lease(ReleaseSessionLeaseRequest {
                    session_id: "sess-1".to_string(),
                })
                .await
                .map(|_| ()),
            "ReleaseSessionLease",
        );

        assert_suspended_err(
            acme_exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .map(|_| ()),
            "GetClusterStatus",
        );
        assert_suspended_err(
            acme_exec
                .get_action_result(GetActionResultRequest {
                    action_key: "k".to_string(),
                    secondary_action_key: None,
                    bitcode_action_key: None,
                    omit_output_blobs: false,
                    session_id: String::new(),
                    max_worker_glibc: None,
                    is_linked_binary: false,
                })
                .await
                .map(|_| ()),
            "GetActionResult",
        );
        assert_suspended_err(
            acme_exec
                .prepare_action(PrepareActionRequest {
                    action_key: String::new(),
                    secondary_action_key: None,
                    bitcode_action_key: None,
                    digests: Vec::new(),
                    crates_io_hints: Vec::new(),
                    omit_output_blobs: false,
                    skip_action_cache: true,
                    session_id: String::new(),
                    max_worker_glibc: None,
                    is_linked_binary: false,
                })
                .await
                .map(|_| ()),
            "PrepareAction",
        );
        assert_suspended_err(
            acme_exec
                .get_c_object_result(GetCObjectResultRequest {
                    cache_key: c_key,
                    session_id: String::new(),
                })
                .await
                .map(|_| ()),
            "GetCObjectResult",
        );
        assert_suspended_err(
            acme_exec
                .put_c_object_result(PutCObjectResultRequest::default())
                .await
                .map(|_| ()),
            "PutCObjectResult",
        );
        assert_suspended_err(
            acme_exec
                .execute(sample_execute_request(Vec::new(), None))
                .await
                .map(|_| ()),
            "Execute",
        );
        assert_suspended_err(
            acme_exec
                .execute_shards(ExecuteShardsRequest::default())
                .await
                .map(|_| ()),
            "ExecuteShards",
        );

        // 5. Resume acme restores access.
        let resume_resp = admin_cli
            .set_tenant_suspended(SetTenantSuspendedRequest {
                tenant_id: "acme".to_string(),
                suspended: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!resume_resp.suspended);

        let who_resumed = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
        assert!(!who_resumed.suspended);
        acme_cas
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: Vec::new(),
                crates_io_hints: Vec::new(),
                session_id: String::new(),
            })
            .await
            .unwrap();
        acme_exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn build_telemetry_service_role_suspension_isolation_and_rate_limit() {
        use crate::action_cache::ActionCache;
        use crate::cas::{CasKeyMode, CasStore};
        use crate::config::CoordinatorConfig;
        use crate::coordinator::builds::BuildStore;
        use crate::coordinator::cas_visibility::CasVisibilityStore;
        use crate::coordinator::usage::UsageStore;
        use crate::proto::admin_service_client::AdminServiceClient;
        use crate::proto::build_telemetry_service_client::BuildTelemetryServiceClient;
        use crate::proto::{CrateKindProto, CrateOutcomeProto, CrateSpanProto};
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let make_tok = |role: AuthRole, tenant_id: Option<&str>, label: &str| {
            store
                .create_token(CreateTokenParams {
                    role,
                    tenant_id: tenant_id.map(str::to_string),
                    allowed_pools: if role == AuthRole::Tenant || role == AuthRole::Worker {
                        vec!["default".to_string()]
                    } else {
                        Vec::new()
                    },
                    worker_id_prefix: (role == AuthRole::Worker).then(|| "wrk-".to_string()),
                    quotas: None,
                    expires_at_unix_secs: None,
                    label: label.to_string(),
                })
                .unwrap()
        };

        let admin_tok = make_tok(AuthRole::Admin, None, "admin");
        let acme_tok = make_tok(AuthRole::Tenant, Some("acme"), "acme");
        let globex_tok = make_tok(AuthRole::Tenant, Some("globex"), "globex");
        let worker_tok = make_tok(AuthRole::Worker, None, "worker");
        let prewarmer_tok = make_tok(AuthRole::Prewarmer, None, "prewarmer");

        let client_for = |secret: &crate::transport::AuthTokenSecret| {
            let ic = BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap();
            BuildTelemetryServiceClient::new(InterceptedService::new(coord.channel.clone(), ic))
        };

        let mut admin_bt = client_for(&admin_tok.plaintext_token);
        let mut acme_bt = client_for(&acme_tok.plaintext_token);
        let mut globex_bt = client_for(&globex_tok.plaintext_token);
        let mut worker_bt = client_for(&worker_tok.plaintext_token);
        let mut prewarmer_bt = client_for(&prewarmer_tok.plaintext_token);
        let mut admin_cli = AdminServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            BearerAuthInterceptor::from_optional_token(Some(&admin_tok.plaintext_token)).unwrap(),
        ));

        let sample_report = |repo: &str, status: BuildStatusProto| ReportBuildRequest {
            repo: repo.to_string(),
            branch: "feat/sc_live_secret999".to_string(),
            commit_sha: "abc1234".to_string(),
            command: "cargo build --release".to_string(),
            source: BuildSourceProto::BuildSourceLaptop as i32,
            status: status as i32,
            started_at_unix_ms: 1_700_000_000_000,
            wall_ms: 1500,
            estimated_local_ms: 6000,
            cache_hits: 2,
            total_crates: 4,
            bwob_bytes_skipped: 4096,
            peak_cores: 8,
            spans: vec![CrateSpanProto {
                crate_name: "my_crate".to_string(),
                kind: CrateKindProto::CrateKindLib as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
                start_ms: 0,
                duration_ms: 400,
                estimated_local_ms: 1200,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
            }],
            offload_category_counts: std::collections::HashMap::new(),
            fallback_reason_counts: std::collections::HashMap::new(),
            client_version: String::new(),
        };

        // 1. Role checks: Worker & Prewarmer denied on all 3 RPCs; Admin denied on ReportBuild.
        for (name, mut cli) in [("worker", worker_bt.clone()), ("prewarmer", prewarmer_bt.clone())] {
            assert_eq!(
                cli.report_build(sample_report("r", BuildStatusProto::BuildStatusPassed))
                    .await
                    .unwrap_err()
                    .code(),
                Code::PermissionDenied,
                "{name} ReportBuild must be denied"
            );
            assert_eq!(
                cli.list_builds(ListBuildsRequest::default())
                    .await
                    .unwrap_err()
                    .code(),
                Code::PermissionDenied,
                "{name} ListBuilds must be denied"
            );
            assert_eq!(
                cli.get_build(GetBuildRequest {
                    tenant_id: None,
                    build_id: "bld_1".to_string(),
                })
                .await
                .unwrap_err()
                .code(),
                Code::PermissionDenied,
                "{name} GetBuild must be denied"
            );
        }
        assert_eq!(
            admin_bt
                .report_build(sample_report("r", BuildStatusProto::BuildStatusPassed))
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        // Keep worker_bt & prewarmer_bt mut bindings cleanly used above without warnings.
        let _ = (&mut worker_bt, &mut prewarmer_bt);

        // 2. Admin allows omitted/blank tenant_id on ListBuilds (cross-tenant),
        //    while GetBuild still requires non-empty trimmed tenant_id.
        for bad_tid in [None, Some(String::new()), Some("   ".to_string())] {
            assert!(
                admin_bt
                    .list_builds(ListBuildsRequest {
                        tenant_id: bad_tid.clone(),
                        ..Default::default()
                    })
                    .await
                    .is_ok(),
                "admin ListBuilds with empty/omitted tenant_id must succeed"
            );
            assert_eq!(
                admin_bt
                    .get_build(GetBuildRequest {
                        tenant_id: bad_tid,
                        build_id: "bld_1".to_string(),
                    })
                    .await
                    .unwrap_err()
                    .code(),
                Code::InvalidArgument
            );
        }

        // 3. Input validation: from_unix_ms > i64::MAX, unknown status/source, empty build_id.
        assert_eq!(
            acme_bt
                .list_builds(ListBuildsRequest {
                    from_unix_ms: Some((i64::MAX as u64) + 1),
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            acme_bt
                .list_builds(ListBuildsRequest {
                    status: Some(99),
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            acme_bt
                .list_builds(ListBuildsRequest {
                    source: Some(-1),
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            acme_bt
                .get_build(GetBuildRequest {
                    tenant_id: None,
                    build_id: "   ".to_string(),
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );

        // 4. Happy path: acme & globex report builds, list (with Some(0) treated as None), get.
        let acme_build_id = acme_bt
            .report_build(sample_report("acme/app", BuildStatusProto::BuildStatusPassed))
            .await
            .unwrap()
            .into_inner()
            .build_id;
        assert!(acme_build_id.starts_with("bld_"));

        let globex_build_id = globex_bt
            .report_build(sample_report("globex/app", BuildStatusProto::BuildStatusFailed))
            .await
            .unwrap()
            .into_inner()
            .build_id;

        let acme_list = acme_bt
            .list_builds(ListBuildsRequest {
                tenant_id: Some("   ".to_string()),
                status: Some(0),
                source: Some(0),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(acme_list.builds.len(), 1);
        assert_eq!(acme_list.builds[0].build_id, acme_build_id);
        assert_eq!(acme_list.builds[0].branch, "feat/[REDACTED]");
        assert_eq!(acme_list.aggregates.as_ref().unwrap().total_builds, 1);

        let acme_get = acme_bt
            .get_build(GetBuildRequest {
                tenant_id: Some("acme".to_string()),
                build_id: acme_build_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(acme_get.summary.as_ref().unwrap().tenant_id, "acme");
        assert_eq!(acme_get.spans.len(), 1);

        // 5. Tenant isolation & Admin IDOR protection.
        assert_eq!(
            acme_bt
                .list_builds(ListBuildsRequest {
                    tenant_id: Some("globex".to_string()),
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            acme_bt
                .get_build(GetBuildRequest {
                    tenant_id: Some("globex".to_string()),
                    build_id: globex_build_id.clone(),
                })
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            globex_bt
                .get_build(GetBuildRequest {
                    tenant_id: None,
                    build_id: acme_build_id.clone(),
                })
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert_eq!(
            admin_bt
                .get_build(GetBuildRequest {
                    tenant_id: Some("globex".to_string()),
                    build_id: acme_build_id.clone(),
                })
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        let admin_get_acme = admin_bt
            .get_build(GetBuildRequest {
                tenant_id: Some("acme".to_string()),
                build_id: acme_build_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(admin_get_acme.summary.unwrap().build_id, acme_build_id);

        // 6. Suspension: ReportBuild blocked with PermissionDenied, ListBuilds/GetBuild succeed!
        admin_cli
            .set_tenant_suspended(SetTenantSuspendedRequest {
                tenant_id: "acme".to_string(),
                suspended: true,
            })
            .await
            .unwrap();
        let susp_err = acme_bt
            .report_build(sample_report("acme/app", BuildStatusProto::BuildStatusPassed))
            .await
            .unwrap_err();
        assert_eq!(susp_err.code(), Code::PermissionDenied);
        assert!(susp_err.message().contains("suspended"));

        assert_eq!(
            acme_bt
                .list_builds(ListBuildsRequest::default())
                .await
                .unwrap()
                .into_inner()
                .builds
                .len(),
            1
        );
        assert_eq!(
            acme_bt
                .get_build(GetBuildRequest {
                    tenant_id: None,
                    build_id: acme_build_id.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .summary
                .unwrap()
                .build_id,
            acme_build_id
        );

        // 7. 512 KiB max_decoding_message_size enforcement.
        let mut oversized = sample_report("acme/big", BuildStatusProto::BuildStatusFailed);
        oversized.spans[0].stderr_snippet = "x".repeat(600 * 1024);
        let oversized_err = globex_bt.report_build(oversized).await.unwrap_err();
        assert_eq!(oversized_err.code(), Code::OutOfRange);

        // 8. Per-tenant rate limit via CoordinatorState::with_auth_visibility_usage_and_builds.
        let rl_dir = TempDir::new().unwrap();
        let rl_cfg = CoordinatorConfig {
            multi_tenant: true,
            ..CoordinatorConfig::default()
        };
        let rl_tokens = TokenStore::open(&rl_dir.path().join("auth.db")).unwrap();
        let rl_acme = rl_tokens
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();
        let rl_globex = rl_tokens
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("globex".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "globex".to_string(),
            })
            .unwrap();
        let rl_cas = CasStore::open(
            rl_dir.path().join("cas"),
            CasKeyMode::DigestOnly,
            rl_cfg.cas_max_bytes,
        )
        .unwrap();
        let rl_ac = Arc::new(
            ActionCache::open(
                &rl_dir.path().join("ac.db"),
                rl_cfg.action_cache_max_entries,
                rl_cfg.action_cache_max_bytes,
            )
            .unwrap(),
        );
        let rl_vis = CasVisibilityStore::open(&rl_dir.path().join("vis.db")).unwrap();
        let rl_state = CoordinatorState::with_auth_visibility_usage_and_builds(
            rl_cas,
            rl_ac,
            rl_cfg,
            None,
            Some(rl_tokens),
            Some(rl_vis),
            UsageStore::in_memory(),
            BuildStore::in_memory_with_rate_limit(2.0, 0.0),
        );
        let rl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rl_addr = rl_listener.local_addr().unwrap();
        let _rl_guard = TaskAbortGuard(tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(rl_listener, rl_state).await;
        }));
        let rl_ch = Endpoint::from_shared(format!("http://{rl_addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut rl_acme_bt = BuildTelemetryServiceClient::new(InterceptedService::new(
            rl_ch.clone(),
            BearerAuthInterceptor::from_optional_token(Some(&rl_acme.plaintext_token)).unwrap(),
        ));
        let mut rl_globex_bt = BuildTelemetryServiceClient::new(InterceptedService::new(
            rl_ch,
            BearerAuthInterceptor::from_optional_token(Some(&rl_globex.plaintext_token)).unwrap(),
        ));

        rl_acme_bt
            .report_build(sample_report("acme/1", BuildStatusProto::BuildStatusPassed))
            .await
            .unwrap();
        rl_acme_bt
            .report_build(sample_report("acme/2", BuildStatusProto::BuildStatusPassed))
            .await
            .unwrap();
        assert_eq!(
            rl_acme_bt
                .report_build(sample_report("acme/3", BuildStatusProto::BuildStatusPassed))
                .await
                .unwrap_err()
                .code(),
            Code::ResourceExhausted
        );
        // Independent tenant bucket for globex still succeeds.
        rl_globex_bt
            .report_build(sample_report("globex/1", BuildStatusProto::BuildStatusPassed))
            .await
            .unwrap();

        // 9. Legacy single-tenant mode works under LEGACY_NAMESPACE.
        let legacy = spawn_test_coordinator().await;
        let mut legacy_bt = BuildTelemetryServiceClient::new(legacy.channel.clone());
        let leg_id = legacy_bt
            .report_build(sample_report("lan/app", BuildStatusProto::BuildStatusPassed))
            .await
            .unwrap()
            .into_inner()
            .build_id;
        let leg_list = legacy_bt
            .list_builds(ListBuildsRequest::default())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(leg_list.builds.len(), 1);
        assert_eq!(leg_list.builds[0].tenant_id, LEGACY_NAMESPACE);
        let leg_get = legacy_bt
            .get_build(GetBuildRequest {
                tenant_id: None,
                build_id: leg_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(leg_get.summary.unwrap().build_id, leg_id);
    }

    #[tokio::test]
    async fn proc_macro_cross_glibc_public_hit_and_fail_closed_newer_glibc() {
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.queue_wait_ms = 500;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();
        let pw_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "pw".to_string(),
            })
            .unwrap();
        let w1_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: Some("w1-".to_string()),
                quotas: None,
                expires_at_unix_secs: None,
                label: "w1".to_string(),
            })
            .unwrap();
        let w2_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: Some("w2-".to_string()),
                quotas: None,
                expires_at_unix_secs: None,
                label: "w2".to_string(),
            })
            .unwrap();

        let mk_exec = |tok: &crate::transport::AuthTokenSecret| {
            ExecutionServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                BearerAuthInterceptor::from_optional_token(Some(tok)).unwrap(),
            ))
        };
        let mk_cas = |tok: &crate::transport::AuthTokenSecret| {
            CasServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                BearerAuthInterceptor::from_optional_token(Some(tok)).unwrap(),
            ))
        };
        let mk_wrk = |tok: &crate::transport::AuthTokenSecret| {
            WorkerServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                BearerAuthInterceptor::from_optional_token(Some(tok)).unwrap(),
            ))
        };

        let mut acme_exec = mk_exec(&acme_tok.plaintext_token);
        let mut pw_exec = mk_exec(&pw_tok.plaintext_token);
        let mut pw_cas = mk_cas(&pw_tok.plaintext_token);
        let mut w1_cas = mk_cas(&w1_tok.plaintext_token);
        let mut w2_cas = mk_cas(&w2_tok.plaintext_token);
        let w1_wrk = mk_wrk(&w1_tok.plaintext_token);
        let w2_wrk = mk_wrk(&w2_tok.plaintext_token);

        let g231 = GlibcVersion {
            major: 2,
            minor: 31,
        };
        let g235 = GlibcVersion {
            major: 2,
            minor: 35,
        };
        let g239 = GlibcVersion {
            major: 2,
            minor: 39,
        };
        let g243 = GlibcVersion {
            major: 2,
            minor: 43,
        };

        let register_worker = |mut wrk: WorkerServiceClient<_>, id: String, glibc: GlibcVersion| async move {
            let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
            tx.send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: id,
                    cpu_cores: 1,
                    max_concurrent_jobs: 1,
                    toolchains: vec![sample_toolchain()],
                    glibc_version: Some(glibc),
                    auto_install_toolchains: false,
                    speed_score: 10.0,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: true,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: crate::config::SANDBOX_MODE_LINUX_NS.to_string(),
                    supports_manifest_dir_mount: false,
                    supports_out_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                })),
            })
            .await
            .unwrap();
            let mut stream = wrk
                .worker_session(ReceiverStream::new(rx))
                .await
                .unwrap()
                .into_inner();
            assert!(matches!(
                stream.message().await.unwrap().unwrap().msg,
                Some(coordinator_to_worker::Msg::Registered(_))
            ));
            (tx, stream)
        };

        let (w1_tx, mut w1_rx) = register_worker(w1_wrk, "w1-235".to_string(), g235).await;
        let (w2_tx, mut w2_rx) = register_worker(w2_wrk, "w2-243".to_string(), g243).await;

        let src_bytes = b"#[proc_macro] pub fn demo() {}".to_vec();
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
        pw_cas
            .upload_blob(tokio_stream::iter(
                encode_blob_chunks(&src_digest, &src_bytes).unwrap(),
            ))
            .await
            .unwrap();

        let make_pm_req = |max_g: GlibcVersion| {
            let mut req = sample_execute_request(
                vec![InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    digest: src_digest.clone(),
                    is_executable: false,
                    symlink_target: String::new(),
                }],
                None,
            );
            req.normalized_args = vec![
                "--crate-type".to_string(),
                "proc-macro".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ];
            req.link_mode = LinkMode::WorkerNativeLibc as i32;
            req.max_worker_glibc = Some(max_g);
            req
        };

        let pm_req_235 = make_pm_req(g235);
        let pm_req_239 = make_pm_req(g239);
        let pm_req_243 = make_pm_req(g243);
        let pm_key = compute_action_key(&pm_req_235);
        assert_eq!(compute_action_key(&pm_req_239), pm_key);
        assert_eq!(compute_action_key(&pm_req_243), pm_key);

        // 1. Concurrent race: request A (max 2.35 -> w1-235) and request B (max 2.43 -> w2-243).
        //    w1-235 finishes FIRST with linked_glibc=2.35; w2-243 finishes SECOND with linked_glibc=2.43.
        //    Monotonic guard must preserve 2.35!
        let mut s_235 = pw_exec
            .execute(pm_req_235.clone())
            .await
            .unwrap()
            .into_inner();
        let aj_1 = match tokio::time::timeout(Duration::from_secs(2), w1_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on w1-235, got {other:?}"),
        };

        let mut pw_exec_2 = mk_exec(&pw_tok.plaintext_token);
        let mut s_243 = pw_exec_2
            .execute(pm_req_243.clone())
            .await
            .unwrap()
            .into_inner();
        let aj_2 = match tokio::time::timeout(Duration::from_secs(2), w2_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob on w2-243, got {other:?}"),
        };

        let out_235 = b"libpm-glibc-2.35.so".to_vec();
        let out_235_digest = blake3::hash(&out_235).to_hex().to_string();
        w1_cas
            .upload_blob(tokio_stream::iter(
                encode_blob_chunks(&out_235_digest, &out_235).unwrap(),
            ))
            .await
            .unwrap();
        w1_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: aj_1.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libpm.so".to_string(),
                            digest: out_235_digest.clone(),
                            size_bytes: out_235.len() as u64,
                            is_executable: true,
                        }],
                        linked_glibc: Some(g235),
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 10,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_235).await,
            execute_event::Event::Completed(r) if r.linked_glibc == Some(g235)
        ));

        let out_243 = b"libpm-glibc-2.43.so".to_vec();
        let out_243_digest = blake3::hash(&out_243).to_hex().to_string();
        w2_cas
            .upload_blob(tokio_stream::iter(
                encode_blob_chunks(&out_243_digest, &out_243).unwrap(),
            ))
            .await
            .unwrap();
        w2_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: aj_2.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libpm.so".to_string(),
                            digest: out_243_digest,
                            size_bytes: out_243.len() as u64,
                            is_executable: true,
                        }],
                        linked_glibc: Some(g243),
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 10,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_terminal_event(&mut s_243).await,
            execute_event::Event::Completed(r) if r.linked_glibc == Some(g243)
        ));

        let stored = coord
            .state
            .action_cache
            .get_in(PUBLIC_NAMESPACE, &pm_key)
            .unwrap()
            .expect("public AC entry must exist");
        assert_eq!(stored.linked_glibc, Some(g235));
        assert_eq!(stored.outputs[0].digest, out_235_digest);

        // 2. Tenant (`acme`) with max_worker_glibc = 2.35, 2.39, 2.43 all hit PUBLIC_NAMESPACE's 2.35 entry.
        for max_g in [g235, g239, g243] {
            let hit = acme_exec
                .get_action_result(GetActionResultRequest {
                    action_key: pm_key.clone(),
                    secondary_action_key: None,
                    omit_output_blobs: false,
                    session_id: String::new(),
                    max_worker_glibc: Some(max_g),
                    bitcode_action_key: None,
                    is_linked_binary: false,
                })
                .await
                .unwrap()
                .into_inner();
            assert!(hit.hit, "glibc {max_g:?} must hit 2.35 public proc-macro");
            let res = hit.result.unwrap();
            assert_eq!(res.linked_glibc, Some(g235));
            assert_eq!(res.outputs[0].digest, out_235_digest);
        }

        // 3. Fail-closed: tenant with older max_worker_glibc = 2.31 misses and does NOT delete the 2.35 entry.
        let miss_231 = acme_exec
            .get_action_result(GetActionResultRequest {
                action_key: pm_key.clone(),
                secondary_action_key: None,
                omit_output_blobs: false,
                session_id: String::new(),
                max_worker_glibc: Some(g231),
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!miss_231.hit, "glibc 2.31 must miss 2.35 proc-macro");
        assert_eq!(
            coord
                .state
                .action_cache
                .get_in(PUBLIC_NAMESPACE, &pm_key)
                .unwrap()
                .unwrap()
                .linked_glibc,
            Some(g235)
        );

        drop(w1_tx);
        drop(w2_tx);
    }

    #[tokio::test]
    async fn c_action_cache_prewarmer_write_and_tenant_public_fallback_including_stale_private() {
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.allow_client_c_cache_writes = true;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();
        let globex_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("globex".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "globex".to_string(),
            })
            .unwrap();
        let pw_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "pw".to_string(),
            })
            .unwrap();

        let mk_exec = |tok: &crate::transport::AuthTokenSecret| {
            ExecutionServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                BearerAuthInterceptor::from_optional_token(Some(tok)).unwrap(),
            ))
        };
        let mut acme_exec = mk_exec(&acme_tok.plaintext_token);
        let mut globex_exec = mk_exec(&globex_tok.plaintext_token);
        let mut pw_exec = mk_exec(&pw_tok.plaintext_token);

        let obj_bytes = b"prewarmed-c-object-elf".to_vec();
        let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
        let c_key = blake3::hash(b"public-c-cache-key").to_hex().to_string();
        let pub_c_result = CObjectResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            object_file: Some(OutputFile {
                rel_path: "foo.o".to_string(),
                digest: obj_digest.clone(),
                size_bytes: obj_bytes.len() as u64,
                is_executable: false,
            }),
        };

        // 1. Prewarmer writes C object into PUBLIC_NAMESPACE via PutCObjectResult with inline_object.
        assert!(
            pw_exec
                .put_c_object_result(PutCObjectResultRequest {
                    cache_key: c_key.clone(),
                    result: Some(pub_c_result.clone()),
                    inline_object: Some(InlineBlob {
                        digest: obj_digest.clone(),
                        data: obj_bytes.clone(),
                        is_zstd: false,
                        raw_len: obj_bytes.len() as u64,
                    }),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );

        // Prewarmer itself reads it back from PUBLIC_NAMESPACE.
        let pw_get = pw_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(pw_get.hit);
        assert_eq!(pw_get.result, Some(pub_c_result.clone()));

        // 2. Tenant (`acme`) with no private entry falls back to PUBLIC_NAMESPACE.
        let acme_get = acme_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_key.clone(),
                session_id: "acme-sess-1".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(acme_get.hit);
        assert_eq!(acme_get.result, Some(pub_c_result.clone()));
        assert_eq!(acme_get.inline_object.unwrap().data, obj_bytes);

        // 3. Tenant (`globex`) with a stale/missing-CAS private row deletes the stale private row
        //    and STILL falls back to PUBLIC_NAMESPACE to hit Prewarmer's public entry!
        let missing_digest = blake3::hash(b"stale-missing-c-obj").to_hex().to_string();
        let stale_private = CObjectResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            object_file: Some(OutputFile {
                rel_path: "stale.o".to_string(),
                digest: missing_digest,
                size_bytes: 99,
                is_executable: false,
            }),
        };
        coord
            .state
            .action_cache
            .put_c_object_in("globex", &c_key, &stale_private)
            .unwrap();
        let globex_get = globex_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            globex_get.hit,
            "globex must fall back to PUBLIC_NAMESPACE after deleting stale private C-AC row"
        );
        assert_eq!(globex_get.result, Some(pub_c_result));
        assert!(
            coord
                .state
                .action_cache
                .get_c_object_in("globex", &c_key)
                .unwrap()
                .is_none()
        );

        // 4. Private tenant C-AC entries remain isolated (globex must NOT see acme's private entry).
        let priv_bytes = b"acme-private-c-object".to_vec();
        let priv_digest = blake3::hash(&priv_bytes).to_hex().to_string();
        let priv_key = blake3::hash(b"acme-private-c-key").to_hex().to_string();
        assert!(
            acme_exec
                .put_c_object_result(PutCObjectResultRequest {
                    cache_key: priv_key.clone(),
                    result: Some(CObjectResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        object_file: Some(OutputFile {
                            rel_path: "priv.o".to_string(),
                            digest: priv_digest.clone(),
                            size_bytes: priv_bytes.len() as u64,
                            is_executable: false,
                        }),
                    }),
                    inline_object: Some(InlineBlob {
                        digest: priv_digest,
                        data: priv_bytes,
                        is_zstd: false,
                        raw_len: 21,
                    }),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        let globex_priv = globex_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: priv_key,
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!globex_priv.hit);
    }

    #[tokio::test]
    async fn prewarm_service_rbac_blocks_tenant_and_worker_allows_prewarmer_and_admin() {
        use crate::coordinator::prewarm::PrewarmSpec;
        use crate::proto::prewarm_service_client::PrewarmServiceClient;
        use crate::transport::BearerAuthInterceptor;
        use tonic::Code;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
        })
        .await;
        let token_store = coord.state.auth_store.as_ref().unwrap();

        let admin_tok = token_store
            .create_token(CreateTokenParams {
                role: AuthRole::Admin,
                tenant_id: None,
                allowed_pools: Vec::new(),
                worker_id_prefix: None,
                label: "admin".to_string(),
                expires_at_unix_secs: None,
                quotas: None,
            })
            .unwrap()
            .plaintext_token;
        let pw_tok = token_store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: Vec::new(),
                worker_id_prefix: None,
                label: "pw".to_string(),
                expires_at_unix_secs: None,
                quotas: None,
            })
            .unwrap()
            .plaintext_token;
        let tenant_tok = token_store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: Vec::new(),
                worker_id_prefix: None,
                label: "acme".to_string(),
                expires_at_unix_secs: None,
                quotas: None,
            })
            .unwrap()
            .plaintext_token;
        let worker_tok = token_store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: Vec::new(),
                worker_id_prefix: None,
                label: "worker".to_string(),
                expires_at_unix_secs: None,
                quotas: None,
            })
            .unwrap()
            .plaintext_token;

        coord
            .state
            .prewarm_queue
            .record_miss(
                &PrewarmSpec {
                    crate_name: "serde".to_string(),
                    crate_version: "1.0.219".to_string(),
                    rustc_release: "1.99.1".to_string(),
                    target_triple: "x86_64-unknown-linux-gnu".to_string(),
                    profile_preset: "dev".to_string(),
                    features: vec!["derive".to_string()],
                },
                1_200,
            )
            .unwrap();

        let client_for = |tok: &crate::transport::AuthTokenSecret| {
            let interceptor = BearerAuthInterceptor::from_optional_token(Some(tok)).unwrap();
            PrewarmServiceClient::new(InterceptedService::new(coord.channel.clone(), interceptor))
        };

        // Tenant and Worker are denied on all 3 PrewarmService RPCs.
        for tok in [&tenant_tok, &worker_tok] {
            let mut cli = client_for(tok);
            let err1 = cli
                .lease_prewarm_specs(LeasePrewarmSpecsRequest {
                    limit: 4,
                    lease_secs: 60,
                    worker_id: "pw-1".to_string(),
                    rustc_releases: vec![],
                    target_triples: vec![],
                })
                .await
                .unwrap_err();
            assert_eq!(err1.code(), Code::PermissionDenied);

            let err2 = cli
                .report_prewarm_result(ReportPrewarmResultRequest {
                    spec_hash: "abc".to_string(),
                    worker_id: "pw-1".to_string(),
                    outcome: PrewarmReportOutcomeProto::PrewarmOutcomeCompleted as i32,
                    error_message: String::new(),
                    compile_ms: 500,
                })
                .await
                .unwrap_err();
            assert_eq!(err2.code(), Code::PermissionDenied);

            let err3 = cli
                .get_prewarm_stats(GetPrewarmStatsRequest {})
                .await
                .unwrap_err();
            assert_eq!(err3.code(), Code::PermissionDenied);
        }

        // Admin can read stats and lease/report; Prewarmer can lease and report and read stats.
        let mut admin_cli = client_for(&admin_tok);
        let st_admin = admin_cli
            .get_prewarm_stats(GetPrewarmStatsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(st_admin.pending_count, 1);

        let mut pw_cli = client_for(&pw_tok);
        let leased = pw_cli
            .lease_prewarm_specs(LeasePrewarmSpecsRequest {
                limit: 4,
                lease_secs: 60,
                worker_id: "pw-1".to_string(),
                rustc_releases: vec![],
                target_triples: vec![],
            })
            .await
            .unwrap()
            .into_inner()
            .specs;
        assert_eq!(leased.len(), 1);
        assert_eq!(leased[0].crate_name, "serde");

        let rep = pw_cli
            .report_prewarm_result(ReportPrewarmResultRequest {
                spec_hash: leased[0].spec_hash.clone(),
                worker_id: "pw-1".to_string(),
                outcome: PrewarmReportOutcomeProto::PrewarmOutcomeCompleted as i32,
                error_message: String::new(),
                compile_ms: 1_100,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(rep.accepted);

        let st_after = pw_cli
            .get_prewarm_stats(GetPrewarmStatsRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(st_after.completed_count, 1);
        assert_eq!(st_after.pending_count, 0);
    }

    #[test]
    fn validate_input_manifest_accepts_darwin_two_mount_and_rejects_mixed_layouts() {
        let d1 = blake3::hash(b"sdk").to_hex().to_string();
        let d2 = blake3::hash(b"meta").to_hex().to_string();
        let d3 = blake3::hash(b"ext").to_hex().to_string();
        let d4 = blake3::hash(b"sysroot").to_hex().to_string();

        let tree_entry = |path: &str, digest: &str| InputFile {
            canonical_path: path.to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: digest.to_string(),
            symlink_target: String::new(),
        };
        let reg_entry = |path: &str, digest: &str| InputFile {
            canonical_path: path.to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: digest.to_string(),
            symlink_target: String::new(),
        };
        let sym_entry = |path: &str| InputFile {
            canonical_path: path.to_string(),
            kind: InputKind::Symlink as i32,
            is_executable: false,
            digest: String::new(),
            symlink_target: "other".to_string(),
        };

        let darwin_target = "aarch64-apple-darwin";
        let linux_target = "x86_64-unknown-linux-gnu";
        let vsys_mode = LinkMode::ClientVirtualSysroot as i32;
        let none_mode = LinkMode::None as i32;

        // Valid Darwin two-mount without ext
        assert!(validate_input_manifest(
            &[
                tree_entry("sysroot/sdk", &d1),
                reg_entry("sysroot/metadata.json", &d2),
            ],
            vsys_mode,
            darwin_target,
        )
        .is_ok());

        // Valid Darwin two-mount with optional sysroot/ext
        assert!(validate_input_manifest(
            &[
                tree_entry("sysroot/sdk", &d1),
                reg_entry("sysroot/metadata.json", &d2),
                tree_entry("sysroot/ext", &d3),
            ],
            vsys_mode,
            darwin_target,
        )
        .is_ok());

        // Valid Linux single-mount
        assert!(validate_input_manifest(&[tree_entry("sysroot", &d4)], vsys_mode, linux_target).is_ok());

        // Darwin missing sysroot/metadata.json -> Err
        assert!(validate_input_manifest(&[tree_entry("sysroot/sdk", &d1)], vsys_mode, darwin_target).is_err());

        // Darwin missing sysroot/sdk -> Err
        assert!(validate_input_manifest(
            &[
                reg_entry("sysroot/metadata.json", &d2),
                tree_entry("sysroot/ext", &d3),
            ],
            vsys_mode,
            darwin_target,
        )
        .is_err());

        // Duplicate sysroot/metadata.json -> Err
        assert!(validate_input_manifest(
            &[
                tree_entry("sysroot/sdk", &d1),
                reg_entry("sysroot/metadata.json", &d2),
                reg_entry("sysroot/metadata.json", &d3),
            ],
            vsys_mode,
            darwin_target,
        )
        .is_err());

        // Symlink sysroot/metadata.json -> Err
        assert!(validate_input_manifest(
            &[
                tree_entry("sysroot/sdk", &d1),
                sym_entry("sysroot/metadata.json"),
            ],
            vsys_mode,
            darwin_target,
        )
        .is_err());

        // Darwin rejects single-mount "sysroot"
        assert!(validate_input_manifest(&[tree_entry("sysroot", &d4)], vsys_mode, darwin_target).is_err());

        // Mixed layouts ("sysroot" + "sysroot/sdk" or "sysroot/ext") -> Err
        assert!(validate_input_manifest(
            &[
                tree_entry("sysroot", &d4),
                tree_entry("sysroot/sdk", &d1),
                reg_entry("sysroot/metadata.json", &d2),
            ],
            vsys_mode,
            darwin_target,
        )
        .is_err());
        assert!(validate_input_manifest(
            &[tree_entry("sysroot", &d4), tree_entry("sysroot/ext", &d3)],
            vsys_mode,
            linux_target,
        )
        .is_err());

        // Linux rejects Darwin two-mount paths
        assert!(validate_input_manifest(
            &[
                tree_entry("sysroot/sdk", &d1),
                reg_entry("sysroot/metadata.json", &d2),
            ],
            vsys_mode,
            linux_target,
        )
        .is_err());

        // Non-ClientVirtualSysroot rejects Darwin two-mount paths
        assert!(validate_input_manifest(
            &[
                tree_entry("sysroot/sdk", &d1),
                reg_entry("sysroot/metadata.json", &d2),
            ],
            none_mode,
            darwin_target,
        )
        .is_err());
        assert!(validate_input_manifest(
            &[reg_entry("sysroot/metadata.json", &d2)],
            none_mode,
            darwin_target,
        )
        .is_err());

        // Bidirectional collision: Regular or Symlink at "sysroot" collides with "sysroot/sdk"
        assert!(validate_input_manifest(
            &[
                reg_entry("sysroot", &d4),
                tree_entry("sysroot/sdk", &d1),
                reg_entry("sysroot/metadata.json", &d2),
            ],
            vsys_mode,
            darwin_target,
        )
        .is_err());
        assert!(validate_input_manifest(
            &[
                sym_entry("sysroot"),
                tree_entry("sysroot/sdk", &d1),
                reg_entry("sysroot/metadata.json", &d2),
            ],
            vsys_mode,
            darwin_target,
        )
        .is_err());
    }

    #[tokio::test]
    async fn execute_c_uses_tenant_private_remote_key_and_rejects_unverified_blob_provenance() {
        use crate::proto::ClangToolchainInfo;
        use crate::proto::execution_service_client::ExecutionServiceClient;
        use crate::proto::worker_service_client::WorkerServiceClient;
        use crate::transport::BearerAuthInterceptor;
        use tonic::Code;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.require_sandboxed_workers = Some(true);
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let worker_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "w".to_string(),
            })
            .unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();
        let globex_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("globex".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "globex".to_string(),
            })
            .unwrap();
        let pw_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "pw".to_string(),
            })
            .unwrap();

        let mk_exec = |tok: &crate::transport::AuthTokenSecret| {
            ExecutionServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                BearerAuthInterceptor::from_optional_token(Some(tok)).unwrap(),
            ))
        };
        let mut acme_exec = mk_exec(&acme_tok.plaintext_token);
        let mut globex_exec = mk_exec(&globex_tok.plaintext_token);
        let mut pw_exec = mk_exec(&pw_tok.plaintext_token);

        let worker_clang = ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "Ubuntu clang version 19.1.7".to_string(),
            supported_targets: vec!["aarch64-apple-darwin".to_string()],
            supported_languages: vec!["c".to_string()],
        };

        let mut worker_client = WorkerServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            BearerAuthInterceptor::from_optional_token(Some(&worker_tok.plaintext_token)).unwrap(),
        ));
        let (w_tx, w_rx) = mpsc::channel(16);
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(
                crate::proto::WorkerRegister {
                    worker_id: "w-clang-1".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: Vec::new(),
                    glibc_version: None,
                    auto_install_toolchains: false,
                    speed_score: 5.0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: true,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: crate::config::SANDBOX_MODE_LINUX_NS.to_string(),
                    supports_manifest_dir_mount: false,
                    supports_out_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: Some(worker_clang.clone()),
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                },
            )),
        })
        .await
        .unwrap();
        let mut w_stream = worker_client
            .worker_session(ReceiverStream::new(w_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            w_stream.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));

        let pp_bytes = b"# 1 \"foo.c\"\nint foo(void) { return 42; }\n".to_vec();
        let pp_digest = blake3::hash(&pp_bytes).to_hex().to_string();
        let base_req = ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "aarch64-apple-darwin".to_string(),
            deployment_target: "14.0".to_string(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: pp_digest.clone(),
            preprocessed_size_bytes: pp_bytes.len() as u64,
            inline_preprocessed: Some(InlineBlob {
                digest: pp_digest.clone(),
                data: pp_bytes.clone(),
                is_zstd: false,
                raw_len: pp_bytes.len() as u64,
            }),
            output_rel_path: "foo.o".to_string(),
            no_cache: false,
            session_id: "sess-1".to_string(),
            local_idle_slots: 0,
            prefer_remote_queue: true,
        };

        // 1. Prewarmer is forbidden from calling ExecuteC (D13-7).
        let pw_err = pw_exec.execute_c(base_req.clone()).await.unwrap_err();
        assert_eq!(pw_err.code(), Code::PermissionDenied);

        // 2. Unverified worker output provenance (CAS blob exists from another tenant, never uploaded
        //    by worker) must be rejected without granting visibility or caching.
        let rogue_bytes = b"globex-secret-object".to_vec();
        let rogue_digest = coord
            .state
            .cas
            .put_bytes(None, false, &rogue_bytes, Duration::from_secs(60))
            .unwrap();
        if let Some(ref vis) = coord.state.cas_visibility {
            vis.record_blob("globex", &rogue_digest, rogue_bytes.len() as u64)
                .unwrap();
        }
        let w_tx_unverified = w_tx.clone();
        let rogue_digest_c = rogue_digest.clone();
        let rogue_len = rogue_bytes.len() as u64;
        let worker_task_1 = tokio::spawn(async move {
            let assign = match w_stream.message().await.unwrap().unwrap().msg {
                Some(coordinator_to_worker::Msg::AssignCJob(a)) => a,
                other => panic!("expected AssignCJob, got {other:?}"),
            };
            w_tx_unverified
                .send(WorkerToCoordinator {
                    msg: Some(worker_to_coordinator::Msg::CJobCompleted(
                        crate::proto::CJobCompleted {
                            job_id: assign.job_id,
                            result: Some(CObjectResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                object_file: Some(OutputFile {
                                    rel_path: "foo.o".to_string(),
                                    digest: rogue_digest_c,
                                    size_bytes: rogue_len,
                                    is_executable: false,
                                }),
                            }),
                            duration_ms: 5,
                            inline_object: None,
                            embeds_canonical_path: false,
                        },
                    )),
                })
                .await
                .unwrap();
            w_stream
        });

        let resp_unverified = acme_exec
            .execute_c(base_req.clone())
            .await
            .unwrap()
            .into_inner();
        let mut w_stream = worker_task_1.await.unwrap();
        assert_eq!(resp_unverified.fallback_reason, "unverified_worker_output");
        assert!(!is_digest_visible_to(&coord.state, "acme", &rogue_digest));
        let remote_key = compute_remote_c_action_key(&base_req, &worker_clang);
        assert!(
            coord
                .state
                .action_cache
                .get_c_object_in("acme", &remote_key)
                .unwrap()
                .is_none()
        );

        // 3. Valid inline_object succeeds, populates ONLY acme's private c_action_cache (never
        //    PUBLIC_NAMESPACE), and hits on second acme call without dispatching to worker.
        let valid_obj_bytes = b"\xcf\xfa\xed\xfe-fake-macho-object".to_vec();
        let valid_obj_digest = blake3::hash(&valid_obj_bytes).to_hex().to_string();
        let valid_obj_len = valid_obj_bytes.len() as u64;
        let w_tx_valid = w_tx.clone();
        let valid_digest_c = valid_obj_digest.clone();
        let valid_bytes_c = valid_obj_bytes.clone();
        let jobs_executed = Arc::new(AtomicU64::new(0));
        let jobs_executed_w = Arc::clone(&jobs_executed);
        let worker_loop = tokio::spawn(async move {
            while let Ok(Some(msg)) = w_stream.message().await {
                if let Some(coordinator_to_worker::Msg::AssignCJob(a)) = msg.msg {
                    jobs_executed_w.fetch_add(1, Ordering::Relaxed);
                    w_tx_valid
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::CJobCompleted(
                                crate::proto::CJobCompleted {
                                    job_id: a.job_id,
                                    result: Some(CObjectResult {
                                        exit_code: 0,
                                        stdout: Vec::new(),
                                        stderr: Vec::new(),
                                        object_file: Some(OutputFile {
                                            rel_path: "foo.o".to_string(),
                                            digest: valid_digest_c.clone(),
                                            size_bytes: valid_obj_len,
                                            is_executable: false,
                                        }),
                                    }),
                                    duration_ms: 17,
                                    inline_object: Some(InlineBlob {
                                        digest: valid_digest_c.clone(),
                                        data: valid_bytes_c.clone(),
                                        is_zstd: false,
                                        raw_len: valid_obj_len,
                                    }),
                                    embeds_canonical_path: false,
                                },
                            )),
                        })
                        .await
                        .unwrap();
                }
            }
        });

        let acme_resp_1 = acme_exec
            .execute_c(base_req.clone())
            .await
            .unwrap()
            .into_inner();
        assert!(!acme_resp_1.cache_hit);
        assert_eq!(acme_resp_1.fallback_reason, "");
        assert_eq!(acme_resp_1.worker_clang_version, "19.1.7");
        assert_eq!(acme_resp_1.inline_object.unwrap().data, valid_obj_bytes);
        assert_eq!(jobs_executed.load(Ordering::Relaxed), 1);
        assert!(
            coord
                .state
                .action_cache
                .get_c_object_in(PUBLIC_NAMESPACE, &remote_key)
                .unwrap()
                .is_none(),
            "ExecuteC must never write to PUBLIC_NAMESPACE"
        );

        let acme_resp_2 = acme_exec
            .execute_c(base_req.clone())
            .await
            .unwrap()
            .into_inner();
        assert!(acme_resp_2.cache_hit);
        assert_eq!(acme_resp_2.inline_object.unwrap().data, valid_obj_bytes);
        assert_eq!(jobs_executed.load(Ordering::Relaxed), 1);

        // 4. Cross-tenant CAS + AC isolation: globex cannot reference acme's preprocessed blob
        //    without uploading it, and even with inline_preprocessed must NOT hit acme's cache.
        let globex_no_inline = globex_exec
            .execute_c(ExecuteCRequest {
                inline_preprocessed: None,
                ..base_req.clone()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(globex_no_inline.fallback_reason, "missing_preprocessed_blob");

        let globex_with_inline = globex_exec
            .execute_c(base_req)
            .await
            .unwrap()
            .into_inner();
        assert!(!globex_with_inline.cache_hit);
        assert_eq!(globex_with_inline.fallback_reason, "");
        assert_eq!(jobs_executed.load(Ordering::Relaxed), 2);

        drop(w_tx);
        let _ = worker_loop.await;
    }

    #[tokio::test]
    async fn execute_c_client_drop_cancels_in_flight_worker_job() {
        use crate::proto::ClangToolchainInfo;
        use crate::proto::execution_service_client::ExecutionServiceClient;
        use crate::proto::worker_service_client::WorkerServiceClient;
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.require_sandboxed_workers = Some(true);
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let worker_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "w".to_string(),
            })
            .unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();

        let mut worker_client = WorkerServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            BearerAuthInterceptor::from_optional_token(Some(&worker_tok.plaintext_token)).unwrap(),
        ));
        let (w_tx, w_rx) = mpsc::channel(16);
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(
                crate::proto::WorkerRegister {
                    worker_id: "w-clang-drop".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: Vec::new(),
                    glibc_version: None,
                    auto_install_toolchains: false,
                    speed_score: 5.0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: true,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: crate::config::SANDBOX_MODE_LINUX_NS.to_string(),
                    supports_manifest_dir_mount: false,
                    supports_out_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: Some(ClangToolchainInfo {
                        clang_version: "19.1.7".to_string(),
                        version_banner: "Ubuntu clang version 19.1.7".to_string(),
                        supported_targets: vec!["aarch64-apple-darwin".to_string()],
                        supported_languages: vec!["c".to_string()],
                    }),
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                },
            )),
        })
        .await
        .unwrap();
        let mut w_stream = worker_client
            .worker_session(ReceiverStream::new(w_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            w_stream.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));

        let pp_bytes = b"int slow_tu(void) { return 1; }\n".to_vec();
        let pp_digest = blake3::hash(&pp_bytes).to_hex().to_string();
        let req = ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "aarch64-apple-darwin".to_string(),
            deployment_target: "14.0".to_string(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: pp_digest.clone(),
            preprocessed_size_bytes: pp_bytes.len() as u64,
            inline_preprocessed: Some(InlineBlob {
                digest: pp_digest,
                data: pp_bytes.clone(),
                is_zstd: false,
                raw_len: pp_bytes.len() as u64,
            }),
            output_rel_path: "slow.o".to_string(),
            no_cache: true,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: true,
        };

        let mut acme_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            BearerAuthInterceptor::from_optional_token(Some(&acme_tok.plaintext_token)).unwrap(),
        ));
        let client_task = tokio::spawn(async move { acme_exec.execute_c(req).await });

        let assigned_job_id = match tokio::time::timeout(Duration::from_secs(3), w_stream.message())
            .await
            .expect("timed out waiting for AssignCJob")
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignCJob(a)) => a.job_id,
            other => panic!("expected AssignCJob, got {other:?}"),
        };
        assert_eq!(coord.state.tenant_active_job_count("acme"), 1);

        // Abort the unary ExecuteC client RPC mid-flight -> server future drops -> CancelCJobOnDrop
        // calls cancel_job_sync -> worker receives CancelJob and tenant active slot is released.
        client_task.abort();
        let _ = client_task.await;

        match tokio::time::timeout(Duration::from_secs(3), w_stream.message())
            .await
            .expect("timed out waiting for CancelJob after client disconnect")
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::CancelJob(cancel)) => {
                assert_eq!(cancel.job_id, assigned_job_id);
                assert_eq!(cancel.reason, "client disconnected");
            }
            other => panic!("expected CancelJob, got {other:?}"),
        }
        assert_eq!(coord.state.tenant_active_job_count("acme"), 0);
        drop(w_tx);
    }

    #[tokio::test]
    async fn admin_list_and_drain_workers_auth_matrix() {
        use crate::proto::admin_service_client::AdminServiceClient;
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        // 1. Legacy coordinator: Legacy caller succeeds on ListWorkers/DrainWorker,
        // while CreateToken/ListTokens still fail with FailedPrecondition.
        let legacy_coord = spawn_test_coordinator().await;
        let (_legacy_w_tx, mut legacy_w_rx) =
            connect_mock_worker(legacy_coord.channel.clone(), "w-legacy-1", None).await;
        let mut legacy_admin = AdminServiceClient::new(legacy_coord.channel.clone());

        let legacy_list = legacy_admin
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(legacy_list.workers.len(), 1);
        assert_eq!(legacy_list.workers[0].worker_id, "w-legacy-1");
        assert!(!legacy_list.workers[0].draining);

        let empty_err = legacy_admin
            .drain_worker(DrainWorkerRequest {
                worker_id: "   ".to_string(),
            })
            .await
            .unwrap_err();
        assert_eq!(empty_err.code(), Code::InvalidArgument);

        let absent = legacy_admin
            .drain_worker(DrainWorkerRequest {
                worker_id: "w-missing".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!absent.found);
        assert!(!absent.draining);
        assert_eq!(absent.active_jobs, 0);
        assert_eq!(absent.active_bitcode_tasks, 0);

        let legacy_drain = legacy_admin
            .drain_worker(DrainWorkerRequest {
                worker_id: "w-legacy-1".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(legacy_drain.found);
        assert!(legacy_drain.draining);
        match tokio::time::timeout(Duration::from_secs(2), legacy_w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::Drain(_)) => {}
            other => panic!("expected Drain signal on legacy worker, got {other:?}"),
        }

        let create_err = legacy_admin
            .create_token(CreateTokenRequest {
                role: TokenRole::Tenant as i32,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(create_err.code(), Code::FailedPrecondition);
        let list_tok_err = legacy_admin
            .list_tokens(ListTokensRequest {
                include_revoked: false,
                tenant_id: None,
                role: None,
            })
            .await
            .unwrap_err();
        assert_eq!(list_tok_err.code(), Code::FailedPrecondition);

        // 2. Multi-tenant coordinator: Admin succeeds; Tenant/Worker/Prewarmer -> PermissionDenied.
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.require_sandboxed_workers = Some(false);
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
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
            .unwrap();
        let tenant_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "tenant".to_string(),
            })
            .unwrap();
        let prewarmer_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "prewarmer".to_string(),
            })
            .unwrap();
        let worker_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "worker".to_string(),
            })
            .unwrap();

        let interceptor_for = |secret: &crate::transport::AuthTokenSecret| {
            BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap()
        };

        // Connect a worker so Admin ListWorkers/DrainWorker observe a live entry.
        let mut wrk_cli = WorkerServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&worker_tok.plaintext_token),
        ));
        let (w_tx, w_rx) = mpsc::channel::<WorkerToCoordinator>(8);
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "w-mt-auth-1".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![sample_toolchain()],
                tenant_pool: "default".to_string(),
                sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let mut w_stream = wrk_cli
            .worker_session(ReceiverStream::new(w_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            w_stream.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));

        for (role_name, secret) in [
            ("Tenant", &tenant_tok.plaintext_token),
            ("Prewarmer", &prewarmer_tok.plaintext_token),
            ("Worker", &worker_tok.plaintext_token),
        ] {
            let mut adm = AdminServiceClient::new(InterceptedService::new(
                coord.channel.clone(),
                interceptor_for(secret),
            ));
            let list_err = adm.list_workers(ListWorkersRequest {}).await.unwrap_err();
            assert_eq!(
                list_err.code(),
                Code::PermissionDenied,
                "{role_name} must get PermissionDenied on ListWorkers"
            );
            let drain_err = adm
                .drain_worker(DrainWorkerRequest {
                    worker_id: "w-mt-auth-1".to_string(),
                })
                .await
                .unwrap_err();
            assert_eq!(
                drain_err.code(),
                Code::PermissionDenied,
                "{role_name} must get PermissionDenied on DrainWorker"
            );
        }

        let mut mt_admin = AdminServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&admin_tok.plaintext_token),
        ));
        let mt_list = mt_admin
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(mt_list.workers.len(), 1);
        assert_eq!(mt_list.workers[0].worker_id, "w-mt-auth-1");

        let mt_empty = mt_admin
            .drain_worker(DrainWorkerRequest {
                worker_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(mt_empty.code(), Code::InvalidArgument);

        let mt_unknown = mt_admin
            .drain_worker(DrainWorkerRequest {
                worker_id: "does-not-exist".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!mt_unknown.found);
        assert!(!mt_unknown.draining);

        let mt_drain = mt_admin
            .drain_worker(DrainWorkerRequest {
                worker_id: "w-mt-auth-1".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(mt_drain.found);
        assert!(mt_drain.draining);
        match tokio::time::timeout(Duration::from_secs(2), w_stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::Drain(_)) => {}
            other => panic!("expected Drain signal on multi-tenant worker, got {other:?}"),
        }

        drop(w_tx);
    }

    #[tokio::test]
    async fn serve_coordinator_graceful_shutdown_flushes_active_compile_ms() {
        use crate::proto::ClangToolchainInfo;
        use crate::proto::execution_service_client::ExecutionServiceClient;
        use crate::proto::worker_service_client::WorkerServiceClient;
        use crate::transport::BearerAuthInterceptor;
        use tonic::service::interceptor::InterceptedService;

        let dir = TempDir::new().unwrap();
        let mut config = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        config.coordinator.multi_tenant = true;
        config.coordinator.require_sandboxed_workers = Some(true);
        let state = CoordinatorState::open(&config).unwrap();
        let store = state.auth_store.as_ref().unwrap();

        let trial_quotas = TenantQuotas {
            max_active_compile_ms: Some(60_000),
            trial_expires_at_unix_secs: Some(u64::MAX / 4),
            ..TenantQuotas::starter()
        };
        store.update_tenant_quotas("acme", trial_quotas).unwrap();
        let worker_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "w".to_string(),
            })
            .unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            serve_coordinator_on_listener_with_shutdown(listener, server_state, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let channel = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut worker_client = WorkerServiceClient::new(InterceptedService::new(
            channel.clone(),
            BearerAuthInterceptor::from_optional_token(Some(&worker_tok.plaintext_token)).unwrap(),
        ));
        let (w_tx, w_rx) = mpsc::channel(16);
        w_tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(
                crate::proto::WorkerRegister {
                    worker_id: "w-shutdown-flush".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: Vec::new(),
                    glibc_version: None,
                    auto_install_toolchains: false,
                    speed_score: 5.0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: true,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: crate::config::SANDBOX_MODE_LINUX_NS.to_string(),
                    supports_manifest_dir_mount: false,
                    supports_out_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: Some(ClangToolchainInfo {
                        clang_version: "19.1.7".to_string(),
                        version_banner: "Ubuntu clang version 19.1.7".to_string(),
                        supported_targets: vec!["aarch64-apple-darwin".to_string()],
                        supported_languages: vec!["c".to_string()],
                    }),
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                },
            )),
        })
        .await
        .unwrap();
        let mut w_stream = worker_client
            .worker_session(ReceiverStream::new(w_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            w_stream.message().await.unwrap().unwrap().msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));

        let pp_bytes = b"int graceful_flush(void) { return 42; }\n".to_vec();
        let pp_digest = blake3::hash(&pp_bytes).to_hex().to_string();
        let req = ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "aarch64-apple-darwin".to_string(),
            deployment_target: "14.0".to_string(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: pp_digest.clone(),
            preprocessed_size_bytes: pp_bytes.len() as u64,
            inline_preprocessed: Some(InlineBlob {
                digest: pp_digest,
                data: pp_bytes.clone(),
                is_zstd: false,
                raw_len: pp_bytes.len() as u64,
            }),
            output_rel_path: "flush.o".to_string(),
            no_cache: true,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: true,
        };
        let mut acme_exec = ExecutionServiceClient::new(InterceptedService::new(
            channel,
            BearerAuthInterceptor::from_optional_token(Some(&acme_tok.plaintext_token)).unwrap(),
        ));
        let client_task = tokio::spawn(async move { acme_exec.execute_c(req).await });

        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), w_stream.message())
                .await
                .expect("timed out waiting for AssignCJob")
                .unwrap()
                .unwrap()
                .msg,
            Some(coordinator_to_worker::Msg::AssignCJob(_))
        ));
        assert_eq!(state.tenant_active_job_count("acme"), 1);

        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = shutdown_tx.send(());

        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("graceful shutdown must not hang with open WorkerSession")
            .unwrap()
            .unwrap();
        let _ = client_task.await;
        drop(w_tx);
        drop(state);

        let auth_reopened = TokenStore::open(&config.coordinator_auth_db_path()).unwrap();
        let persisted_trial_ms = auth_reopened
            .get_tenant_policy("acme")
            .unwrap()
            .trial_active_compile_ms;
        assert!(
            persisted_trial_ms >= 20,
            "expected persisted trial_active_compile_ms >= 20, got {persisted_trial_ms}"
        );

        let usage_reopened =
            crate::coordinator::usage::UsageStore::open(&config.coordinator_usage_db_path())
                .unwrap();
        let (totals, _) = usage_reopened.query_usage("acme", None, None, 24).unwrap();
        assert!(
            totals.active_compile_ms >= 20,
            "expected persisted usage active_compile_ms >= 20, got {}",
            totals.active_compile_ms
        );
    }

    #[tokio::test]
    async fn list_workers_reports_worker_sandbox_mode() {
        use crate::proto::admin_service_client::AdminServiceClient;

        let coord = spawn_test_coordinator().await;
        let mut sessions = Vec::new();
        for (worker_id, sandbox_mode) in [
            ("w-none", crate::config::SANDBOX_MODE_NONE),
            ("w-ns", crate::config::SANDBOX_MODE_LINUX_NS),
            ("w-kvm", crate::config::SANDBOX_MODE_KVM_MICROVM),
        ] {
            let mut client = worker_client(coord.channel.clone());
            let (tx, rx) = mpsc::channel(8);
            tx.send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: worker_id.to_string(),
                    cpu_cores: 2,
                    max_concurrent_jobs: 2,
                    toolchains: vec![sample_toolchain()],
                    sandbox_mode: sandbox_mode.to_string(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
            let mut stream = client
                .worker_session(ReceiverStream::new(rx))
                .await
                .unwrap()
                .into_inner();
            assert!(matches!(
                stream.message().await.unwrap().unwrap().msg,
                Some(coordinator_to_worker::Msg::Registered(_))
            ));
            sessions.push((tx, stream));
        }

        let mut admin = AdminServiceClient::new(coord.channel.clone());
        let resp = admin
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        let modes: HashMap<String, String> = resp
            .workers
            .into_iter()
            .map(|w| (w.worker_id, w.sandbox_mode))
            .collect();
        assert_eq!(modes.get("w-none").map(String::as_str), Some("none"));
        assert_eq!(modes.get("w-ns").map(String::as_str), Some("linux-ns"));
        assert_eq!(modes.get("w-kvm").map(String::as_str), Some("kvm-microvm"));
    }

    #[test]
    fn ingest_inline_inputs_and_outputs_enforce_strict_caps() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            dir.path().join("cas"),
            crate::cas::CasKeyMode::DigestOnly,
            32 * 1024 * 1024,
        )
        .unwrap();

        // 1. Inputs: 8 * 64 KiB = 512 KiB exact boundary succeeds and writes to CAS.
        let mut ok_inputs = Vec::new();
        for i in 0..8u8 {
            let mut raw = vec![i; MAX_INLINE_INPUT_FILE_BYTES];
            raw[0] = i;
            let digest = blake3::hash(&raw).to_hex().to_string();
            ok_inputs.push(encode_inline_blob(digest, raw));
        }
        let (pins, meta) =
            ingest_inline_inputs_blocking(Arc::clone(&cas), ok_inputs.clone()).unwrap();
        assert_eq!(pins.len(), 8);
        assert_eq!(meta.len(), 8);
        for (digest, sz) in &meta {
            assert_eq!(*sz, MAX_INLINE_INPUT_FILE_BYTES as u64);
            assert!(cas.touch_if_present(&CasBlobKey::new(digest, false)));
        }

        // 2. Inputs: 9 * 64 KiB = 576 KiB zip-bomb rejected on cumulative decoded cap.
        let mut bomb_inputs = ok_inputs;
        let extra_raw = vec![0x99u8; MAX_INLINE_INPUT_FILE_BYTES];
        let extra_digest = blake3::hash(&extra_raw).to_hex().to_string();
        bomb_inputs.push(encode_inline_blob(extra_digest.clone(), extra_raw));
        let err = ingest_inline_inputs_blocking(Arc::clone(&cas), bomb_inputs).unwrap_err();
        assert!(
            err.to_string().contains("exceeds") || err.to_string().contains("too large"),
            "{err:#}"
        );
        assert!(!cas.touch_if_present(&CasBlobKey::new(&extra_digest, false)));

        // 3. Inputs: per-blob > 64 KiB rejected even if total <= 512 KiB.
        let oversized_in = vec![0x55u8; MAX_INLINE_INPUT_FILE_BYTES + 1];
        let oversized_in_digest = blake3::hash(&oversized_in).to_hex().to_string();
        assert!(
            ingest_inline_inputs_blocking(
                Arc::clone(&cas),
                vec![encode_inline_blob(oversized_in_digest, oversized_in)]
            )
            .is_err()
        );

        // 4. Inputs: count > MAX_INLINE_INPUT_BLOBS rejected.
        let mut too_many = Vec::with_capacity(MAX_INLINE_INPUT_BLOBS + 1);
        for i in 0..=MAX_INLINE_INPUT_BLOBS {
            let raw = format!("b{i}").into_bytes();
            let d = blake3::hash(&raw).to_hex().to_string();
            too_many.push(encode_inline_blob(d, raw));
        }
        let err_count = ingest_inline_inputs_blocking(Arc::clone(&cas), too_many).unwrap_err();
        assert!(
            err_count.to_string().contains("exceeds limit"),
            "{err_count:#}"
        );

        // 5. Outputs: 4 * 256 KiB = 1 MiB succeeds; 5th 256 KiB rejected; >256 KiB single blob rejected.
        let make_out_file = |idx: usize, digest: &str, size_bytes: u64| OutputFile {
            rel_path: format!("out_{idx}.rlib"),
            digest: digest.to_string(),
            size_bytes,
            is_executable: false,
        };
        let mut ok_outputs = Vec::new();
        let mut ok_expected = Vec::new();
        for i in 0..4u8 {
            let mut raw = vec![i; MAX_INLINE_OUTPUT_FILE_BYTES];
            raw[0] = i;
            let d = blake3::hash(&raw).to_hex().to_string();
            ok_expected.push(make_out_file(i as usize, &d, raw.len() as u64));
            ok_outputs.push(encode_inline_blob(d, raw));
        }
        let (out_pins, out_map) =
            ingest_inline_outputs_blocking(Arc::clone(&cas), ok_outputs.clone(), &ok_expected)
                .unwrap();
        assert_eq!(out_pins.len(), 4);
        assert_eq!(out_map.len(), 4);

        let mut bomb_outputs = ok_outputs;
        let mut bomb_expected = ok_expected;
        let extra_out = vec![0x77u8; MAX_INLINE_OUTPUT_FILE_BYTES];
        let extra_out_digest = blake3::hash(&extra_out).to_hex().to_string();
        bomb_expected.push(make_out_file(4, &extra_out_digest, extra_out.len() as u64));
        bomb_outputs.push(encode_inline_blob(extra_out_digest, extra_out));
        assert!(
            ingest_inline_outputs_blocking(Arc::clone(&cas), bomb_outputs, &bomb_expected).is_err()
        );

        let single_big_out = vec![0x66u8; MAX_INLINE_OUTPUT_FILE_BYTES + 1];
        let single_big_digest = blake3::hash(&single_big_out).to_hex().to_string();
        let single_big_expected = vec![make_out_file(
            0,
            &single_big_digest,
            single_big_out.len() as u64,
        )];
        assert!(
            ingest_inline_outputs_blocking(
                Arc::clone(&cas),
                vec![encode_inline_blob(single_big_digest, single_big_out)],
                &single_big_expected,
            )
            .is_err()
        );

        // 6. Outputs: count > MAX_INLINE_OUTPUT_BLOBS, duplicate digest, unreferenced digest,
        //    and size mismatch all rejected.
        let mut too_many_out = Vec::with_capacity(MAX_INLINE_OUTPUT_BLOBS + 1);
        let mut too_many_expected = Vec::with_capacity(MAX_INLINE_OUTPUT_BLOBS + 1);
        for i in 0..=MAX_INLINE_OUTPUT_BLOBS {
            let raw = format!("out{i}").into_bytes();
            let d = blake3::hash(&raw).to_hex().to_string();
            too_many_expected.push(make_out_file(i, &d, raw.len() as u64));
            too_many_out.push(encode_inline_blob(d, raw));
        }
        assert!(
            ingest_inline_outputs_blocking(Arc::clone(&cas), too_many_out, &too_many_expected)
                .is_err()
        );

        let dup_raw = b"dup-output".to_vec();
        let dup_d = blake3::hash(&dup_raw).to_hex().to_string();
        let dup_expected = vec![make_out_file(0, &dup_d, dup_raw.len() as u64)];
        let dup_blob = encode_inline_blob(dup_d, dup_raw);
        assert!(
            ingest_inline_outputs_blocking(
                Arc::clone(&cas),
                vec![dup_blob.clone(), dup_blob],
                &dup_expected,
            )
            .is_err()
        );

        // 7. Two-phase atomicity & membership/size enforcement on a FRESH CAS:
        //    a failing second blob, unreferenced digest, or mismatched size_bytes
        //    must NEVER persist any blob into CAS (prevents quota-bypass partial writes).
        let fresh_dir = tempfile::tempdir().unwrap();
        let fresh_cas = CasStore::open(
            fresh_dir.path().join("cas"),
            crate::cas::CasKeyMode::DigestOnly,
            32 * 1024 * 1024,
        )
        .unwrap();
        let good_raw = vec![0xABu8; MAX_INLINE_INPUT_FILE_BYTES];
        let good_digest = blake3::hash(&good_raw).to_hex().to_string();
        let bad_blob = InlineBlob {
            digest: "1".repeat(64),
            data: b"wrong-digest-bytes".to_vec(),
            is_zstd: false,
            raw_len: 0,
        };
        assert!(
            ingest_inline_inputs_blocking(
                Arc::clone(&fresh_cas),
                vec![
                    encode_inline_blob(good_digest.clone(), good_raw.clone()),
                    bad_blob.clone(),
                ],
            )
            .is_err()
        );
        assert!(
            !fresh_cas.touch_if_present(&CasBlobKey::new(&good_digest, false)),
            "failed inline_inputs batch must not leave partial blob in CAS"
        );

        // Unreferenced output digest rejected without writing to CAS.
        assert!(
            ingest_inline_outputs_blocking(
                Arc::clone(&fresh_cas),
                vec![encode_inline_blob(good_digest.clone(), good_raw.clone())],
                &[],
            )
            .is_err()
        );
        assert!(
            !fresh_cas.touch_if_present(&CasBlobKey::new(&good_digest, false)),
            "unreferenced inline_output must not persist in CAS"
        );

        // Declared size mismatch (e.g. malicious pipelined metadata claiming size=1 for 64 KiB blob)
        // rejected without writing to CAS.
        let wrong_size_expected = vec![make_out_file(0, &good_digest, 1)];
        assert!(
            ingest_inline_outputs_blocking(
                Arc::clone(&fresh_cas),
                vec![encode_inline_blob(good_digest.clone(), good_raw.clone())],
                &wrong_size_expected,
            )
            .is_err()
        );
        assert!(
            !fresh_cas.touch_if_present(&CasBlobKey::new(&good_digest, false)),
            "size-mismatched inline_output must not persist in CAS"
        );

        // Batch atomicity: blob 0 valid + blob 1 tampered digest -> blob 0 not written to CAS.
        let pair_expected = vec![
            make_out_file(0, &good_digest, good_raw.len() as u64),
            make_out_file(1, &bad_blob.digest, bad_blob.data.len() as u64),
        ];
        assert!(
            ingest_inline_outputs_blocking(
                Arc::clone(&fresh_cas),
                vec![encode_inline_blob(good_digest.clone(), good_raw), bad_blob],
                &pair_expected,
            )
            .is_err()
        );
        assert!(
            !fresh_cas.touch_if_present(&CasBlobKey::new(&good_digest, false)),
            "failed inline_outputs batch must not leave partial blob in CAS"
        );
    }

    #[tokio::test]
    async fn execute_and_execute_shards_reject_inline_input_zip_bomb_before_cas() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        // Build 9 zstd-compressed 64 KiB blobs (576 KiB decoded > 512 KiB cap, < 1 KiB on wire).
        let mut manifest = Vec::new();
        let mut inline_inputs = Vec::new();
        for i in 0..9u8 {
            let mut raw = vec![i; MAX_INLINE_INPUT_FILE_BYTES];
            raw[0] = i;
            let digest = blake3::hash(&raw).to_hex().to_string();
            manifest.push(InputFile {
                canonical_path: format!("src/f{i}.rs"),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: digest.clone(),
                symlink_target: String::new(),
            });
            inline_inputs.push(encode_inline_blob(digest, raw));
        }

        let mut req = sample_execute_request(manifest, None);
        req.inline_inputs = inline_inputs;

        let err = exec.execute(req.clone()).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(
            err.message().contains("MAX_INLINE_INPUT_TOTAL_BYTES"),
            "{}",
            err.message()
        );

        let shards_req = ExecuteShardsRequest {
            base_request: Some(req.clone()),
            remap_overrides: Vec::new(),
            explicit_codegen_units: None,
            inject_lto_off: false,
            ..Default::default()
        };
        let err_shards = exec.execute_shards(shards_req).await.unwrap_err();
        assert_eq!(err_shards.code(), tonic::Code::InvalidArgument);
        assert!(
            err_shards.message().contains("MAX_INLINE_INPUT_TOTAL_BYTES"),
            "{}",
            err_shards.message()
        );

        // Verify none of the rejected blobs were written into coordinator CAS.
        for blob in &req.inline_inputs {
            assert!(
                !coord
                    .state
                    .cas
                    .touch_if_present(&CasBlobKey::new(&blob.digest, false)),
                "rejected inline blob {} must not be persisted in CAS",
                blob.digest
            );
        }

        // End-to-end atomicity: 1 valid 64 KiB inline input + 1 tampered-digest inline input
        // passes validate_inline_inputs, fails in ingest_inline_inputs_blocking, and leaves
        // ZERO blobs persisted in coordinator CAS.
        let valid_raw = vec![0xCDu8; MAX_INLINE_INPUT_FILE_BYTES];
        let valid_digest = blake3::hash(&valid_raw).to_hex().to_string();
        let bad_digest = "2".repeat(64);
        let mut partial_req = sample_execute_request(
            vec![
                InputFile {
                    canonical_path: "src/good.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: valid_digest.clone(),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src/bad.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: bad_digest.clone(),
                    symlink_target: String::new(),
                },
            ],
            None,
        );
        partial_req.inline_inputs = vec![
            encode_inline_blob(valid_digest.clone(), valid_raw),
            InlineBlob {
                digest: bad_digest,
                data: b"tampered".to_vec(),
                is_zstd: false,
                raw_len: 0,
            },
        ];
        let mut stream = exec.execute(partial_req).await.unwrap().into_inner();
        assert!(matches!(
            recv_terminal_event(&mut stream).await,
            execute_event::Event::UnavailableReason(r) if r.contains("invalid inline input blob")
        ));
        assert!(
            !coord
                .state
                .cas
                .touch_if_present(&CasBlobKey::new(&valid_digest, false)),
            "valid blob 0 must not persist in CAS when blob 1 fails verification"
        );

        // ExecuteC rejects zstd wire bloat before cloning/queuing.
        let c_small_digest = blake3::hash(b"int x = 1;").to_hex().to_string();
        let c_req = ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: c_small_digest.clone(),
            preprocessed_size_bytes: 10,
            output_rel_path: "foo.o".to_string(),
            inline_preprocessed: Some(InlineBlob {
                digest: c_small_digest,
                data: vec![0u8; MAX_INLINE_INPUT_FILE_BYTES + 1],
                is_zstd: true,
                raw_len: 10,
            }),
            ..Default::default()
        };
        let c_err = exec.execute_c(c_req).await.unwrap_err();
        assert_eq!(c_err.code(), tonic::Code::InvalidArgument);
        assert!(c_err.message().contains("wire size"), "{}", c_err.message());
    }

    #[tokio::test]
    async fn min_client_version_gate() {
        use crate::proto::identity_service_client::IdentityServiceClient;

        // 1. When min_client_version is unset, missing and old headers are allowed.
        let unset_coord = spawn_test_coordinator().await;
        let mut unset_exec = exec_client(unset_coord.channel.clone());
        let resp = unset_exec
            .get_action_result(GetActionResultRequest {
                action_key: "0".repeat(64),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!resp.hit);
        let mut old_req = Request::new(GetActionResultRequest {
            action_key: "0".repeat(64),
            ..Default::default()
        });
        old_req.metadata_mut().insert(
            crate::version::CLIENT_VERSION_HEADER,
            tonic::metadata::MetadataValue::from_static("0.0.1"),
        );
        assert!(!unset_exec.get_action_result(old_req).await.unwrap().into_inner().hit);

        // 2. When min_client_version = "0.3.6", missing and older headers fail with FailedPrecondition.
        let gated_coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.min_client_version = Some("0.3.6".to_string());
        })
        .await;
        let mut gated_exec = exec_client(gated_coord.channel.clone());
        let mut gated_id = IdentityServiceClient::new(gated_coord.channel.clone());

        // who_am_i and get_cluster_status remain ungated even with missing header.
        let who = gated_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
        assert_eq!(who.min_client_version.as_deref(), Some("0.3.6"));
        gated_exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap();

        let make_req_with_ver = |ver: Option<&'static str>| {
            let mut req = Request::new(GetActionResultRequest {
                action_key: "0".repeat(64),
                ..Default::default()
            });
            if let Some(v) = ver {
                req.metadata_mut().insert(
                    crate::version::CLIENT_VERSION_HEADER,
                    tonic::metadata::MetadataValue::from_static(v),
                );
            }
            req
        };

        let missing_err = gated_exec
            .get_action_result(make_req_with_ver(None))
            .await
            .unwrap_err();
        assert_eq!(missing_err.code(), Code::FailedPrecondition);
        assert!(missing_err.message().contains("shardc update"));
        assert!(missing_err.message().contains("unknown"));

        let old_err = gated_exec
            .get_action_result(make_req_with_ver(Some("0.3.5")))
            .await
            .unwrap_err();
        assert_eq!(old_err.code(), Code::FailedPrecondition);
        assert!(old_err.message().contains("shardc update"));
        assert!(old_err.message().contains("0.3.5"));

        // Exact match and newer versions pass the gate.
        assert!(
            !gated_exec
                .get_action_result(make_req_with_ver(Some("0.3.6")))
                .await
                .unwrap()
                .into_inner()
                .hit
        );
        assert!(
            !gated_exec
                .get_action_result(make_req_with_ver(Some("0.4.0")))
                .await
                .unwrap()
                .into_inner()
                .hit
        );

        // Verify the other 6 execution/cache RPCs are also gated.
        let prep_err = gated_exec
            .prepare_action(PrepareActionRequest {
                skip_action_cache: true,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(prep_err.code(), Code::FailedPrecondition);

        let exec_err = gated_exec
            .execute(sample_execute_request(Vec::new(), None))
            .await
            .unwrap_err();
        assert_eq!(exec_err.code(), Code::FailedPrecondition);

        let shards_err = gated_exec
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(sample_execute_request(Vec::new(), None)),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(shards_err.code(), Code::FailedPrecondition);

        let exec_c_err = gated_exec
            .execute_c(ExecuteCRequest {
                protocol_version: PROTOCOL_VERSION,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                language: "c".to_string(),
                preprocessed_digest: "0".repeat(64),
                preprocessed_size_bytes: 1,
                output_rel_path: "a.o".to_string(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(exec_c_err.code(), Code::FailedPrecondition);

        let get_c_err = gated_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: "0".repeat(64),
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(get_c_err.code(), Code::FailedPrecondition);

        let put_c_err = gated_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: "0".repeat(64),
                result: None,
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(put_c_err.code(), Code::FailedPrecondition);

        // 3. Direct role-exemption check: Admin, Worker, and Prewarmer are exempt even with no header.
        let empty_meta = tonic::metadata::MetadataMap::new();
        for exempt_principal in [
            AuthPrincipal::Admin {
                token_id: "adm".to_string(),
            },
            AuthPrincipal::Worker {
                token_id: "wrk".to_string(),
                worker_id_prefix: None,
                allowed_pools: vec!["default".to_string()],
            },
            AuthPrincipal::Prewarmer {
                token_id: "pw".to_string(),
                allowed_pools: vec!["default".to_string()],
            },
        ] {
            require_min_client_version(&gated_coord.state, &exempt_principal, &empty_meta)
                .expect("Admin/Worker/Prewarmer must be exempt from min_client_version");
        }
        let tenant_principal = AuthPrincipal::Tenant {
            token_id: "t1".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::default(),
            suspended: false,
        };
        let tenant_err =
            require_min_client_version(&gated_coord.state, &tenant_principal, &empty_meta)
                .unwrap_err();
        assert_eq!(tenant_err.code(), Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn who_am_i_and_cluster_status_advertise_latest_client_version() {
        use crate::proto::identity_service_client::IdentityServiceClient;

        // Default equals CARGO_PKG_VERSION.
        let default_coord = spawn_test_coordinator().await;
        let mut id = IdentityServiceClient::new(default_coord.channel.clone());
        let who = id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
        assert_eq!(
            who.latest_client_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(who.min_client_version, None);

        let filtered = default_coord
            .state
            .cluster_status_for_principal(&AuthPrincipal::Legacy, None)
            .unwrap();
        assert_eq!(
            filtered.latest_client_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        let mut default_exec = exec_client(default_coord.channel.clone());
        let grpc_status = default_exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            grpc_status.latest_client_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        let tenant_principal = AuthPrincipal::Tenant {
            token_id: "t1".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::default(),
            suspended: false,
        };
        let for_tenant = default_coord
            .state
            .cluster_status_for_principal(&tenant_principal, None)
            .unwrap();
        assert_eq!(
            for_tenant.latest_client_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );

        // Explicit override returns override in WhoAmI, cluster_status_filtered (via Legacy), and cluster_status_for_principal (via Tenant).
        let override_coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.latest_client_version = Some("9.8.7".to_string());
        })
        .await;
        let mut override_id = IdentityServiceClient::new(override_coord.channel.clone());
        let override_who = override_id
            .who_am_i(WhoAmIRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(override_who.latest_client_version.as_deref(), Some("9.8.7"));

        let override_filtered = override_coord
            .state
            .cluster_status_for_principal(&AuthPrincipal::Legacy, None)
            .unwrap();
        assert_eq!(
            override_filtered.latest_client_version.as_deref(),
            Some("9.8.7")
        );
        let override_for_tenant = override_coord
            .state
            .cluster_status_for_principal(&tenant_principal, None)
            .unwrap();
        assert_eq!(
            override_for_tenant.latest_client_version.as_deref(),
            Some("9.8.7")
        );
    }
}
