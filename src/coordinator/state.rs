use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, mpsc, oneshot};
use tonic::Status;
use uuid::Uuid;

use crate::action_cache::{ActionCache, LEGACY_NAMESPACE, PUBLIC_NAMESPACE};
use crate::action_key::{
    canonical_ws_rel_dir, request_has_tree_bundles, request_has_ws_manifest, request_needs_glibc,
    request_requires_clippy, request_requires_cranelift, request_requires_host_abi,
    request_requires_rustdoc, requested_manifest_dir_mount, requested_out_dir_mount,
};
use crate::cas::{CasBlobKey, CasError, CasKeyMode, CasStore, HotChunkCache, PinGuard};
use crate::config::{
    Config, CoordinatorConfig, MAX_WARM_TENANTS_PER_HEARTBEAT, is_microvm_mode, is_sandboxed_mode,
    normalize_and_validate_sandbox_mode, normalize_tenant_pool, validate_pool_name,
};
use crate::coordinator::admin_events::{
    ActiveJobKindSnapshot, AdminEventCategory, AdminEventRingBuffer, AdminEventSeverity,
};
use crate::coordinator::auth::{
    AuthPrincipal, LiveTrialStatus, TenantPolicy, TenantQuotas, TokenStore, TrialLimitViolation,
};
use crate::coordinator::builds::BuildStore;
use crate::coordinator::cas_visibility::CasVisibilityStore;
use crate::coordinator::crates_io::CratesIoFetcher;
use crate::coordinator::dtlto_transient::DtltoTransientStore;
use crate::coordinator::prewarm::{PrewarmQueueCounts, PrewarmQueueStore};
use crate::coordinator::singleflight::InFlightCompileRegistry;
use crate::coordinator::usage::{UsageCounters, UsageStore};
use crate::direct_fetch::{
    DIRECT_FETCH_TOKEN_TTL_SECS, DirectFetchSecret, current_unix_secs, generate_session_secret,
    mint_direct_fetch_token, validate_direct_cas_url,
};
use crate::proto::{
    ActionResult, BitcodeCguDone, BitcodeCguEmit, BlobChunk, CancelJob, ClangTargetCapability,
    ClangToolchainInfo, ClusterStatus, CoordinatorToWorker, DirectBlobHint, DtltoLeaderResumeGrant,
    ExecuteRequest, GlibcVersion, InlineBlob, InstallToolchain, JobPipelinedMetadata, OutputFile,
    ShardCompileError, ShardCompleted, ThinLtoBackendDone, ThinLtoBackendTask, ThinLtoBatchSubmit,
    ThinLtoJobResult, ThinLtoJobSpec, ThinLtoRequestBlobs, ToolchainInfo, WorkerHeartbeat,
    WorkerRegister, WorkerSummary, coordinator_to_worker,
};
use crate::s3_cas::{S3CasConfig, S3CasStore};
use crate::stub::is_stub_eligible_output;

const AUTO_INSTALL_COOLDOWN: Duration = Duration::from_secs(300);
pub const TENANT_AUTO_INSTALL_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_PIPELINED_EVENTS_PER_JOB: u8 = 8;
pub(crate) const CAS_PIN_GRACE: Duration = Duration::from_secs(60);
const MAX_SESSION_ID_LEN: usize = 128;
pub const LIVE_UPLOAD_RING_MAX_BYTES: usize = 8 * 1024 * 1024;
const WORKER_UPLOAD_PROVENANCE_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_UPLOADED_DIGESTS_PER_WORKER_TOKEN: usize = 65_536;
const S3_SPILL_CHANNEL_CAPACITY: usize = 256;
const S3_SPILL_MAX_CONCURRENCY: usize = 4;
const PENDING_PRESIGNED_PRUNE_THRESHOLD: usize = 4096;
const PENDING_PRESIGNED_MAX_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, Copy)]
struct PendingPresignedUpload {
    raw_size_bytes: u64,
    expires_at: Instant,
}

struct SpillInflightGuard {
    inflight: Arc<Mutex<HashSet<String>>>,
    digest: String,
}

impl SpillInflightGuard {
    fn new(inflight: Arc<Mutex<HashSet<String>>>, digest: String) -> Self {
        Self { inflight, digest }
    }
}

impl Drop for SpillInflightGuard {
    fn drop(&mut self) {
        self.inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.digest);
    }
}

async fn run_s3_spill_dispatcher(
    mut rx: mpsc::Receiver<(String, u64)>,
    cas: Arc<CasStore>,
    s3: Arc<S3CasStore>,
    inflight: Arc<Mutex<HashSet<String>>>,
    admin_events: Arc<AdminEventRingBuffer>,
) {
    let sem = Arc::new(tokio::sync::Semaphore::new(S3_SPILL_MAX_CONCURRENCY));
    while let Some((digest, raw_size_bytes)) = rx.recv().await {
        let guard = SpillInflightGuard::new(Arc::clone(&inflight), digest.clone());
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let cas = Arc::clone(&cas);
        let s3 = Arc::clone(&s3);
        let admin_events = Arc::clone(&admin_events);
        tokio::spawn(async move {
            let _guard = guard;
            let _permit = permit;
            if s3.contains(&digest) {
                return;
            }
            let key = CasBlobKey::new(&digest, false);
            let Ok(_pin) = cas.pin(&key, Duration::ZERO) else {
                return;
            };
            let Ok(path) = cas.blob_path(&key) else {
                return;
            };
            if let Err(err) = s3.put_zstd_from_file(&digest, &path, raw_size_bytes).await {
                tracing::warn!(
                    %digest,
                    raw_size_bytes,
                    error = %err,
                    "background S3 CAS spill upload failed"
                );
                admin_events.record(
                    AdminEventSeverity::Warn,
                    AdminEventCategory::CasError,
                    None,
                    None,
                    None,
                    format!("background S3 CAS spill upload failed for {digest}: {err}"),
                );
            }
        });
    }
}

#[derive(Debug, Clone)]
pub enum LiveUploadTerminal {
    Committed,
    Aborted(String),
}

#[derive(Debug)]
pub enum LiveReadStep {
    /// Next chunk is available directly in the bounded in-memory ring.
    RingChunk(BlobChunk),
    /// Reader lagged behind `ring_start_offset` (or already entered disk failover); fail over
    /// to `tmp_path` up to `written_bytes`.
    FailoverToDisk {
        written_bytes: u64,
        terminal: Option<LiveUploadTerminal>,
    },
    /// Reader is caught up to `written_bytes` while upload is still running; wait on `notified`.
    WaitForMore,
    /// Upload committed and all bytes (including chunk 0 for 0-byte blobs) have been delivered.
    DoneCommitted,
    /// Upload aborted before delivering all bytes.
    Aborted(String),
}

struct LiveUploadInner {
    ring: VecDeque<BlobChunk>,
    ring_bytes: usize,
    ring_start_offset: u64,
    written_bytes: u64,
    terminal: Option<LiveUploadTerminal>,
    authorized_namespaces: HashMap<String, bool>,
    committing: bool,
}

pub struct LiveUploadEntry {
    pub upload_id: u64,
    pub digest: String,
    pub total_size: u64,
    pub tmp_path: PathBuf,
    pub uploader_token_id: Option<String>,
    inner: Mutex<LiveUploadInner>,
    notify: Notify,
}

impl std::fmt::Debug for LiveUploadEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ds = f.debug_struct("LiveUploadEntry");
        ds.field("upload_id", &self.upload_id)
            .field("digest", &self.digest)
            .field("total_size", &self.total_size)
            .field("tmp_path", &self.tmp_path)
            .field("uploader_token_id", &self.uploader_token_id);
        if let Ok(inner) = self.inner.lock() {
            ds.field("ring_chunks", &inner.ring.len())
                .field("ring_bytes", &inner.ring_bytes)
                .field("ring_start_offset", &inner.ring_start_offset)
                .field("written_bytes", &inner.written_bytes)
                .field("terminal", &inner.terminal)
                .field("authorized_namespaces_count", &inner.authorized_namespaces.len())
                .field("committing", &inner.committing);
        }
        ds.finish()
    }
}

impl LiveUploadEntry {
    pub fn terminal_state(&self) -> Option<LiveUploadTerminal> {
        self.inner
            .lock()
            .expect("live_upload inner lock")
            .terminal
            .clone()
    }

    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    /// Marks this entry as committing (blocking further namespace authorizations) and
    /// returns the snapshot of `(namespace, is_linked_binary)` pairs authorized to observe
    /// its committed blob.
    pub fn begin_commit_namespaces(&self) -> Vec<(String, bool)> {
        let mut guard = self.inner.lock().expect("live_upload inner lock");
        guard.committing = true;
        guard
            .authorized_namespaces
            .iter()
            .map(|(ns, is_bin)| (ns.clone(), *is_bin))
            .collect()
    }

    pub fn push_chunk(&self, mut chunk: BlobChunk, new_written_bytes: u64) {
        chunk.session_id.clear();
        let chunk_zstd_len = chunk.zstd_data.len();
        {
            let mut guard = self.inner.lock().expect("live_upload inner lock");
            guard.written_bytes = new_written_bytes;
            guard.ring.push_back(chunk);
            guard.ring_bytes = guard.ring_bytes.saturating_add(chunk_zstd_len);
            while guard.ring_bytes > LIVE_UPLOAD_RING_MAX_BYTES && guard.ring.len() > 1 {
                if let Some(evicted) = guard.ring.pop_front() {
                    guard.ring_bytes = guard.ring_bytes.saturating_sub(evicted.zstd_data.len());
                }
                guard.ring_start_offset = guard
                    .ring
                    .front()
                    .map_or(new_written_bytes, |c| c.offset);
            }
        }
        self.notify.notify_waiters();
    }

    pub fn mark_committed(&self, registry: &LiveUploadRegistry) {
        {
            let mut guard = self.inner.lock().expect("live_upload inner lock");
            guard.terminal = Some(LiveUploadTerminal::Committed);
        }
        registry.remove_entry(&self.digest, self.upload_id);
        self.notify.notify_waiters();
    }

    pub fn mark_aborted(&self, registry: &LiveUploadRegistry, reason: String) {
        {
            let mut guard = self.inner.lock().expect("live_upload inner lock");
            if guard.terminal.is_none() {
                guard.terminal = Some(LiveUploadTerminal::Aborted(reason));
            }
        }
        registry.remove_entry(&self.digest, self.upload_id);
        self.notify.notify_waiters();
    }

    pub fn poll_chunk_or_state(
        &self,
        next_offset: u64,
        chunk0_sent: bool,
        force_disk_failover: bool,
    ) -> LiveReadStep {
        let guard = self.inner.lock().expect("live_upload inner lock");
        if let Some(LiveUploadTerminal::Aborted(ref reason)) = guard.terminal {
            return LiveReadStep::Aborted(reason.clone());
        }
        if self.total_size == 0 {
            if !chunk0_sent {
                return LiveReadStep::RingChunk(
                    guard.ring.front().expect("0-byte chunk0").clone(),
                );
            } else if matches!(guard.terminal, Some(LiveUploadTerminal::Committed)) {
                return LiveReadStep::DoneCommitted;
            } else {
                return LiveReadStep::WaitForMore;
            }
        }
        if next_offset == self.total_size {
            if matches!(guard.terminal, Some(LiveUploadTerminal::Committed)) {
                return LiveReadStep::DoneCommitted;
            } else {
                return LiveReadStep::WaitForMore;
            }
        }
        if force_disk_failover || next_offset < guard.ring_start_offset {
            return LiveReadStep::FailoverToDisk {
                written_bytes: guard.written_bytes,
                terminal: guard.terminal.clone(),
            };
        }
        if let Some(chunk) = guard.ring.iter().find(|c| c.offset == next_offset) {
            return LiveReadStep::RingChunk(chunk.clone());
        }
        if next_offset < guard.written_bytes {
            return LiveReadStep::FailoverToDisk {
                written_bytes: guard.written_bytes,
                terminal: guard.terminal.clone(),
            };
        }
        if matches!(guard.terminal, Some(LiveUploadTerminal::Committed)) {
            return LiveReadStep::Aborted(
                "live upload committed with truncated written_bytes".to_string(),
            );
        }
        LiveReadStep::WaitForMore
    }
}

#[derive(Default)]
pub struct LiveUploadRegistry {
    next_id: AtomicU64,
    active: Mutex<HashMap<String, Vec<Arc<LiveUploadEntry>>>>,
}

impl std::fmt::Debug for LiveUploadRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active_count = self
            .active
            .lock()
            .map(|m| m.values().map(Vec::len).sum::<usize>())
            .unwrap_or(0);
        f.debug_struct("LiveUploadRegistry")
            .field("next_id", &self.next_id.load(Ordering::Relaxed))
            .field("active_count", &active_count)
            .finish()
    }
}

impl LiveUploadRegistry {
    fn remove_entry(&self, digest: &str, upload_id: u64) {
        let mut active = self.active.lock().expect("live_uploads lock");
        if let Some(entries) = active.get_mut(digest) {
            entries.retain(|e| e.upload_id != upload_id);
            if entries.is_empty() {
                active.remove(digest);
            }
        }
    }

    pub fn register(
        &self,
        digest: String,
        total_size: u64,
        tmp_path: PathBuf,
        chunk0: BlobChunk,
    ) -> Arc<LiveUploadEntry> {
        self.register_for_worker(
            digest,
            total_size,
            tmp_path,
            chunk0,
            None,
            Some(LEGACY_NAMESPACE.to_string()),
        )
    }

    /// Registers an isolated live-upload stream owned by `worker_token_id` with optional
    /// `initial_namespace` visibility.
    pub fn register_for_worker(
        &self,
        digest: String,
        total_size: u64,
        tmp_path: PathBuf,
        mut chunk0: BlobChunk,
        worker_token_id: Option<String>,
        initial_namespace: Option<String>,
    ) -> Arc<LiveUploadEntry> {
        let upload_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        chunk0.session_id.clear();
        let chunk0_zstd_len = chunk0.zstd_data.len();
        let chunk0_raw_len = chunk0.raw_len as u64;
        let authorized_namespaces = initial_namespace
            .into_iter()
            .map(|ns| (ns, false))
            .collect();
        let entry = Arc::new(LiveUploadEntry {
            upload_id,
            digest: digest.clone(),
            total_size,
            tmp_path,
            uploader_token_id: worker_token_id,
            inner: Mutex::new(LiveUploadInner {
                ring: VecDeque::from([chunk0]),
                ring_bytes: chunk0_zstd_len,
                ring_start_offset: 0,
                written_bytes: chunk0_raw_len,
                terminal: None,
                authorized_namespaces,
                committing: false,
            }),
            notify: Notify::new(),
        });
        self.active
            .lock()
            .expect("live_uploads lock")
            .entry(digest)
            .or_default()
            .push(Arc::clone(&entry));
        entry
    }

    pub fn get(&self, digest: &str) -> Option<Arc<LiveUploadEntry>> {
        self.active
            .lock()
            .expect("live_uploads lock")
            .get(digest)
            .and_then(|entries| entries.last().cloned())
    }

    pub fn verify_active(&self, digest: &str, expected_size: u64) -> bool {
        self.get(digest).is_some_and(|e| {
            e.total_size == expected_size
                && !matches!(e.terminal_state(), Some(LiveUploadTerminal::Aborted(_)))
        })
    }

    /// Verifies that an active, non-committing live upload owned by one of `worker_token_ids`
    /// matches `(digest, expected_size)` and authorizes `namespace` on that entry alone.
    /// Duplicate authorizations combine `is_linked_binary` via `&=` to preserve `MIN` semantics.
    pub fn verify_and_authorize_for_worker(
        &self,
        digest: &str,
        expected_size: u64,
        worker_token_ids: &[&str],
        namespace: &str,
        multi_tenant: bool,
        is_linked_binary: bool,
    ) -> bool {
        let active = self.active.lock().expect("live_uploads lock");
        let Some(entries) = active.get(digest) else {
            return false;
        };
        for entry in entries.iter().rev() {
            if entry.total_size != expected_size {
                continue;
            }
            let owner_ok = !multi_tenant
                || entry
                    .uploader_token_id
                    .as_deref()
                    .is_some_and(|tid| worker_token_ids.contains(&tid));
            if !owner_ok {
                continue;
            }
            let mut inner = entry.inner.lock().expect("live_upload inner lock");
            if !inner.committing && inner.terminal.is_none() {
                inner
                    .authorized_namespaces
                    .entry(namespace.to_string())
                    .and_modify(|existing| *existing &= is_linked_binary)
                    .or_insert(is_linked_binary);
                return true;
            }
        }
        false
    }

    /// Returns an active live upload for `digest` authorized for `namespace`.
    pub fn get_for_namespace(&self, digest: &str, namespace: &str) -> Option<Arc<LiveUploadEntry>> {
        if namespace.is_empty() {
            return None;
        }
        let active = self.active.lock().expect("live_uploads lock");
        let entries = active.get(digest)?;
        for entry in entries.iter().rev() {
            let inner = entry.inner.lock().expect("live_upload inner lock");
            if inner.terminal.is_none() && inner.authorized_namespaces.contains_key(namespace) {
                return Some(Arc::clone(entry));
            }
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLeaseError {
    EmptySessionId,
    TooLongSessionId,
    InvalidControlChars,
    TenantSessionLimitExceeded,
}

#[derive(Debug)]
struct ActiveSessionLease {
    expires_at: Instant,
    digests: HashSet<String>,
    s3_digests: HashSet<String>,
}

#[derive(Debug)]
struct PinnedSessionBlob {
    _guard: crate::cas::PinGuard,
    size_bytes: u64,
    ref_count: usize,
}

#[derive(Debug, Default)]
struct SessionLeaseInner {
    sessions: HashMap<(String, String), ActiveSessionLease>,
    pinned_blobs: HashMap<String, PinnedSessionBlob>,
    total_pinned_bytes: u64,
    ns_pinned_blobs: HashMap<String, HashMap<String, (u64, usize)>>,
    ns_pinned_bytes: HashMap<String, u64>,
    s3_pinned_digests: HashMap<String, usize>,
    last_cap_warn: Option<Instant>,
}

#[derive(Debug)]
pub enum JobEvent {
    PipelinedMetadata(JobPipelinedMetadata),
    Completed {
        result: ActionResult,
        inline_outputs: Vec<InlineBlob>,
        duration_ms: u64,
    },
    CCompleted {
        result: crate::proto::CObjectResult,
        inline_object: Option<InlineBlob>,
        duration_ms: u64,
        embeds_canonical_path: bool,
    },
    ShardCompleted(ShardCompleted),
    ShardCompileError(ShardCompileError),
    LinkFallback {
        reason: String,
        missing_native_libs: Vec<String>,
    },
    Failed(String),
}

#[derive(Debug)]
pub struct AssignedJob {
    pub job_id: String,
    pub worker_id: String,
    pub session_id: u64,
    pub owner_token_id: Option<String>,
    pub speed_score: f64,
    pub supports_conditional_overlapped_upload: bool,
    pub max_job_memory_bytes: u64,
    pub worker_tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    pub event_rx: mpsc::UnboundedReceiver<JobEvent>,
    pub parallel_frontend_threads: u32,
    pub cpu_slots: u32,
}

#[derive(Debug)]
pub struct AssignedBitcodeCguTask {
    pub task_id: String,
    pub worker_id: String,
    pub session_id: u64,
    pub owner_token_id: Option<String>,
    pub worker_tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    pub done_rx: oneshot::Receiver<BitcodeCguDone>,
}

#[derive(Debug)]
pub struct AssignedShard {
    pub shard_index: u32,
    pub job_id: String,
    pub worker_id: String,
    pub session_id: u64,
    pub owner_token_id: Option<String>,
    pub speed_score: f64,
    pub worker_tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    pub event_rx: mpsc::UnboundedReceiver<JobEvent>,
}

#[derive(Debug)]
pub struct ShardedAssignment {
    pub parent_job_id: String,
    pub shard_total: u32,
    pub shards: Vec<AssignedShard>, // index 0 = W_0 (Assemble), 1..K-1 = Shards
}

#[derive(Debug)]
pub struct ClientShardsAssignment {
    pub parent_job_id: String,
    pub shard_total: u32,          // K = shards.len() + 1
    pub shards: Vec<AssignedShard>, // shard_index = 1..=M
}

#[derive(Debug)]
pub enum AssignDecision {
    Assigned(AssignedJob),
    Busy,
    NoEligibleWorker {
        auto_install_targets: Vec<(String, mpsc::Sender<Result<CoordinatorToWorker, Status>>)>,
    },
}

#[derive(Debug)]
pub struct AssignedCJob {
    pub job_id: String,
    pub worker_id: String,
    pub session_id: u64,
    pub owner_token_id: Option<String>,
    pub worker_clang: ClangToolchainInfo,
    pub worker_tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    pub event_rx: mpsc::UnboundedReceiver<JobEvent>,
}

#[derive(Debug)]
pub enum AssignCJobOutcome {
    Assigned(AssignedCJob),
    AllWorkersBusy,
    NoMatchingWorker,
    TenantAtCapacity,
}

#[derive(Debug, Clone)]
pub struct DispatchAccess {
    pub allowed_pools: Option<Vec<String>>,
    pub require_sandboxed: bool,
    pub require_microvm: bool,
    pub allow_auto_install: bool,
    pub auto_install_daily_limit: Option<u32>,
    pub namespace: String,
    pub fair_share_weight: u32,
    pub max_concurrent_jobs: Option<u32>,
}

#[derive(Debug)]
struct WorkerSessionEntry {
    worker_id: String,
    session_id: u64,
    owner_token_id: Option<String>,
    tenant_pool: String,
    sandbox_mode: String,
    cpu_cores: u32,
    max_concurrent_jobs: u32,
    max_job_memory_bytes: u64,
    toolchains: Vec<ToolchainInfo>,
    clang: Option<ClangToolchainInfo>,
    glibc_version: Option<GlibcVersion>,
    active_jobs: HashSet<String>,
    active_bitcode_tasks: HashSet<String>,
    active_dtlto_tasks: HashSet<String>,
    parked_dtlto_leaders: HashSet<String>,
    reserved_extra_slots: HashMap<String, usize>,
    last_speed_score: f64,
    last_rtt_ms: f64,
    warm_tenants: HashSet<String>,
    auto_install_toolchains: bool,
    supports_tree_bundles: bool,
    supports_native_linking: bool,
    supports_manifest_dir_mount: bool,
    supports_out_dir_mount: bool,
    supports_workspace_layout: bool,
    supports_ws_manifest: bool,
    supports_real_ws_manifest: bool,
    supports_ws_extra_files: bool,
    supports_self_contained_linking: bool,
    supports_conditional_overlapped_upload: bool,
    supports_darwin_dsymutil: bool,
    supports_darwin_llvm_ar: bool,
    dtlto_clang_backends: Vec<crate::proto::DtltoClangBackend>,
    cas_advertise_url: Option<String>,
    direct_fetch_hmac_secret: Option<DirectFetchSecret>,
    last_heartbeat: Instant,
    draining: bool,
    connected_at_unix_secs: u64,
    idle_since_unix_secs: Option<u64>,
    tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    reliable_tx: Option<mpsc::UnboundedSender<Result<CoordinatorToWorker, Status>>>,
    dtlto_dispatch_ready: bool,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

fn clamp_toolchains_for_sandbox(toolchains: &mut [ToolchainInfo], sandbox_mode: &str) {
    let allow_dtlto_leader = sandbox_mode == "linux-ns";
    for tc in toolchains {
        tc.supports_bundled_rust_lld =
            tc.supports_bundled_rust_lld && tc.supports_sysroot_lld_linking;
        tc.supports_dtlto_leader =
            tc.supports_dtlto_leader && tc.supports_bundled_rust_lld && allow_dtlto_leader;
    }
}

fn sanitize_dtlto_clang_backends(
    raw: &[crate::proto::DtltoClangBackend],
) -> Vec<crate::proto::DtltoClangBackend> {
    const MAX_BACKENDS: usize = 32;
    const MAX_TARGETS_PER_BACKEND: usize = 128;

    let mut by_major: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    for backend in raw {
        if !(22..=1000).contains(&backend.llvm_major) {
            continue;
        }
        for target in &backend.supported_targets {
            if target.len() <= 256 && crate::toolchain::validate_toolchain_spec(target) {
                by_major
                    .entry(backend.llvm_major)
                    .or_default()
                    .insert(target.clone());
            }
        }
    }
    by_major
        .into_iter()
        .filter(|(_, targets)| !targets.is_empty())
        .take(MAX_BACKENDS)
        .map(|(llvm_major, targets)| crate::proto::DtltoClangBackend {
            llvm_major,
            supported_targets: targets.into_iter().take(MAX_TARGETS_PER_BACKEND).collect(),
        })
        .collect()
}

fn mark_worker_busy_locked(worker: &mut WorkerSessionEntry) {
    worker.idle_since_unix_secs = None;
}

fn refresh_worker_idle_locked(worker: &mut WorkerSessionEntry, now_secs: u64) {
    if worker.active_jobs.is_empty()
        && worker.active_bitcode_tasks.is_empty()
        && worker.active_dtlto_tasks.is_empty()
    {
        worker.idle_since_unix_secs = Some(now_secs);
    }
}

fn worker_active_load(w: &WorkerSessionEntry) -> usize {
    w.active_jobs
        .len()
        .saturating_sub(w.parked_dtlto_leaders.len())
        + w.active_bitcode_tasks.len()
        + w.active_dtlto_tasks.len()
        + w.reserved_extra_slots.values().sum::<usize>()
}

fn send_reliable_to_worker(w: &WorkerSessionEntry, msg: CoordinatorToWorker) -> bool {
    if let Some(ref reliable_tx) = w.reliable_tx {
        reliable_tx.send(Ok(msg)).is_ok()
    } else {
        w.tx.try_send(Ok(msg)).is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeDtltoResult {
    Granted(u32),
    Queued,
    Rejected(String),
}

#[derive(Debug, Clone)]
struct DtltoResumeWaiter {
    job_id: String,
    worker_id: String,
    session_id: u64,
    namespace: String,
    desired_extra_slots: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DtltoBatchPhase {
    AwaitingBlobs,
    Running,
}

#[derive(Debug)]
struct DtltoBatchState {
    parent_job_id: String,
    leader_worker_id: String,
    leader_session_id: u64,
    leader_token_id: Option<String>,
    namespace: String,
    allowed_pools: Option<Vec<String>>,
    fair_share_weight: u32,
    require_microvm: bool,
    llvm_major: u32,
    target_triple: String,
    common_backend_args: Vec<String>,
    unique_digests: Vec<String>,
    jobs: Vec<ThinLtoJobSpec>,
    phase: DtltoBatchPhase,
    batch_pins: HashMap<String, PinGuard>,
    remaining_missing_digests: HashSet<String>,
    authorized_peer_tokens: HashSet<String>,
    remaining_jobs: usize,
}

#[derive(Debug, Clone)]
struct QueuedDtltoTask {
    batch_id: String,
    parent_job_id: String,
    job_spec: ThinLtoJobSpec,
    attempts: u32,
    required_min_memory_bytes: u64,
    target_min_memory_bytes: u64,
    excluded_workers: HashSet<String>,
    seq: u64,
}

#[derive(Debug)]
struct InFlightDtltoTask {
    batch_id: String,
    parent_job_id: String,
    job_spec: ThinLtoJobSpec,
    worker_id: String,
    session_id: u64,
    namespace: String,
    attempts: u32,
    min_memory_bytes: u64,
    required_min_memory_bytes: u64,
    target_min_memory_bytes: u64,
    excluded_workers: HashSet<String>,
    seq: u64,
}

#[derive(Default)]
struct DtltoCleanupWork {
    cancel_peer_tasks: Vec<(
        String,
        String,
        Option<mpsc::UnboundedSender<Result<CoordinatorToWorker, Status>>>,
        mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    )>,
    remove_worker_auths: Vec<(String, Vec<String>)>,
    transient_releases: Vec<(Vec<PinGuard>, Vec<String>)>,
    drop_output_pins: Vec<PinGuard>,
}

fn pending_resume_waiters_for_worker(
    resume_waiters: &VecDeque<DtltoResumeWaiter>,
    worker_id: &str,
) -> usize {
    resume_waiters
        .iter()
        .filter(|rw| rw.worker_id == worker_id)
        .count()
}

fn pending_resume_waiters_for_ns(
    resume_waiters: &VecDeque<DtltoResumeWaiter>,
    ns: &str,
) -> usize {
    if ns.is_empty() {
        return 0;
    }
    resume_waiters
        .iter()
        .filter(|rw| rw.namespace == ns)
        .count()
}

pub(crate) fn should_try_bitcode_sharding(
    config: &CoordinatorConfig,
    req: &ExecuteRequest,
) -> bool {
    if req.driver_kind != crate::proto::DriverKind::Rustc as i32 {
        return false;
    }
    if config.cgu_shard_min_duration_ms == 0 {
        return true;
    }
    if req.estimated_duration_ms > 0 {
        return req.estimated_duration_ms >= config.cgu_shard_min_duration_ms;
    }
    let ws_hit = req.is_workspace_crate
        && config.cold_shard_min_workspace_source_bytes > 0
        && req.source_bytes >= config.cold_shard_min_workspace_source_bytes;
    let reg_hit = config.cold_shard_min_registry_source_bytes > 0
        && req.source_bytes >= config.cold_shard_min_registry_source_bytes;
    ws_hit || reg_hit
}

pub(crate) fn effective_requested_parallel_frontend_threads(
    config: &CoordinatorConfig,
    req: &ExecuteRequest,
) -> u32 {
    if req.driver_kind != crate::proto::DriverKind::Rustc as i32 {
        return 0;
    }
    let coord = if (2..=crate::config::MAX_PARALLEL_FRONTEND_THREADS)
        .contains(&config.parallel_frontend_threads)
    {
        config.parallel_frontend_threads
    } else {
        0
    };
    let client = if (2..=crate::config::MAX_PARALLEL_FRONTEND_THREADS)
        .contains(&req.parallel_frontend_threads)
    {
        req.parallel_frontend_threads
    } else {
        0
    };
    match (coord, client) {
        (0, 0) => 0,
        (c, 0) => c,
        (0, cl) => cl,
        (c, cl) => c.min(cl),
    }
}

pub(crate) fn effective_codegen_slot_cap(args: &[String]) -> u32 {
    let mut saw_emit = false;
    let mut has_codegen_emit = false;
    let mut explicit_cgu: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some(val) = arg.strip_prefix("--emit=") {
            saw_emit = true;
            for item in val.split(',') {
                let kind = item.split('=').next().unwrap_or("");
                if matches!(kind, "link" | "obj" | "asm" | "llvm-bc" | "llvm-ir" | "mir") {
                    has_codegen_emit = true;
                }
            }
        } else if arg == "--emit" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                saw_emit = true;
                for item in val.split(',') {
                    let kind = item.split('=').next().unwrap_or("");
                    if matches!(kind, "link" | "obj" | "asm" | "llvm-bc" | "llvm-ir" | "mir") {
                        has_codegen_emit = true;
                    }
                }
                i += 1;
            }
        } else if arg == "-C" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                if let Some(n_str) = val.strip_prefix("codegen-units=")
                    && let Ok(n) = n_str.parse::<u32>()
                {
                    explicit_cgu = Some(n.max(1));
                }
                i += 1;
            }
        } else if let Some(n_str) = arg.strip_prefix("-Ccodegen-units=")
            && let Ok(n) = n_str.parse::<u32>()
        {
            explicit_cgu = Some(n.max(1));
        }
        i += 1;
    }

    if saw_emit && !has_codegen_emit {
        1
    } else {
        explicit_cgu.unwrap_or(16)
    }
}

#[allow(clippy::too_many_arguments)]
fn allocate_job_cpu_slots(
    config: &CoordinatorConfig,
    worker: &mut WorkerSessionEntry,
    req: &ExecuteRequest,
    job_id: &str,
    available_free_for_pf: usize,
    codegen_available_free: usize,
    is_solo: bool,
    tenant_cap: Option<u32>,
    allow_parallel_frontend: bool,
    bitcode_arch_opt: Option<&str>,
) -> (u32, u32, usize) {
    let cpu_cap = if worker.cpu_cores > 0 {
        worker.cpu_cores
    } else {
        worker.max_concurrent_jobs.max(1)
    };
    let worker_slot_cap = worker.max_concurrent_jobs.max(1).min(cpu_cap);
    let max_per_job = config.max_cpu_slots_per_job.max(1);

    let desired = effective_requested_parallel_frontend_threads(config, req);
    let parallel_frontend_threads = if allow_parallel_frontend
        && desired >= 2
        && available_free_for_pf >= 2
        && should_try_bitcode_sharding(config, req)
        && worker_supports_parallel_frontend(worker, req, bitcode_arch_opt)
    {
        let k = desired
            .min(u32::try_from(available_free_for_pf).unwrap_or(u32::MAX))
            .min(cpu_cap)
            .min(max_per_job)
            .min(crate::config::MAX_PARALLEL_FRONTEND_THREADS);
        if k >= 2 { k } else { 0 }
    } else {
        0
    };

    let codegen_slots = if bitcode_arch_opt.is_some() || !should_try_bitcode_sharding(config, req) {
        1
    } else {
        let cgu_cap = effective_codegen_slot_cap(&req.normalized_args);
        let raw = max_per_job
            .min(cgu_cap)
            .min(cpu_cap)
            .min(u32::try_from(codegen_available_free).unwrap_or(u32::MAX));
        if is_solo {
            raw.max(1)
        } else {
            raw.min((worker_slot_cap / 2).max(1))
                .min(tenant_cap.map_or(u32::MAX, |c| (c / 2).max(1)))
                .max(1)
        }
    };

    let cpu_slots = codegen_slots.max(parallel_frontend_threads).max(1);
    if cpu_slots > 1 {
        worker
            .reserved_extra_slots
            .insert(job_id.to_string(), (cpu_slots - 1) as usize);
    }
    let early_release_extra_slots =
        if bitcode_arch_opt.is_some() || (codegen_slots == 1 && cpu_slots > 1) {
            (cpu_slots - 1) as usize
        } else {
            0
        };
    (cpu_slots, parallel_frontend_threads, early_release_extra_slots)
}

#[derive(Debug)]
struct InFlightBitcodeTask {
    worker_id: String,
    session_id: u64,
    namespace: String,
    parent_job_id: String,
    cgu_id: String,
    started_at_unix_secs: u64,
    done_tx: oneshot::Sender<BitcodeCguDone>,
}

struct OrphanedBitcodeTask {
    task_id: String,
    parent_job_id: String,
    cgu_id: String,
    done_tx: oneshot::Sender<BitcodeCguDone>,
}

#[derive(Debug)]
struct InFlightJob {
    worker_id: String,
    session_id: u64,
    namespace: String,
    label: String,
    kind: ActiveJobKindSnapshot,
    started_at_unix_secs: u64,
    tenant_max_concurrent_jobs: Option<u32>,
    event_tx: mpsc::UnboundedSender<JobEvent>,
    pipelined_sent: u8,
    reserved_slots: usize,
    early_release_extra_slots: usize,
    allowed_pools: Option<Vec<String>>,
    fair_share_weight: u32,
    require_microvm: bool,
    leader_token_id: Option<String>,
    dtlto_output_pins: Vec<PinGuard>,
    dtlto_leader_output_digests: Vec<String>,
}

#[derive(Debug)]
struct RustWaiterSpec {
    rustc_release: String,
    rustc_commit_hash: String,
    rustc_commit_date: String,
    rustup_toolchain_hint: Option<String>,
    host_triple: String,
    llvm_version: String,
    target_triple: String,
    min_worker_glibc: Option<GlibcVersion>,
    max_worker_glibc: Option<GlibcVersion>,
    link_mode: i32,
    needs_glibc: bool,
    requires_host_abi: bool,
    requires_tree_bundles: bool,
    requires_manifest_dir_mount: bool,
    requires_out_dir_mount: bool,
    requires_workspace_layout: bool,
    requires_ws_manifest: bool,
    requires_real_ws_manifest: bool,
    requires_ws_extra_files: bool,
    require_cranelift: bool,
    require_darwin_dsymutil: bool,
    require_clippy: bool,
    require_rustdoc: bool,
    require_bundled_rust_lld: bool,
    min_job_memory_bytes: u64,
    prefer_high_memory: bool,
}

#[derive(Debug)]
enum WaiterKind {
    Rust(Box<RustWaiterSpec>),
    C {
        target_triple: String,
        language: String,
    },
}

#[derive(Debug)]
struct QueuedWaiter {
    kind: WaiterKind,
    exclude_worker_id: Option<String>,
    clamped_est_ms: u64,
    seq: u64,
    access: DispatchAccess,
    notify: Arc<Notify>,
    canceled: Arc<AtomicBool>,
    woken: bool,
}

#[derive(Debug)]
pub struct QueueWaiterGuard {
    state: Arc<CoordinatorState>,
    key: u64,
    notify: Arc<Notify>,
    canceled: Arc<AtomicBool>,
}

impl QueueWaiterGuard {
    pub fn notified_owned(&self) -> tokio::sync::futures::OwnedNotified {
        Arc::clone(&self.notify).notified_owned()
    }

    pub fn is_canceled(&self) -> bool {
        self.canceled.load(Ordering::Acquire)
    }
}

impl Drop for QueueWaiterGuard {
    fn drop(&mut self) {
        let should_pump_dtlto = {
            let Ok(mut inner) = self.state.inner.lock() else {
                return;
            };
            if let Some(removed) = remove_waiter_locked(&mut inner, self.key)
                && removed.woken
            {
                wake_eligible_waiters_locked(&mut inner);
                !inner.dtlto_task_queue.is_empty()
            } else {
                false
            }
        };
        if should_pump_dtlto {
            self.state.pump_dtlto_scheduler();
        }
    }
}

type TenantAutoInstallTuple = (String, String, bool, bool);
type AutoInstallHistoryKey = (String, String, String, bool, bool);
type TenantAutoInstallQuotaMap = HashMap<String, Vec<(Instant, TenantAutoInstallTuple)>>;

#[derive(Debug, Default)]
struct RegistryInner {
    workers: HashMap<String, WorkerSessionEntry>,
    in_flight_jobs: HashMap<String, InFlightJob>,
    bitcode_emit_txs: HashMap<String, mpsc::UnboundedSender<BitcodeCguEmit>>,
    bitcode_tasks: HashMap<String, InFlightBitcodeTask>,
    tenant_active_jobs: HashMap<String, usize>,
    tenant_active_since: HashMap<String, Instant>,
    tenant_queued_waiters: HashMap<String, usize>,
    auto_install_history: HashMap<AutoInstallHistoryKey, Instant>,
    in_flight_auto_installs: HashMap<AutoInstallHistoryKey, Instant>,
    auto_install_notify: Arc<tokio::sync::Notify>,
    tenant_auto_install_quota: TenantAutoInstallQuotaMap,
    wait_queue: BTreeMap<u64, QueuedWaiter>,
    dtlto_resume_waiters: VecDeque<DtltoResumeWaiter>,
    dtlto_batches: HashMap<String, DtltoBatchState>,
    dtlto_task_queue: VecDeque<QueuedDtltoTask>,
    in_flight_dtlto_tasks: HashMap<String, InFlightDtltoTask>,
    next_dtlto_seq: u64,
    next_waiter_seq: u64,
    last_cluster_activity_unix_secs: u64,
}

#[derive(Debug, Default)]
struct TokenUploadedDigests {
    entries: HashMap<String, Instant>,
    order: VecDeque<(Instant, String)>,
}

#[derive(Debug, Default)]
struct WorkerCasAuthInner {
    active_digests: HashMap<String, HashMap<String, usize>>,
    uploaded_digests: HashMap<String, TokenUploadedDigests>,
}

/// RAII lease authorizing a worker token to download a set of job CAS digests until dropped.
#[derive(Debug)]
pub struct WorkerDigestLease {
    state: Arc<CoordinatorState>,
    worker_token_id: String,
    digests: Vec<String>,
}

impl Drop for WorkerDigestLease {
    fn drop(&mut self) {
        if self.digests.is_empty() || self.worker_token_id.is_empty() {
            return;
        }
        let mut cas_auth = self
            .state
            .worker_cas_auth
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(map) = cas_auth.active_digests.get_mut(&self.worker_token_id) {
            for digest in &self.digests {
                if let Some(count) = map.get_mut(digest) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        map.remove(digest);
                    }
                }
            }
            if map.is_empty() {
                cas_auth.active_digests.remove(&self.worker_token_id);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminWorkerSnapshot {
    pub worker_id: String,
    pub pool: String,
    pub sandbox_mode: String,
    pub cpu_cores: u32,
    pub max_concurrent_jobs: u32,
    pub active_jobs: u32,
    pub active_bitcode_tasks: u32,
    pub occupied_slots: u32,
    pub draining: bool,
    pub connected_at_unix_secs: u64,
    pub idle_since_unix_secs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminWorkersSnapshot {
    pub workers: Vec<AdminWorkerSnapshot>,
    pub wait_queue_depth: u64,
    pub dispatchable_wait_queue_depth: u64,
    pub ready_occupied_slots: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinishedJobMeta {
    pub worker_id: String,
    pub namespace: String,
    pub label: String,
    pub kind: ActiveJobKindSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinishedBitcodeTaskMeta {
    pub worker_id: String,
    pub namespace: String,
    pub cgu_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveJobSnapshot {
    pub job_id: String,
    pub worker_id: String,
    pub tenant_id: String,
    pub label: String,
    pub kind: ActiveJobKindSnapshot,
    pub cpu_slots: u32,
    pub started_at_unix_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantAdminSummarySnapshot {
    pub tenant_id: String,
    pub active_jobs: u32,
    pub queued_jobs: u32,
    pub private_cas_bytes: u64,
    pub suspended: bool,
    pub quotas: Option<TenantQuotas>,
    pub trial_active_compile_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AdminOverviewSnapshot {
    pub coordinator_started_at_unix_secs: u64,
    pub cluster_cores: u32,
    pub ready_occupied_slots: u64,
    pub wait_queue_depth: u64,
    pub dispatchable_wait_queue_depth: u64,
    pub pool_wait_queue_depths: BTreeMap<String, u64>,
    pub workers: Vec<AdminWorkerSnapshot>,
    pub active_jobs: Vec<ActiveJobSnapshot>,
    pub cas_bytes: u64,
    pub cas_blobs: u64,
    pub s3_cas_bytes: u64,
    pub s3_cas_blobs: u64,
    pub action_cache_hits: u64,
    pub action_cache_misses: u64,
    pub prewarm_queue_counts: PrewarmQueueCounts,
    pub tenants: Vec<TenantAdminSummarySnapshot>,
}

#[derive(Debug, Clone)]
pub struct DrainWorkerOutcome {
    pub found: bool,
    pub draining: bool,
    pub active_jobs: u32,
    pub active_bitcode_tasks: u32,
    pub worker_tx: Option<mpsc::Sender<Result<CoordinatorToWorker, Status>>>,
}

#[derive(Debug)]
pub struct S3InflightGuard {
    digest: String,
    inflight: Arc<Mutex<HashSet<String>>>,
}

impl S3InflightGuard {
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

impl Drop for S3InflightGuard {
    fn drop(&mut self) {
        self.inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.digest);
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VerifyAndPinOutcome {
    pub pinned_count: u32,
    pub missing_digests: Vec<String>,
    pub unpinned_digests: Vec<String>,
    pub newly_pinned_local: Vec<String>,
    pub newly_pinned_s3: Vec<String>,
}

#[derive(Debug)]
pub struct PurgeTenantCacheOutcome {
    pub tenant_id: String,
    pub rust_action_entries_deleted: u64,
    pub c_action_entries_deleted: u64,
    pub cas_visibility_entries_removed: u64,
    pub cas_bytes_reclaimed: u64,
    pub local_cas_blobs_deleted: u64,
    pub skipped_pinned_blobs: u64,
    pub s3_digests_to_delete: Vec<S3InflightGuard>,
}

#[derive(Debug, Clone, Default)]
pub struct CoordinatorMetricsSnapshot {
    pub workers_connected: usize,
    pub workers_draining: usize,
    pub cluster_cores: u32,
    pub active_jobs: usize,
    pub wait_queue_depth: usize,
    pub cluster_idle_seconds: u64,
    /// pool -> (ready_count, draining_count)
    pub pool_workers: std::collections::BTreeMap<String, (usize, usize)>,
    pub pool_wait_queue_depth: std::collections::BTreeMap<String, usize>,
    pub cas_bytes: u64,
    pub cas_blobs: u64,
    pub s3_cas_blobs: u64,
    pub s3_cas_bytes: u64,
    pub tenant_active_jobs: HashMap<String, usize>,
    pub tenant_queued_jobs: HashMap<String, usize>,
    pub tenant_private_cas_bytes: HashMap<String, u64>,
    pub tenant_session_pinned_bytes: HashMap<String, u64>,
    pub tenant_usage_totals: HashMap<String, UsageCounters>,
    pub prewarm_queue_counts: PrewarmQueueCounts,
    pub singleflight_in_flight: usize,
    pub singleflight_waiters: usize,
    pub singleflight_coalesced_total: u64,
}

#[derive(Debug)]
pub struct CoordinatorState {
    pub cas: Arc<CasStore>,
    pub dtlto_transient: Arc<DtltoTransientStore>,
    pub hot_cache: Arc<HotChunkCache>,
    pub action_cache: Arc<ActionCache>,
    pub config: CoordinatorConfig,
    pub auth_store: Option<Arc<TokenStore>>,
    pub cas_visibility: Option<Arc<CasVisibilityStore>>,
    pub crates_io_fetcher: Option<Arc<CratesIoFetcher>>,
    pub usage: Arc<UsageStore>,
    pub builds: Arc<BuildStore>,
    pub prewarm_queue: Arc<PrewarmQueueStore>,
    pub live_uploads: Arc<LiveUploadRegistry>,
    pub s3_cas: Option<Arc<S3CasStore>>,
    pub admin_events: Arc<AdminEventRingBuffer>,
    pub in_flight_compiles: Arc<InFlightCompileRegistry>,
    s3_spill_tx: Mutex<Option<mpsc::Sender<(String, u64)>>>,
    s3_spill_inflight: Arc<Mutex<HashSet<String>>>,
    pending_presigned_uploads: Mutex<HashMap<(String, String), PendingPresignedUpload>>,
    inner: Mutex<RegistryInner>,
    worker_cas_auth: Mutex<WorkerCasAuthInner>,
    session_leases: Mutex<SessionLeaseInner>,
    /// Outermost synchronization gate between `verify_and_pin_outputs_in` (shared read guard)
    /// and CAS/visibility/S3 evictors (`enforce_tenant_private_cas_quota`,
    /// `reclaim_evicted_binary_blobs`, `purge_tenant_cache`, exclusive write guard).
    /// Lock order: ALWAYS acquired BEFORE `cas.inner`, `session_leases`, `vis.db`/`vis.cache`,
    /// `s3_cas.db`/`s3_cas.cache`, `s3_spill_inflight`, and `hot_cache`. Never acquired nested.
    pin_evict_gate: std::sync::RwLock<()>,
    tenant_cas_quotas: Mutex<HashMap<String, u64>>,
    metrics_local_addr: OnceLock<std::net::SocketAddr>,
    action_cache_hits: AtomicU64,
    action_cache_misses: AtomicU64,
    next_session_id: AtomicU64,
    started_at_unix_secs: u64,
    cas_epoch: String,
    cas_eviction_seq: Arc<AtomicU64>,
}

fn build_crates_io_fetcher(config: &CoordinatorConfig) -> Option<Arc<CratesIoFetcher>> {
    if config.crates_io_fetch {
        match CratesIoFetcher::with_tenant_limits(
            &config.crates_io_base_url,
            config.max_source_bytes,
            config.crates_io_max_concurrent_per_tenant,
            config.crates_io_max_fetches_per_min_per_tenant,
        ) {
            Ok(fetcher) => Some(Arc::new(fetcher)),
            Err(err) => {
                tracing::warn!(
                    base_url = %config.crates_io_base_url,
                    error = %err,
                    "disabling crates.io direct fetch due to invalid configuration"
                );
                None
            }
        }
    } else {
        None
    }
}

pub(crate) fn compute_cluster_isolation_mode<'a>(
    worker_sandbox_modes: impl Iterator<Item = &'a str>,
    require_microvm_workers: bool,
    require_sandboxed_workers: bool,
) -> String {
    let mut any_worker = false;
    let mut has_kvm = false;
    let mut has_ns = false;
    let mut has_none = false;
    for mode in worker_sandbox_modes {
        any_worker = true;
        match mode {
            crate::config::SANDBOX_MODE_KVM_MICROVM => has_kvm = true,
            crate::config::SANDBOX_MODE_LINUX_NS => has_ns = true,
            _ => has_none = true,
        }
    }
    if any_worker {
        let kinds = usize::from(has_kvm) + usize::from(has_ns) + usize::from(has_none);
        if kinds > 1 {
            "mixed".to_string()
        } else if has_kvm {
            crate::config::SANDBOX_MODE_KVM_MICROVM.to_string()
        } else if has_ns {
            crate::config::SANDBOX_MODE_LINUX_NS.to_string()
        } else {
            crate::config::SANDBOX_MODE_NONE.to_string()
        }
    } else if require_microvm_workers {
        crate::config::SANDBOX_MODE_KVM_MICROVM.to_string()
    } else if require_sandboxed_workers {
        "sandboxed".to_string()
    } else {
        String::new()
    }
}

impl CoordinatorState {
    pub fn new(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
    ) -> Arc<Self> {
        let crates_io_fetcher = build_crates_io_fetcher(&config);
        Self::with_auth_and_visibility(cas, action_cache, config, crates_io_fetcher, None, None)
    }

    pub fn with_crates_io_fetcher(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
        crates_io_fetcher: Option<Arc<CratesIoFetcher>>,
    ) -> Arc<Self> {
        Self::with_auth_and_visibility(cas, action_cache, config, crates_io_fetcher, None, None)
    }

    pub fn with_auth_store(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
        auth_store: Option<Arc<TokenStore>>,
    ) -> Arc<Self> {
        let crates_io_fetcher = build_crates_io_fetcher(&config);
        Self::with_auth_and_visibility(
            cas,
            action_cache,
            config,
            crates_io_fetcher,
            auth_store,
            None,
        )
    }

    pub fn with_auth_and_visibility(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
        crates_io_fetcher: Option<Arc<CratesIoFetcher>>,
        auth_store: Option<Arc<TokenStore>>,
        cas_visibility: Option<Arc<CasVisibilityStore>>,
    ) -> Arc<Self> {
        Self::with_auth_visibility_and_usage(
            cas,
            action_cache,
            config,
            crates_io_fetcher,
            auth_store,
            cas_visibility,
            UsageStore::in_memory(),
        )
    }

    pub fn with_auth_visibility_and_usage(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
        crates_io_fetcher: Option<Arc<CratesIoFetcher>>,
        auth_store: Option<Arc<TokenStore>>,
        cas_visibility: Option<Arc<CasVisibilityStore>>,
        usage: Arc<UsageStore>,
    ) -> Arc<Self> {
        Self::with_auth_visibility_usage_and_builds(
            cas,
            action_cache,
            config,
            crates_io_fetcher,
            auth_store,
            cas_visibility,
            usage,
            BuildStore::in_memory(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_auth_visibility_usage_and_builds(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
        crates_io_fetcher: Option<Arc<CratesIoFetcher>>,
        auth_store: Option<Arc<TokenStore>>,
        cas_visibility: Option<Arc<CasVisibilityStore>>,
        usage: Arc<UsageStore>,
        builds: Arc<BuildStore>,
    ) -> Arc<Self> {
        let prewarm_queue = PrewarmQueueStore::in_memory(
            config.prewarm_max_queue_entries,
            config.prewarm_max_attempts,
        );
        Self::with_auth_visibility_usage_builds_and_prewarm(
            cas,
            action_cache,
            config,
            crates_io_fetcher,
            auth_store,
            cas_visibility,
            usage,
            builds,
            prewarm_queue,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_auth_visibility_usage_builds_and_prewarm(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
        crates_io_fetcher: Option<Arc<CratesIoFetcher>>,
        auth_store: Option<Arc<TokenStore>>,
        cas_visibility: Option<Arc<CasVisibilityStore>>,
        usage: Arc<UsageStore>,
        builds: Arc<BuildStore>,
        prewarm_queue: Arc<PrewarmQueueStore>,
    ) -> Arc<Self> {
        Self::with_auth_visibility_usage_builds_prewarm_and_s3_cas(
            cas,
            action_cache,
            config,
            crates_io_fetcher,
            auth_store,
            cas_visibility,
            usage,
            builds,
            prewarm_queue,
            None,
        )
    }

    pub fn with_s3_cas(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
        s3_cas: Option<Arc<S3CasStore>>,
    ) -> Arc<Self> {
        let crates_io_fetcher = build_crates_io_fetcher(&config);
        let prewarm_queue = PrewarmQueueStore::in_memory(
            config.prewarm_max_queue_entries,
            config.prewarm_max_attempts,
        );
        Self::with_auth_visibility_usage_builds_prewarm_and_s3_cas(
            cas,
            action_cache,
            config,
            crates_io_fetcher,
            None,
            None,
            UsageStore::in_memory(),
            BuildStore::in_memory(),
            prewarm_queue,
            s3_cas,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_auth_visibility_usage_builds_prewarm_and_s3_cas(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
        crates_io_fetcher: Option<Arc<CratesIoFetcher>>,
        auth_store: Option<Arc<TokenStore>>,
        cas_visibility: Option<Arc<CasVisibilityStore>>,
        usage: Arc<UsageStore>,
        builds: Arc<BuildStore>,
        prewarm_queue: Arc<PrewarmQueueStore>,
        s3_cas: Option<Arc<S3CasStore>>,
    ) -> Arc<Self> {
        let dtlto_transient = DtltoTransientStore::open_temp(config.dtlto_transient_cas_max_bytes)
            .expect("temp dtlto transient store");
        Self::with_auth_visibility_usage_builds_prewarm_s3_and_dtlto(
            cas,
            dtlto_transient,
            action_cache,
            config,
            crates_io_fetcher,
            auth_store,
            cas_visibility,
            usage,
            builds,
            prewarm_queue,
            s3_cas,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_auth_visibility_usage_builds_prewarm_s3_and_dtlto(
        cas: Arc<CasStore>,
        dtlto_transient: Arc<DtltoTransientStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
        crates_io_fetcher: Option<Arc<CratesIoFetcher>>,
        auth_store: Option<Arc<TokenStore>>,
        cas_visibility: Option<Arc<CasVisibilityStore>>,
        usage: Arc<UsageStore>,
        builds: Arc<BuildStore>,
        prewarm_queue: Arc<PrewarmQueueStore>,
        s3_cas: Option<Arc<S3CasStore>>,
    ) -> Arc<Self> {
        let hot_cache = HotChunkCache::new(config.hot_cache_max_bytes);
        action_cache.set_max_private_entries_per_namespace(
            (config.max_private_ac_entries_per_tenant > 0)
                .then_some(config.max_private_ac_entries_per_tenant),
        );
        let cas_epoch = Uuid::new_v4().to_string();
        let cas_eviction_seq = Arc::new(AtomicU64::new(0));
        if let Some(vis) = &cas_visibility {
            let vis_p = Arc::clone(vis);
            cas.set_protected_policy(
                Arc::new(move |d| vis_p.is_public(d)),
                config.cas_public_reserved_bytes.min(config.cas_max_bytes),
            );
        }
        {
            let vis_e = cas_visibility.clone();
            let hot_e = Arc::clone(&hot_cache);
            let s3_e = s3_cas.clone();
            let eviction_seq_e = Arc::clone(&cas_eviction_seq);
            cas.set_eviction_hook(Arc::new(move |digests| {
                let non_s3: Vec<String> = digests
                    .iter()
                    .filter(|d| s3_e.as_ref().is_none_or(|s3| !s3.contains(d)))
                    .cloned()
                    .collect();
                if !non_s3.is_empty() {
                    eviction_seq_e.fetch_add(1, Ordering::Relaxed);
                    if let Some(ref vis_e) = vis_e
                        && let Err(err) = vis_e.remove_evicted_digests(&non_s3)
                    {
                        tracing::warn!(
                            error = %err,
                            "failed to prune evicted digests from cas_visibility"
                        );
                    }
                }
                for d in digests {
                    hot_e.remove(d);
                }
            }));
        }
        let mut initial_quotas = HashMap::new();
        if let Some(store) = &auth_store {
            for policy in store.all_tenant_policies() {
                if !policy.tenant_id.is_empty()
                    && policy.tenant_id != PUBLIC_NAMESPACE
                    && policy.tenant_id != LEGACY_NAMESPACE
                    && policy.quotas.max_private_cas_bytes > 0
                {
                    initial_quotas.insert(policy.tenant_id, policy.quotas.max_private_cas_bytes);
                }
            }
        }
        Arc::new(Self {
            cas,
            dtlto_transient,
            hot_cache,
            action_cache,
            config,
            auth_store,
            cas_visibility,
            crates_io_fetcher,
            usage,
            builds,
            prewarm_queue,
            live_uploads: Arc::new(LiveUploadRegistry::default()),
            s3_cas,
            admin_events: Arc::new(AdminEventRingBuffer::default()),
            in_flight_compiles: InFlightCompileRegistry::new(),
            s3_spill_tx: Mutex::new(None),
            s3_spill_inflight: Arc::new(Mutex::new(HashSet::new())),
            pending_presigned_uploads: Mutex::new(HashMap::new()),
            inner: Mutex::new(RegistryInner::default()),
            worker_cas_auth: Mutex::new(WorkerCasAuthInner::default()),
            session_leases: Mutex::new(SessionLeaseInner::default()),
            pin_evict_gate: std::sync::RwLock::new(()),
            tenant_cas_quotas: Mutex::new(initial_quotas),
            metrics_local_addr: OnceLock::new(),
            action_cache_hits: AtomicU64::new(0),
            action_cache_misses: AtomicU64::new(0),
            next_session_id: AtomicU64::new(1),
            started_at_unix_secs: current_unix_secs(),
            cas_epoch,
            cas_eviction_seq,
        })
    }

    pub fn open(config: &Config) -> anyhow::Result<Arc<Self>> {
        anyhow::ensure!(
            !(config.coordinator.multi_tenant && config.coordinator.auth_token_file.is_some()),
            "coordinator.auth_token_file cannot be combined with coordinator.multi_tenant = true; use the Coordinator token registry instead"
        );
        let auth_store = if config.coordinator.multi_tenant {
            Some(TokenStore::open(&config.coordinator_auth_db_path())?)
        } else {
            None
        };
        let _ = crate::transport::CoordinatorServerTransport::from_coordinator_config_with_auth_store(
            &config.coordinator,
            auth_store.clone(),
        )?;
        let cas = CasStore::open(
            config.coordinator_cas_dir(),
            CasKeyMode::DigestOnly,
            config.coordinator.cas_max_bytes,
        )?;
        let action_cache = Arc::new(ActionCache::open(
            &config.coordinator_action_cache_path(),
            config.coordinator.action_cache_max_entries,
            config.coordinator.action_cache_max_bytes,
        )?);
        let s3_cas = match S3CasConfig::from_coordinator_config(&config.coordinator)? {
            Some(cfg) => Some(S3CasStore::open(&config.coordinator_s3_index_path(), cfg)?),
            None => None,
        };
        let cas_visibility = if config.coordinator.multi_tenant {
            let vis = CasVisibilityStore::open(&config.coordinator_cas_visibility_path())?;
            let mut live_digests = cas.all_digests();
            if let Some(ref s3) = s3_cas {
                live_digests.extend(s3.all_digests());
            }
            vis.reconcile_with_cas(&live_digests)?;
            Some(vis)
        } else {
            None
        };
        let usage = UsageStore::open(&config.coordinator_usage_db_path())?;
        let builds = BuildStore::open(&config.coordinator_builds_db_path())?;
        let prewarm_queue = PrewarmQueueStore::open(
            &config.coordinator_prewarm_queue_db_path(),
            config.coordinator.prewarm_max_queue_entries,
            config.coordinator.prewarm_max_attempts,
        )?;
        let dtlto_transient = DtltoTransientStore::open_wiped(
            &config.coordinator_dtlto_transient_cas_dir(),
            config.coordinator.dtlto_transient_cas_max_bytes,
        )?;
        let crates_io_fetcher = build_crates_io_fetcher(&config.coordinator);
        Ok(Self::with_auth_visibility_usage_builds_prewarm_s3_and_dtlto(
            cas,
            dtlto_transient,
            action_cache,
            config.coordinator.clone(),
            crates_io_fetcher,
            auth_store,
            cas_visibility,
            usage,
            builds,
            prewarm_queue,
            s3_cas,
        ))
    }

    pub fn is_multi_tenant(&self) -> bool {
        self.config.multi_tenant || self.auth_store.is_some()
    }

    pub fn alloc_session_id(&self) -> u64 {
        self.next_session_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn record_cache_hit(&self) {
        self.action_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cache_miss(&self) {
        self.action_cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn cache_hits(&self) -> u64 {
        self.action_cache_hits.load(Ordering::Relaxed)
    }

    pub fn cache_misses(&self) -> u64 {
        self.action_cache_misses.load(Ordering::Relaxed)
    }

    pub fn started_at_unix_secs(&self) -> u64 {
        self.started_at_unix_secs
    }

    pub fn cas_epoch(&self) -> &str {
        &self.cas_epoch
    }

    pub fn cas_eviction_seq(&self) -> u64 {
        self.cas_eviction_seq.load(Ordering::Relaxed)
    }

    pub fn is_tenant_suspended(&self, tenant_id: &str) -> bool {
        self.auth_store
            .as_ref()
            .is_some_and(|store| store.is_tenant_suspended(tenant_id))
    }

    fn credit_active_compile_ms(&self, tenant_id: &str, delta_ms: u64) {
        if tenant_id.is_empty() || delta_ms == 0 {
            return;
        }
        self.usage.record_active_compile_ms(tenant_id, delta_ms);
        if let Some(store) = self.auth_store.as_ref() {
            store.record_trial_active_compile_ms(tenant_id, delta_ms);
        }
    }

    pub fn live_in_flight_active_compile_ms(&self, tenant_id: &str) -> u64 {
        if tenant_id.is_empty() {
            return 0;
        }
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        inner
            .tenant_active_since
            .get(tenant_id)
            .map_or(0, |t| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    pub fn checkpoint_active_compile_ms(&self, only_tenant: Option<&str>) {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let credits: Vec<(String, u64)> = inner
            .tenant_active_since
            .iter_mut()
            .filter(|(ns, _)| only_tenant.is_none_or(|t| ns.as_str() == t))
            .filter_map(|(ns, active_since)| {
                let elapsed_ms = u64::try_from(active_since.elapsed().as_millis()).unwrap_or(u64::MAX);
                if elapsed_ms > 0 {
                    *active_since += Duration::from_millis(elapsed_ms);
                    Some((ns.clone(), elapsed_ms))
                } else {
                    None
                }
            })
            .collect();
        for (ns, elapsed_ms) in credits {
            self.credit_active_compile_ms(&ns, elapsed_ms);
        }
    }

    pub fn check_trial_limit(&self, tenant_id: &str) -> Result<(), TrialLimitViolation> {
        let Some(store) = self.auth_store.as_ref() else {
            return Ok(());
        };
        if tenant_id.is_empty() {
            return Ok(());
        }
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let live_in_flight_ms = inner
            .tenant_active_since
            .get(tenant_id)
            .map_or(0, |t| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX));
        store.check_trial_limit(
            tenant_id,
            live_in_flight_ms,
            crate::coordinator::auth::now_unix_secs(),
        )
    }

    pub fn live_trial_status(&self, tenant_id: &str) -> LiveTrialStatus {
        let Some(store) = self.auth_store.as_ref() else {
            return LiveTrialStatus::default();
        };
        if tenant_id.is_empty() {
            return LiveTrialStatus::default();
        }
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let live_in_flight_ms = inner
            .tenant_active_since
            .get(tenant_id)
            .map_or(0, |t| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX));
        store.live_trial_status(
            tenant_id,
            live_in_flight_ms,
            crate::coordinator::auth::now_unix_secs(),
        )
    }

    pub fn shutdown_all_workers(&self) {
        let (shutdown_txs, orphaned_senders, orphaned_bitcode, dtlto_cleanup) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let workers = std::mem::take(&mut inner.workers);
            let mut shutdown_txs = Vec::with_capacity(workers.len());
            let mut senders = Vec::new();
            let mut bitcode_orphans = Vec::new();
            let mut credits = Vec::new();
            let mut dtlto_cleanup = DtltoCleanupWork::default();
            for (_worker_id, mut entry) in workers {
                if let Some(stx) = entry.shutdown_tx.take() {
                    shutdown_txs.push(stx);
                }
                drain_worker_orphans_locked(
                    &mut inner,
                    entry,
                    &mut senders,
                    &mut bitcode_orphans,
                    &mut credits,
                    &mut dtlto_cleanup,
                );
            }
            for (ns, ms) in credits {
                self.credit_active_compile_ms(&ns, ms);
            }
            let waiter_keys: Vec<u64> = inner.wait_queue.keys().copied().collect();
            for key in waiter_keys {
                if let Some(w) = remove_waiter_locked(&mut inner, key) {
                    w.notify.notify_one();
                }
            }
            inner.dtlto_resume_waiters.clear();
            inner.dtlto_task_queue.clear();
            (shutdown_txs, senders, bitcode_orphans, dtlto_cleanup)
        };

        for stx in shutdown_txs {
            let _ = stx.send(());
        }
        notify_worker_orphans(
            orphaned_senders,
            orphaned_bitcode,
            "coordinator shutting down",
        );
        self.execute_dtlto_cleanup(dtlto_cleanup);
    }

    pub fn cancel_tenant_queued_waiters(&self, tenant_id: &str) -> usize {
        if tenant_id.is_empty() {
            return 0;
        }
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let keys: Vec<u64> = inner
            .wait_queue
            .iter()
            .filter(|(_, w)| w.access.namespace == tenant_id)
            .map(|(&k, _)| k)
            .collect();
        let count = keys.len();
        let mut any_woken = false;
        for key in keys {
            if let Some(w) = remove_waiter_locked(&mut inner, key) {
                w.canceled.store(true, Ordering::Release);
                w.notify.notify_one();
                any_woken |= w.woken;
            }
        }
        if any_woken && !inner.wait_queue.is_empty() {
            wake_eligible_waiters_locked(&mut inner);
        }
        count
    }

    pub fn queued_waiter_count(&self) -> usize {
        self.inner
            .lock()
            .expect("coordinator state mutex poisoned")
            .wait_queue
            .len()
    }

    pub fn dispatch_access_for_principal(&self, principal: &AuthPrincipal) -> DispatchAccess {
        let require_sandboxed = self.config.resolved_require_sandboxed_workers();
        let require_microvm = self.config.require_microvm_workers;
        match principal {
            AuthPrincipal::Legacy => DispatchAccess {
                allowed_pools: None,
                require_sandboxed,
                require_microvm,
                allow_auto_install: true,
                auto_install_daily_limit: None,
                namespace: LEGACY_NAMESPACE.to_string(),
                fair_share_weight: 1,
                max_concurrent_jobs: None,
            },
            AuthPrincipal::Tenant {
                tenant_id,
                allowed_pools,
                quotas,
                ..
            } => DispatchAccess {
                allowed_pools: Some(allowed_pools.clone()),
                require_sandboxed,
                require_microvm,
                allow_auto_install: self.config.tenant_auto_install_max_per_day > 0,
                auto_install_daily_limit: Some(self.config.tenant_auto_install_max_per_day),
                namespace: tenant_id.clone(),
                fair_share_weight: quotas.fair_share_weight.max(1),
                max_concurrent_jobs: Some(quotas.max_concurrent_jobs),
            },
            AuthPrincipal::Prewarmer { allowed_pools, .. } => DispatchAccess {
                allowed_pools: Some(allowed_pools.clone()),
                require_sandboxed,
                require_microvm,
                allow_auto_install: true,
                auto_install_daily_limit: None,
                namespace: PUBLIC_NAMESPACE.to_string(),
                fair_share_weight: 1,
                max_concurrent_jobs: None,
            },
            AuthPrincipal::Worker { .. } | AuthPrincipal::Admin { .. } => DispatchAccess {
                allowed_pools: Some(Vec::new()),
                require_sandboxed: true,
                require_microvm: true,
                allow_auto_install: false,
                auto_install_daily_limit: None,
                namespace: String::new(),
                fair_share_weight: 1,
                max_concurrent_jobs: Some(0),
            },
        }
    }

    fn legacy_dispatch_access(&self) -> DispatchAccess {
        DispatchAccess {
            allowed_pools: None,
            require_sandboxed: self.config.resolved_require_sandboxed_workers(),
            require_microvm: self.config.require_microvm_workers,
            allow_auto_install: true,
            auto_install_daily_limit: None,
            namespace: LEGACY_NAMESPACE.to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: None,
        }
    }

    fn insert_waiter_entry_locked(
        self: &Arc<Self>,
        inner: &mut RegistryInner,
        kind: WaiterKind,
        exclude_worker_id: Option<&str>,
        clamped_est_ms: u64,
        access: DispatchAccess,
    ) -> QueueWaiterGuard {
        let notify = Arc::new(Notify::new());
        let canceled = Arc::new(AtomicBool::new(false));
        let seq = inner.next_waiter_seq;
        inner.next_waiter_seq = inner.next_waiter_seq.wrapping_add(1);
        if !access.namespace.is_empty() {
            *inner
                .tenant_queued_waiters
                .entry(access.namespace.clone())
                .or_insert(0) += 1;
        }
        inner.wait_queue.insert(
            seq,
            QueuedWaiter {
                kind,
                exclude_worker_id: exclude_worker_id.map(str::to_string),
                clamped_est_ms,
                seq,
                access,
                notify: Arc::clone(&notify),
                canceled: Arc::clone(&canceled),
                woken: false,
            },
        );
        QueueWaiterGuard {
            state: Arc::clone(self),
            key: seq,
            notify,
            canceled,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_queue_waiter_locked(
        self: &Arc<Self>,
        inner: &mut RegistryInner,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
        prefer_high_memory: bool,
        access: DispatchAccess,
    ) -> QueueWaiterGuard {
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);
        let requires_tree_bundles = request_has_tree_bundles(req);
        let requires_manifest_dir_mount = requested_manifest_dir_mount(req).is_some();
        let requires_out_dir_mount = requested_out_dir_mount(req).is_some();
        let requires_workspace_layout = canonical_ws_rel_dir(req).is_some();
        let requires_real_ws_manifest = crate::action_key::request_requires_real_ws_manifest(req);
        let requires_ws_manifest = request_has_ws_manifest(req) && !requires_real_ws_manifest;
        let requires_ws_extra_files = crate::action_key::request_has_ws_extra_files(req);
        let require_cranelift = request_requires_cranelift(req);
        let require_darwin_dsymutil = crate::action_key::request_requires_darwin_dsymutil(req);
        let require_clippy = request_requires_clippy(req);
        let require_rustdoc = request_requires_rustdoc(req);
        let require_bundled_rust_lld = crate::action_key::request_requires_bundled_rust_lld(req);
        let clamped_est_ms = req
            .estimated_duration_ms
            .min(self.config.max_estimated_duration_ms);
        let kind = WaiterKind::Rust(Box::new(RustWaiterSpec {
            rustc_release: req.rustc_release.clone(),
            rustc_commit_hash: req.rustc_commit_hash.clone(),
            rustc_commit_date: req.rustc_commit_date.clone(),
            rustup_toolchain_hint: req.rustup_toolchain_hint.clone(),
            host_triple: req.host_triple.clone(),
            llvm_version: req.llvm_version.clone(),
            target_triple: req.target_triple.clone(),
            min_worker_glibc: req.min_worker_glibc.or(req.client_glibc),
            max_worker_glibc: req.max_worker_glibc,
            link_mode: req.link_mode,
            needs_glibc,
            requires_host_abi,
            requires_tree_bundles,
            requires_manifest_dir_mount,
            requires_out_dir_mount,
            requires_workspace_layout,
            requires_ws_manifest,
            requires_real_ws_manifest,
            requires_ws_extra_files,
            require_cranelift,
            require_darwin_dsymutil,
            require_clippy,
            require_rustdoc,
            require_bundled_rust_lld,
            min_job_memory_bytes,
            prefer_high_memory,
        }));
        self.insert_waiter_entry_locked(inner, kind, exclude_worker_id, clamped_est_ms, access)
    }

    pub fn enqueue_c_waiter(
        self: &Arc<Self>,
        access: DispatchAccess,
        target_triple: &str,
        language: &str,
        exclude_worker_id: Option<&str>,
    ) -> Result<QueueWaiterGuard, String> {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if self.is_multi_tenant() && access.max_concurrent_jobs.is_some() {
            let queued = inner
                .tenant_queued_waiters
                .get(&access.namespace)
                .copied()
                .unwrap_or(0);
            if queued >= self.config.max_queued_jobs_per_tenant {
                return Err("tenant wait queue full".to_string());
            }
        }
        Ok(self.insert_waiter_entry_locked(
            &mut inner,
            WaiterKind::C {
                target_triple: target_triple.to_string(),
                language: language.to_string(),
            },
            exclude_worker_id,
            0,
            access,
        ))
    }

    pub fn register_queue_waiter(
        self: &Arc<Self>,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
    ) -> QueueWaiterGuard {
        self.register_queue_waiter_with_access(req, exclude_worker_id, self.legacy_dispatch_access())
    }

    pub fn register_queue_waiter_with_access(
        self: &Arc<Self>,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        access: DispatchAccess,
    ) -> QueueWaiterGuard {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        self.insert_queue_waiter_locked(&mut inner, req, exclude_worker_id, 0, false, access)
    }

    pub fn try_register_queue_waiter_with_access(
        self: &Arc<Self>,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        access: DispatchAccess,
    ) -> Option<QueueWaiterGuard> {
        self.try_register_queue_waiter_with_memory_floor(req, exclude_worker_id, 0, access)
    }

    pub fn try_register_queue_waiter_with_memory_floor(
        self: &Arc<Self>,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
        access: DispatchAccess,
    ) -> Option<QueueWaiterGuard> {
        self.try_register_queue_waiter_with_memory_policy(
            req,
            exclude_worker_id,
            min_job_memory_bytes,
            false,
            access,
        )
    }

    pub fn try_register_queue_waiter_with_memory_policy(
        self: &Arc<Self>,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
        prefer_high_memory: bool,
        access: DispatchAccess,
    ) -> Option<QueueWaiterGuard> {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if self.is_multi_tenant() && access.max_concurrent_jobs.is_some() {
            let queued = inner
                .tenant_queued_waiters
                .get(&access.namespace)
                .copied()
                .unwrap_or(0);
            if queued >= self.config.max_queued_jobs_per_tenant {
                return None;
            }
        }
        Some(self.insert_queue_waiter_locked(
            &mut inner,
            req,
            exclude_worker_id,
            min_job_memory_bytes,
            prefer_high_memory,
            access,
        ))
    }

    pub fn register_worker(
        &self,
        session_id: u64,
        reg: WorkerRegister,
        tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
        shutdown_tx: oneshot::Sender<()>,
    ) -> Option<DirectFetchSecret> {
        self.register_worker_for_principal(&AuthPrincipal::Legacy, session_id, reg, tx, shutdown_tx)
            .expect("legacy worker registration cannot fail")
    }

    /// Validates role, pool affinity, `worker_id_prefix`, and anti-hijack ownership before
    /// registering a worker session, and suppresses direct-fetch secrets in multi-tenant mode.
    pub fn register_worker_for_principal(
        &self,
        principal: &AuthPrincipal,
        session_id: u64,
        reg: WorkerRegister,
        tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
        shutdown_tx: oneshot::Sender<()>,
    ) -> Result<Option<DirectFetchSecret>, Status> {
        self.register_worker_for_principal_inner(
            principal,
            session_id,
            reg,
            tx,
            shutdown_tx,
            true,
        )
    }

    /// Registers a `WorkerSession` stream with `dtlto_dispatch_ready = false` so frame #0 is
    /// always `WorkerRegistered` before `attach_worker_reliable_tx` enables DTLTO peer dispatch.
    pub fn register_worker_for_principal_for_session(
        &self,
        principal: &AuthPrincipal,
        session_id: u64,
        reg: WorkerRegister,
        tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
        shutdown_tx: oneshot::Sender<()>,
    ) -> Result<Option<DirectFetchSecret>, Status> {
        self.register_worker_for_principal_inner(
            principal,
            session_id,
            reg,
            tx,
            shutdown_tx,
            false,
        )
    }

    fn register_worker_for_principal_inner(
        &self,
        principal: &AuthPrincipal,
        session_id: u64,
        reg: WorkerRegister,
        tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
        shutdown_tx: oneshot::Sender<()>,
        dtlto_dispatch_ready: bool,
    ) -> Result<Option<DirectFetchSecret>, Status> {
        if reg.worker_id.is_empty() {
            return Err(Status::invalid_argument("worker_id must not be empty"));
        }
        let pool = normalize_tenant_pool(&reg.tenant_pool);
        validate_pool_name(pool).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let sandbox_mode = normalize_and_validate_sandbox_mode(&reg.sandbox_mode)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let supports_manifest_dir_mount =
            reg.supports_manifest_dir_mount && is_sandboxed_mode(&sandbox_mode);
        let supports_out_dir_mount =
            reg.supports_out_dir_mount && is_sandboxed_mode(&sandbox_mode);
        let supports_ws_manifest = reg.supports_ws_manifest && reg.supports_workspace_layout;
        let supports_real_ws_manifest = reg.supports_real_ws_manifest && supports_manifest_dir_mount;
        let supports_ws_extra_files = reg.supports_ws_extra_files && reg.supports_workspace_layout;

        let (owner_token_id, tenant_pool) = match principal {
            AuthPrincipal::Legacy => {
                if self.is_multi_tenant() {
                    return Err(Status::permission_denied(
                        "legacy principal is not permitted in multi-tenant mode",
                    ));
                }
                (None, pool.to_string())
            }
            AuthPrincipal::Worker {
                token_id,
                allowed_pools,
                worker_id_prefix,
            } => {
                if !allowed_pools.iter().any(|p| p == pool) {
                    return Err(Status::permission_denied(format!(
                        "worker token is not authorized for tenant_pool {pool:?}"
                    )));
                }
                if let Some(prefix) = worker_id_prefix
                    && !reg.worker_id.starts_with(prefix.as_str())
                {
                    return Err(Status::permission_denied(
                        "worker_id does not match token worker_id_prefix",
                    ));
                }
                (Some(token_id.clone()), pool.to_string())
            }
            _ => {
                return Err(Status::permission_denied(
                    "only Worker principals may register workers",
                ));
            }
        };

        let initial_speed = if reg.speed_score.is_finite() && reg.speed_score > 0.0 {
            reg.speed_score
        } else {
            1.0
        };
        let last_rtt_ms = if reg.rtt_ms.is_finite() && reg.rtt_ms > 0.0 {
            reg.rtt_ms
        } else {
            0.0
        };
        let suppress_direct_fetch =
            self.is_multi_tenant() && !self.config.allow_direct_fetch_in_multi_tenant;
        let (cas_advertise_url, direct_fetch_hmac_secret) =
            if suppress_direct_fetch || reg.cas_advertise_url.is_empty() {
                (None, None)
            } else {
                match validate_direct_cas_url(&reg.cas_advertise_url) {
                    Ok(canonical_url) => {
                        let secret = generate_session_secret();
                        (Some(canonical_url), Some(secret))
                    }
                    Err(err) => {
                        tracing::warn!(
                            worker_id = %reg.worker_id,
                            session_id,
                            cas_advertise_url = %reg.cas_advertise_url,
                            error = %err,
                            "invalid worker cas_advertise_url; disabling direct fetch for session"
                        );
                        (None, None)
                    }
                }
            };
        let returned_secret = direct_fetch_hmac_secret.clone();

        let (
            orphaned_senders,
            orphaned_bitcode,
            old_shutdown_tx,
            worker_id_for_event,
            replaced_info,
            dtlto_cleanup,
            should_pump_dtlto,
        ) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            if self.is_multi_tenant()
                && let Some(existing) = inner.workers.get(&reg.worker_id)
                && (existing.owner_token_id != owner_token_id
                    || existing.tenant_pool != tenant_pool)
            {
                return Err(Status::permission_denied(
                    "worker_id is already owned by another worker token or tenant_pool",
                ));
            }
            inner
                .auto_install_history
                .retain(|(wid, _, _, _, _), _| wid != &reg.worker_id);
            inner
                .in_flight_auto_installs
                .retain(|(wid, _, _, _, _), _| wid != &reg.worker_id);
            let connected_at_unix_secs = current_unix_secs();
            let worker_id_for_event = reg.worker_id.clone();
            let mut toolchains = reg.toolchains;
            clamp_toolchains_for_sandbox(&mut toolchains, &sandbox_mode);
            let dtlto_clang_backends = sanitize_dtlto_clang_backends(&reg.dtlto_clang_backends);
            let new_entry = WorkerSessionEntry {
                worker_id: reg.worker_id.clone(),
                session_id,
                owner_token_id,
                tenant_pool,
                sandbox_mode,
                cpu_cores: reg.cpu_cores,
                max_concurrent_jobs: reg.max_concurrent_jobs.max(1),
                max_job_memory_bytes: reg.max_job_memory_bytes,
                toolchains,
                clang: reg.clang,
                glibc_version: reg.glibc_version,
                active_jobs: HashSet::new(),
                active_bitcode_tasks: HashSet::new(),
                active_dtlto_tasks: HashSet::new(),
                parked_dtlto_leaders: HashSet::new(),
                reserved_extra_slots: HashMap::new(),
                last_speed_score: initial_speed,
                last_rtt_ms,
                warm_tenants: HashSet::new(),
                auto_install_toolchains: reg.auto_install_toolchains,
                supports_tree_bundles: reg.supports_tree_bundles,
                supports_native_linking: reg.supports_native_linking,
                supports_manifest_dir_mount,
                supports_out_dir_mount,
                supports_workspace_layout: reg.supports_workspace_layout,
                supports_ws_manifest,
                supports_real_ws_manifest,
                supports_ws_extra_files,
                supports_self_contained_linking: reg.supports_self_contained_linking,
                supports_conditional_overlapped_upload: reg.supports_conditional_overlapped_upload,
                supports_darwin_dsymutil: reg.supports_darwin_dsymutil,
                supports_darwin_llvm_ar: reg.supports_darwin_llvm_ar,
                dtlto_clang_backends,
                cas_advertise_url,
                direct_fetch_hmac_secret,
                last_heartbeat: Instant::now(),
                draining: false,
                connected_at_unix_secs,
                idle_since_unix_secs: Some(connected_at_unix_secs),
                tx,
                reliable_tx: None,
                dtlto_dispatch_ready,
                shutdown_tx: Some(shutdown_tx),
            };
            let old_entry = inner.workers.insert(reg.worker_id, new_entry);
            let had_replaced_session = old_entry.is_some();
            let mut senders = Vec::new();
            let mut bitcode_orphans = Vec::new();
            let mut credits = Vec::new();
            let mut dtlto_cleanup = DtltoCleanupWork::default();
            let mut old_shutdown = None;
            let mut replaced_info: Option<(String, usize)> = None;
            if let Some(mut old) = old_entry {
                let replaced_pool = old.tenant_pool.clone();
                old_shutdown = old.shutdown_tx.take();
                let dtlto_orphans = drain_worker_orphans_locked(
                    &mut inner,
                    old,
                    &mut senders,
                    &mut bitcode_orphans,
                    &mut credits,
                    &mut dtlto_cleanup,
                );
                let orphan_count = senders.len() + bitcode_orphans.len() + dtlto_orphans;
                if orphan_count > 0 {
                    replaced_info = Some((replaced_pool, orphan_count));
                }
            }
            for (ns, ms) in credits {
                self.credit_active_compile_ms(&ns, ms);
            }
            drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
            wake_eligible_waiters_locked(&mut inner);
            inner.auto_install_notify.notify_waiters();
            let should_pump_dtlto =
                !inner.dtlto_task_queue.is_empty() && (dtlto_dispatch_ready || had_replaced_session);
            (
                senders,
                bitcode_orphans,
                old_shutdown,
                worker_id_for_event,
                replaced_info,
                dtlto_cleanup,
                should_pump_dtlto,
            )
        };

        if let Some(old_tx) = old_shutdown_tx {
            let _ = old_tx.send(());
        }
        notify_worker_orphans(orphaned_senders, orphaned_bitcode, "worker session replaced");
        self.execute_dtlto_cleanup(dtlto_cleanup);
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
        if let Some((replaced_pool, orphan_count)) = replaced_info {
            self.admin_events.record(
                AdminEventSeverity::Error,
                AdminEventCategory::WorkerDisconnect,
                Some(worker_id_for_event),
                None,
                None,
                format!(
                    "worker session replaced with {orphan_count} orphaned job(s) (pool={replaced_pool})"
                ),
            );
        }
        Ok(returned_secret)
    }

    /// Grants `worker_token_id` temporary CAS download authorization for `digests` until dropped.
    pub fn authorize_worker_digests(
        self: &Arc<Self>,
        worker_token_id: &str,
        digests: &[String],
    ) -> WorkerDigestLease {
        if worker_token_id.is_empty() || digests.is_empty() {
            return WorkerDigestLease {
                state: Arc::clone(self),
                worker_token_id: String::new(),
                digests: Vec::new(),
            };
        }
        let mut seen = HashSet::with_capacity(digests.len());
        let mut unique = Vec::with_capacity(digests.len());
        for d in digests {
            if !d.is_empty() && seen.insert(d.as_str()) {
                unique.push(d.clone());
            }
        }
        if unique.is_empty() {
            return WorkerDigestLease {
                state: Arc::clone(self),
                worker_token_id: String::new(),
                digests: Vec::new(),
            };
        }
        {
            let mut cas_auth = self
                .worker_cas_auth
                .lock()
                .expect("worker_cas_auth mutex poisoned");
            let map = cas_auth
                .active_digests
                .entry(worker_token_id.to_string())
                .or_default();
            for d in &unique {
                *map.entry(d.clone()).or_insert(0) += 1;
            }
        }
        WorkerDigestLease {
            state: Arc::clone(self),
            worker_token_id: worker_token_id.to_string(),
            digests: unique,
        }
    }

    /// Returns `true` iff `worker_token_id` holds an active job lease for `digest`, OR `digest`
    /// is tracked in `"public"`.
    pub fn can_worker_download_digest(&self, worker_token_id: &str, digest: &str) -> bool {
        if !worker_token_id.is_empty() && !digest.is_empty() {
            let cas_auth = self
                .worker_cas_auth
                .lock()
                .expect("worker_cas_auth mutex poisoned");
            if cas_auth
                .active_digests
                .get(worker_token_id)
                .is_some_and(|map| map.get(digest).copied().unwrap_or(0) > 0)
            {
                return true;
            }
        }
        self.cas_visibility
            .as_ref()
            .is_some_and(|vis| vis.is_public(digest))
    }

    /// Records that `worker_token_id` uploaded verified bytes for `digest` (post-BLAKE3 PoP).
    pub fn record_worker_uploaded_digest(&self, worker_token_id: &str, digest: &str) {
        if worker_token_id.is_empty() || digest.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut cas_auth = self
            .worker_cas_auth
            .lock()
            .expect("worker_cas_auth mutex poisoned");
        let tracker = cas_auth
            .uploaded_digests
            .entry(worker_token_id.to_string())
            .or_default();
        if tracker.entries.get(digest) != Some(&now) {
            let digest_owned = digest.to_string();
            tracker.entries.insert(digest_owned.clone(), now);
            tracker.order.push_back((now, digest_owned));
        }
        while let Some((ts, _)) = tracker.order.front() {
            let expired = now.saturating_duration_since(*ts) >= WORKER_UPLOAD_PROVENANCE_TTL;
            let over_cap = tracker.entries.len() > MAX_UPLOADED_DIGESTS_PER_WORKER_TOKEN;
            if !expired && !over_cap {
                break;
            }
            let (ts, d) = tracker.order.pop_front().expect("checked front");
            if tracker.entries.get(&d) == Some(&ts) {
                tracker.entries.remove(&d);
            }
        }
        if tracker.order.len() > MAX_UPLOADED_DIGESTS_PER_WORKER_TOKEN * 2 {
            tracker
                .order
                .retain(|(ts, d)| tracker.entries.get(d) == Some(ts));
        }
    }

    /// Returns `true` in non-multi-tenant mode, OR when `digest` is already visible to
    /// `caller_namespace`, OR when any token in `worker_token_ids` uploaded `digest` via PoP
    /// within the provenance TTL.
    pub fn verify_worker_output_provenance(
        &self,
        worker_token_ids: &[&str],
        caller_namespace: &str,
        digest: &str,
    ) -> bool {
        if !self.is_multi_tenant() {
            return true;
        }
        if self
            .cas_visibility
            .as_ref()
            .is_some_and(|vis| vis.is_visible(caller_namespace, digest))
        {
            return true;
        }
        if worker_token_ids.is_empty() || digest.is_empty() {
            return false;
        }
        let now = Instant::now();
        let mut cas_auth = self
            .worker_cas_auth
            .lock()
            .expect("worker_cas_auth mutex poisoned");
        for &tid in worker_token_ids {
            if tid.is_empty() {
                continue;
            }
            if let Some(tracker) = cas_auth.uploaded_digests.get_mut(tid)
                && let Some(&uploaded_at) = tracker.entries.get(digest)
            {
                if now.saturating_duration_since(uploaded_at) < WORKER_UPLOAD_PROVENANCE_TTL {
                    return true;
                }
                tracker.entries.remove(digest);
            }
        }
        false
    }

    pub fn mint_direct_blob_hints(
        &self,
        worker_id: &str,
        session_id: u64,
        outputs: &[OutputFile],
        skip_digests: &HashSet<String>,
        omit_stub_eligible: bool,
    ) -> Vec<DirectBlobHint> {
        if self.is_multi_tenant() && !self.config.allow_direct_fetch_in_multi_tenant {
            return Vec::new();
        }
        if outputs.is_empty() {
            return Vec::new();
        }
        let (url, secret_bytes) = {
            let inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(worker) = inner.workers.get(worker_id) else {
                return Vec::new();
            };
            if worker.session_id != session_id {
                return Vec::new();
            }
            let (Some(url), Some(secret)) = (
                worker.cas_advertise_url.as_ref(),
                worker.direct_fetch_hmac_secret.as_ref(),
            ) else {
                return Vec::new();
            };
            (url.clone(), *secret.as_bytes())
        };

        let expires_at = current_unix_secs().saturating_add(DIRECT_FETCH_TOKEN_TTL_SECS);
        let mut seen = HashSet::with_capacity(outputs.len());
        let mut hints = Vec::new();
        for output in outputs {
            if omit_stub_eligible && is_stub_eligible_output(&output.rel_path) {
                continue;
            }
            if skip_digests.contains(&output.digest) {
                continue;
            }
            if !seen.insert(output.digest.clone()) {
                continue;
            }
            let token = mint_direct_fetch_token(
                &secret_bytes,
                worker_id,
                &output.digest,
                expires_at,
            );
            hints.push(DirectBlobHint {
                digest: output.digest.clone(),
                url: url.clone(),
                token,
                expires_at_unix_secs: expires_at,
            });
        }
        hints
    }

    pub fn unregister_worker_session(&self, worker_id: &str, session_id: u64) {
        let (
            orphaned_senders,
            orphaned_bitcode,
            was_draining,
            pool,
            orphan_count,
            remaining_ready,
            dtlto_cleanup,
            should_pump_dtlto,
        ) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let is_owner = inner
                .workers
                .get(worker_id)
                .is_some_and(|w| w.session_id == session_id);
            if !is_owner {
                return;
            }
            let old = inner.workers.remove(worker_id).expect("checked above");
            let was_draining = old.draining;
            let pool = old.tenant_pool.clone();
            inner
                .auto_install_history
                .retain(|(wid, _, _, _, _), _| wid != worker_id);
            inner
                .in_flight_auto_installs
                .retain(|(wid, _, _, _, _), _| wid != worker_id);
            let mut senders = Vec::new();
            let mut bitcode_orphans = Vec::new();
            let mut credits = Vec::new();
            let mut dtlto_cleanup = DtltoCleanupWork::default();
            let dtlto_orphans = drain_worker_orphans_locked(
                &mut inner,
                old,
                &mut senders,
                &mut bitcode_orphans,
                &mut credits,
                &mut dtlto_cleanup,
            );
            let orphan_count = senders.len() + bitcode_orphans.len() + dtlto_orphans;
            let remaining_ready = inner.workers.values().filter(|w| !w.draining).count();
            for (ns, ms) in credits {
                self.credit_active_compile_ms(&ns, ms);
            }
            drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
            wake_eligible_waiters_locked(&mut inner);
            inner.auto_install_notify.notify_waiters();
            let should_pump_dtlto = !inner.dtlto_task_queue.is_empty();
            (
                senders,
                bitcode_orphans,
                was_draining,
                pool,
                orphan_count,
                remaining_ready,
                dtlto_cleanup,
                should_pump_dtlto,
            )
        };

        notify_worker_orphans(orphaned_senders, orphaned_bitcode, "worker disconnected");
        self.execute_dtlto_cleanup(dtlto_cleanup);
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
        if !was_draining || orphan_count > 0 {
            let severity = if remaining_ready == 0 {
                AdminEventSeverity::Critical
            } else {
                AdminEventSeverity::Error
            };
            let message = if was_draining {
                format!(
                    "draining worker disconnected with {orphan_count} orphaned job(s) (pool={pool})"
                )
            } else {
                format!("worker disconnected unexpectedly (pool={pool}, orphaned_jobs={orphan_count})")
            };
            self.admin_events.record(
                severity,
                AdminEventCategory::WorkerDisconnect,
                Some(worker_id.to_string()),
                None,
                None,
                message,
            );
        }
    }

    /// Updates worker liveness, metrics, and bounded `warm_tenants`.
    /// When `hb.ping_seq > 0`, returns whether at least one dispatchable queued waiter for a
    /// non-warm tenant matches this worker's pool, sandbox policy, and capabilities.
    pub fn update_heartbeat(&self, worker_id: &str, session_id: u64, hb: WorkerHeartbeat) -> bool {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let ping_seq = hb.ping_seq;
        {
            let Some(worker) = inner.workers.get_mut(worker_id) else {
                return false;
            };
            if worker.session_id != session_id {
                return false;
            }
            worker.last_heartbeat = Instant::now();
            if hb.speed_score.is_finite() && hb.speed_score > 0.0 {
                worker.last_speed_score = hb.speed_score;
            }
            if hb.rtt_ms.is_finite() && hb.rtt_ms > 0.0 {
                worker.last_rtt_ms = hb.rtt_ms;
            }
            let mut warm_tenants = HashSet::with_capacity(
                hb.warm_tenants.len().min(MAX_WARM_TENANTS_PER_HEARTBEAT),
            );
            for ns in hb
                .warm_tenants
                .into_iter()
                .take(MAX_WARM_TENANTS_PER_HEARTBEAT)
            {
                if crate::coordinator::auth::is_valid_warm_tenant_namespace(&ns) {
                    warm_tenants.insert(ns);
                }
            }
            worker.warm_tenants = warm_tenants;
        }
        if ping_seq == 0 {
            return false;
        }
        let Some(worker) = inner.workers.get(worker_id) else {
            return false;
        };
        if worker.draining {
            return false;
        }
        inner.wait_queue.values().any(|waiter| {
            let ns = waiter.access.namespace.as_str();
            if ns.is_empty() || worker.warm_tenants.contains(ns) {
                return false;
            }
            let cap_ok = waiter.access.max_concurrent_jobs.is_none_or(|cap| {
                inner.tenant_active_jobs.get(ns).copied().unwrap_or(0) < cap as usize
            });
            cap_ok && waiter_matches_worker(waiter, worker)
        })
    }

    /// Returns a sorted snapshot of the warm tenant namespaces currently reported by `worker_id`,
    /// or `None` if no worker with that ID is connected.
    pub fn worker_warm_tenants(&self, worker_id: &str) -> Option<Vec<String>> {
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let worker = inner.workers.get(worker_id)?;
        let mut tenants: Vec<String> = worker.warm_tenants.iter().cloned().collect();
        tenants.sort();
        Some(tenants)
    }

    pub fn touch_worker_liveness(&self, worker_id: &str, session_id: u64) {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if let Some(worker) = inner.workers.get_mut(worker_id)
            && worker.session_id == session_id
        {
            worker.last_heartbeat = Instant::now();
        }
    }

    pub fn attach_worker_reliable_tx(
        &self,
        worker_id: &str,
        session_id: u64,
        reliable_tx: mpsc::UnboundedSender<Result<CoordinatorToWorker, Status>>,
    ) {
        let should_pump = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            if let Some(worker) = inner.workers.get_mut(worker_id)
                && worker.session_id == session_id
            {
                worker.reliable_tx = Some(reliable_tx);
                worker.dtlto_dispatch_ready = true;
                !inner.dtlto_task_queue.is_empty()
            } else {
                false
            }
        };
        if should_pump {
            self.pump_dtlto_scheduler();
        }
    }

    pub fn update_toolchains(
        &self,
        worker_id: &str,
        session_id: u64,
        toolchains: Vec<ToolchainInfo>,
    ) {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let updated = if let Some(worker) = inner.workers.get_mut(worker_id)
            && worker.session_id == session_id
        {
            let mut toolchains = toolchains;
            clamp_toolchains_for_sandbox(&mut toolchains, &worker.sandbox_mode);
            worker.toolchains = toolchains;
            worker.last_heartbeat = Instant::now();
            true
        } else {
            false
        };
        if updated {
            let worker_tcs = inner
                .workers
                .get(worker_id)
                .map(|w| w.toolchains.clone())
                .unwrap_or_default();
            inner
                .in_flight_auto_installs
                .retain(|(wid, commit, target, req_clif, req_clippy), _| {
                    if wid != worker_id {
                        return true;
                    }
                    !worker_tcs.iter().any(|tc| {
                        tc.commit_hash == *commit
                            && tc.target_triples.iter().any(|t| t == target)
                            && (!*req_clif || tc.cranelift_supported)
                            && (!*req_clippy || tc.clippy_supported)
                    })
                });
            wake_eligible_waiters_locked(&mut inner);
            inner.auto_install_notify.notify_waiters();
        }
    }

    pub fn auto_install_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(
            &self
                .inner
                .lock()
                .expect("coordinator state mutex poisoned")
                .auto_install_notify,
        )
    }

    pub fn fail_auto_install(
        &self,
        worker_id: &str,
        session_id: u64,
        failed: &crate::proto::InstallToolchainFailed,
    ) {
        let matched_session = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let is_owner = inner
                .workers
                .get(worker_id)
                .is_some_and(|w| w.session_id == session_id);
            if !is_owner {
                return;
            }
            let key = (
                worker_id.to_string(),
                failed.commit_hash.clone(),
                failed.target_triple.clone(),
                failed.require_cranelift,
                failed.require_clippy,
            );
            inner.in_flight_auto_installs.remove(&key);
            inner.auto_install_notify.notify_waiters();
            true
        };
        if matched_session {
            self.admin_events.record(
                AdminEventSeverity::Warn,
                AdminEventCategory::System,
                Some(worker_id.to_string()),
                None,
                None,
                format!(
                    "toolchain auto-install failed (commit={}, target={}): {}",
                    failed.commit_hash, failed.target_triple, failed.reason
                ),
            );
        }
    }

    pub fn has_matching_in_flight_auto_install(
        &self,
        req: &ExecuteRequest,
        access: &DispatchAccess,
    ) -> bool {
        if !access.allow_auto_install
            || req.rustc_commit_hash == "unknown"
            || req.rustc_commit_hash.is_empty()
        {
            return false;
        }
        let now = Instant::now();
        let wait_ttl = Duration::from_secs(self.config.auto_install_wait_secs.max(1));
        let require_cranelift = request_requires_cranelift(req);
        let require_clippy = request_requires_clippy(req);
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let RegistryInner {
            workers,
            in_flight_auto_installs,
            ..
        } = &mut *inner;
        in_flight_auto_installs.retain(|_, ts| now.saturating_duration_since(*ts) < wait_ttl);
        workers.values().any(|w| {
            worker_eligible_for_auto_install(w, req, access)
                && in_flight_auto_installs.contains_key(&(
                    w.worker_id.clone(),
                    req.rustc_commit_hash.clone(),
                    req.target_triple.clone(),
                    require_cranelift,
                    require_clippy,
                ))
        })
    }

    /// Removes an in-flight auto-install reservation when sending `InstallToolchain` to the
    /// worker's outbound channel failed (e.g. channel full/closed), preventing phantom waits
    /// while keeping `auto_install_history` cooldown intact to avoid a hot retry spin loop.
    pub fn rollback_failed_auto_install_send(
        &self,
        worker_id: &str,
        commit_hash: &str,
        target_triple: &str,
        require_cranelift: bool,
        require_clippy: bool,
    ) {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let key = (
            worker_id.to_string(),
            commit_hash.to_string(),
            target_triple.to_string(),
            require_cranelift,
            require_clippy,
        );
        inner.in_flight_auto_installs.remove(&key);
        inner.auto_install_notify.notify_waiters();
    }

    /// Collects eligible auto-install workers that are missing the requested toolchain while
    /// another matching worker is currently busy (e.g., burst workers joining mid-build).
    pub fn collect_auto_install_targets_for_busy_request(
        &self,
        req: &ExecuteRequest,
        access: &DispatchAccess,
    ) -> Vec<(String, mpsc::Sender<Result<CoordinatorToWorker, Status>>)> {
        if !access.allow_auto_install
            || req.rustc_commit_hash == "unknown"
            || req.rustc_commit_hash.is_empty()
        {
            return Vec::new();
        }
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);
        let requires_tree_bundles = request_has_tree_bundles(req);
        let require_cranelift = request_requires_cranelift(req);
        let require_clippy = request_requires_clippy(req);
        let now = Instant::now();
        let wait_ttl = Duration::from_secs(self.config.auto_install_wait_secs.max(1));

        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let RegistryInner {
            workers,
            auto_install_history,
            in_flight_auto_installs,
            tenant_auto_install_quota,
            ..
        } = &mut *inner;
        auto_install_history
            .retain(|_, ts| now.saturating_duration_since(*ts) < AUTO_INSTALL_COOLDOWN);
        in_flight_auto_installs
            .retain(|_, ts| now.saturating_duration_since(*ts) < wait_ttl);

        let mut candidate_workers = Vec::new();
        for w in workers.values() {
            if !worker_eligible_for_auto_install(w, req, access) {
                continue;
            }
            if matches_requirements(
                w,
                req,
                needs_glibc,
                requires_host_abi,
                requires_tree_bundles,
                false,
                require_cranelift,
            ) {
                continue;
            }
            let key = (
                w.worker_id.clone(),
                req.rustc_commit_hash.clone(),
                req.target_triple.clone(),
                require_cranelift,
                require_clippy,
            );
            if !auto_install_history.contains_key(&key) {
                candidate_workers.push((w.worker_id.clone(), w.tx.clone()));
            }
        }
        if candidate_workers.is_empty() {
            return Vec::new();
        }
        let quota_allowed = match access.auto_install_daily_limit {
            Some(limit) => {
                let allowed = allow_tenant_auto_install_locked(
                    tenant_auto_install_quota,
                    &access.namespace,
                    (
                        req.rustc_commit_hash.clone(),
                        req.target_triple.clone(),
                        require_cranelift,
                        require_clippy,
                    ),
                    limit,
                    now,
                );
                if !allowed {
                    tracing::warn!(
                        tenant = %access.namespace,
                        limit,
                        commit_hash = %req.rustc_commit_hash,
                        target = %req.target_triple,
                        "tenant daily toolchain auto-install limit reached"
                    );
                }
                allowed
            }
            None => true,
        };
        if !quota_allowed {
            return Vec::new();
        }
        let mut auto_install_targets = Vec::with_capacity(candidate_workers.len());
        for (worker_id, tx) in candidate_workers {
            let key = (
                worker_id.clone(),
                req.rustc_commit_hash.clone(),
                req.target_triple.clone(),
                require_cranelift,
                require_clippy,
            );
            if let Entry::Vacant(e) = auto_install_history.entry(key.clone()) {
                e.insert(now);
                in_flight_auto_installs.insert(key, now);
                auto_install_targets.push((worker_id, tx));
            }
        }
        auto_install_targets
    }

    /// Collects proactive `InstallToolchain` commands for a newly registered worker based on
    /// currently queued `Rust` waiters whose toolchains this worker does not yet have.
    pub fn collect_auto_install_for_new_worker(
        &self,
        worker_id: &str,
        session_id: u64,
    ) -> Vec<InstallToolchain> {
        let now = Instant::now();
        let wait_ttl = Duration::from_secs(self.config.auto_install_wait_secs.max(1));
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let RegistryInner {
            workers,
            wait_queue,
            auto_install_history,
            in_flight_auto_installs,
            tenant_auto_install_quota,
            ..
        } = &mut *inner;
        let Some(w) = workers.get(worker_id) else {
            return Vec::new();
        };
        if w.session_id != session_id || w.draining || !w.auto_install_toolchains {
            return Vec::new();
        }
        auto_install_history
            .retain(|_, ts| now.saturating_duration_since(*ts) < AUTO_INSTALL_COOLDOWN);
        in_flight_auto_installs
            .retain(|_, ts| now.saturating_duration_since(*ts) < wait_ttl);

        let mut installs = Vec::new();
        for waiter in wait_queue.values() {
            if waiter.canceled.load(Ordering::Acquire)
                || !waiter.access.allow_auto_install
                || waiter.exclude_worker_id.is_some()
            {
                continue;
            }
            let WaiterKind::Rust(spec) = &waiter.kind else {
                continue;
            };
            if spec.rustc_commit_hash.is_empty() || spec.rustc_commit_hash == "unknown" {
                continue;
            }
            if !worker_eligible_for_auto_install_spec(w, spec, &waiter.access) {
                continue;
            }
            if waiter_matches_worker(waiter, w) {
                continue;
            }
            let key = (
                w.worker_id.clone(),
                spec.rustc_commit_hash.clone(),
                spec.target_triple.clone(),
                spec.require_cranelift,
                spec.require_clippy,
            );
            if auto_install_history.contains_key(&key) {
                continue;
            }
            let quota_allowed = match waiter.access.auto_install_daily_limit {
                Some(limit) => allow_tenant_auto_install_locked(
                    tenant_auto_install_quota,
                    &waiter.access.namespace,
                    (
                        spec.rustc_commit_hash.clone(),
                        spec.target_triple.clone(),
                        spec.require_cranelift,
                        spec.require_clippy,
                    ),
                    limit,
                    now,
                ),
                None => true,
            };
            if !quota_allowed {
                continue;
            }
            if let Entry::Vacant(e) = auto_install_history.entry(key.clone()) {
                e.insert(now);
                in_flight_auto_installs.insert(key, now);
                installs.push(InstallToolchain {
                    rustc_release: spec.rustc_release.clone(),
                    commit_hash: spec.rustc_commit_hash.clone(),
                    commit_date: spec.rustc_commit_date.clone(),
                    host_triple: spec.host_triple.clone(),
                    target_triple: spec.target_triple.clone(),
                    rustup_toolchain_hint: spec.rustup_toolchain_hint.clone(),
                    requires_host_abi: spec.requires_host_abi
                        || spec.link_mode == crate::proto::LinkMode::WorkerNativeLibc as i32,
                    require_cranelift: spec.require_cranelift,
                    require_clippy: spec.require_clippy,
                });
            }
        }
        installs
    }

    pub fn expire_stale_workers(&self, now: Instant) -> Vec<String> {
        let lease_ttl = Duration::from_secs(self.config.lease_ttl_secs.max(1));
        let (
            evicted_ids,
            shutdown_txs,
            orphaned_senders,
            orphaned_bitcode,
            evicted_details,
            remaining_ready,
            dtlto_cleanup,
            should_pump_dtlto,
        ) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let expired_ids: Vec<String> = inner
                .workers
                .iter()
                .filter(|(_, w)| now.saturating_duration_since(w.last_heartbeat) >= lease_ttl)
                .map(|(id, _)| id.clone())
                .collect();

            let mut shutdown_txs = Vec::new();
            let mut senders = Vec::new();
            let mut bitcode_orphans = Vec::new();
            let mut credits = Vec::new();
            let mut dtlto_cleanup = DtltoCleanupWork::default();
            let mut evicted_details: Vec<(String, String, usize)> = Vec::new();
            for worker_id in &expired_ids {
                if let Some(mut old) = inner.workers.remove(worker_id) {
                    let pool = old.tenant_pool.clone();
                    let before_orphans = senders.len() + bitcode_orphans.len();
                    if let Some(stx) = old.shutdown_tx.take() {
                        shutdown_txs.push(stx);
                    }
                    let dtlto_orphans = drain_worker_orphans_locked(
                        &mut inner,
                        old,
                        &mut senders,
                        &mut bitcode_orphans,
                        &mut credits,
                        &mut dtlto_cleanup,
                    );
                    let orphans =
                        (senders.len() + bitcode_orphans.len()) - before_orphans + dtlto_orphans;
                    evicted_details.push((worker_id.clone(), pool, orphans));
                    inner
                        .auto_install_history
                        .retain(|(wid, _, _, _, _), _| wid != worker_id);
                    inner
                        .in_flight_auto_installs
                        .retain(|(wid, _, _, _, _), _| wid != worker_id);
                }
            }
            let remaining_ready = inner.workers.values().filter(|w| !w.draining).count();
            for (ns, ms) in credits {
                self.credit_active_compile_ms(&ns, ms);
            }
            if !expired_ids.is_empty() {
                drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
                wake_eligible_waiters_locked(&mut inner);
                inner.auto_install_notify.notify_waiters();
            }
            let should_pump_dtlto = !expired_ids.is_empty() && !inner.dtlto_task_queue.is_empty();
            (
                expired_ids,
                shutdown_txs,
                senders,
                bitcode_orphans,
                evicted_details,
                remaining_ready,
                dtlto_cleanup,
                should_pump_dtlto,
            )
        };

        for stx in shutdown_txs {
            let _ = stx.send(());
        }
        notify_worker_orphans(
            orphaned_senders,
            orphaned_bitcode,
            "worker heartbeat lease expired",
        );
        self.execute_dtlto_cleanup(dtlto_cleanup);
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
        if !evicted_details.is_empty() {
            let severity = if remaining_ready == 0 {
                AdminEventSeverity::Critical
            } else {
                AdminEventSeverity::Error
            };
            for (wid, pool, orphans) in evicted_details {
                self.admin_events.record(
                    severity,
                    AdminEventCategory::WorkerDisconnect,
                    Some(wid),
                    None,
                    None,
                    format!("worker heartbeat lease expired (pool={pool}, orphaned_jobs={orphans})"),
                );
            }
        }
        evicted_ids
    }

    pub fn try_assign_job(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
    ) -> AssignDecision {
        self.try_assign_job_for_waiter(req, exclude_worker_id, None, true)
    }

    pub fn try_assign_job_for_waiter(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        waiter_guard: Option<&QueueWaiterGuard>,
        allow_parallel_frontend: bool,
    ) -> AssignDecision {
        self.try_assign_job_for_waiter_with_access(
            req,
            exclude_worker_id,
            waiter_guard,
            allow_parallel_frontend,
            &self.legacy_dispatch_access(),
        )
    }

    pub fn try_assign_job_for_waiter_with_access(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        waiter_guard: Option<&QueueWaiterGuard>,
        allow_parallel_frontend: bool,
        access: &DispatchAccess,
    ) -> AssignDecision {
        self.try_assign_job_for_waiter_with_memory_floor(
            req,
            exclude_worker_id,
            0,
            waiter_guard,
            allow_parallel_frontend,
            access,
        )
    }

    pub fn try_assign_job_for_waiter_with_memory_floor(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
        waiter_guard: Option<&QueueWaiterGuard>,
        allow_parallel_frontend: bool,
        access: &DispatchAccess,
    ) -> AssignDecision {
        self.try_assign_job_for_waiter_with_memory_policy(
            req,
            exclude_worker_id,
            min_job_memory_bytes,
            false,
            waiter_guard,
            allow_parallel_frontend,
            access,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_assign_job_for_waiter_with_memory_policy(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
        prefer_high_memory: bool,
        waiter_guard: Option<&QueueWaiterGuard>,
        allow_parallel_frontend: bool,
        access: &DispatchAccess,
    ) -> AssignDecision {
        if req.rustc_commit_hash == "unknown" || req.rustc_commit_hash.is_empty() {
            return AssignDecision::NoEligibleWorker {
                auto_install_targets: Vec::new(),
            };
        }
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);
        let requires_tree_bundles = request_has_tree_bundles(req);
        let require_cranelift = request_requires_cranelift(req);
        let require_clippy = request_requires_clippy(req);

        let clamped_est_ms = req
            .estimated_duration_ms
            .min(self.config.max_estimated_duration_ms);
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let mut has_matching_worker = false;
        let mut free_candidates: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                worker_matches_access(w, access)
                    && exclude_worker_id.is_none_or(|ex| w.worker_id != ex)
                    && (min_job_memory_bytes == 0
                        || w.max_job_memory_bytes >= min_job_memory_bytes)
                    && matches_requirements(
                        w,
                        req,
                        needs_glibc,
                        requires_host_abi,
                        requires_tree_bundles,
                        false,
                        require_cranelift,
                    )
            })
            .filter(|w| {
                has_matching_worker = true;
                !w.draining
                    && worker_active_load(w)
                        + pending_resume_waiters_for_worker(
                            &inner.dtlto_resume_waiters,
                            &w.worker_id,
                        )
                        < w.max_concurrent_jobs as usize
            })
            .collect();

        if !has_matching_worker {
            drop(free_candidates);
            remove_waiter_and_maybe_wake(&mut inner, waiter_guard);

            let mut auto_install_targets = Vec::new();
            if access.allow_auto_install
                && exclude_worker_id.is_none()
                && min_job_memory_bytes == 0
            {
                let now = Instant::now();
                let wait_ttl = Duration::from_secs(self.config.auto_install_wait_secs.max(1));
                let RegistryInner {
                    workers,
                    auto_install_history,
                    in_flight_auto_installs,
                    tenant_auto_install_quota,
                    ..
                } = &mut *inner;
                auto_install_history
                    .retain(|_, ts| now.saturating_duration_since(*ts) < AUTO_INSTALL_COOLDOWN);
                in_flight_auto_installs
                    .retain(|_, ts| now.saturating_duration_since(*ts) < wait_ttl);
                let mut candidate_workers = Vec::new();
                for w in workers.values() {
                    if (min_job_memory_bytes > 0
                        && w.max_job_memory_bytes < min_job_memory_bytes)
                        || !worker_eligible_for_auto_install(w, req, access)
                    {
                        continue;
                    }
                    let key = (
                        w.worker_id.clone(),
                        req.rustc_commit_hash.clone(),
                        req.target_triple.clone(),
                        require_cranelift,
                        require_clippy,
                    );
                    if !auto_install_history.contains_key(&key) {
                        candidate_workers.push((w.worker_id.clone(), w.tx.clone()));
                    }
                }
                if !candidate_workers.is_empty() {
                    let quota_allowed = match access.auto_install_daily_limit {
                        Some(limit) => {
                            let allowed = allow_tenant_auto_install_locked(
                                tenant_auto_install_quota,
                                &access.namespace,
                                (
                                    req.rustc_commit_hash.clone(),
                                    req.target_triple.clone(),
                                    require_cranelift,
                                    require_clippy,
                                ),
                                limit,
                                now,
                            );
                            if !allowed {
                                tracing::warn!(
                                    tenant = %access.namespace,
                                    limit,
                                    commit_hash = %req.rustc_commit_hash,
                                    target = %req.target_triple,
                                    "tenant daily toolchain auto-install limit reached"
                                );
                            }
                            allowed
                        }
                        None => true,
                    };
                    if quota_allowed {
                        for (worker_id, tx) in candidate_workers {
                            let key = (
                                worker_id.clone(),
                                req.rustc_commit_hash.clone(),
                                req.target_triple.clone(),
                                require_cranelift,
                                require_clippy,
                            );
                            if let Entry::Vacant(e) = auto_install_history.entry(key.clone()) {
                                e.insert(now);
                                in_flight_auto_installs.insert(key, now);
                                auto_install_targets.push((worker_id, tx));
                            }
                        }
                    }
                }
            }

            return AssignDecision::NoEligibleWorker {
                auto_install_targets,
            };
        }

        let tenant_active = tenant_active_for(&inner, &access.namespace)
            + pending_resume_waiters_for_ns(&inner.dtlto_resume_waiters, &access.namespace);
        if access
            .max_concurrent_jobs
            .is_some_and(|cap| tenant_active >= cap as usize)
        {
            drop(free_candidates);
            reset_waiter_woken_and_wake_locked(&mut inner, waiter_guard);
            return AssignDecision::Busy;
        }

        if free_candidates.is_empty() {
            drop(free_candidates);
            reset_waiter_woken_and_wake_locked(&mut inner, waiter_guard);
            return AssignDecision::Busy;
        }

        let sim_result = match simulate_fair_share_for_candidate(
            &inner.workers,
            &inner.wait_queue,
            &inner.tenant_active_jobs,
            &inner.dtlto_resume_waiters,
            &free_candidates,
            access,
            clamped_est_ms,
            waiter_guard,
        ) {
            FairShareSimOutcome::NoWaiters => None,
            FairShareSimOutcome::Yielded { .. } => {
                drop(free_candidates);
                reset_waiter_woken_and_wake_locked(&mut inner, waiter_guard);
                return AssignDecision::Busy;
            }
            FairShareSimOutcome::Won {
                free_counts,
                remaining_keys,
                sim_active,
            } => {
                free_candidates.retain(|w| free_counts.get(&w.worker_id).copied().unwrap_or(0) > 0);
                if free_candidates.is_empty() {
                    drop(free_candidates);
                    reset_waiter_woken_and_wake_locked(&mut inner, waiter_guard);
                    return AssignDecision::Busy;
                }
                Some((free_counts, remaining_keys, sim_active))
            }
        };
        let (remaining_free, sim_remaining_keys, mut sim_active) = match sim_result {
            Some((fc, rk, sa)) => (Some(fc), rk, sa),
            None => (None, Vec::new(), HashMap::new()),
        };

        let unit_work_ms = request_unit_work_ms(clamped_est_ms, &free_candidates);
        let chosen_id = free_candidates
            .iter()
            .copied()
            .min_by(|a, b| {
                let free_for = |w: &WorkerSessionEntry| {
                    remaining_free
                        .as_ref()
                        .and_then(|fc| fc.get(&w.worker_id).copied())
                        .unwrap_or_else(|| {
                            (w.max_concurrent_jobs as usize)
                                .saturating_sub(worker_active_load(w))
                                .saturating_sub(pending_resume_waiters_for_worker(
                                    &inner.dtlto_resume_waiters,
                                    &w.worker_id,
                                ))
                        })
                };
                let mem_ord = if min_job_memory_bytes > 0 || prefer_high_memory {
                    b.max_job_memory_bytes.cmp(&a.max_job_memory_bytes)
                } else {
                    std::cmp::Ordering::Equal
                };
                mem_ord.then_with(|| {
                    cmp_single_job_worker(
                        a,
                        free_for(a),
                        b,
                        free_for(b),
                        unit_work_ms,
                        Some(access.namespace.as_str()),
                    )
                })
            })
            .map(|w| w.worker_id.clone())
            .expect("free_candidates non-empty");

        let (effective_tenant_active, unsimulated_worker_waiters, unsimulated_same_tenant_waiters) =
            if remaining_free.is_some() {
                let effective_tenant_active = if !access.namespace.is_empty() {
                    sim_active.get(&access.namespace).copied().unwrap_or(0)
                } else {
                    tenant_active
                };
                let mut unsimulated_worker_waiters = 0usize;
                let mut unsimulated_same_tenant_waiters = 0usize;
                let chosen_worker = &inner.workers[&chosen_id];
                for k in sim_remaining_keys {
                    if waiter_guard.is_some_and(|g| g.key == k) {
                        continue;
                    }
                    let w = &inner.wait_queue[&k];
                    if !waiter_matches_worker(w, chosen_worker) {
                        continue;
                    }
                    let ns = w.access.namespace.as_str();
                    let cap_ok = w.access.max_concurrent_jobs.is_none_or(|cap| {
                        sim_active.get(ns).copied().unwrap_or(0) < cap as usize
                    });
                    if !cap_ok {
                        continue;
                    }
                    unsimulated_worker_waiters += 1;
                    if !access.namespace.is_empty() && ns == access.namespace {
                        unsimulated_same_tenant_waiters += 1;
                    }
                    if !ns.is_empty() {
                        *sim_active.entry(ns.to_string()).or_insert(0) += 1;
                    }
                }
                (
                    effective_tenant_active,
                    unsimulated_worker_waiters,
                    unsimulated_same_tenant_waiters,
                )
            } else {
                (tenant_active, 0, 0)
            };

        let job_id = Uuid::new_v4().to_string();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let pending_w = pending_resume_waiters_for_worker(&inner.dtlto_resume_waiters, &chosen_id);
        let worker = inner.workers.get_mut(&chosen_id).expect("chosen worker exists");
        let raw_worker_free = (worker.max_concurrent_jobs as usize)
            .saturating_sub(worker_active_load(worker))
            .saturating_sub(pending_w);
        let available_free = remaining_free
            .as_ref()
            .and_then(|fc| fc.get(&chosen_id).copied())
            .unwrap_or(raw_worker_free);
        let had_simulated_worker_waiters = available_free < raw_worker_free;
        let worker_free_after_waiters = available_free
            .saturating_sub(unsimulated_worker_waiters)
            .max(1);
        let tenant_free = access
            .max_concurrent_jobs
            .map_or(usize::MAX, |cap| (cap as usize).saturating_sub(effective_tenant_active));
        let tenant_free_after_waiters = tenant_free
            .saturating_sub(unsimulated_same_tenant_waiters)
            .max(1);
        let codegen_available_free = worker_free_after_waiters
            .min(tenant_free_after_waiters)
            .max(1);
        let is_solo = worker_active_load(worker) == 0
            && pending_w == 0
            && effective_tenant_active == 0
            && !had_simulated_worker_waiters
            && unsimulated_worker_waiters == 0;
        let (cpu_slots, parallel_frontend_threads, early_release_extra_slots) =
            allocate_job_cpu_slots(
                &self.config,
                worker,
                req,
                &job_id,
                codegen_available_free,
                codegen_available_free,
                is_solo,
                access.max_concurrent_jobs,
                allow_parallel_frontend,
                None,
            );
        worker.active_jobs.insert(job_id.clone());
        mark_worker_busy_locked(worker);
        let worker_id = worker.worker_id.clone();
        let speed_score = effective_worker_speed(worker.last_speed_score);
        let session_id = worker.session_id;
        let owner_token_id = worker.owner_token_id.clone();
        let supports_conditional_overlapped_upload = worker.supports_conditional_overlapped_upload;
        let max_job_memory_bytes = worker.max_job_memory_bytes;
        let worker_tx = worker.tx.clone();
        inner.in_flight_jobs.insert(
            job_id.clone(),
            InFlightJob {
                worker_id: worker_id.clone(),
                session_id,
                namespace: access.namespace.clone(),
                label: extract_crate_name_from_execute_request(req),
                kind: ActiveJobKindSnapshot::Rust,
                started_at_unix_secs: current_unix_secs(),
                tenant_max_concurrent_jobs: access.max_concurrent_jobs,
                event_tx,
                pipelined_sent: 0,
                reserved_slots: cpu_slots as usize,
                early_release_extra_slots,
                allowed_pools: access.allowed_pools.clone(),
                fair_share_weight: access.fair_share_weight,
                require_microvm: access.require_microvm,
                leader_token_id: owner_token_id.clone(),
                dtlto_output_pins: Vec::new(),
                dtlto_leader_output_digests: Vec::new(),
            },
        );
        inc_tenant_active(&mut inner, &access.namespace, cpu_slots as usize);
        remove_waiter_and_maybe_wake(&mut inner, waiter_guard);
        AssignDecision::Assigned(AssignedJob {
            job_id,
            worker_id,
            session_id,
            owner_token_id,
            speed_score,
            supports_conditional_overlapped_upload,
            max_job_memory_bytes,
            worker_tx,
            event_rx,
            parallel_frontend_threads,
            cpu_slots,
        })
    }

    pub fn distinct_online_clang_infos(
        &self,
        access: &DispatchAccess,
        target_triple: &str,
        language: &str,
    ) -> Vec<ClangToolchainInfo> {
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let mut matching: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                worker_matches_access(w, access)
                    && worker_supports_c_job(w, target_triple, language)
            })
            .collect();
        matching.sort_by(|a, b| {
            effective_worker_speed(b.last_speed_score)
                .total_cmp(&effective_worker_speed(a.last_speed_score))
                .then_with(|| a.worker_id.cmp(&b.worker_id))
        });
        let mut seen: HashSet<(String, String)> = HashSet::new();
        let mut out = Vec::new();
        for w in matching {
            if let Some(ref clang) = w.clang
                && seen.insert((clang.clang_version.clone(), clang.version_banner.clone()))
            {
                out.push(clang.clone());
            }
        }
        out
    }

    pub fn try_assign_c_job(
        &self,
        access: &DispatchAccess,
        target_triple: &str,
        language: &str,
        exclude_worker_id: Option<&str>,
        waiter_guard: Option<&QueueWaiterGuard>,
    ) -> AssignCJobOutcome {
        self.try_assign_c_job_with_label(
            access,
            target_triple,
            language,
            "",
            exclude_worker_id,
            waiter_guard,
        )
    }

    pub fn try_assign_c_job_with_label(
        &self,
        access: &DispatchAccess,
        target_triple: &str,
        language: &str,
        label: &str,
        exclude_worker_id: Option<&str>,
        waiter_guard: Option<&QueueWaiterGuard>,
    ) -> AssignCJobOutcome {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let mut has_matching_worker = false;
        let mut free_candidates: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                worker_matches_access(w, access)
                    && exclude_worker_id.is_none_or(|ex| w.worker_id != ex)
                    && worker_supports_c_job(w, target_triple, language)
            })
            .filter(|w| {
                has_matching_worker = true;
                !w.draining
                    && worker_active_load(w)
                        + pending_resume_waiters_for_worker(
                            &inner.dtlto_resume_waiters,
                            &w.worker_id,
                        )
                        < w.max_concurrent_jobs as usize
            })
            .collect();

        if !has_matching_worker {
            drop(free_candidates);
            remove_waiter_and_maybe_wake(&mut inner, waiter_guard);
            return AssignCJobOutcome::NoMatchingWorker;
        }

        let tenant_active = tenant_active_for(&inner, &access.namespace)
            + pending_resume_waiters_for_ns(&inner.dtlto_resume_waiters, &access.namespace);
        if access
            .max_concurrent_jobs
            .is_some_and(|cap| tenant_active >= cap as usize)
        {
            drop(free_candidates);
            reset_waiter_woken_and_wake_locked(&mut inner, waiter_guard);
            return AssignCJobOutcome::TenantAtCapacity;
        }

        if free_candidates.is_empty() {
            drop(free_candidates);
            reset_waiter_woken_and_wake_locked(&mut inner, waiter_guard);
            return AssignCJobOutcome::AllWorkersBusy;
        }

        let remaining_free = match simulate_fair_share_for_candidate(
            &inner.workers,
            &inner.wait_queue,
            &inner.tenant_active_jobs,
            &inner.dtlto_resume_waiters,
            &free_candidates,
            access,
            0,
            waiter_guard,
        ) {
            FairShareSimOutcome::NoWaiters => None,
            FairShareSimOutcome::Yielded { tenant_at_cap } => {
                drop(free_candidates);
                reset_waiter_woken_and_wake_locked(&mut inner, waiter_guard);
                return if tenant_at_cap {
                    AssignCJobOutcome::TenantAtCapacity
                } else {
                    AssignCJobOutcome::AllWorkersBusy
                };
            }
            FairShareSimOutcome::Won { free_counts, .. } => {
                free_candidates.retain(|w| free_counts.get(&w.worker_id).copied().unwrap_or(0) > 0);
                if free_candidates.is_empty() {
                    drop(free_candidates);
                    reset_waiter_woken_and_wake_locked(&mut inner, waiter_guard);
                    return AssignCJobOutcome::AllWorkersBusy;
                }
                Some(free_counts)
            }
        };

        let unit_work_ms = request_unit_work_ms(0, &free_candidates);
        let chosen_id = free_candidates
            .iter()
            .copied()
            .min_by(|a, b| {
                let free_for = |w: &WorkerSessionEntry| {
                    remaining_free
                        .as_ref()
                        .and_then(|fc| fc.get(&w.worker_id).copied())
                        .unwrap_or_else(|| {
                            (w.max_concurrent_jobs as usize)
                                .saturating_sub(worker_active_load(w))
                                .saturating_sub(pending_resume_waiters_for_worker(
                                    &inner.dtlto_resume_waiters,
                                    &w.worker_id,
                                ))
                        })
                };
                cmp_single_job_worker(
                    a,
                    free_for(a),
                    b,
                    free_for(b),
                    unit_work_ms,
                    Some(access.namespace.as_str()),
                )
            })
            .map(|w| w.worker_id.clone())
            .expect("free_candidates non-empty");

        let job_id = Uuid::new_v4().to_string();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let worker = inner.workers.get_mut(&chosen_id).expect("chosen worker exists");
        let worker_clang = worker
            .clang
            .clone()
            .expect("chosen worker matched worker_supports_c_job");
        worker.active_jobs.insert(job_id.clone());
        mark_worker_busy_locked(worker);
        let worker_id = worker.worker_id.clone();
        let session_id = worker.session_id;
        let owner_token_id = worker.owner_token_id.clone();
        let worker_tx = worker.tx.clone();
        inner.in_flight_jobs.insert(
            job_id.clone(),
            InFlightJob {
                worker_id: worker_id.clone(),
                session_id,
                namespace: access.namespace.clone(),
                label: label.to_string(),
                kind: ActiveJobKindSnapshot::C,
                started_at_unix_secs: current_unix_secs(),
                tenant_max_concurrent_jobs: access.max_concurrent_jobs,
                event_tx,
                pipelined_sent: 0,
                reserved_slots: 1,
                early_release_extra_slots: 0,
                allowed_pools: access.allowed_pools.clone(),
                fair_share_weight: access.fair_share_weight,
                require_microvm: access.require_microvm,
                leader_token_id: owner_token_id.clone(),
                dtlto_output_pins: Vec::new(),
                dtlto_leader_output_digests: Vec::new(),
            },
        );
        inc_tenant_active(&mut inner, &access.namespace, 1);
        remove_waiter_and_maybe_wake(&mut inner, waiter_guard);
        AssignCJobOutcome::Assigned(AssignedCJob {
            job_id,
            worker_id,
            session_id,
            owner_token_id,
            worker_clang,
            worker_tx,
            event_rx,
        })
    }

    pub fn try_assign_sharded_job(
        &self,
        req: &ExecuteRequest,
        explicit_codegen_units: Option<u32>,
    ) -> Option<ShardedAssignment> {
        self.try_assign_sharded_job_with_access(
            req,
            explicit_codegen_units,
            &self.legacy_dispatch_access(),
        )
    }

    pub fn try_assign_sharded_job_with_access(
        &self,
        req: &ExecuteRequest,
        explicit_codegen_units: Option<u32>,
        access: &DispatchAccess,
    ) -> Option<ShardedAssignment> {
        if req.driver_kind != crate::proto::DriverKind::Rustc as i32 {
            return None;
        }
        if req.rustc_commit_hash == "unknown" || req.rustc_commit_hash.is_empty() {
            return None;
        }
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);
        let requires_tree_bundles = request_has_tree_bundles(req);
        let require_cranelift = request_requires_cranelift(req);

        let clamped_est_ms = req
            .estimated_duration_ms
            .min(self.config.max_estimated_duration_ms);
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if !inner.wait_queue.is_empty() {
            return None;
        }
        let tenant_active = tenant_active_for(&inner, &access.namespace)
            + pending_resume_waiters_for_ns(&inner.dtlto_resume_waiters, &access.namespace);
        let tenant_remaining = access
            .max_concurrent_jobs
            .map_or(usize::MAX, |cap| (cap as usize).saturating_sub(tenant_active));
        if tenant_remaining < 2 {
            return None;
        }

        let mut candidates: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                !w.draining
                    && worker_matches_access(w, access)
                    && matches_requirements(
                        w,
                        req,
                        needs_glibc,
                        requires_host_abi,
                        requires_tree_bundles,
                        true,
                        require_cranelift,
                    )
                    && w.cpu_cores > 0
                    && w.max_concurrent_jobs > 0
                    && worker_active_load(w)
                        + pending_resume_waiters_for_worker(
                            &inner.dtlto_resume_waiters,
                            &w.worker_id,
                        )
                        < w.max_concurrent_jobs.min(w.cpu_cores) as usize
            })
            .collect();

        let unit_work_ms = request_unit_work_ms(clamped_est_ms, &candidates);
        candidates.sort_by(|a, b| cmp_shard_worker(a, b, unit_work_ms, Some(access.namespace.as_str())));

        let mut best_k = candidates
            .len()
            .min(self.config.cgu_max_shards.clamp(2, 8) as usize)
            .min(tenant_remaining);
        if let Some(cgu) = explicit_codegen_units {
            best_k = best_k.min(cgu as usize);
        }
        if best_k < 2 {
            return None;
        }

        let chosen_ids: Vec<String> = candidates[..best_k]
            .iter()
            .map(|w| w.worker_id.clone())
            .collect();

        let parent_job_id = Uuid::new_v4().to_string();
        let crate_label = extract_crate_name_from_execute_request(req);
        let now_secs = current_unix_secs();
        let mut shards = Vec::with_capacity(best_k);
        for (idx, wid) in chosen_ids.into_iter().enumerate() {
            let job_id = if idx == 0 {
                parent_job_id.clone()
            } else {
                Uuid::new_v4().to_string()
            };
            let (event_tx, event_rx) = mpsc::unbounded_channel();
            let worker = inner.workers.get_mut(&wid).expect("chosen worker exists");
            worker.active_jobs.insert(job_id.clone());
            mark_worker_busy_locked(worker);
            let worker_id = worker.worker_id.clone();
            let session_id = worker.session_id;
            let owner_token_id = worker.owner_token_id.clone();
            let speed_score = effective_worker_speed(worker.last_speed_score);
            let worker_tx = worker.tx.clone();
            inner.in_flight_jobs.insert(
                job_id.clone(),
                InFlightJob {
                    worker_id: worker_id.clone(),
                    session_id,
                    namespace: access.namespace.clone(),
                    label: crate_label.clone(),
                    kind: ActiveJobKindSnapshot::Rust,
                    started_at_unix_secs: now_secs,
                    tenant_max_concurrent_jobs: access.max_concurrent_jobs,
                    event_tx,
                    pipelined_sent: 0,
                    reserved_slots: 1,
                    early_release_extra_slots: 0,
                    allowed_pools: access.allowed_pools.clone(),
                    fair_share_weight: access.fair_share_weight,
                    require_microvm: access.require_microvm,
                    leader_token_id: owner_token_id.clone(),
                    dtlto_output_pins: Vec::new(),
                    dtlto_leader_output_digests: Vec::new(),
                },
            );
            inc_tenant_active(&mut inner, &access.namespace, 1);
            shards.push(AssignedShard {
                shard_index: idx as u32,
                job_id,
                worker_id,
                session_id,
                owner_token_id,
                speed_score,
                worker_tx,
                event_rx,
            });
        }

        Some(ShardedAssignment {
            parent_job_id,
            shard_total: best_k as u32,
            shards,
        })
    }

    pub fn try_assign_client_shards(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        max_remote_shards: u32,
        explicit_codegen_units: Option<u32>,
    ) -> Option<ClientShardsAssignment> {
        self.try_assign_client_shards_with_access(
            req,
            exclude_worker_id,
            max_remote_shards,
            explicit_codegen_units,
            &self.legacy_dispatch_access(),
        )
    }

    pub fn try_assign_client_shards_with_access(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        max_remote_shards: u32,
        explicit_codegen_units: Option<u32>,
        access: &DispatchAccess,
    ) -> Option<ClientShardsAssignment> {
        if req.driver_kind != crate::proto::DriverKind::Rustc as i32 {
            return None;
        }
        if req.rustc_commit_hash == "unknown"
            || req.rustc_commit_hash.is_empty()
            || max_remote_shards == 0
        {
            return None;
        }
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);
        let requires_tree_bundles = request_has_tree_bundles(req);
        let require_cranelift = request_requires_cranelift(req);

        let clamped_est_ms = req
            .estimated_duration_ms
            .min(self.config.max_estimated_duration_ms);
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if !inner.wait_queue.is_empty() {
            return None;
        }
        let tenant_active = tenant_active_for(&inner, &access.namespace)
            + pending_resume_waiters_for_ns(&inner.dtlto_resume_waiters, &access.namespace);
        let tenant_remaining = access
            .max_concurrent_jobs
            .map_or(usize::MAX, |cap| (cap as usize).saturating_sub(tenant_active));
        if tenant_remaining < 1 {
            return None;
        }

        let mut candidates: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                !w.draining
                    && worker_matches_access(w, access)
                    && exclude_worker_id.is_none_or(|ex| w.worker_id != ex)
                    && matches_requirements(
                        w,
                        req,
                        needs_glibc,
                        requires_host_abi,
                        requires_tree_bundles,
                        true,
                        require_cranelift,
                    )
                    && w.cpu_cores > 0
                    && w.max_concurrent_jobs > 0
                    && worker_active_load(w)
                        + pending_resume_waiters_for_worker(
                            &inner.dtlto_resume_waiters,
                            &w.worker_id,
                        )
                        < w.max_concurrent_jobs.min(w.cpu_cores) as usize
            })
            .collect();

        let unit_work_ms = request_unit_work_ms(clamped_est_ms, &candidates);
        candidates.sort_by(|a, b| cmp_shard_worker(a, b, unit_work_ms, Some(access.namespace.as_str())));

        let cgu_cap = self.config.cgu_max_shards.clamp(2, 8).saturating_sub(1) as usize;
        let mut best_m = candidates
            .len()
            .min(max_remote_shards as usize)
            .min(cgu_cap)
            .min(tenant_remaining);
        if let Some(cgu) = explicit_codegen_units {
            best_m = best_m.min(cgu.saturating_sub(1) as usize);
        }
        if best_m == 0 {
            return None;
        }

        let chosen_ids: Vec<String> = candidates[..best_m]
            .iter()
            .map(|w| w.worker_id.clone())
            .collect();

        let parent_job_id = Uuid::new_v4().to_string();
        let crate_label = extract_crate_name_from_execute_request(req);
        let now_secs = current_unix_secs();
        let mut shards = Vec::with_capacity(best_m);
        for (idx, wid) in chosen_ids.into_iter().enumerate() {
            let shard_index = (idx + 1) as u32;
            let job_id = Uuid::new_v4().to_string();
            let (event_tx, event_rx) = mpsc::unbounded_channel();
            let worker = inner.workers.get_mut(&wid).expect("chosen worker exists");
            worker.active_jobs.insert(job_id.clone());
            mark_worker_busy_locked(worker);
            let worker_id = worker.worker_id.clone();
            let session_id = worker.session_id;
            let owner_token_id = worker.owner_token_id.clone();
            let speed_score = effective_worker_speed(worker.last_speed_score);
            let worker_tx = worker.tx.clone();
            inner.in_flight_jobs.insert(
                job_id.clone(),
                InFlightJob {
                    worker_id: worker_id.clone(),
                    session_id,
                    namespace: access.namespace.clone(),
                    label: crate_label.clone(),
                    kind: ActiveJobKindSnapshot::Rust,
                    started_at_unix_secs: now_secs,
                    tenant_max_concurrent_jobs: access.max_concurrent_jobs,
                    event_tx,
                    pipelined_sent: 0,
                    reserved_slots: 1,
                    early_release_extra_slots: 0,
                    allowed_pools: access.allowed_pools.clone(),
                    fair_share_weight: access.fair_share_weight,
                    require_microvm: access.require_microvm,
                    leader_token_id: owner_token_id.clone(),
                    dtlto_output_pins: Vec::new(),
                    dtlto_leader_output_digests: Vec::new(),
                },
            );
            inc_tenant_active(&mut inner, &access.namespace, 1);
            shards.push(AssignedShard {
                shard_index,
                job_id,
                worker_id,
                session_id,
                owner_token_id,
                speed_score,
                worker_tx,
                event_rx,
            });
        }

        Some(ClientShardsAssignment {
            parent_job_id,
            shard_total: (best_m + 1) as u32,
            shards,
        })
    }

    pub fn try_assign_bitcode_shard0(&self, req: &ExecuteRequest) -> Option<AssignedJob> {
        self.try_assign_bitcode_shard0_with_access(req, &self.legacy_dispatch_access())
    }

    pub fn try_assign_bitcode_shard0_with_access(
        &self,
        req: &ExecuteRequest,
        access: &DispatchAccess,
    ) -> Option<AssignedJob> {
        self.try_assign_bitcode_shard0_with_memory_policy(req, access, None, 0)
    }

    pub fn try_assign_bitcode_shard0_with_memory_policy(
        &self,
        req: &ExecuteRequest,
        access: &DispatchAccess,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
    ) -> Option<AssignedJob> {
        if req.driver_kind != crate::proto::DriverKind::Rustc as i32 {
            return None;
        }
        if req.rustc_commit_hash.is_empty()
            || req.rustc_commit_hash == "unknown"
            || req.llvm_version.is_empty()
            || req.llvm_version == "unknown"
        {
            return None;
        }
        let target_arch = crate::worker::bitcode::target_arch_from_triple(&req.target_triple);
        if target_arch.is_empty() {
            return None;
        }
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);
        let requires_tree_bundles = request_has_tree_bundles(req);
        let requires_manifest_dir_mount = requested_manifest_dir_mount(req).is_some();
        let requires_out_dir_mount = requested_out_dir_mount(req).is_some();
        let requires_workspace_layout = canonical_ws_rel_dir(req).is_some();
        let requires_real_ws_manifest = crate::action_key::request_requires_real_ws_manifest(req);
        let requires_ws_manifest = request_has_ws_manifest(req) && !requires_real_ws_manifest;
        let requires_ws_extra_files = crate::action_key::request_has_ws_extra_files(req);
        let require_cranelift = request_requires_cranelift(req);
        let require_darwin_dsymutil = crate::action_key::request_requires_darwin_dsymutil(req);
        let require_darwin_llvm_ar = (crate::worker::toolchain::is_darwin_target(&req.target_triple)
            || req.target_triple.ends_with("-windows-msvc"))
            && req.link_mode == crate::proto::LinkMode::None as i32;
        let require_bundled_rust_lld = crate::action_key::request_requires_bundled_rust_lld(req);
        let effective_min_glibc = req.min_worker_glibc.as_ref().or(req.client_glibc.as_ref());

        let clamped_est_ms = req
            .estimated_duration_ms
            .min(self.config.max_estimated_duration_ms);
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if !inner.wait_queue.is_empty() {
            return None;
        }
        let tenant_active = tenant_active_for(&inner, &access.namespace)
            + pending_resume_waiters_for_ns(&inner.dtlto_resume_waiters, &access.namespace);
        if access
            .max_concurrent_jobs
            .is_some_and(|cap| tenant_active >= cap as usize)
        {
            return None;
        }

        let candidates: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                !w.draining
                    && worker_matches_access(w, access)
                    && exclude_worker_id.is_none_or(|ex| w.worker_id != ex)
                    && (min_job_memory_bytes == 0
                        || w.max_job_memory_bytes >= min_job_memory_bytes)
                    && worker_matches_spec(
                        w,
                        &req.rustc_release,
                        &req.rustc_commit_hash,
                        &req.host_triple,
                        &req.llvm_version,
                        &req.target_triple,
                        effective_min_glibc,
                        req.max_worker_glibc.as_ref(),
                        req.link_mode,
                        needs_glibc,
                        requires_host_abi,
                        requires_tree_bundles,
                        requires_manifest_dir_mount,
                        requires_out_dir_mount,
                        requires_workspace_layout,
                        requires_ws_manifest,
                        requires_real_ws_manifest,
                        requires_ws_extra_files,
                        false,
                        require_cranelift,
                        Some(target_arch),
                        require_darwin_dsymutil,
                        require_darwin_llvm_ar,
                        false,
                        false,
                        require_bundled_rust_lld,
                    ) && w.cpu_cores > 0
                    && w.max_concurrent_jobs > 0
                    && worker_active_load(w)
                        + pending_resume_waiters_for_worker(
                            &inner.dtlto_resume_waiters,
                            &w.worker_id,
                        )
                        < w.max_concurrent_jobs as usize
                    && inner.workers.values().any(|other| {
                        !other.draining
                            && other.worker_id != w.worker_id
                            && worker_matches_access(other, access)
                            && other.cpu_cores > 0
                            && other.max_concurrent_jobs > 0
                            && worker_matches_bitcode_cgu(
                                other,
                                &req.rustc_commit_hash,
                                &req.llvm_version,
                                target_arch,
                            )
                    })
            })
            .collect();
        if candidates.is_empty() {
            return None;
        }

        let unit_work_ms = request_unit_work_ms(clamped_est_ms, &candidates);
        let chosen_id = candidates
            .iter()
            .copied()
            .min_by(|a, b| {
                let a_free = (a.max_concurrent_jobs as usize)
                    .saturating_sub(worker_active_load(a))
                    .saturating_sub(pending_resume_waiters_for_worker(
                        &inner.dtlto_resume_waiters,
                        &a.worker_id,
                    ));
                let b_free = (b.max_concurrent_jobs as usize)
                    .saturating_sub(worker_active_load(b))
                    .saturating_sub(pending_resume_waiters_for_worker(
                        &inner.dtlto_resume_waiters,
                        &b.worker_id,
                    ));
                b.max_job_memory_bytes
                    .cmp(&a.max_job_memory_bytes)
                    .then_with(|| {
                        cmp_single_job_worker(
                            a,
                            a_free,
                            b,
                            b_free,
                            unit_work_ms,
                            Some(access.namespace.as_str()),
                        )
                    })
            })
            .map(|w| w.worker_id.clone())?;

        let job_id = Uuid::new_v4().to_string();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let pending_w = pending_resume_waiters_for_worker(&inner.dtlto_resume_waiters, &chosen_id);
        let worker = inner.workers.get_mut(&chosen_id).expect("chosen worker exists");
        let available_free = (worker.max_concurrent_jobs as usize)
            .saturating_sub(worker_active_load(worker))
            .saturating_sub(pending_w);
        let tenant_free = access
            .max_concurrent_jobs
            .map_or(usize::MAX, |cap| (cap as usize).saturating_sub(tenant_active));
        let capped_available_free = available_free.min(tenant_free);
        let is_solo = worker_active_load(worker) == 0 && pending_w == 0 && tenant_active == 0;
        let (cpu_slots, parallel_frontend_threads, early_release_extra_slots) =
            allocate_job_cpu_slots(
                &self.config,
                worker,
                req,
                &job_id,
                capped_available_free,
                capped_available_free,
                is_solo,
                access.max_concurrent_jobs,
                true,
                Some(target_arch),
            );
        worker.active_jobs.insert(job_id.clone());
        mark_worker_busy_locked(worker);
        let worker_id = worker.worker_id.clone();
        let speed_score = effective_worker_speed(worker.last_speed_score);
        let session_id = worker.session_id;
        let owner_token_id = worker.owner_token_id.clone();
        let supports_conditional_overlapped_upload =
            worker.supports_conditional_overlapped_upload;
        let max_job_memory_bytes = worker.max_job_memory_bytes;
        let worker_tx = worker.tx.clone();
        inner.in_flight_jobs.insert(
            job_id.clone(),
            InFlightJob {
                worker_id: worker_id.clone(),
                session_id,
                namespace: access.namespace.clone(),
                label: extract_crate_name_from_execute_request(req),
                kind: ActiveJobKindSnapshot::Rust,
                started_at_unix_secs: current_unix_secs(),
                tenant_max_concurrent_jobs: access.max_concurrent_jobs,
                event_tx,
                pipelined_sent: 0,
                reserved_slots: cpu_slots as usize,
                early_release_extra_slots,
                allowed_pools: access.allowed_pools.clone(),
                fair_share_weight: access.fair_share_weight,
                require_microvm: access.require_microvm,
                leader_token_id: owner_token_id.clone(),
                dtlto_output_pins: Vec::new(),
                dtlto_leader_output_digests: Vec::new(),
            },
        );
        inc_tenant_active(&mut inner, &access.namespace, cpu_slots as usize);
        Some(AssignedJob {
            job_id,
            worker_id,
            session_id,
            owner_token_id,
            speed_score,
            supports_conditional_overlapped_upload,
            max_job_memory_bytes,
            worker_tx,
            event_rx,
            parallel_frontend_threads,
            cpu_slots,
        })
    }

    pub fn register_bitcode_parent(
        &self,
        parent_job_id: String,
    ) -> mpsc::UnboundedReceiver<BitcodeCguEmit> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        inner.bitcode_emit_txs.insert(parent_job_id, tx);
        rx
    }

    pub fn deliver_bitcode_cgu_emit(&self, session_id: u64, emit: BitcodeCguEmit) {
        let (emit_tx, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let early_release = {
                let Some(job) = inner.in_flight_jobs.get_mut(&emit.parent_job_id) else {
                    return;
                };
                if job.session_id != session_id {
                    return;
                }
                std::mem::take(&mut job.early_release_extra_slots)
            };
            if early_release > 0 {
                release_job_slots_locked(
                    &mut inner,
                    session_id,
                    &emit.parent_job_id,
                    early_release,
                    self.config.max_cpu_slots_per_job,
                );
            }
            let should_pump_dtlto = early_release > 0 && !inner.dtlto_task_queue.is_empty();
            (
                inner.bitcode_emit_txs.get(&emit.parent_job_id).cloned(),
                should_pump_dtlto,
            )
        };
        if let Some(tx) = emit_tx {
            let _ = tx.send(emit);
        }
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
    }

    pub fn release_job_slots(&self, session_id: u64, job_id: &str, released_slots: u32) -> usize {
        let (released, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let released = release_job_slots_locked(
                &mut inner,
                session_id,
                job_id,
                released_slots as usize,
                self.config.max_cpu_slots_per_job,
            );
            let should_pump_dtlto = released > 0 && !inner.dtlto_task_queue.is_empty();
            (released, should_pump_dtlto)
        };
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
        released
    }

    pub fn grant_extra_job_slots(
        &self,
        session_id: u64,
        job_id: &str,
        desired_extra_slots: u32,
    ) -> (u32, Option<mpsc::Sender<Result<CoordinatorToWorker, Status>>>) {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let (worker_id, ns, tenant_cap, reserved_slots) = {
            let Some(job) = inner.in_flight_jobs.get(job_id) else {
                return (0, None);
            };
            if job.session_id != session_id {
                return (0, None);
            }
            (
                job.worker_id.clone(),
                job.namespace.clone(),
                job.tenant_max_concurrent_jobs,
                job.reserved_slots,
            )
        };
        let Some(worker_tx) = inner
            .workers
            .get(&worker_id)
            .filter(|w| w.session_id == session_id)
            .map(|w| w.tx.clone())
        else {
            return (0, None);
        };
        if desired_extra_slots == 0
            || reserved_slots == 0
            || !inner.dtlto_resume_waiters.is_empty()
            || !inner.wait_queue.is_empty()
        {
            return (0, Some(worker_tx));
        }
        let tenant_active = tenant_active_for(&inner, &ns);
        let tenant_free =
            tenant_cap.map_or(usize::MAX, |c| (c as usize).saturating_sub(tenant_active));
        let granted = {
            let worker = inner.workers.get(&worker_id).expect("worker verified above");
            let worker_free =
                (worker.max_concurrent_jobs as usize).saturating_sub(worker_active_load(worker));
            let cpu_cap = if worker.cpu_cores > 0 {
                worker.cpu_cores
            } else {
                worker.max_concurrent_jobs.max(1)
            };
            let worker_cpu_headroom = (cpu_cap as usize).saturating_sub(reserved_slots);
            let per_job_headroom =
                (self.config.max_cpu_slots_per_job.max(1) as usize).saturating_sub(reserved_slots);
            (desired_extra_slots as usize)
                .min(worker_free)
                .min(worker_cpu_headroom)
                .min(per_job_headroom)
                .min(tenant_free)
        };
        if granted > 0 {
            if let Some(job) = inner.in_flight_jobs.get_mut(job_id) {
                job.reserved_slots += granted;
            }
            if let Some(worker) = inner.workers.get_mut(&worker_id) {
                *worker
                    .reserved_extra_slots
                    .entry(job_id.to_string())
                    .or_insert(0) += granted;
            }
            inc_tenant_active(&mut inner, &ns, granted);
        }
        (granted as u32, Some(worker_tx))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_assign_bitcode_cgu_task(
        &self,
        parent_job_id: &str,
        cgu_id: &str,
        shard0_worker_id: &str,
        exclude_worker_id: Option<&str>,
        commit_hash: &str,
        llvm_version: &str,
        target_arch: &str,
    ) -> Option<AssignedBitcodeCguTask> {
        self.try_assign_bitcode_cgu_task_with_access(
            parent_job_id,
            cgu_id,
            shard0_worker_id,
            exclude_worker_id,
            commit_hash,
            llvm_version,
            target_arch,
            &self.legacy_dispatch_access(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_assign_bitcode_cgu_task_with_access(
        &self,
        parent_job_id: &str,
        cgu_id: &str,
        shard0_worker_id: &str,
        exclude_worker_id: Option<&str>,
        commit_hash: &str,
        llvm_version: &str,
        target_arch: &str,
        access: &DispatchAccess,
    ) -> Option<AssignedBitcodeCguTask> {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if !inner.bitcode_emit_txs.contains_key(parent_job_id) {
            return None;
        }
        let tenant_active = tenant_active_for(&inner, &access.namespace)
            + pending_resume_waiters_for_ns(&inner.dtlto_resume_waiters, &access.namespace);
        if access
            .max_concurrent_jobs
            .is_some_and(|cap| tenant_active >= cap as usize)
        {
            return None;
        }
        let chosen_id = inner
            .workers
            .values()
            .filter(|w| {
                !w.draining
                    && worker_matches_access(w, access)
                    && w.worker_id != shard0_worker_id
                    && exclude_worker_id != Some(w.worker_id.as_str())
                    && worker_matches_bitcode_cgu(w, commit_hash, llvm_version, target_arch)
                    && w.cpu_cores > 0
                    && w.max_concurrent_jobs > 0
                    && worker_active_load(w)
                        + pending_resume_waiters_for_worker(
                            &inner.dtlto_resume_waiters,
                            &w.worker_id,
                        )
                        < w.max_concurrent_jobs.min(w.cpu_cores) as usize
            })
            .min_by(|a, b| cmp_shard_worker(a, b, 500.0, Some(access.namespace.as_str())))
            .map(|w| w.worker_id.clone())?;

        let task_id = format!("bc-{}-{}", parent_job_id, Uuid::new_v4());
        let (done_tx, done_rx) = oneshot::channel();
        let worker = inner.workers.get_mut(&chosen_id).expect("chosen worker exists");
        worker.active_bitcode_tasks.insert(task_id.clone());
        mark_worker_busy_locked(worker);
        let worker_id = worker.worker_id.clone();
        let session_id = worker.session_id;
        let owner_token_id = worker.owner_token_id.clone();
        let worker_tx = worker.tx.clone();
        inner.bitcode_tasks.insert(
            task_id.clone(),
            InFlightBitcodeTask {
                worker_id: worker_id.clone(),
                session_id,
                namespace: access.namespace.clone(),
                parent_job_id: parent_job_id.to_string(),
                cgu_id: cgu_id.to_string(),
                started_at_unix_secs: current_unix_secs(),
                done_tx,
            },
        );
        inc_tenant_active(&mut inner, &access.namespace, 1);
        Some(AssignedBitcodeCguTask {
            task_id,
            worker_id,
            session_id,
            owner_token_id,
            worker_tx,
            done_rx,
        })
    }

    pub fn finish_bitcode_cgu_task(
        &self,
        session_id: u64,
        done: BitcodeCguDone,
    ) -> Option<FinishedBitcodeTaskMeta> {
        let (done_tx, meta, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let existing = inner.bitcode_tasks.get(&done.task_id)?;
            if existing.session_id != session_id {
                return None;
            }
            let task = inner.bitcode_tasks.remove(&done.task_id).expect("checked above");
            if let Some((ns, elapsed_ms)) = dec_tenant_active(&mut inner, &task.namespace, 1) {
                self.credit_active_compile_ms(&ns, elapsed_ms);
            }
            let now_secs = current_unix_secs();
            if let Some(worker) = inner.workers.get_mut(&task.worker_id)
                && worker.session_id == task.session_id
            {
                worker.active_bitcode_tasks.remove(&done.task_id);
                refresh_worker_idle_locked(worker, now_secs);
                worker.last_heartbeat = Instant::now();
            }
            inner.last_cluster_activity_unix_secs = now_secs;
            drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
            wake_eligible_waiters_locked(&mut inner);
            let should_pump_dtlto = !inner.dtlto_task_queue.is_empty();
            let meta = FinishedBitcodeTaskMeta {
                worker_id: task.worker_id,
                namespace: task.namespace,
                cgu_id: task.cgu_id,
            };
            (task.done_tx, meta, should_pump_dtlto)
        };
        let _ = done_tx.send(done);
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
        Some(meta)
    }

    pub fn cancel_bitcode_cgu_task(&self, task_id: &str, reason: &str) {
        let (worker_tx, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(task) = inner.bitcode_tasks.remove(task_id) else {
                return;
            };
            if let Some((ns, elapsed_ms)) = dec_tenant_active(&mut inner, &task.namespace, 1) {
                self.credit_active_compile_ms(&ns, elapsed_ms);
            }
            let now_secs = current_unix_secs();
            let tx = if let Some(worker) = inner.workers.get_mut(&task.worker_id)
                && worker.session_id == task.session_id
            {
                worker.active_bitcode_tasks.remove(task_id);
                refresh_worker_idle_locked(worker, now_secs);
                Some(worker.tx.clone())
            } else {
                None
            };
            inner.last_cluster_activity_unix_secs = now_secs;
            drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
            wake_eligible_waiters_locked(&mut inner);
            let should_pump_dtlto = !inner.dtlto_task_queue.is_empty();
            (tx, should_pump_dtlto)
        };
        if let Some(tx) = worker_tx {
            let msg = CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::CancelJob(CancelJob {
                    job_id: task_id.to_string(),
                    reason: reason.to_string(),
                })),
            };
            if let Err(err) = tx.try_send(Ok(msg)) {
                tracing::warn!(%task_id, error = %err, "failed to enqueue CancelJob for bitcode CGU task");
            }
        }
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
    }

    pub fn cleanup_bitcode_parent_and_tasks(&self, parent_job_id: &str, reason: &str) {
        let (cancel_targets, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let removed_parent = inner.bitcode_emit_txs.remove(parent_job_id).is_some();
            let task_ids: Vec<String> = inner
                .bitcode_tasks
                .iter()
                .filter(|(_, t)| t.parent_job_id == parent_job_id)
                .map(|(id, _)| id.clone())
                .collect();
            let had_tasks = !task_ids.is_empty();
            let mut targets = Vec::new();
            let now_secs = current_unix_secs();
            for task_id in task_ids {
                if let Some(task) = inner.bitcode_tasks.remove(&task_id) {
                    if let Some((ns, elapsed_ms)) =
                        dec_tenant_active(&mut inner, &task.namespace, 1)
                    {
                        self.credit_active_compile_ms(&ns, elapsed_ms);
                    }
                    if let Some(worker) = inner.workers.get_mut(&task.worker_id)
                        && worker.session_id == task.session_id
                    {
                        worker.active_bitcode_tasks.remove(&task_id);
                        refresh_worker_idle_locked(worker, now_secs);
                        targets.push((task_id, worker.tx.clone()));
                    }
                }
            }
            if had_tasks {
                inner.last_cluster_activity_unix_secs = now_secs;
            }
            if removed_parent || had_tasks {
                drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
                wake_eligible_waiters_locked(&mut inner);
            }
            let should_pump_dtlto =
                (removed_parent || had_tasks) && !inner.dtlto_task_queue.is_empty();
            (targets, should_pump_dtlto)
        };
        for (task_id, tx) in cancel_targets {
            let msg = CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::CancelJob(CancelJob {
                    job_id: task_id.clone(),
                    reason: reason.to_string(),
                })),
            };
            if let Err(err) = tx.try_send(Ok(msg)) {
                tracing::warn!(%task_id, error = %err, "failed to enqueue CancelJob during bitcode parent cleanup");
            }
        }
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
    }

    pub fn emit_pipelined_metadata(&self, session_id: u64, pm: JobPipelinedMetadata) {
        let (event_tx, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let (early_release, event_tx) = {
                let RegistryInner {
                    workers,
                    in_flight_jobs,
                    ..
                } = &mut *inner;
                let Some(job) = in_flight_jobs.get_mut(&pm.job_id) else {
                    return;
                };
                if job.session_id != session_id {
                    return;
                }
                if let Some(worker) = workers.get_mut(&job.worker_id)
                    && worker.session_id == session_id
                {
                    worker.last_heartbeat = Instant::now();
                }
                let early_release = std::mem::take(&mut job.early_release_extra_slots);
                let tx = if job.pipelined_sent >= MAX_PIPELINED_EVENTS_PER_JOB {
                    None
                } else {
                    job.pipelined_sent += 1;
                    Some(job.event_tx.clone())
                };
                (early_release, tx)
            };
            if early_release > 0 {
                release_job_slots_locked(
                    &mut inner,
                    session_id,
                    &pm.job_id,
                    early_release,
                    self.config.max_cpu_slots_per_job,
                );
            }
            let should_pump_dtlto = early_release > 0 && !inner.dtlto_task_queue.is_empty();
            (event_tx, should_pump_dtlto)
        };
        if let Some(event_tx) = event_tx {
            let _ = event_tx.send(JobEvent::PipelinedMetadata(pm));
        }
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
    }

    pub fn finish_job(
        &self,
        session_id: u64,
        job_id: &str,
        event: JobEvent,
    ) -> Option<FinishedJobMeta> {
        let (event_tx, meta, cleanup, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let existing = inner.in_flight_jobs.get(job_id)?;
            if existing.session_id != session_id {
                return None;
            }
            let mut job = inner.in_flight_jobs.remove(job_id).expect("checked above");
            let mut credits = Vec::new();
            if let Some(credit) = dec_tenant_active(&mut inner, &job.namespace, job.reserved_slots) {
                credits.push(credit);
            }
            let mut cleanup = DtltoCleanupWork::default();
            cleanup_in_flight_job_dtlto_locked(
                &mut inner,
                job_id,
                &mut job,
                &mut cleanup,
                &mut credits,
            );
            for (ns, ms) in credits {
                self.credit_active_compile_ms(&ns, ms);
            }
            let now_secs = current_unix_secs();
            if let Some(worker) = inner.workers.get_mut(&job.worker_id)
                && worker.session_id == job.session_id
            {
                worker.active_jobs.remove(job_id);
                worker.reserved_extra_slots.remove(job_id);
                worker.parked_dtlto_leaders.remove(job_id);
                refresh_worker_idle_locked(worker, now_secs);
                worker.last_heartbeat = Instant::now();
            }
            inner.dtlto_resume_waiters.retain(|rw| rw.job_id != job_id);
            inner.last_cluster_activity_unix_secs = now_secs;
            drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
            wake_eligible_waiters_locked(&mut inner);
            let should_pump_dtlto = !inner.dtlto_task_queue.is_empty();
            let meta = FinishedJobMeta {
                worker_id: job.worker_id,
                namespace: job.namespace,
                label: job.label,
                kind: job.kind,
            };
            (job.event_tx, meta, cleanup, should_pump_dtlto)
        };

        self.execute_dtlto_cleanup(cleanup);
        let _ = event_tx.send(event);
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
        Some(meta)
    }

    /// Synchronous job cancellation (non-async; `cancel_job` delegates to this)
    /// so RAII `Drop` guards in unary `ExecuteC` cancel in-flight worker jobs
    /// deterministically on client HTTP/2 disconnect without spawning.
    pub fn cancel_job_sync(&self, job_id: &str, reason: &str) {
        let (worker_tx, cleanup, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(mut job) = inner.in_flight_jobs.remove(job_id) else {
                return;
            };
            let mut credits = Vec::new();
            if let Some(credit) = dec_tenant_active(&mut inner, &job.namespace, job.reserved_slots) {
                credits.push(credit);
            }
            let mut cleanup = DtltoCleanupWork::default();
            cleanup_in_flight_job_dtlto_locked(
                &mut inner,
                job_id,
                &mut job,
                &mut cleanup,
                &mut credits,
            );
            for (ns, ms) in credits {
                self.credit_active_compile_ms(&ns, ms);
            }
            let now_secs = current_unix_secs();
            let tx = if let Some(worker) = inner.workers.get_mut(&job.worker_id)
                && worker.session_id == job.session_id
            {
                worker.active_jobs.remove(job_id);
                worker.reserved_extra_slots.remove(job_id);
                worker.parked_dtlto_leaders.remove(job_id);
                refresh_worker_idle_locked(worker, now_secs);
                Some((worker.reliable_tx.clone(), worker.tx.clone()))
            } else {
                None
            };
            inner.dtlto_resume_waiters.retain(|rw| rw.job_id != job_id);
            inner.last_cluster_activity_unix_secs = now_secs;
            drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
            wake_eligible_waiters_locked(&mut inner);
            let should_pump_dtlto = !inner.dtlto_task_queue.is_empty();
            (tx, cleanup, should_pump_dtlto)
        };

        self.execute_dtlto_cleanup(cleanup);
        if let Some((reliable_tx, tx)) = worker_tx {
            let msg = CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::CancelJob(CancelJob {
                    job_id: job_id.to_string(),
                    reason: reason.to_string(),
                })),
            };
            let send_res = if let Some(rtx) = reliable_tx {
                rtx.send(Ok(msg)).map_err(|e| e.to_string())
            } else {
                tx.try_send(Ok(msg)).map_err(|e| e.to_string())
            };
            if let Err(err) = send_res {
                tracing::warn!(%job_id, error = %err, "failed to enqueue CancelJob on worker channel");
            }
        }
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
    }

    pub fn park_dtlto_leader_job(
        &self,
        worker_id: &str,
        session_id: u64,
        job_id: &str,
    ) -> Result<(), String> {
        if self.config.dtlto_max_parked_leaders_per_worker == 0 {
            return Err(
                "DTLTO leader parking is disabled (dtlto_max_parked_leaders_per_worker=0)"
                    .to_string(),
            );
        }
        let should_pump_dtlto = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let (old_slots, ns) = {
                let Some(job) = inner.in_flight_jobs.get(job_id) else {
                    return Err("job not found".to_string());
                };
                if job.worker_id != worker_id || job.session_id != session_id {
                    return Err("job not owned by worker session".to_string());
                }
                if job.reserved_slots == 0 {
                    return Err("job is already parked".to_string());
                }
                (job.reserved_slots, job.namespace.clone())
            };
            {
                let Some(worker) = inner.workers.get(worker_id) else {
                    return Err("worker session not found".to_string());
                };
                if worker.session_id != session_id {
                    return Err("worker session mismatch".to_string());
                }
                if worker.parked_dtlto_leaders.len() >= self.config.dtlto_max_parked_leaders_per_worker
                {
                    return Err(format!(
                        "worker parked DTLTO leader limit reached ({})",
                        self.config.dtlto_max_parked_leaders_per_worker
                    ));
                }
            }

            if let Some(job) = inner.in_flight_jobs.get_mut(job_id) {
                job.reserved_slots = 0;
                job.early_release_extra_slots = 0;
            }
            if let Some(worker) = inner.workers.get_mut(worker_id) {
                worker.reserved_extra_slots.remove(job_id);
                worker.parked_dtlto_leaders.insert(job_id.to_string());
                worker.last_heartbeat = Instant::now();
            }
            if let Some((ns, elapsed_ms)) = dec_tenant_active(&mut inner, &ns, old_slots) {
                self.credit_active_compile_ms(&ns, elapsed_ms);
            }
            drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
            wake_eligible_waiters_locked(&mut inner);
            !inner.dtlto_task_queue.is_empty()
        };
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
        Ok(())
    }

    fn add_worker_digest_auth(&self, worker_token_id: &str, digests: &[String]) {
        if worker_token_id.is_empty() || digests.is_empty() {
            return;
        }
        let mut cas_auth = self
            .worker_cas_auth
            .lock()
            .expect("worker_cas_auth mutex poisoned");
        let map = cas_auth
            .active_digests
            .entry(worker_token_id.to_string())
            .or_default();
        for d in digests {
            if !d.is_empty() {
                *map.entry(d.clone()).or_insert(0) += 1;
            }
        }
    }

    fn remove_worker_digest_auth(&self, worker_token_id: &str, digests: &[String]) {
        if worker_token_id.is_empty() || digests.is_empty() {
            return;
        }
        let mut cas_auth = self
            .worker_cas_auth
            .lock()
            .expect("worker_cas_auth mutex poisoned");
        if let Some(map) = cas_auth.active_digests.get_mut(worker_token_id) {
            for d in digests {
                if d.is_empty() {
                    continue;
                }
                if let Some(count) = map.get_mut(d) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        map.remove(d);
                    }
                }
            }
            if map.is_empty() {
                cas_auth.active_digests.remove(worker_token_id);
            }
        }
    }

    fn execute_dtlto_cleanup(&self, cleanup: DtltoCleanupWork) {
        for (task_id, reason, reliable_tx, tx) in cleanup.cancel_peer_tasks {
            let msg = CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::CancelJob(CancelJob {
                    job_id: task_id.clone(),
                    reason,
                })),
            };
            let send_res = if let Some(rtx) = reliable_tx {
                rtx.send(Ok(msg)).map_err(|e| e.to_string())
            } else {
                tx.try_send(Ok(msg)).map_err(|e| e.to_string())
            };
            if let Err(err) = send_res {
                tracing::warn!(%task_id, error = %err, "failed to enqueue CancelJob for DTLTO peer task");
            }
        }
        for (token, digests) in cleanup.remove_worker_auths {
            self.remove_worker_digest_auth(&token, &digests);
        }
        for (pins, digests) in cleanup.transient_releases {
            self.dtlto_transient.release_batch_pins(pins, &digests);
        }
        drop(cleanup.drop_output_pins);
    }

    pub fn submit_dtlto_batch(
        &self,
        worker_id: &str,
        session_id: u64,
        leader_token_id: Option<&str>,
        submit: ThinLtoBatchSubmit,
    ) -> ThinLtoRequestBlobs {
        let reject = |reason: String| ThinLtoRequestBlobs {
            batch_id: submit.batch_id.clone(),
            parent_job_id: submit.parent_job_id.clone(),
            missing_digests: Vec::new(),
            rejected_reason: reason,
        };
        let validated = match crate::dtlto_validate::validate_dtlto_batch_submit(&submit) {
            Ok(v) => v,
            Err(err) => return reject(err),
        };

        let (ns, allowed_pools, fair_share_weight, require_microvm) = {
            let inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(job) = inner.in_flight_jobs.get(&submit.parent_job_id) else {
                return reject("parent job not found".to_string());
            };
            if job.worker_id != worker_id || job.session_id != session_id {
                return reject("parent job not owned by worker session".to_string());
            }
            if !inner
                .workers
                .get(worker_id)
                .is_some_and(|w| w.session_id == session_id)
            {
                return reject("worker session not found".to_string());
            }
            if inner.dtlto_batches.contains_key(&submit.batch_id) {
                return reject("duplicate DTLTO batch_id".to_string());
            }
            (
                job.namespace.clone(),
                job.allowed_pools.clone(),
                job.fair_share_weight,
                job.require_microvm,
            )
        };

        if self.is_tenant_suspended(&ns) {
            return reject("tenant is suspended".to_string());
        }

        let owner_key = leader_token_id.unwrap_or("");
        let mut batch_pins = HashMap::new();
        let mut missing_digests = Vec::new();
        for d in &validated.unique_digests {
            if let Some(pin) = self
                .dtlto_transient
                .pin_present_for_owner(d, &ns, owner_key)
            {
                batch_pins.insert(d.clone(), pin);
            } else {
                missing_digests.push(d.clone());
            }
        }

        if !missing_digests.is_empty() && self.dtlto_transient.max_bytes() == 0 {
            let pinned_digests: Vec<String> = batch_pins.keys().cloned().collect();
            let pins: Vec<PinGuard> = batch_pins.into_values().collect();
            self.dtlto_transient
                .release_batch_pins(pins, &pinned_digests);
            return reject(
                "DTLTO transient store is disabled (dtlto_transient_cas_max_bytes=0)".to_string(),
            );
        }

        let race_rejected = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let parent_ok = inner
                .in_flight_jobs
                .get(&submit.parent_job_id)
                .is_some_and(|j| j.worker_id == worker_id && j.session_id == session_id)
                && inner
                    .workers
                    .get(worker_id)
                    .is_some_and(|w| w.session_id == session_id);
            if !parent_ok {
                Some((
                    "parent job or worker session no longer active".to_string(),
                    batch_pins,
                ))
            } else if inner.dtlto_batches.contains_key(&submit.batch_id) {
                Some(("duplicate DTLTO batch_id".to_string(), batch_pins))
            } else {
                let remaining_missing_digests: HashSet<String> =
                    missing_digests.iter().cloned().collect();
                let remaining_jobs = submit.jobs.len();
                inner.dtlto_batches.insert(
                    submit.batch_id.clone(),
                    DtltoBatchState {
                        parent_job_id: submit.parent_job_id.clone(),
                        leader_worker_id: worker_id.to_string(),
                        leader_session_id: session_id,
                        leader_token_id: leader_token_id.map(str::to_string),
                        namespace: ns,
                        allowed_pools,
                        fair_share_weight,
                        require_microvm,
                        llvm_major: submit.llvm_major,
                        target_triple: submit.target_triple,
                        common_backend_args: validated.common_backend_args,
                        unique_digests: validated.unique_digests,
                        jobs: submit.jobs,
                        phase: DtltoBatchPhase::AwaitingBlobs,
                        batch_pins,
                        remaining_missing_digests,
                        authorized_peer_tokens: HashSet::new(),
                        remaining_jobs,
                    },
                );
                None
            }
        };

        if let Some((reason, stale_pins)) = race_rejected {
            let pinned_digests: Vec<String> = stale_pins.keys().cloned().collect();
            let pins: Vec<PinGuard> = stale_pins.into_values().collect();
            self.dtlto_transient
                .release_batch_pins(pins, &pinned_digests);
            return reject(reason);
        }

        ThinLtoRequestBlobs {
            batch_id: submit.batch_id,
            parent_job_id: submit.parent_job_id,
            missing_digests,
            rejected_reason: String::new(),
        }
    }

    pub fn validate_dtlto_transient_upload_digest(
        &self,
        batch_id: &str,
        worker_token_id: Option<&str>,
        digest: &str,
        total_size: u64,
    ) -> Result<(String, String), Status> {
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let Some(batch) = inner.dtlto_batches.get(batch_id) else {
            return Err(Status::failed_precondition("DTLTO batch not found"));
        };
        if batch.phase != DtltoBatchPhase::AwaitingBlobs {
            return Err(Status::failed_precondition(
                "DTLTO batch is not awaiting transient blobs",
            ));
        }
        if self.is_multi_tenant()
            && (worker_token_id.is_none() || batch.leader_token_id.as_deref() != worker_token_id)
        {
            return Err(Status::permission_denied(
                "caller token does not own DTLTO batch",
            ));
        }
        if total_size > crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES {
            return Err(Status::invalid_argument(format!(
                "DTLTO transient blob size {total_size} exceeds max ({})",
                crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES
            )));
        }
        if !batch.remaining_missing_digests.contains(digest) {
            return Err(Status::invalid_argument(format!(
                "digest {digest} is not requested by DTLTO batch {batch_id}"
            )));
        }
        Ok((
            batch.namespace.clone(),
            batch.leader_token_id.clone().unwrap_or_default(),
        ))
    }

    pub fn record_dtlto_transient_blob_pinned(
        &self,
        batch_id: &str,
        digest: &str,
        pin: PinGuard,
    ) -> Result<(), (Status, PinGuard)> {
        let res = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            if let Some(batch) = inner.dtlto_batches.get_mut(batch_id)
                && batch.phase == DtltoBatchPhase::AwaitingBlobs
                && batch.remaining_missing_digests.contains(digest)
                && !batch.batch_pins.contains_key(digest)
            {
                batch.remaining_missing_digests.remove(digest);
                batch.batch_pins.insert(digest.to_string(), pin);
                Ok(())
            } else {
                Err((
                    Status::failed_precondition("DTLTO batch is not awaiting this transient digest"),
                    pin,
                ))
            }
        };
        res
    }

    pub fn mark_dtlto_batch_inputs_ready(
        &self,
        worker_id: &str,
        session_id: u64,
        batch_id: &str,
        parent_job_id: &str,
    ) -> Result<(), String> {
        {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(batch) = inner.dtlto_batches.get(batch_id) else {
                return Err("DTLTO batch not found".to_string());
            };
            if batch.leader_worker_id != worker_id
                || batch.leader_session_id != session_id
                || batch.parent_job_id != parent_job_id
            {
                return Err("DTLTO batch not owned by worker session/parent job".to_string());
            }
            if batch.phase != DtltoBatchPhase::AwaitingBlobs {
                return Err("DTLTO batch is not in AwaitingBlobs state".to_string());
            }
            if !batch.remaining_missing_digests.is_empty() {
                return Err(format!(
                    "DTLTO batch still missing {} transient blob(s)",
                    batch.remaining_missing_digests.len()
                ));
            }
            if !inner
                .in_flight_jobs
                .get(parent_job_id)
                .is_some_and(|j| j.worker_id == worker_id && j.session_id == session_id)
            {
                return Err("DTLTO parent job is no longer active".to_string());
            }
            let jobs = {
                let batch = inner
                    .dtlto_batches
                    .get_mut(batch_id)
                    .expect("checked above");
                batch.phase = DtltoBatchPhase::Running;
                std::mem::take(&mut batch.jobs)
            };
            for job_spec in jobs {
                let seq = inner.next_dtlto_seq;
                inner.next_dtlto_seq += 1;
                inner.dtlto_task_queue.push_back(QueuedDtltoTask {
                    batch_id: batch_id.to_string(),
                    parent_job_id: parent_job_id.to_string(),
                    job_spec,
                    attempts: 0,
                    required_min_memory_bytes: 0,
                    target_min_memory_bytes: 0,
                    excluded_workers: HashSet::new(),
                    seq,
                });
            }
        }
        self.pump_dtlto_scheduler();
        Ok(())
    }

    pub fn cancel_dtlto_batch(
        &self,
        worker_id: &str,
        session_id: u64,
        batch_id: &str,
        parent_job_id: &str,
    ) {
        let (cleanup, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let owned = inner.dtlto_batches.get(batch_id).is_some_and(|b| {
                b.leader_worker_id == worker_id
                    && b.leader_session_id == session_id
                    && b.parent_job_id == parent_job_id
            });
            if !owned {
                return;
            }
            let mut cleanup = DtltoCleanupWork::default();
            let mut credits = Vec::new();
            cancel_dtlto_batch_locked(
                &mut inner,
                batch_id,
                "DTLTO batch canceled by leader",
                &mut cleanup,
                &mut credits,
            );
            for (ns, ms) in credits {
                self.credit_active_compile_ms(&ns, ms);
            }
            drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
            wake_eligible_waiters_locked(&mut inner);
            let should_pump_dtlto = !inner.dtlto_task_queue.is_empty();
            (cleanup, should_pump_dtlto)
        };
        self.execute_dtlto_cleanup(cleanup);
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
    }

    pub fn complete_dtlto_backend_task(
        &self,
        worker_id: &str,
        session_id: u64,
        peer_token_id: Option<&str>,
        done: ThinLtoBackendDone,
    ) {
        let (task, leader_token_id, batch_live, should_pump_early) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(existing) = inner.in_flight_dtlto_tasks.get(&done.task_id) else {
                return;
            };
            if existing.worker_id != worker_id || existing.session_id != session_id {
                return;
            }
            let task = inner
                .in_flight_dtlto_tasks
                .remove(&done.task_id)
                .expect("checked above");
            if let Some((ns, elapsed_ms)) = dec_tenant_active(&mut inner, &task.namespace, 1) {
                self.credit_active_compile_ms(&ns, elapsed_ms);
            }
            let now_secs = current_unix_secs();
            if let Some(worker) = inner.workers.get_mut(worker_id)
                && worker.session_id == session_id
            {
                worker.active_dtlto_tasks.remove(&done.task_id);
                refresh_worker_idle_locked(worker, now_secs);
                worker.last_heartbeat = Instant::now();
            }
            inner.last_cluster_activity_unix_secs = now_secs;

            if let Some(leader_tok) = inner
                .dtlto_batches
                .get(&task.batch_id)
                .map(|b| b.leader_token_id.clone())
            {
                (task, leader_tok, true, false)
            } else {
                drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
                wake_eligible_waiters_locked(&mut inner);
                let should_pump = !inner.dtlto_task_queue.is_empty();
                (task, None, false, should_pump)
            }
        };
        if !batch_live {
            if should_pump_early {
                self.pump_dtlto_scheduler();
            }
            return;
        }

        let mut effective_ok = done.ok;
        let mut coord_error = String::new();
        let mut output_pin: Option<PinGuard> = None;
        let mut authed_leader_cas_digest: Option<String> = None;

        if done.ok {
            if !crate::dtlto_validate::is_valid_blake3_hex(&done.obj_digest) {
                effective_ok = false;
                coord_error = format!("invalid DTLTO output digest {:?}", done.obj_digest);
            } else if done.obj_raw_size == 0 {
                effective_ok = false;
                coord_error = "DTLTO output obj_raw_size must be > 0".to_string();
            } else if !done.obj_zstd_inline.is_empty() {
                let raw_ok =
                    done.obj_raw_size <= crate::worker::bitcode::BITCODE_INLINE_MAX_RAW_BYTES as u64;
                let wire_ok = raw_ok
                    && done.obj_zstd_inline.len()
                        <= crate::worker::bitcode::bitcode_inline_max_wire_bytes(
                            done.obj_raw_size as usize,
                        );
                if !wire_ok {
                    effective_ok = false;
                    coord_error = format!(
                        "DTLTO inline output exceeds size limits (raw={}, zstd={})",
                        done.obj_raw_size,
                        done.obj_zstd_inline.len()
                    );
                }
            } else {
                let peer_tok = peer_token_id.unwrap_or("");
                if self.is_multi_tenant()
                    && !self.verify_worker_output_provenance(
                        &[peer_tok],
                        &task.namespace,
                        &done.obj_digest,
                    )
                {
                    effective_ok = false;
                    coord_error = format!(
                        "DTLTO output digest {} failed worker provenance check",
                        done.obj_digest
                    );
                } else {
                    match self.pin_or_verify_blob_any_tier(&done.obj_digest, Duration::ZERO) {
                        Ok((pin_opt, cas_size)) => {
                            if cas_size != done.obj_raw_size {
                                drop(pin_opt);
                                effective_ok = false;
                                coord_error = format!(
                                    "DTLTO output size mismatch: reported {}, cas {cas_size}",
                                    done.obj_raw_size
                                );
                            } else {
                                output_pin = pin_opt;
                                if let Some(ref leader_tok) = leader_token_id {
                                    self.add_worker_digest_auth(
                                        leader_tok,
                                        std::slice::from_ref(&done.obj_digest),
                                    );
                                    authed_leader_cas_digest = Some(done.obj_digest.clone());
                                }
                            }
                        }
                        Err(err) => {
                            effective_ok = false;
                            coord_error = format!(
                                "DTLTO output digest {} unavailable in CAS: {err}",
                                done.obj_digest
                            );
                        }
                    }
                }
            }
        }

        let failure_reason = if !coord_error.is_empty() {
            coord_error
        } else if !done.error.is_empty() {
            done.error.clone()
        } else {
            "DTLTO backend task failed".to_string()
        };

        let mut cleanup = DtltoCleanupWork::default();
        let should_pump_dtlto = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let batch_leader = inner
                .dtlto_batches
                .get(&task.batch_id)
                .map(|b| (b.leader_worker_id.clone(), b.leader_session_id));
            let parent_live = batch_leader.as_ref().is_some_and(|(lw, ls)| {
                inner
                    .in_flight_jobs
                    .get(&task.parent_job_id)
                    .is_some_and(|j| j.worker_id == *lw && j.session_id == *ls)
            });

            if !parent_live {
                if let Some(pin) = output_pin {
                    cleanup.drop_output_pins.push(pin);
                }
                if let (Some(leader_tok), Some(d)) = (leader_token_id, authed_leader_cas_digest) {
                    cleanup.remove_worker_auths.push((leader_tok, vec![d]));
                }
            } else if effective_ok {
                let (leader_worker_id, leader_session_id) = batch_leader.expect("checked above");
                let parent_job = inner
                    .in_flight_jobs
                    .get_mut(&task.parent_job_id)
                    .expect("checked above");
                if let Some(pin) = output_pin {
                    parent_job.dtlto_output_pins.push(pin);
                }
                if let Some(d) = authed_leader_cas_digest {
                    parent_job.dtlto_leader_output_digests.push(d);
                }
                if let Some(leader) = inner.workers.get(&leader_worker_id)
                    && leader.session_id == leader_session_id
                {
                    let msg = CoordinatorToWorker {
                        msg: Some(coordinator_to_worker::Msg::ThinLtoJobResult(
                            ThinLtoJobResult {
                                batch_id: task.batch_id.clone(),
                                parent_job_id: task.parent_job_id.clone(),
                                job_index: task.job_spec.job_index,
                                compile_locally: false,
                                obj_digest: done.obj_digest,
                                obj_raw_size: done.obj_raw_size,
                                obj_zstd_inline: done.obj_zstd_inline,
                                error: String::new(),
                                from_cache: false,
                            },
                        )),
                    };
                    let _ = send_reliable_to_worker(leader, msg);
                }
                mark_dtlto_job_finished_locked(&mut inner, &task.batch_id, &mut cleanup);
            } else if task.attempts < crate::dtlto_validate::DTLTO_MAX_PEER_ATTEMPTS {
                let mut required_min_memory_bytes = task.required_min_memory_bytes;
                let mut target_min_memory_bytes = task.target_min_memory_bytes;
                let mut excluded_workers = task.excluded_workers;
                if !done.ok && done.oom_killed {
                    let failed_limit = done
                        .oom_limit_bytes
                        .max(crate::config::DEFAULT_DTLTO_JOB_MEMORY_BYTES)
                        .max(task.min_memory_bytes);
                    required_min_memory_bytes = failed_limit.saturating_add(1);
                    target_min_memory_bytes = failed_limit.saturating_mul(2);
                } else {
                    excluded_workers.insert(worker_id.to_string());
                }
                inner.dtlto_task_queue.push_back(QueuedDtltoTask {
                    batch_id: task.batch_id,
                    parent_job_id: task.parent_job_id,
                    job_spec: task.job_spec,
                    attempts: task.attempts,
                    required_min_memory_bytes,
                    target_min_memory_bytes,
                    excluded_workers,
                    seq: task.seq,
                });
            } else {
                let (leader_worker_id, leader_session_id) = batch_leader.expect("checked above");
                if let Some(leader) = inner.workers.get(&leader_worker_id)
                    && leader.session_id == leader_session_id
                {
                    let msg = CoordinatorToWorker {
                        msg: Some(coordinator_to_worker::Msg::ThinLtoJobResult(
                            ThinLtoJobResult {
                                batch_id: task.batch_id.clone(),
                                parent_job_id: task.parent_job_id.clone(),
                                job_index: task.job_spec.job_index,
                                compile_locally: true,
                                obj_digest: String::new(),
                                obj_raw_size: 0,
                                obj_zstd_inline: Vec::new(),
                                error: failure_reason,
                                from_cache: false,
                            },
                        )),
                    };
                    let _ = send_reliable_to_worker(leader, msg);
                }
                mark_dtlto_job_finished_locked(&mut inner, &task.batch_id, &mut cleanup);
            }

            drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job);
            wake_eligible_waiters_locked(&mut inner);
            !inner.dtlto_task_queue.is_empty()
        };
        self.execute_dtlto_cleanup(cleanup);
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
    }

    pub fn pump_dtlto_scheduler(&self) {
        let mut skipped_peers: HashSet<String> = HashSet::new();
        let mut cleanup = DtltoCleanupWork::default();

        loop {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            if inner.dtlto_task_queue.is_empty() {
                break;
            }

            // Step 1 & 2: drop orphaned tasks and fast-fail tasks with zero compatible peers.
            let pending_tasks = std::mem::take(&mut inner.dtlto_task_queue);
            let mut fast_failed = Vec::new();
            for task in pending_tasks {
                let Some(batch) = inner.dtlto_batches.get(&task.batch_id) else {
                    continue;
                };
                let has_compatible_peer = inner.workers.values().any(|w| {
                    worker_compatible_for_dtlto(w, batch, task.required_min_memory_bytes)
                });
                if has_compatible_peer {
                    inner.dtlto_task_queue.push_back(task);
                } else {
                    fast_failed.push((
                        task.batch_id,
                        task.parent_job_id,
                        task.job_spec.job_index,
                        batch.leader_worker_id.clone(),
                        batch.leader_session_id,
                    ));
                }
            }
            for (batch_id, parent_job_id, job_index, leader_worker_id, leader_session_id) in
                fast_failed
            {
                if let Some(leader) = inner.workers.get(&leader_worker_id)
                    && leader.session_id == leader_session_id
                {
                    let msg = CoordinatorToWorker {
                        msg: Some(coordinator_to_worker::Msg::ThinLtoJobResult(
                            ThinLtoJobResult {
                                batch_id: batch_id.clone(),
                                parent_job_id,
                                job_index,
                                compile_locally: true,
                                obj_digest: String::new(),
                                obj_raw_size: 0,
                                obj_zstd_inline: Vec::new(),
                                error: "no compatible DTLTO peer worker".to_string(),
                                from_cache: false,
                            },
                        )),
                    };
                    let _ = send_reliable_to_worker(leader, msg);
                }
                mark_dtlto_job_finished_locked(&mut inner, &batch_id, &mut cleanup);
            }
            if inner.dtlto_task_queue.is_empty() {
                break;
            }

            // Step 3 & 4: pick next dispatchable task by tenant fair-share and best candidate peer.
            let mut sim_active = inner.tenant_active_jobs.clone();
            for rw in &inner.dtlto_resume_waiters {
                if !rw.namespace.is_empty() {
                    *sim_active.entry(rw.namespace.clone()).or_insert(0) += 1;
                }
            }
            let mut free_counts: HashMap<String, usize> = inner
                .workers
                .iter()
                .filter_map(|(id, w)| {
                    if w.draining {
                        return None;
                    }
                    let cap = if w.cpu_cores > 0 {
                        w.max_concurrent_jobs.min(w.cpu_cores)
                    } else {
                        w.max_concurrent_jobs
                    } as usize;
                    let free = cap.saturating_sub(
                        worker_active_load(w)
                            + pending_resume_waiters_for_worker(
                                &inner.dtlto_resume_waiters,
                                &w.worker_id,
                            ),
                    );
                    (free > 0).then(|| (id.clone(), free))
                })
                .collect();
            let mut woken_ns_reserved: HashMap<String, usize> = HashMap::new();
            for w in inner.wait_queue.values().filter(|w| w.woken) {
                reserve_waiter_slot(&inner.workers, &mut free_counts, w.clamped_est_ms, w);
                if !w.access.namespace.is_empty() {
                    *sim_active.entry(w.access.namespace.clone()).or_insert(0) += 1;
                    *woken_ns_reserved
                        .entry(w.access.namespace.clone())
                        .or_insert(0) += 1;
                }
            }

            let chosen = {
                let mut best: Option<(usize, FairShareCandidateKey<'_>, String)> = None;
                for (idx, task) in inner.dtlto_task_queue.iter().enumerate() {
                    let Some(batch) = inner.dtlto_batches.get(&task.batch_id) else {
                        continue;
                    };
                    let Some(tenant_cap) = inner
                        .in_flight_jobs
                        .get(&batch.parent_job_id)
                        .map(|j| j.tenant_max_concurrent_jobs)
                    else {
                        continue;
                    };
                    let tenant_active = tenant_active_for(&inner, &batch.namespace)
                        + pending_resume_waiters_for_ns(
                            &inner.dtlto_resume_waiters,
                            &batch.namespace,
                        )
                        + woken_ns_reserved
                            .get(&batch.namespace)
                            .copied()
                            .unwrap_or(0);
                    if tenant_cap.is_some_and(|cap| tenant_active >= cap as usize) {
                        continue;
                    }

                    let has_non_excluded_compatible = inner.workers.values().any(|w| {
                        worker_compatible_for_dtlto(w, batch, task.required_min_memory_bytes)
                            && !task.excluded_workers.contains(&w.worker_id)
                    });
                    let free_candidates: Vec<&WorkerSessionEntry> = inner
                        .workers
                        .values()
                        .filter(|w| {
                            if !w.dtlto_dispatch_ready {
                                return false;
                            }
                            if !worker_compatible_for_dtlto(w, batch, task.required_min_memory_bytes)
                            {
                                return false;
                            }
                            if has_non_excluded_compatible
                                && task.excluded_workers.contains(&w.worker_id)
                            {
                                return false;
                            }
                            if skipped_peers.contains(&w.worker_id) {
                                return false;
                            }
                            free_counts.get(&w.worker_id).copied().unwrap_or(0) > 0
                        })
                        .collect();
                    if free_candidates.is_empty() {
                        continue;
                    }

                    let key = FairShareCandidateKey {
                        namespace: batch.namespace.as_str(),
                        fair_share_weight: batch.fair_share_weight,
                        clamped_est_ms: 0,
                        seq: task.seq,
                    };
                    let is_better = match best {
                        None => true,
                        Some((_, best_key, _)) => {
                            cmp_fair_share_candidate(&sim_active, key, best_key)
                                == std::cmp::Ordering::Less
                        }
                    };
                    if is_better {
                        let chosen_peer = free_candidates
                            .into_iter()
                            .min_by(|a, b| {
                                let mem_ord = if task.required_min_memory_bytes > 0 {
                                    b.max_job_memory_bytes.cmp(&a.max_job_memory_bytes)
                                } else {
                                    std::cmp::Ordering::Equal
                                };
                                mem_ord.then_with(|| {
                                    cmp_shard_worker(a, b, 500.0, Some(batch.namespace.as_str()))
                                })
                            })
                            .map(|w| w.worker_id.clone())
                            .expect("free_candidates non-empty");
                        best = Some((idx, key, chosen_peer));
                    }
                }
                best.map(|(idx, _, peer_id)| (idx, peer_id))
            };

            let Some((chosen_idx, chosen_peer_id)) = chosen else {
                break;
            };

            // Step 5: Atomic peer CAS-auth pre-step outside inner lock.
            let auth_needed = {
                let peer = &inner.workers[&chosen_peer_id];
                let task = &inner.dtlto_task_queue[chosen_idx];
                let batch = &inner.dtlto_batches[&task.batch_id];
                peer.owner_token_id.as_ref().and_then(|tok| {
                    (!batch.authorized_peer_tokens.contains(tok)).then(|| {
                        (
                            task.batch_id.clone(),
                            tok.clone(),
                            batch.unique_digests.clone(),
                        )
                    })
                })
            };
            if let Some((batch_id, tok, unique_digests)) = auth_needed {
                drop(inner);
                self.add_worker_digest_auth(&tok, &unique_digests);
                let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
                if let Some(batch) = inner.dtlto_batches.get_mut(&batch_id) {
                    if !batch.authorized_peer_tokens.insert(tok.clone()) {
                        cleanup.remove_worker_auths.push((tok, unique_digests));
                    }
                } else {
                    cleanup.remove_worker_auths.push((tok, unique_digests));
                }
                continue;
            }

            // Step 6: Send-before-commit dispatch.
            let task_id = format!("dtlto-{}", Uuid::new_v4());
            let (send_res, task_min_memory, batch_ns) = {
                let task = &inner.dtlto_task_queue[chosen_idx];
                let batch = &inner.dtlto_batches[&task.batch_id];
                let peer = &inner.workers[&chosen_peer_id];
                let task_min_memory = if task.target_min_memory_bytes > 0 {
                    let cap = if peer.max_job_memory_bytes > 0 {
                        peer.max_job_memory_bytes
                    } else {
                        u64::MAX
                    };
                    task.target_min_memory_bytes
                        .min(cap)
                        .max(task.required_min_memory_bytes)
                } else {
                    0
                };
                let task_msg = CoordinatorToWorker {
                    msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(
                        ThinLtoBackendTask {
                            task_id: task_id.clone(),
                            batch_id: task.batch_id.clone(),
                            parent_job_id: task.parent_job_id.clone(),
                            job_index: task.job_spec.job_index,
                            llvm_major: batch.llvm_major,
                            target_triple: batch.target_triple.clone(),
                            common_backend_args: batch.common_backend_args.clone(),
                            primary_bc_name: task.job_spec.primary_bc_name.clone(),
                            primary_bc_digest: task.job_spec.primary_bc_digest.clone(),
                            index_bc_name: task.job_spec.index_bc_name.clone(),
                            index_bc_digest: task.job_spec.index_bc_digest.clone(),
                            imports: task.job_spec.imports.clone(),
                            tenant_id: batch.namespace.clone(),
                            min_memory_bytes: task_min_memory,
                        },
                    )),
                };
                (
                    peer.tx.try_send(Ok(task_msg)),
                    task_min_memory,
                    batch.namespace.clone(),
                )
            };
            if send_res.is_err() {
                skipped_peers.insert(chosen_peer_id);
                continue;
            }

            let mut task = inner
                .dtlto_task_queue
                .remove(chosen_idx)
                .expect("chosen task exists");
            task.attempts += 1;
            let now_secs = current_unix_secs();
            let peer_session_id = {
                let peer = inner
                    .workers
                    .get_mut(&chosen_peer_id)
                    .expect("chosen peer exists");
                peer.active_dtlto_tasks.insert(task_id.clone());
                mark_worker_busy_locked(peer);
                peer.session_id
            };
            inner.last_cluster_activity_unix_secs = now_secs;
            inner.in_flight_dtlto_tasks.insert(
                task_id,
                InFlightDtltoTask {
                    batch_id: task.batch_id,
                    parent_job_id: task.parent_job_id,
                    job_spec: task.job_spec,
                    worker_id: chosen_peer_id,
                    session_id: peer_session_id,
                    namespace: batch_ns.clone(),
                    attempts: task.attempts,
                    min_memory_bytes: task_min_memory,
                    required_min_memory_bytes: task.required_min_memory_bytes,
                    target_min_memory_bytes: task.target_min_memory_bytes,
                    excluded_workers: task.excluded_workers,
                    seq: task.seq,
                },
            );
            inc_tenant_active(&mut inner, &batch_ns, 1);
        }

        self.execute_dtlto_cleanup(cleanup);
    }

    #[cfg(test)]
    pub(crate) fn dtlto_queued_task_count(&self) -> usize {
        self.inner
            .lock()
            .expect("coordinator state mutex poisoned")
            .dtlto_task_queue
            .len()
    }

    pub fn resume_dtlto_leader_job(
        &self,
        worker_id: &str,
        session_id: u64,
        job_id: &str,
        desired_extra_slots: u32,
    ) -> ResumeDtltoResult {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let (ns, tenant_cap) = {
            let Some(job) = inner.in_flight_jobs.get(job_id) else {
                return ResumeDtltoResult::Rejected("job not found".to_string());
            };
            if job.worker_id != worker_id || job.session_id != session_id {
                return ResumeDtltoResult::Rejected("job not owned by worker session".to_string());
            }
            if job.reserved_slots != 0 {
                return ResumeDtltoResult::Rejected("job is not parked".to_string());
            }
            (job.namespace.clone(), job.tenant_max_concurrent_jobs)
        };
        let (worker_free, cpu_cap) = {
            let Some(worker) = inner.workers.get(worker_id) else {
                return ResumeDtltoResult::Rejected("worker session not found".to_string());
            };
            if worker.session_id != session_id {
                return ResumeDtltoResult::Rejected("worker session mismatch".to_string());
            }
            if worker.max_concurrent_jobs == 0 {
                return ResumeDtltoResult::Rejected(
                    "worker has max_concurrent_jobs == 0".to_string(),
                );
            }
            if tenant_cap == Some(0) {
                return ResumeDtltoResult::Rejected(
                    "tenant has max_concurrent_jobs == 0".to_string(),
                );
            }
            let free =
                (worker.max_concurrent_jobs as usize).saturating_sub(worker_active_load(worker));
            let cap = if worker.cpu_cores > 0 {
                worker.cpu_cores
            } else {
                worker.max_concurrent_jobs.max(1)
            };
            (free, cap)
        };

        if let Some(existing) = inner
            .dtlto_resume_waiters
            .iter_mut()
            .find(|rw| rw.job_id == job_id)
        {
            existing.desired_extra_slots = desired_extra_slots;
            return ResumeDtltoResult::Queued;
        }

        let tenant_free = tenant_cap
            .map_or(usize::MAX, |c| (c as usize).saturating_sub(tenant_active_for(&inner, &ns)));
        let pending_w = pending_resume_waiters_for_worker(&inner.dtlto_resume_waiters, worker_id);
        let pending_ns = pending_resume_waiters_for_ns(&inner.dtlto_resume_waiters, &ns);

        if worker_free > pending_w && tenant_free > pending_ns {
            let per_job_extra_cap =
                (self.config.max_cpu_slots_per_job.max(1) as usize).saturating_sub(1);
            let extra = if !inner.dtlto_resume_waiters.is_empty() || !inner.wait_queue.is_empty() {
                0
            } else {
                (desired_extra_slots as usize)
                    .min(worker_free - pending_w - 1)
                    .min(tenant_free - pending_ns - 1)
                    .min((cpu_cap as usize).saturating_sub(1))
                    .min(per_job_extra_cap)
            };
            let granted_slots = 1 + extra;
            if let Some(job) = inner.in_flight_jobs.get_mut(job_id) {
                job.reserved_slots = granted_slots;
            }
            if let Some(worker) = inner.workers.get_mut(worker_id) {
                worker.parked_dtlto_leaders.remove(job_id);
                if extra > 0 {
                    worker
                        .reserved_extra_slots
                        .insert(job_id.to_string(), extra);
                }
                worker.last_heartbeat = Instant::now();
            }
            inc_tenant_active(&mut inner, &ns, granted_slots);
            ResumeDtltoResult::Granted(granted_slots as u32)
        } else {
            inner.dtlto_resume_waiters.push_back(DtltoResumeWaiter {
                job_id: job_id.to_string(),
                worker_id: worker_id.to_string(),
                session_id,
                namespace: ns,
                desired_extra_slots,
            });
            ResumeDtltoResult::Queued
        }
    }

    pub async fn cancel_job(&self, job_id: &str, reason: &str) {
        self.cancel_job_sync(job_id, reason);
    }

    pub fn cluster_status(&self, host_triple: Option<&str>) -> anyhow::Result<ClusterStatus> {
        self.cluster_status_filtered(host_triple, false, false)
    }

    fn cluster_status_filtered(
        &self,
        host_triple: Option<&str>,
        require_sandboxed: bool,
        require_microvm: bool,
    ) -> anyhow::Result<ClusterStatus> {
        let (workers, cluster_cores, total_active_jobs) = {
            let inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let mut workers = Vec::with_capacity(inner.workers.len());
            let mut cluster_cores = 0u32;
            let mut total_active_jobs = 0u32;

            for w in inner.workers.values() {
                if w.draining {
                    continue;
                }
                if (require_sandboxed && !is_sandboxed_mode(&w.sandbox_mode))
                    || (require_microvm && !is_microvm_mode(&w.sandbox_mode))
                {
                    continue;
                }
                let active = u32::try_from(worker_active_load(w)).unwrap_or(u32::MAX);
                total_active_jobs = total_active_jobs.saturating_add(active);

                let matches_host = match host_triple {
                    Some(ht) => w.toolchains.iter().any(|tc| tc.host_triple == ht),
                    None => true,
                };
                if matches_host {
                    cluster_cores = cluster_cores.saturating_add(w.max_concurrent_jobs);
                }

                workers.push(WorkerSummary {
                    worker_id: w.worker_id.clone(),
                    cpu_cores: w.cpu_cores,
                    max_concurrent_jobs: w.max_concurrent_jobs,
                    active_jobs: active,
                    toolchains: w.toolchains.clone(),
                    glibc_version: w.glibc_version,
                    speed_score: w.last_speed_score,
                    auto_install_toolchains: w.auto_install_toolchains,
                    last_heartbeat_ms_ago: u64::try_from(w.last_heartbeat.elapsed().as_millis())
                        .unwrap_or(u64::MAX),
                    rtt_ms: w.last_rtt_ms,
                    supports_tree_bundles: w.supports_tree_bundles,
                    supports_native_linking: w.supports_native_linking,
                    supports_manifest_dir_mount: w.supports_manifest_dir_mount,
                    supports_out_dir_mount: w.supports_out_dir_mount,
                    supports_workspace_layout: w.supports_workspace_layout,
                    supports_ws_manifest: w.supports_ws_manifest,
                    supports_real_ws_manifest: w.supports_real_ws_manifest,
                    supports_ws_extra_files: w.supports_ws_extra_files,
                    supports_self_contained_linking: w.supports_self_contained_linking,
                    clang: w.clang.clone(),
                    supports_darwin_dsymutil: w.supports_darwin_dsymutil,
                    supports_darwin_llvm_ar: w.supports_darwin_llvm_ar,
                    sandbox_mode: w.sandbox_mode.clone(),
                    dtlto_clang_backends: w.dtlto_clang_backends.clone(),
                });
            }
            workers.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));
            (workers, cluster_cores, total_active_jobs)
        };

        let supports_auto_install = workers.iter().any(|w| w.auto_install_toolchains);
        let isolation_mode = compute_cluster_isolation_mode(
            workers.iter().map(|w| w.sandbox_mode.as_str()),
            self.config.require_microvm_workers,
            self.config.resolved_require_sandboxed_workers(),
        );
        let max_b = self.cas.max_bytes();
        let cas_max_bytes = if max_b > 0 { Some(max_b) } else { None };
        let cas_stats = self.cas.stats();
        let action_cache_entries = self.action_cache.entry_count()?;

        Ok(ClusterStatus {
            workers,
            cluster_cores,
            total_active_jobs,
            cas_blob_count: cas_stats.blob_count,
            cas_total_bytes: cas_stats.total_bytes,
            action_cache_entries,
            action_cache_hits: self.cache_hits(),
            action_cache_misses: self.cache_misses(),
            supports_crates_io_fetch: self.crates_io_fetcher.is_some(),
            advertised_burst_cores: effective_advertised_burst_cores(
                self.config.advertised_burst_cores,
                cluster_cores,
                None,
            ),
            supports_auto_install,
            isolation_mode,
            cas_max_bytes,
            latest_client_version: Some(self.config.effective_latest_client_version()),
            max_inline_input_file_bytes: crate::proto::MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES
                as u64,
            max_inline_input_total_bytes: crate::proto::MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES
                as u64,
            cas_eviction_seq: self.cas_eviction_seq(),
            cas_epoch: self.cas_epoch.clone(),
        })
    }

    /// Returns a role-appropriate `ClusterStatus`: full fleet view for `Legacy`/`Admin`,
    /// or an anonymized, quota-capped capability-grouped summary for `Tenant`/`Prewarmer`.
    pub fn cluster_status_for_principal(
        &self,
        principal: &AuthPrincipal,
        host_triple: Option<&str>,
    ) -> anyhow::Result<ClusterStatus> {
        match principal {
            AuthPrincipal::Admin { .. } => self.cluster_status(host_triple),
            AuthPrincipal::Legacy => self.cluster_status_filtered(
                host_triple,
                self.config.resolved_require_sandboxed_workers(),
                self.config.require_microvm_workers,
            ),
            AuthPrincipal::Worker { .. } => {
                anyhow::bail!("worker principals are not permitted to query cluster status")
            }
            AuthPrincipal::Tenant { .. }
            | AuthPrincipal::Prewarmer { .. } => {
                let slot_cap = principal.quotas().map(|q| q.max_concurrent_jobs.max(1));
                let access = self.dispatch_access_for_principal(principal);

                #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
                struct CanonicalToolchainKey {
                    rustc_release: String,
                    commit_hash: String,
                    commit_date: String,
                    host_triple: String,
                    llvm_version: String,
                    target_triples: Vec<String>,
                    cgu_sharding_supported: bool,
                    supports_sysroot_lld_linking: bool,
                    supports_darwin_lld_linking: bool,
                    supports_msvc_lld_linking: bool,
                    bitcode_sharding_supported: bool,
                    llvm_targets: Vec<String>,
                    parallel_frontend_supported: bool,
                    cranelift_supported: bool,
                    clippy_supported: bool,
                    rustdoc_supported: bool,
                    supports_bundled_rust_lld: bool,
                    supports_dtlto_leader: bool,
                }

                impl CanonicalToolchainKey {
                    fn from_proto(tc: &ToolchainInfo) -> Self {
                        let mut target_triples = tc.target_triples.clone();
                        target_triples.sort();
                        let mut llvm_targets = tc.llvm_targets.clone();
                        llvm_targets.sort();
                        Self {
                            rustc_release: tc.rustc_release.clone(),
                            commit_hash: tc.commit_hash.clone(),
                            commit_date: tc.commit_date.clone(),
                            host_triple: tc.host_triple.clone(),
                            llvm_version: tc.llvm_version.clone(),
                            target_triples,
                            cgu_sharding_supported: tc.cgu_sharding_supported,
                            supports_sysroot_lld_linking: tc.supports_sysroot_lld_linking,
                            supports_darwin_lld_linking: tc.supports_darwin_lld_linking,
                            supports_msvc_lld_linking: tc.supports_msvc_lld_linking,
                            bitcode_sharding_supported: tc.bitcode_sharding_supported,
                            llvm_targets,
                            parallel_frontend_supported: tc.parallel_frontend_supported,
                            cranelift_supported: tc.cranelift_supported,
                            clippy_supported: tc.clippy_supported,
                            rustdoc_supported: tc.rustdoc_supported,
                            supports_bundled_rust_lld: tc.supports_bundled_rust_lld,
                            supports_dtlto_leader: tc.supports_dtlto_leader,
                        }
                    }

                    fn to_proto(&self) -> ToolchainInfo {
                        ToolchainInfo {
                            rustc_release: self.rustc_release.clone(),
                            commit_hash: self.commit_hash.clone(),
                            commit_date: self.commit_date.clone(),
                            host_triple: self.host_triple.clone(),
                            llvm_version: self.llvm_version.clone(),
                            target_triples: self.target_triples.clone(),
                            cgu_sharding_supported: self.cgu_sharding_supported,
                            supports_sysroot_lld_linking: self.supports_sysroot_lld_linking,
                            supports_darwin_lld_linking: self.supports_darwin_lld_linking,
                            supports_msvc_lld_linking: self.supports_msvc_lld_linking,
                            bitcode_sharding_supported: self.bitcode_sharding_supported,
                            llvm_targets: self.llvm_targets.clone(),
                            parallel_frontend_supported: self.parallel_frontend_supported,
                            cranelift_supported: self.cranelift_supported,
                            clippy_supported: self.clippy_supported,
                            rustdoc_supported: self.rustdoc_supported,
                            supports_bundled_rust_lld: self.supports_bundled_rust_lld,
                            supports_dtlto_leader: self.supports_dtlto_leader,
                        }
                    }
                }

                #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
                struct CanonicalClangKey {
                    clang_version: String,
                    version_banner: String,
                    supported_targets: Vec<String>,
                    supported_languages: Vec<String>,
                    target_capabilities: Vec<(String, Vec<String>)>,
                }

                impl CanonicalClangKey {
                    fn from_proto(c: &ClangToolchainInfo) -> Self {
                        let mut supported_targets = c.supported_targets.clone();
                        supported_targets.sort();
                        let mut supported_languages = c.supported_languages.clone();
                        supported_languages.sort();
                        let mut cap_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
                        for cap in &c.target_capabilities {
                            cap_map
                                .entry(cap.target_triple.clone())
                                .or_default()
                                .extend(cap.languages.iter().cloned());
                        }
                        let target_capabilities = cap_map
                            .into_iter()
                            .map(|(target, langs)| (target, langs.into_iter().collect()))
                            .collect();
                        Self {
                            clang_version: c.clang_version.clone(),
                            version_banner: c.version_banner.clone(),
                            supported_targets,
                            supported_languages,
                            target_capabilities,
                        }
                    }

                    fn to_proto(&self) -> ClangToolchainInfo {
                        ClangToolchainInfo {
                            clang_version: self.clang_version.clone(),
                            version_banner: self.version_banner.clone(),
                            supported_targets: self.supported_targets.clone(),
                            supported_languages: self.supported_languages.clone(),
                            target_capabilities: self
                                .target_capabilities
                                .iter()
                                .map(|(target_triple, languages)| ClangTargetCapability {
                                    target_triple: target_triple.clone(),
                                    languages: languages.clone(),
                                })
                                .collect(),
                        }
                    }
                }

                #[derive(Default)]
                struct GroupAcc {
                    raw_slots: u32,
                    raw_cpu_cores: u32,
                    speed_score: f64,
                }

                #[derive(PartialEq, Eq, PartialOrd, Ord)]
                struct GroupKey {
                    canonical_toolchains: Vec<CanonicalToolchainKey>,
                    glibc_key: Option<(u32, u32)>,
                    supports_tree_bundles: bool,
                    supports_native_linking: bool,
                    supports_manifest_dir_mount: bool,
                    supports_out_dir_mount: bool,
                    supports_workspace_layout: bool,
                    supports_ws_manifest: bool,
                    supports_real_ws_manifest: bool,
                    supports_ws_extra_files: bool,
                    supports_self_contained_linking: bool,
                    supports_darwin_dsymutil: bool,
                    supports_darwin_llvm_ar: bool,
                    clang_key: Option<CanonicalClangKey>,
                    dtlto_clang_backends: Vec<(u32, Vec<String>)>,
                }

                let (grouped, any_worker_auto_install, worker_sandbox_modes): (
                    BTreeMap<GroupKey, GroupAcc>,
                    bool,
                    Vec<String>,
                ) = {
                    let inner = self.inner.lock().expect("coordinator state mutex poisoned");
                    let mut map: BTreeMap<GroupKey, GroupAcc> = BTreeMap::new();
                    let mut any_auto_install = false;
                    let mut sandbox_modes = Vec::new();
                    for w in inner.workers.values() {
                        if w.draining || !worker_matches_access(w, &access) {
                            continue;
                        }
                        any_auto_install |= w.auto_install_toolchains;
                        sandbox_modes.push(w.sandbox_mode.clone());
                        let mut canonical_toolchains: Vec<CanonicalToolchainKey> = w
                            .toolchains
                            .iter()
                            .map(CanonicalToolchainKey::from_proto)
                            .collect();
                        canonical_toolchains.sort();
                        let glibc_key = w.glibc_version.map(|g| (g.major, g.minor));
                        let clang_key = w.clang.as_ref().map(CanonicalClangKey::from_proto);
                        let mut dtlto_clang_backends: Vec<(u32, Vec<String>)> = w
                            .dtlto_clang_backends
                            .iter()
                            .map(|b| {
                                let mut targets = b.supported_targets.clone();
                                targets.sort();
                                targets.dedup();
                                (b.llvm_major, targets)
                            })
                            .collect();
                        dtlto_clang_backends.sort();
                        let key = GroupKey {
                            canonical_toolchains,
                            glibc_key,
                            supports_tree_bundles: w.supports_tree_bundles,
                            supports_native_linking: w.supports_native_linking,
                            supports_manifest_dir_mount: w.supports_manifest_dir_mount,
                            supports_out_dir_mount: w.supports_out_dir_mount,
                            supports_workspace_layout: w.supports_workspace_layout,
                            supports_ws_manifest: w.supports_ws_manifest,
                            supports_real_ws_manifest: w.supports_real_ws_manifest,
                            supports_ws_extra_files: w.supports_ws_extra_files,
                            supports_self_contained_linking: w.supports_self_contained_linking,
                            supports_darwin_dsymutil: w.supports_darwin_dsymutil,
                            supports_darwin_llvm_ar: w.supports_darwin_llvm_ar,
                            clang_key,
                            dtlto_clang_backends,
                        };
                        let acc = map.entry(key).or_default();
                        acc.raw_slots = acc.raw_slots.saturating_add(w.max_concurrent_jobs);
                        acc.raw_cpu_cores = acc.raw_cpu_cores.saturating_add(w.cpu_cores);
                        if w.last_speed_score.is_finite()
                            && w.last_speed_score > acc.speed_score
                        {
                            acc.speed_score = w.last_speed_score;
                        }
                    }
                    (map, any_auto_install, sandbox_modes)
                };
                let mut isolation_mode = compute_cluster_isolation_mode(
                    worker_sandbox_modes.iter().map(String::as_str),
                    access.require_microvm,
                    access.require_sandboxed,
                );
                let supports_auto_install = access.allow_auto_install && any_worker_auto_install;

                let mut raw_slots_per_group = Vec::with_capacity(grouped.len());
                let mut raw_cores_per_group = Vec::with_capacity(grouped.len());
                let mut workers = Vec::with_capacity(grouped.len());
                for (
                    idx,
                    (
                        GroupKey {
                            canonical_toolchains: tcs,
                            glibc_key,
                            supports_tree_bundles,
                            supports_native_linking,
                            supports_manifest_dir_mount,
                            supports_out_dir_mount,
                            supports_workspace_layout,
                            supports_ws_manifest,
                            supports_real_ws_manifest,
                            supports_ws_extra_files,
                            supports_self_contained_linking,
                            supports_darwin_dsymutil,
                            supports_darwin_llvm_ar,
                            clang_key,
                            dtlto_clang_backends,
                        },
                        acc,
                    ),
                ) in grouped.into_iter().enumerate()
                {
                    let raw_slots = acc.raw_slots.max(1);
                    let raw_cpu_cores = acc.raw_cpu_cores.max(1);
                    let max_concurrent_jobs = match slot_cap {
                        Some(cap) => raw_slots.min(cap).max(1),
                        None => raw_slots,
                    };
                    raw_slots_per_group.push(raw_slots);
                    raw_cores_per_group.push(raw_cpu_cores);
                    workers.push(WorkerSummary {
                        worker_id: format!("pool-{idx}"),
                        cpu_cores: raw_cpu_cores,
                        max_concurrent_jobs,
                        active_jobs: 0,
                        toolchains: tcs.iter().map(CanonicalToolchainKey::to_proto).collect(),
                        glibc_version: glibc_key.map(|(major, minor)| GlibcVersion { major, minor }),
                        speed_score: acc.speed_score,
                        auto_install_toolchains: false,
                        last_heartbeat_ms_ago: 0,
                        rtt_ms: 0.0,
                        supports_tree_bundles,
                        supports_native_linking,
                        supports_manifest_dir_mount,
                        supports_out_dir_mount,
                        supports_workspace_layout,
                        supports_ws_manifest,
                        supports_real_ws_manifest,
                        supports_ws_extra_files,
                        supports_self_contained_linking,
                        clang: clang_key.as_ref().map(CanonicalClangKey::to_proto),
                        supports_darwin_dsymutil,
                        supports_darwin_llvm_ar,
                        sandbox_mode: String::new(),
                        dtlto_clang_backends: dtlto_clang_backends
                            .into_iter()
                            .map(|(llvm_major, supported_targets)| {
                                crate::proto::DtltoClangBackend {
                                    llvm_major,
                                    supported_targets,
                                }
                            })
                            .collect(),
                    });
                }

                let matching_indices: Vec<usize> = workers
                    .iter()
                    .enumerate()
                    .filter_map(|(i, w)| {
                        let matches = match host_triple {
                            Some(ht) => w.toolchains.iter().any(|tc| tc.host_triple == ht),
                            None => true,
                        };
                        matches.then_some(i)
                    })
                    .collect();

                if let Some(cap) = slot_cap {
                    let matching_sum: u64 = matching_indices
                        .iter()
                        .map(|&i| workers[i].max_concurrent_jobs as u64)
                        .sum();
                    if matching_sum > cap as u64 {
                        let pre_scaled: Vec<u32> = matching_indices
                            .iter()
                            .map(|&i| workers[i].max_concurrent_jobs)
                            .collect();
                        for (pos, &i) in matching_indices.iter().enumerate() {
                            workers[i].max_concurrent_jobs = ((pre_scaled[pos] as u64
                                * cap as u64)
                                / matching_sum)
                                .max(1)
                                as u32;
                        }
                        let mut current_sum: u64 = matching_indices
                            .iter()
                            .map(|&i| workers[i].max_concurrent_jobs as u64)
                            .sum();
                        if current_sum < cap as u64 && matching_indices.len() <= cap as usize {
                            loop {
                                let mut progressed = false;
                                for (pos, &i) in matching_indices.iter().enumerate() {
                                    if current_sum >= cap as u64 {
                                        break;
                                    }
                                    if workers[i].max_concurrent_jobs < pre_scaled[pos] {
                                        workers[i].max_concurrent_jobs += 1;
                                        current_sum += 1;
                                        progressed = true;
                                    }
                                }
                                if current_sum >= cap as u64 || !progressed {
                                    break;
                                }
                            }
                        } else if current_sum > cap as u64 {
                            loop {
                                let mut progressed = false;
                                for &i in matching_indices.iter().rev() {
                                    if current_sum <= cap as u64 {
                                        break;
                                    }
                                    if workers[i].max_concurrent_jobs > 1 {
                                        workers[i].max_concurrent_jobs -= 1;
                                        current_sum -= 1;
                                        progressed = true;
                                    }
                                }
                                if current_sum <= cap as u64 || !progressed {
                                    break;
                                }
                            }
                        }
                    }
                }

                for (i, w) in workers.iter_mut().enumerate() {
                    w.cpu_cores = raw_cores_per_group[i].min(w.max_concurrent_jobs).max(1);
                }

                let matching_raw_slots: u64 = matching_indices
                    .iter()
                    .map(|&i| raw_slots_per_group[i] as u64)
                    .sum();
                let raw_cluster_cores = match slot_cap {
                    Some(cap) => matching_raw_slots.min(cap as u64) as u32,
                    None => u32::try_from(matching_raw_slots).unwrap_or(u32::MAX),
                };
                let advertised_burst_cores = effective_advertised_burst_cores(
                    self.config.advertised_burst_cores,
                    raw_cluster_cores,
                    slot_cap,
                );
                let elastic_tenant = matches!(principal, AuthPrincipal::Tenant { .. })
                    && self.config.advertised_burst_cores > 0;
                let cluster_cores = if elastic_tenant {
                    // Clamp every worker group first so non-matching groups and scaled-to-zero /
                    // mismatched-host responses never expose raw warm-pool worker or core counts.
                    for w in &mut workers {
                        w.cpu_cores = 1;
                        w.max_concurrent_jobs = 1;
                    }
                    if advertised_burst_cores > 0
                        && !matching_indices.is_empty()
                        && matching_indices.len() < advertised_burst_cores as usize
                    {
                        let total_raw: u64 = matching_indices
                            .iter()
                            .map(|&i| raw_slots_per_group[i] as u64)
                            .sum::<u64>()
                            .max(1);
                        for &i in &matching_indices {
                            let share = ((raw_slots_per_group[i] as u64
                                * advertised_burst_cores as u64)
                                / total_raw)
                                .max(1) as u32;
                            workers[i].max_concurrent_jobs = share;
                            workers[i].cpu_cores = share;
                        }
                        let mut sum: u64 = matching_indices
                            .iter()
                            .map(|&i| workers[i].max_concurrent_jobs as u64)
                            .sum();
                        while sum < advertised_burst_cores as u64 {
                            for &i in &matching_indices {
                                if sum >= advertised_burst_cores as u64 {
                                    break;
                                }
                                workers[i].max_concurrent_jobs += 1;
                                workers[i].cpu_cores += 1;
                                sum += 1;
                            }
                        }
                        while sum > advertised_burst_cores as u64 {
                            let mut progressed = false;
                            for &i in matching_indices.iter().rev() {
                                if sum <= advertised_burst_cores as u64 {
                                    break;
                                }
                                if workers[i].max_concurrent_jobs > 1 {
                                    workers[i].max_concurrent_jobs -= 1;
                                    workers[i].cpu_cores -= 1;
                                    sum -= 1;
                                    progressed = true;
                                }
                            }
                            if !progressed {
                                break;
                            }
                        }
                    }
                    isolation_mode = String::new();
                    advertised_burst_cores
                } else {
                    raw_cluster_cores
                };

                let ns = match principal {
                    AuthPrincipal::Tenant { tenant_id, .. } => tenant_id.as_str(),
                    AuthPrincipal::Prewarmer { .. } => PUBLIC_NAMESPACE,
                    _ => "",
                };
                let (cas_blob_count, cas_total_bytes) = self
                    .cas_visibility
                    .as_ref()
                    .map(|v| v.namespace_stats(ns))
                    .unwrap_or((0, 0));
                let action_cache_entries = self.action_cache.entry_count_in(ns).unwrap_or(0);
                let (action_cache_hits, action_cache_misses) =
                    self.usage.live_tenant_ac_counts(ns);

                Ok(ClusterStatus {
                    workers,
                    cluster_cores,
                    total_active_jobs: 0,
                    cas_blob_count,
                    cas_total_bytes,
                    action_cache_entries,
                    action_cache_hits,
                    action_cache_misses,
                    supports_crates_io_fetch: self.crates_io_fetcher.is_some(),
                    advertised_burst_cores,
                    supports_auto_install,
                    isolation_mode,
                    cas_max_bytes: None,
                    latest_client_version: Some(self.config.effective_latest_client_version()),
                    max_inline_input_file_bytes:
                        crate::proto::MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES as u64,
                    max_inline_input_total_bytes:
                        crate::proto::MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES as u64,
                    cas_eviction_seq: self.cas_eviction_seq(),
                    cas_epoch: self.cas_epoch.clone(),
                })
            }
        }
    }

    pub fn list_workers_admin(&self) -> AdminWorkersSnapshot {
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let (workers, ready_occupied_slots, _cluster_cores) = build_admin_workers_locked(&inner);
        AdminWorkersSnapshot {
            workers,
            wait_queue_depth: inner.wait_queue.len() as u64,
            dispatchable_wait_queue_depth: compute_dispatchable_wait_queue_depth_locked(&inner)
                as u64,
            ready_occupied_slots,
        }
    }

    pub fn drain_worker(&self, worker_id: &str) -> DrainWorkerOutcome {
        let (outcome, should_pump_dtlto) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(worker) = inner.workers.get_mut(worker_id) else {
                return DrainWorkerOutcome {
                    found: false,
                    draining: false,
                    active_jobs: 0,
                    active_bitcode_tasks: 0,
                    worker_tx: None,
                };
            };
            worker.draining = true;
            let outcome = DrainWorkerOutcome {
                found: true,
                draining: true,
                active_jobs: u32::try_from(worker.active_jobs.len()).unwrap_or(u32::MAX),
                active_bitcode_tasks: u32::try_from(worker.active_bitcode_tasks.len())
                    .unwrap_or(u32::MAX),
                worker_tx: Some(worker.tx.clone()),
            };
            inner
                .in_flight_auto_installs
                .retain(|(wid, _, _, _, _), _| wid != worker_id);
            inner.auto_install_notify.notify_waiters();
            let should_pump_dtlto = !inner.dtlto_task_queue.is_empty();
            (outcome, should_pump_dtlto)
        };
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
        outcome
    }

    pub fn mark_worker_draining(&self, worker_id: &str, session_id: u64) -> bool {
        let should_pump_dtlto = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(worker) = inner.workers.get_mut(worker_id) else {
                return false;
            };
            if worker.session_id != session_id {
                return false;
            }
            worker.draining = true;
            inner
                .in_flight_auto_installs
                .retain(|(wid, _, _, _, _), _| wid != worker_id);
            inner.auto_install_notify.notify_waiters();
            !inner.dtlto_task_queue.is_empty()
        };
        if should_pump_dtlto {
            self.pump_dtlto_scheduler();
        }
        true
    }

    pub fn renew_session_lease(&self, session_id: &str, now: Instant) -> Result<u64, &'static str> {
        self.renew_session_lease_in(LEGACY_NAMESPACE, session_id, now)
            .map_err(|err| match err {
                SessionLeaseError::EmptySessionId
                | SessionLeaseError::TooLongSessionId
                | SessionLeaseError::InvalidControlChars => "invalid session_id",
                SessionLeaseError::TenantSessionLimitExceeded => {
                    "tenant session lease limit exceeded"
                }
            })
    }

    /// Extends an existing live session lease or creates a new one.
    /// Returns `(ttl_secs, lease_created)` where `lease_created == true` iff a brand-new
    /// empty server-side lease was inserted rather than extending a live existing lease.
    pub fn renew_session_lease_in_with_status(
        &self,
        namespace: &str,
        session_id: &str,
        now: Instant,
    ) -> Result<(u64, bool), SessionLeaseError> {
        if session_id.is_empty() {
            return Err(SessionLeaseError::EmptySessionId);
        }
        if session_id.len() > MAX_SESSION_ID_LEN {
            return Err(SessionLeaseError::TooLongSessionId);
        }
        if session_id.chars().any(|c| c.is_ascii_control()) {
            return Err(SessionLeaseError::InvalidControlChars);
        }
        let ttl_secs = self.config.session_lease_ttl_secs.max(1);
        let expires_at = now + Duration::from_secs(ttl_secs);
        let mut freed_guards: Vec<PinnedSessionBlob> = Vec::new();
        let result = {
            let mut leases = self
                .session_leases
                .lock()
                .expect("session leases mutex poisoned");
            let expired_keys: Vec<(String, String)> = leases
                .sessions
                .iter()
                .filter(|((ns, _), lease)| ns == namespace && lease.expires_at <= now)
                .map(|(k, _)| k.clone())
                .collect();
            for key in expired_keys {
                if let Some(removed) = leases.sessions.remove(&key) {
                    release_session_digests_locked(
                        &mut leases,
                        &key.0,
                        removed,
                        &mut freed_guards,
                    );
                }
            }

            let key = (namespace.to_string(), session_id.to_string());
            if let Some(existing) = leases.sessions.get_mut(&key) {
                existing.expires_at = expires_at;
                Ok((ttl_secs, false))
            } else {
                let limit_exceeded = if self.is_multi_tenant() {
                    let active_for_ns = leases
                        .sessions
                        .keys()
                        .filter(|(ns, _)| ns == namespace)
                        .count();
                    active_for_ns >= self.config.max_sessions_per_tenant
                } else {
                    false
                };
                if limit_exceeded {
                    Err(SessionLeaseError::TenantSessionLimitExceeded)
                } else {
                    leases.sessions.insert(
                        key,
                        ActiveSessionLease {
                            expires_at,
                            digests: HashSet::new(),
                            s3_digests: HashSet::new(),
                        },
                    );
                    Ok((ttl_secs, true))
                }
            }
        };
        let had_freed = !freed_guards.is_empty();
        // Drop PinGuards outside the session_leases mutex before triggering CAS eviction.
        drop(freed_guards);
        if had_freed {
            self.cas.evict_if_needed();
        }
        result
    }

    /// Backward-compatible wrapper (delegates to `renew_session_lease_in_with_status`).
    pub fn renew_session_lease_in(
        &self,
        namespace: &str,
        session_id: &str,
        now: Instant,
    ) -> Result<u64, SessionLeaseError> {
        self.renew_session_lease_in_with_status(namespace, session_id, now)
            .map(|(ttl, _)| ttl)
    }

    pub fn release_session_lease(&self, session_id: &str) -> bool {
        self.release_session_lease_in(LEGACY_NAMESPACE, session_id)
    }

    pub fn release_session_lease_in(&self, namespace: &str, session_id: &str) -> bool {
        let mut freed_guards: Vec<PinnedSessionBlob> = Vec::new();
        let existed = {
            let mut leases = self
                .session_leases
                .lock()
                .expect("session leases mutex poisoned");
            let key = (namespace.to_string(), session_id.to_string());
            if let Some(removed) = leases.sessions.remove(&key) {
                release_session_digests_locked(
                    &mut leases,
                    namespace,
                    removed,
                    &mut freed_guards,
                );
                true
            } else {
                false
            }
        };
        let had_freed = !freed_guards.is_empty();
        // Drop PinGuards outside the session_leases mutex before triggering CAS eviction.
        drop(freed_guards);
        if had_freed {
            self.cas.evict_if_needed();
        }
        existed
    }

    pub fn release_all_session_leases_in(&self, namespace: &str) -> usize {
        if namespace.is_empty() {
            return 0;
        }
        let mut freed_guards: Vec<PinnedSessionBlob> = Vec::new();
        let released_count = {
            let mut leases = self
                .session_leases
                .lock()
                .expect("session leases mutex poisoned");
            let keys: Vec<(String, String)> = leases
                .sessions
                .keys()
                .filter(|(ns, _)| ns == namespace)
                .cloned()
                .collect();
            let count = keys.len();
            for key in keys {
                if let Some(removed) = leases.sessions.remove(&key) {
                    release_session_digests_locked(
                        &mut leases,
                        &key.0,
                        removed,
                        &mut freed_guards,
                    );
                }
            }
            count
        };
        let had_freed = !freed_guards.is_empty();
        // Drop PinGuards outside the session_leases mutex before triggering CAS eviction.
        drop(freed_guards);
        if had_freed {
            self.cas.evict_if_needed();
        }
        released_count
    }

    pub fn expire_stale_session_leases(&self, now: Instant) -> usize {
        let mut freed_guards: Vec<PinnedSessionBlob> = Vec::new();
        let expired_count = {
            let mut leases = self
                .session_leases
                .lock()
                .expect("session leases mutex poisoned");
            let expired_keys: Vec<(String, String)> = leases
                .sessions
                .iter()
                .filter(|(_, lease)| lease.expires_at <= now)
                .map(|(k, _)| k.clone())
                .collect();
            let count = expired_keys.len();
            for key in expired_keys {
                if let Some(removed) = leases.sessions.remove(&key) {
                    release_session_digests_locked(
                        &mut leases,
                        &key.0,
                        removed,
                        &mut freed_guards,
                    );
                }
            }
            count
        };
        let had_freed = !freed_guards.is_empty();
        drop(freed_guards);
        if had_freed {
            self.cas.evict_if_needed();
        }
        expired_count
    }

    pub fn pin_digests_for_session<'a, I>(&self, session_id: &str, digests: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        self.pin_digests_for_session_in(LEGACY_NAMESPACE, session_id, None, digests);
    }

    pub fn pin_digests_for_session_in<'a, I>(
        &self,
        namespace: &str,
        session_id: &str,
        max_ns_pin_bytes: Option<u64>,
        digests: I,
    ) where
        I: IntoIterator<Item = &'a str>,
    {
        if namespace.is_empty() || session_id.is_empty() {
            return;
        }
        let cas_max_bytes = self.cas.max_bytes();
        let max_pin_bytes = ((cas_max_bytes as f64) * self.config.session_lease_max_fraction)
            .clamp(0.0, cas_max_bytes as f64) as u64;
        if max_pin_bytes == 0 && self.s3_cas.is_none() {
            return;
        }

        let mut unique_digests: Vec<String> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for d in digests {
            if !d.is_empty() && seen.insert(d) {
                unique_digests.push(d.to_string());
            }
        }
        if unique_digests.is_empty() {
            return;
        }

        let key = (namespace.to_string(), session_id.to_string());
        let now = Instant::now();
        let need_pin = {
            let mut leases = self
                .session_leases
                .lock()
                .expect("session leases mutex poisoned");
            let leases = &mut *leases;
            let Some(lease) = leases.sessions.get(&key) else {
                return;
            };
            if lease.expires_at <= now {
                return;
            }
            let mut need_pin = Vec::new();
            for d in unique_digests {
                if leases
                    .sessions
                    .get(&key)
                    .is_some_and(|l| l.digests.contains(&d) || l.s3_digests.contains(&d))
                {
                    continue;
                }
                if max_pin_bytes > 0
                    && let Some(existing_size) = leases.pinned_blobs.get(&d).map(|b| b.size_bytes)
                {
                    if ns_allows_pin_locked(leases, namespace, &d, existing_size, max_ns_pin_bytes)
                    {
                        leases
                            .pinned_blobs
                            .get_mut(&d)
                            .expect("checked above")
                            .ref_count += 1;
                        record_ns_pin_locked(leases, namespace, &d, existing_size);
                        leases
                            .sessions
                            .get_mut(&key)
                            .expect("checked above")
                            .digests
                            .insert(d);
                    } else {
                        maybe_warn_session_pin_cap(
                            leases,
                            now,
                            session_id,
                            &d,
                            existing_size,
                            max_ns_pin_bytes.unwrap_or(max_pin_bytes),
                            true,
                        );
                    }
                } else {
                    need_pin.push(d);
                }
            }
            need_pin
        };

        let mut unused_guards: Vec<crate::cas::PinGuard> = Vec::new();
        for d in need_pin {
            let pin_attempt = if max_pin_bytes == 0 {
                Err(CasError::NotFound(d.clone()))
            } else {
                self.cas
                    .pin_with_size(&CasBlobKey::new(&d, false), CAS_PIN_GRACE)
            };
            let (guard, size_bytes) = match pin_attempt {
                Ok(pair) => pair,
                Err(CasError::NotFound(_)) => {
                    if let Some(meta) = self.s3_cas.as_ref().and_then(|s3| s3.get_meta(&d)) {
                        let check_now = Instant::now();
                        let should_break = {
                            let mut leases_guard = self
                                .session_leases
                                .lock()
                                .expect("session leases mutex poisoned");
                            let leases = &mut *leases_guard;
                            if leases
                                .sessions
                                .get(&key)
                                .is_some_and(|lease| lease.expires_at > check_now)
                            {
                                if !leases.sessions.get(&key).is_some_and(|l| {
                                    l.digests.contains(&d) || l.s3_digests.contains(&d)
                                }) {
                                    if ns_allows_pin_locked(
                                        leases,
                                        namespace,
                                        &d,
                                        meta.raw_size_bytes,
                                        max_ns_pin_bytes,
                                    ) {
                                        record_s3_pin_locked(
                                            leases,
                                            &key,
                                            namespace,
                                            d,
                                            meta.raw_size_bytes,
                                        );
                                    } else {
                                        maybe_warn_session_pin_cap(
                                            leases,
                                            check_now,
                                            session_id,
                                            &d,
                                            meta.raw_size_bytes,
                                            max_ns_pin_bytes.unwrap_or(max_pin_bytes),
                                            true,
                                        );
                                    }
                                }
                                false
                            } else {
                                true
                            }
                        };
                        if should_break {
                            break;
                        }
                    }
                    continue;
                }
                Err(_) => continue,
            };
            let check_now = Instant::now();
            let (mut should_break, should_s3_fallback) = {
                let mut leases_guard = self
                    .session_leases
                    .lock()
                    .expect("session leases mutex poisoned");
                let leases = &mut *leases_guard;
                if leases
                    .sessions
                    .get(&key)
                    .is_some_and(|lease| lease.expires_at > check_now)
                {
                    let mut fallback = false;
                    if leases
                        .sessions
                        .get(&key)
                        .is_some_and(|l| l.digests.contains(&d) || l.s3_digests.contains(&d))
                    {
                        unused_guards.push(guard);
                    } else if let Some(existing_size) =
                        leases.pinned_blobs.get(&d).map(|b| b.size_bytes)
                    {
                        if ns_allows_pin_locked(
                            leases,
                            namespace,
                            &d,
                            existing_size,
                            max_ns_pin_bytes,
                        ) {
                            leases
                                .pinned_blobs
                                .get_mut(&d)
                                .expect("checked above")
                                .ref_count += 1;
                            record_ns_pin_locked(leases, namespace, &d, existing_size);
                            leases
                                .sessions
                                .get_mut(&key)
                                .expect("checked above")
                                .digests
                                .insert(d.clone());
                        } else {
                            maybe_warn_session_pin_cap(
                                leases,
                                check_now,
                                session_id,
                                &d,
                                existing_size,
                                max_ns_pin_bytes.unwrap_or(max_pin_bytes),
                                true,
                            );
                        }
                        unused_guards.push(guard);
                    } else {
                        let global_ok =
                            leases.total_pinned_bytes.saturating_add(size_bytes) <= max_pin_bytes;
                        let ns_ok = ns_allows_pin_locked(
                            leases,
                            namespace,
                            &d,
                            size_bytes,
                            max_ns_pin_bytes,
                        );
                        if global_ok && ns_ok {
                            leases.pinned_blobs.insert(
                                d.clone(),
                                PinnedSessionBlob {
                                    _guard: guard,
                                    size_bytes,
                                    ref_count: 1,
                                },
                            );
                            leases.total_pinned_bytes =
                                leases.total_pinned_bytes.saturating_add(size_bytes);
                            record_ns_pin_locked(leases, namespace, &d, size_bytes);
                            leases
                                .sessions
                                .get_mut(&key)
                                .expect("checked above")
                                .digests
                                .insert(d.clone());
                        } else {
                            unused_guards.push(guard);
                            maybe_warn_session_pin_cap(
                                leases,
                                check_now,
                                session_id,
                                &d,
                                size_bytes,
                                if !ns_ok {
                                    max_ns_pin_bytes.unwrap_or(max_pin_bytes)
                                } else {
                                    max_pin_bytes
                                },
                                !ns_ok,
                            );
                            fallback = !global_ok && ns_ok;
                        }
                    }
                    (false, fallback)
                } else {
                    unused_guards.push(guard);
                    (true, false)
                }
            };
            if should_s3_fallback
                && let Some(meta) = self.s3_cas.as_ref().and_then(|s3| s3.get_meta(&d))
            {
                let fallback_now = Instant::now();
                let mut leases_guard = self
                    .session_leases
                    .lock()
                    .expect("session leases mutex poisoned");
                let leases = &mut *leases_guard;
                if leases
                    .sessions
                    .get(&key)
                    .is_some_and(|lease| lease.expires_at > fallback_now)
                {
                    if !leases
                        .sessions
                        .get(&key)
                        .is_some_and(|l| l.digests.contains(&d) || l.s3_digests.contains(&d))
                    {
                        if ns_allows_pin_locked(
                            leases,
                            namespace,
                            &d,
                            meta.raw_size_bytes,
                            max_ns_pin_bytes,
                        ) {
                            record_s3_pin_locked(
                                leases,
                                &key,
                                namespace,
                                d,
                                meta.raw_size_bytes,
                            );
                        } else {
                            maybe_warn_session_pin_cap(
                                leases,
                                fallback_now,
                                session_id,
                                &d,
                                meta.raw_size_bytes,
                                max_ns_pin_bytes.unwrap_or(max_pin_bytes),
                                true,
                            );
                        }
                    }
                } else {
                    should_break = true;
                }
            }
            if should_break {
                break;
            }
        }
        drop(unused_guards);
    }

    fn is_digest_visible_local(&self, namespace: &str, digest: &str) -> bool {
        match &self.cas_visibility {
            Some(vis) => vis.is_visible(namespace, digest),
            None => !self.is_multi_tenant(),
        }
    }

    /// Verifies tenant CAS visibility and pins up to 50% of local SSD / per-tenant pin budgets
    /// into an active `(namespace, session_id)` lease while holding `pin_evict_gate.read()`.
    ///
    /// Partition invariant (MUST ALWAYS hold across all deduplicated input digests):
    /// `pinned_count as usize + missing_digests.len() + unpinned_digests.len() == unique_digests.len()`.
    pub fn verify_and_pin_outputs_in(
        &self,
        namespace: &str,
        session_id: &str,
        max_ns_pin_bytes: Option<u64>,
        digests: &[String],
    ) -> VerifyAndPinOutcome {
        let mut unique_digests: Vec<String> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for d in digests {
            if seen.insert(d.as_str()) {
                unique_digests.push(d.clone());
            }
        }
        if unique_digests.is_empty() {
            return VerifyAndPinOutcome::default();
        }

        let _pin_guard = self
            .pin_evict_gate
            .read()
            .expect("pin_evict_gate poisoned");
        let cas_max_bytes = self.cas.max_bytes();
        let max_pin_bytes = ((cas_max_bytes as f64) * self.config.session_lease_max_fraction)
            .clamp(0.0, cas_max_bytes as f64) as u64;
        let speculative_local_cap = max_pin_bytes / 2;
        let speculative_ns_cap = max_ns_pin_bytes.map(|c| c / 2);
        let key = (namespace.to_string(), session_id.to_string());
        let mut outcome = VerifyAndPinOutcome::default();
        let mut unused_guards: Vec<crate::cas::PinGuard> = Vec::new();

        enum LeasePinState {
            AlreadyLocal,
            CheckS3,
            NotInLease,
        }

        for d in unique_digests {
            // 1. Pre-pin tenant visibility check before probing CAS/S3 or pin budgets.
            if !self.is_digest_visible_local(namespace, &d) {
                outcome.missing_digests.push(d);
                continue;
            }

            // 2. Check if active lease already holds this digest (0 marginal cost).
            let now = Instant::now();
            let lease_state = {
                let leases = self
                    .session_leases
                    .lock()
                    .expect("session leases mutex poisoned");
                if let Some(lease) = leases.sessions.get(&key)
                    && lease.expires_at > now
                {
                    if lease.digests.contains(&d) {
                        LeasePinState::AlreadyLocal
                    } else if lease.s3_digests.contains(&d) {
                        LeasePinState::CheckS3
                    } else {
                        LeasePinState::NotInLease
                    }
                } else {
                    LeasePinState::NotInLease
                }
            };

            match lease_state {
                LeasePinState::AlreadyLocal => {
                    outcome.pinned_count += 1;
                    continue;
                }
                LeasePinState::CheckS3 => {
                    if self.s3_cas.as_ref().is_some_and(|s3| s3.contains(&d)) {
                        outcome.pinned_count += 1;
                        continue;
                    }
                    let mut leases_guard = self
                        .session_leases
                        .lock()
                        .expect("session leases mutex poisoned");
                    let leases = &mut *leases_guard;
                    let removed_s3 = leases
                        .sessions
                        .get_mut(&key)
                        .is_some_and(|lease| lease.s3_digests.remove(&d));
                    if removed_s3 {
                        release_s3_pin_locked(leases, namespace, &d);
                    }
                }
                LeasePinState::NotInLease => {}
            }

            // 3. Probe local CAS only when `cas_max_bytes > 0`; fall back to S3 on any Err(_).
            let pin_attempt = if cas_max_bytes == 0 {
                Err(CasError::NotFound(d.clone()))
            } else {
                self.cas
                    .pin_with_size(&CasBlobKey::new(&d, false), CAS_PIN_GRACE)
            };

            let (guard, size_bytes) = match pin_attempt {
                Ok(pair) => pair,
                Err(_) => {
                    let Some(meta) = self.s3_cas.as_ref().and_then(|s3| s3.get_meta(&d)) else {
                        outcome.missing_digests.push(d);
                        continue;
                    };
                    let check_now = Instant::now();
                    let mut leases_guard = self
                        .session_leases
                        .lock()
                        .expect("session leases mutex poisoned");
                    let leases = &mut *leases_guard;
                    let Some(lease) = leases.sessions.get(&key) else {
                        outcome.unpinned_digests.push(d);
                        continue;
                    };
                    if lease.expires_at <= check_now {
                        outcome.unpinned_digests.push(d);
                        continue;
                    }
                    if lease.digests.contains(&d) || lease.s3_digests.contains(&d) {
                        outcome.pinned_count += 1;
                        continue;
                    }
                    if ns_allows_pin_locked(
                        leases,
                        namespace,
                        &d,
                        meta.raw_size_bytes,
                        speculative_ns_cap,
                    ) {
                        if record_s3_pin_locked(
                            leases,
                            &key,
                            namespace,
                            d.clone(),
                            meta.raw_size_bytes,
                        ) {
                            outcome.newly_pinned_s3.push(d);
                        }
                        outcome.pinned_count += 1;
                    } else {
                        maybe_warn_session_pin_cap(
                            leases,
                            check_now,
                            session_id,
                            &d,
                            meta.raw_size_bytes,
                            speculative_ns_cap.unwrap_or(max_pin_bytes),
                            true,
                        );
                        outcome.unpinned_digests.push(d);
                    }
                    continue;
                }
            };

            let check_now = Instant::now();
            enum LocalPinResult {
                Committed,
                AlreadyPinned,
                ExpiredOrMissing,
                BudgetRejected { try_s3_fallback: bool },
            }

            let local_result = {
                let mut leases_guard = self
                    .session_leases
                    .lock()
                    .expect("session leases mutex poisoned");
                let leases = &mut *leases_guard;
                if leases
                    .sessions
                    .get(&key)
                    .is_some_and(|lease| lease.expires_at > check_now)
                {
                    if leases
                        .sessions
                        .get(&key)
                        .is_some_and(|l| l.digests.contains(&d) || l.s3_digests.contains(&d))
                    {
                        unused_guards.push(guard);
                        LocalPinResult::AlreadyPinned
                    } else if let Some(existing_size) =
                        leases.pinned_blobs.get(&d).map(|b| b.size_bytes)
                    {
                        let local_ok = max_pin_bytes > 0;
                        let ns_ok = ns_allows_pin_locked(
                            leases,
                            namespace,
                            &d,
                            existing_size,
                            speculative_ns_cap,
                        );
                        unused_guards.push(guard);
                        if local_ok && ns_ok {
                            leases
                                .pinned_blobs
                                .get_mut(&d)
                                .expect("checked above")
                                .ref_count += 1;
                            record_ns_pin_locked(leases, namespace, &d, existing_size);
                            leases
                                .sessions
                                .get_mut(&key)
                                .expect("checked above")
                                .digests
                                .insert(d.clone());
                            LocalPinResult::Committed
                        } else {
                            maybe_warn_session_pin_cap(
                                leases,
                                check_now,
                                session_id,
                                &d,
                                existing_size,
                                if !ns_ok {
                                    speculative_ns_cap.unwrap_or(max_pin_bytes)
                                } else {
                                    speculative_local_cap
                                },
                                !ns_ok,
                            );
                            LocalPinResult::BudgetRejected {
                                try_s3_fallback: !local_ok && ns_ok,
                            }
                        }
                    } else {
                        let local_ok = max_pin_bytes > 0
                            && leases.total_pinned_bytes.saturating_add(size_bytes)
                                <= speculative_local_cap;
                        let ns_ok = ns_allows_pin_locked(
                            leases,
                            namespace,
                            &d,
                            size_bytes,
                            speculative_ns_cap,
                        );
                        if local_ok && ns_ok {
                            leases.pinned_blobs.insert(
                                d.clone(),
                                PinnedSessionBlob {
                                    _guard: guard,
                                    size_bytes,
                                    ref_count: 1,
                                },
                            );
                            leases.total_pinned_bytes =
                                leases.total_pinned_bytes.saturating_add(size_bytes);
                            record_ns_pin_locked(leases, namespace, &d, size_bytes);
                            leases
                                .sessions
                                .get_mut(&key)
                                .expect("checked above")
                                .digests
                                .insert(d.clone());
                            LocalPinResult::Committed
                        } else {
                            unused_guards.push(guard);
                            maybe_warn_session_pin_cap(
                                leases,
                                check_now,
                                session_id,
                                &d,
                                size_bytes,
                                if !ns_ok {
                                    speculative_ns_cap.unwrap_or(max_pin_bytes)
                                } else {
                                    speculative_local_cap
                                },
                                !ns_ok,
                            );
                            LocalPinResult::BudgetRejected {
                                try_s3_fallback: !local_ok && ns_ok,
                            }
                        }
                    }
                } else {
                    unused_guards.push(guard);
                    LocalPinResult::ExpiredOrMissing
                }
            };

            match local_result {
                LocalPinResult::Committed => {
                    outcome.newly_pinned_local.push(d);
                    outcome.pinned_count += 1;
                }
                LocalPinResult::AlreadyPinned => {
                    outcome.pinned_count += 1;
                }
                LocalPinResult::ExpiredOrMissing => {
                    outcome.unpinned_digests.push(d);
                }
                LocalPinResult::BudgetRejected {
                    try_s3_fallback: false,
                } => {
                    outcome.unpinned_digests.push(d);
                }
                LocalPinResult::BudgetRejected {
                    try_s3_fallback: true,
                } => {
                    let Some(meta) = self.s3_cas.as_ref().and_then(|s3| s3.get_meta(&d)) else {
                        outcome.unpinned_digests.push(d);
                        continue;
                    };
                    let fallback_now = Instant::now();
                    let mut leases_guard = self
                        .session_leases
                        .lock()
                        .expect("session leases mutex poisoned");
                    let leases = &mut *leases_guard;
                    let Some(lease) = leases.sessions.get(&key) else {
                        outcome.unpinned_digests.push(d);
                        continue;
                    };
                    if lease.expires_at <= fallback_now {
                        outcome.unpinned_digests.push(d);
                        continue;
                    }
                    if lease.digests.contains(&d) || lease.s3_digests.contains(&d) {
                        outcome.pinned_count += 1;
                        continue;
                    }
                    if ns_allows_pin_locked(
                        leases,
                        namespace,
                        &d,
                        meta.raw_size_bytes,
                        speculative_ns_cap,
                    ) {
                        if record_s3_pin_locked(
                            leases,
                            &key,
                            namespace,
                            d.clone(),
                            meta.raw_size_bytes,
                        ) {
                            outcome.newly_pinned_s3.push(d);
                        }
                        outcome.pinned_count += 1;
                    } else {
                        maybe_warn_session_pin_cap(
                            leases,
                            fallback_now,
                            session_id,
                            &d,
                            meta.raw_size_bytes,
                            speculative_ns_cap.unwrap_or(max_pin_bytes),
                            true,
                        );
                        outcome.unpinned_digests.push(d);
                    }
                }
            }
        }
        drop(unused_guards);
        outcome
    }

    /// Rolls back ONLY the `newly_pinned_local` and `newly_pinned_s3` digests added by a
    /// `verify_and_pin_outputs_in` call when a post-pin `cache_epoch` check detects a
    /// concurrent `PurgeTenantCache` (leaving any pre-existing session pins untouched).
    /// Idempotent: no-op if the lease no longer exists, and every refcount/byte decrement
    /// is gated on `lease.digests.remove(d)` / `lease.s3_digests.remove(d)` returning `true`.
    pub fn unpin_session_digests_in(
        &self,
        namespace: &str,
        session_id: &str,
        local_digests: &[String],
        s3_digests: &[String],
    ) {
        if namespace.is_empty()
            || session_id.is_empty()
            || (local_digests.is_empty() && s3_digests.is_empty())
        {
            return;
        }
        let mut freed_guards: Vec<PinnedSessionBlob> = Vec::new();
        {
            let mut leases_guard = self
                .session_leases
                .lock()
                .expect("session leases mutex poisoned");
            let leases = &mut *leases_guard;
            let key = (namespace.to_string(), session_id.to_string());
            let (removed_local, removed_s3): (Vec<String>, Vec<String>) =
                if let Some(lease) = leases.sessions.get_mut(&key) {
                    let removed_local = local_digests
                        .iter()
                        .filter(|d| lease.digests.remove(d.as_str()))
                        .cloned()
                        .collect();
                    let removed_s3 = s3_digests
                        .iter()
                        .filter(|d| lease.s3_digests.remove(d.as_str()))
                        .cloned()
                        .collect();
                    (removed_local, removed_s3)
                } else {
                    return;
                };

            for digest in removed_s3 {
                release_s3_pin_locked(leases, namespace, &digest);
            }
            for digest in removed_local {
                release_local_pin_locked(leases, namespace, &digest, &mut freed_guards);
            }
        }
        let had_freed = !freed_guards.is_empty();
        // Drop PinGuards outside the session_leases mutex before triggering CAS eviction.
        drop(freed_guards);
        if had_freed {
            self.cas.evict_if_needed();
        }
    }

    pub fn worker_speed_score(&self, worker_id: &str) -> Option<f64> {
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        inner
            .workers
            .get(worker_id)
            .map(|w| effective_worker_speed(w.last_speed_score))
    }

    pub fn session_lease_pinned_bytes(&self) -> u64 {
        self.session_leases
            .lock()
            .expect("session leases mutex poisoned")
            .total_pinned_bytes
    }

    pub fn session_lease_pinned_bytes_in(&self, namespace: &str) -> u64 {
        if namespace.is_empty() {
            return 0;
        }
        self.session_leases
            .lock()
            .expect("session leases mutex poisoned")
            .ns_pinned_bytes
            .get(namespace)
            .copied()
            .unwrap_or(0)
    }

    /// Returns `true` if `session_id` in `namespace` has an unexpired lease pinning `digest`
    /// (in either local CAS or S3 CAS).
    pub fn session_has_pinned_digest_in(
        &self,
        namespace: &str,
        session_id: &str,
        digest: &str,
    ) -> bool {
        let key = (namespace.to_string(), session_id.to_string());
        let now = Instant::now();
        let leases = self
            .session_leases
            .lock()
            .expect("session leases mutex poisoned");
        leases.sessions.get(&key).is_some_and(|l| {
            l.expires_at > now && (l.digests.contains(digest) || l.s3_digests.contains(digest))
        })
    }

    pub fn tenant_active_job_count(&self, namespace: &str) -> u32 {
        if namespace.is_empty() {
            return 0;
        }
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        u32::try_from(inner.tenant_active_jobs.get(namespace).copied().unwrap_or(0))
            .unwrap_or(u32::MAX)
    }

    pub fn register_tenant_cas_quota(&self, namespace: &str, max_private_cas_bytes: u64) {
        if namespace.is_empty()
            || namespace == PUBLIC_NAMESPACE
            || namespace == LEGACY_NAMESPACE
        {
            return;
        }
        let mut quotas = self
            .tenant_cas_quotas
            .lock()
            .expect("tenant cas quotas mutex poisoned");
        if max_private_cas_bytes == 0 {
            quotas.remove(namespace);
        } else {
            quotas.insert(namespace.to_string(), max_private_cas_bytes);
        }
    }

    pub fn tenant_cas_quota(&self, namespace: &str) -> Option<u64> {
        if namespace.is_empty()
            || namespace == PUBLIC_NAMESPACE
            || namespace == LEGACY_NAMESPACE
        {
            return None;
        }
        self.tenant_cas_quotas
            .lock()
            .expect("tenant cas quotas mutex poisoned")
            .get(namespace)
            .copied()
    }

    /// Enforces `max_private_cas_bytes` for `namespace` by evicting oldest unpinned private
    /// visibility entries (scanning past pinned pages), unlinking physical CAS blobs only when
    /// `pin_count == 0 && !vis.is_referenced(digest)` under `cas.inner`.
    pub fn enforce_tenant_private_cas_quota(
        &self,
        namespace: &str,
        max_private_cas_bytes: u64,
        skip_digests: &[&str],
    ) -> u64 {
        if namespace.is_empty()
            || namespace == PUBLIC_NAMESPACE
            || namespace == LEGACY_NAMESPACE
            || max_private_cas_bytes == 0
        {
            return 0;
        }
        let Some(vis) = self.cas_visibility.as_ref() else {
            return 0;
        };
        if vis.namespace_stats(namespace).1 <= max_private_cas_bytes {
            return 0;
        }

        const PAGE_SIZE: usize = 256;
        let mut evicted_count = 0u64;
        let mut offset = 0usize;

        loop {
            if vis.namespace_stats(namespace).1 <= max_private_cas_bytes {
                break;
            }
            let candidates = match vis.lru_digests_for_namespace(namespace, PAGE_SIZE, offset) {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!(
                        namespace,
                        offset,
                        error = %err,
                        "failed to query tenant private CAS LRU candidates"
                    );
                    break;
                }
            };
            if candidates.is_empty() {
                break;
            }
            let page_len = candidates.len();
            let mut skipped_in_page = 0usize;
            for (digest, _) in candidates {
                if vis.namespace_stats(namespace).1 <= max_private_cas_bytes {
                    return evicted_count;
                }
                let _evict_guard = self
                    .pin_evict_gate
                    .write()
                    .expect("pin_evict_gate poisoned");
                if skip_digests.contains(&digest.as_str())
                    || self.cas.is_pinned(&digest)
                    || self.is_session_s3_pinned(&digest)
                {
                    skipped_in_page += 1;
                    continue;
                }
                match vis.remove_namespace_digest(namespace, &digest) {
                    Ok(Some((_, is_unref))) => {
                        if is_unref
                            && self
                                .cas
                                .delete_if_unpinned_if(&digest, || !vis.is_referenced(&digest))
                        {
                            self.hot_cache.remove(&digest);
                        }
                        evicted_count += 1;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            namespace,
                            %digest,
                            error = %err,
                            "failed to remove tenant CAS visibility entry during soft-LRU eviction"
                        );
                        return evicted_count;
                    }
                }
            }
            if page_len < PAGE_SIZE {
                break;
            }
            offset += skipped_in_page;
        }

        evicted_count
    }

    pub fn sweep_all_tenant_private_cas_quotas(&self) -> u64 {
        let quotas: Vec<(String, u64)> = {
            let map = self
                .tenant_cas_quotas
                .lock()
                .expect("tenant cas quotas mutex poisoned");
            map.iter().map(|(k, v)| (k.clone(), *v)).collect()
        };
        let mut total_evicted = 0u64;
        for (ns, max_bytes) in quotas {
            total_evicted = total_evicted.saturating_add(
                self.enforce_tenant_private_cas_quota(&ns, max_bytes, &[]),
            );
        }
        total_evicted
    }

    pub fn set_metrics_local_addr(&self, addr: std::net::SocketAddr) {
        let _ = self.metrics_local_addr.set(addr);
    }

    pub fn metrics_local_addr(&self) -> Option<std::net::SocketAddr> {
        self.metrics_local_addr.get().copied()
    }

    /// Captures a point-in-time coordinator metrics snapshot using strictly sequential,
    /// non-nested lock acquisitions across `inner`, `cas`, `session_leases`, `cas_visibility`,
    /// and `usage`.
    pub fn metrics_snapshot(&self) -> CoordinatorMetricsSnapshot {
        let (
            workers_connected,
            workers_draining,
            cluster_cores,
            active_jobs,
            wait_queue_depth,
            cluster_idle_seconds,
            pool_workers,
            pool_wait_queue_depth,
            tenant_active_jobs,
            tenant_queued_jobs,
        ) = {
            let inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let workers_draining = inner.workers.values().filter(|w| w.draining).count();
            let cluster_cores = inner
                .workers
                .values()
                .filter(|w| !w.draining)
                .map(|w| w.max_concurrent_jobs)
                .fold(0u32, u32::saturating_add);
            let active_jobs = inner.in_flight_jobs.len()
                + inner.bitcode_tasks.len()
                + inner.in_flight_dtlto_tasks.len();
            let cluster_idle_seconds = if !inner.in_flight_jobs.is_empty()
                || !inner.bitcode_tasks.is_empty()
                || !inner.in_flight_dtlto_tasks.is_empty()
                || !inner.dtlto_task_queue.is_empty()
                || !inner.wait_queue.is_empty()
            {
                0
            } else {
                current_unix_secs().saturating_sub(
                    inner
                        .last_cluster_activity_unix_secs
                        .max(self.started_at_unix_secs),
                )
            };
            let mut pool_workers: BTreeMap<String, (usize, usize)> = BTreeMap::new();
            for w in inner.workers.values() {
                let entry = pool_workers.entry(w.tenant_pool.clone()).or_default();
                if w.draining {
                    entry.1 += 1;
                } else {
                    entry.0 += 1;
                }
            }
            let mut pool_wait_queue_depth: BTreeMap<String, usize> = BTreeMap::new();
            for waiter in inner.wait_queue.values() {
                let pool = waiter
                    .access
                    .allowed_pools
                    .as_deref()
                    .and_then(|p| p.first())
                    .map(String::as_str)
                    .unwrap_or(crate::config::DEFAULT_TENANT_POOL);
                *pool_wait_queue_depth.entry(pool.to_string()).or_insert(0) += 1;
            }
            (
                inner.workers.len(),
                workers_draining,
                cluster_cores,
                active_jobs,
                inner.wait_queue.len(),
                cluster_idle_seconds,
                pool_workers,
                pool_wait_queue_depth,
                inner.tenant_active_jobs.clone(),
                inner.tenant_queued_waiters.clone(),
            )
        };

        let cas_stats = self.cas.stats();

        let tenant_session_pinned_bytes = {
            self.session_leases
                .lock()
                .expect("session leases mutex poisoned")
                .ns_pinned_bytes
                .clone()
        };

        let tenant_private_cas_bytes: HashMap<String, u64> = self
            .cas_visibility
            .as_ref()
            .map(|vis| {
                vis.all_namespace_stats()
                    .into_iter()
                    .filter(|(ns, _)| {
                        !ns.is_empty() && ns != PUBLIC_NAMESPACE && ns != LEGACY_NAMESPACE
                    })
                    .map(|(ns, (_count, bytes))| (ns, bytes))
                    .collect()
            })
            .unwrap_or_default();

        let tenant_usage_totals = self.usage.snapshot_all_totals();
        let prewarm_queue_counts = self.prewarm_queue.snapshot_counts();
        let (s3_cas_blobs, s3_cas_bytes) = self.s3_cas.as_ref().map_or((0, 0), |s| s.stats());
        let sf = self.in_flight_compiles.metrics();

        CoordinatorMetricsSnapshot {
            workers_connected,
            workers_draining,
            cluster_cores,
            active_jobs,
            wait_queue_depth,
            cluster_idle_seconds,
            pool_workers,
            pool_wait_queue_depth,
            cas_bytes: cas_stats.total_bytes,
            cas_blobs: cas_stats.blob_count,
            s3_cas_blobs,
            s3_cas_bytes,
            tenant_active_jobs,
            tenant_queued_jobs,
            tenant_private_cas_bytes,
            tenant_session_pinned_bytes,
            tenant_usage_totals,
            prewarm_queue_counts,
            singleflight_in_flight: sf.in_flight,
            singleflight_waiters: sf.waiters,
            singleflight_coalesced_total: sf.coalesced_total,
        }
    }

    /// Captures a point-in-time admin overview snapshot using strictly sequential,
    /// non-nested lock acquisitions across `inner`, `cas`, `s3_cas`, `cas_visibility`,
    /// `auth_store`, and `prewarm_queue`.
    pub fn admin_overview_snapshot(&self) -> AdminOverviewSnapshot {
        let (
            workers,
            ready_occupied_slots,
            cluster_cores,
            wait_queue_depth,
            dispatchable_wait_queue_depth,
            pool_wait_queue_depths,
            active_jobs,
            tenant_active_jobs,
            tenant_queued_jobs,
            tenant_live_compile_ms,
        ) = {
            let inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let (workers, ready_occupied_slots, cluster_cores) =
                build_admin_workers_locked(&inner);
            let wait_queue_depth = inner.wait_queue.len() as u64;
            let dispatchable_wait_queue_depth =
                compute_dispatchable_wait_queue_depth_locked(&inner) as u64;
            let mut pool_wait_queue_depths: BTreeMap<String, u64> = BTreeMap::new();
            for waiter in inner.wait_queue.values() {
                let pool = waiter
                    .access
                    .allowed_pools
                    .as_deref()
                    .and_then(|p| p.first())
                    .map(String::as_str)
                    .unwrap_or(crate::config::DEFAULT_TENANT_POOL);
                *pool_wait_queue_depths.entry(pool.to_string()).or_insert(0) += 1;
            }
            let mut active_jobs = Vec::with_capacity(
                inner.in_flight_jobs.len() + inner.bitcode_tasks.len(),
            );
            for (job_id, job) in &inner.in_flight_jobs {
                active_jobs.push(ActiveJobSnapshot {
                    job_id: job_id.clone(),
                    worker_id: job.worker_id.clone(),
                    tenant_id: non_system_tenant(&job.namespace).unwrap_or_default(),
                    label: job.label.clone(),
                    kind: job.kind,
                    cpu_slots: u32::try_from(job.reserved_slots).unwrap_or(u32::MAX),
                    started_at_unix_secs: job.started_at_unix_secs,
                });
            }
            for (task_id, task) in &inner.bitcode_tasks {
                active_jobs.push(ActiveJobSnapshot {
                    job_id: task_id.clone(),
                    worker_id: task.worker_id.clone(),
                    tenant_id: non_system_tenant(&task.namespace).unwrap_or_default(),
                    label: task.cgu_id.clone(),
                    kind: ActiveJobKindSnapshot::CguShard,
                    cpu_slots: 1,
                    started_at_unix_secs: task.started_at_unix_secs,
                });
            }
            active_jobs.sort_by(|a, b| {
                a.started_at_unix_secs
                    .cmp(&b.started_at_unix_secs)
                    .then_with(|| a.job_id.cmp(&b.job_id))
            });
            let tenant_live_compile_ms: HashMap<String, u64> = inner
                .tenant_active_since
                .iter()
                .map(|(ns, since)| {
                    (
                        ns.clone(),
                        u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX),
                    )
                })
                .collect();
            (
                workers,
                ready_occupied_slots,
                cluster_cores,
                wait_queue_depth,
                dispatchable_wait_queue_depth,
                pool_wait_queue_depths,
                active_jobs,
                inner.tenant_active_jobs.clone(),
                inner.tenant_queued_waiters.clone(),
                tenant_live_compile_ms,
            )
        };

        let cas_stats = self.cas.stats();
        let (s3_cas_blobs, s3_cas_bytes) = self.s3_cas.as_ref().map_or((0, 0), |s| s.stats());
        let tenant_private_cas_bytes: HashMap<String, u64> = self
            .cas_visibility
            .as_ref()
            .map(|vis| {
                vis.all_namespace_stats()
                    .into_iter()
                    .filter(|(ns, _)| {
                        !ns.is_empty() && ns != PUBLIC_NAMESPACE && ns != LEGACY_NAMESPACE
                    })
                    .map(|(ns, (_count, bytes))| (ns, bytes))
                    .collect()
            })
            .unwrap_or_default();
        let policies: HashMap<String, TenantPolicy> = self
            .auth_store
            .as_ref()
            .map(|s| {
                s.all_tenant_policies()
                    .into_iter()
                    .map(|p| (p.tenant_id.clone(), p))
                    .collect()
            })
            .unwrap_or_default();
        let prewarm_queue_counts = self.prewarm_queue.snapshot_counts();

        let mut all_tenant_ids = BTreeSet::new();
        for k in policies.keys() {
            if let Some(tid) = non_system_tenant(k) {
                all_tenant_ids.insert(tid);
            }
        }
        for k in tenant_active_jobs.keys() {
            if let Some(tid) = non_system_tenant(k) {
                all_tenant_ids.insert(tid);
            }
        }
        for k in tenant_queued_jobs.keys() {
            if let Some(tid) = non_system_tenant(k) {
                all_tenant_ids.insert(tid);
            }
        }
        for k in tenant_private_cas_bytes.keys() {
            if let Some(tid) = non_system_tenant(k) {
                all_tenant_ids.insert(tid);
            }
        }

        let tenants = all_tenant_ids
            .into_iter()
            .map(|tid| {
                let policy = policies.get(&tid);
                let active_jobs =
                    u32::try_from(tenant_active_jobs.get(&tid).copied().unwrap_or(0))
                        .unwrap_or(u32::MAX);
                let queued_jobs =
                    u32::try_from(tenant_queued_jobs.get(&tid).copied().unwrap_or(0))
                        .unwrap_or(u32::MAX);
                let private_cas_bytes = tenant_private_cas_bytes.get(&tid).copied().unwrap_or(0);
                let suspended = policy.is_some_and(|p| p.suspended);
                let quotas = policy.map(|p| p.quotas);
                let trial_active_compile_ms = match policy {
                    Some(p)
                        if p.quotas.max_active_compile_ms.is_some()
                            || p.quotas.trial_expires_at_unix_secs.is_some() =>
                    {
                        p.trial_active_compile_ms
                            .saturating_add(tenant_live_compile_ms.get(&tid).copied().unwrap_or(0))
                    }
                    Some(p) => p.trial_active_compile_ms,
                    None => 0,
                };
                TenantAdminSummarySnapshot {
                    tenant_id: tid,
                    active_jobs,
                    queued_jobs,
                    private_cas_bytes,
                    suspended,
                    quotas,
                    trial_active_compile_ms,
                }
            })
            .collect();

        AdminOverviewSnapshot {
            coordinator_started_at_unix_secs: self.started_at_unix_secs,
            cluster_cores,
            ready_occupied_slots,
            wait_queue_depth,
            dispatchable_wait_queue_depth,
            pool_wait_queue_depths,
            workers,
            active_jobs,
            cas_bytes: cas_stats.total_bytes,
            cas_blobs: cas_stats.blob_count,
            s3_cas_bytes,
            s3_cas_blobs,
            action_cache_hits: self.cache_hits(),
            action_cache_misses: self.cache_misses(),
            prewarm_queue_counts,
            tenants,
        }
    }

    pub fn is_session_s3_pinned(&self, digest: &str) -> bool {
        self.session_leases
            .lock()
            .expect("session leases mutex poisoned")
            .s3_pinned_digests
            .contains_key(digest)
    }

    pub fn is_s3_spill_in_flight(&self, digest: &str) -> bool {
        self.s3_spill_inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(digest)
    }

    #[cfg(test)]
    pub(crate) fn release_s3_inflight(&self, digest: &str) {
        self.s3_spill_inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(digest);
    }

    #[cfg(test)]
    pub(crate) fn mark_s3_spill_inflight_for_test(&self, digest: &str) {
        self.s3_spill_inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(digest.to_string());
    }

    /// Purges all cached Rust + C/C++ Action Cache entries and unpinned CAS visibility rows
    /// for `tenant_id`, physically deleting now-unreferenced unpinned local CAS blobs (and
    /// evicting `hot_cache`) and collecting now-unreferenced unpinned S3 CAS digests for async deletion.
    pub fn purge_tenant_cache(&self, tenant_id: &str) -> Result<PurgeTenantCacheOutcome, Status> {
        let tenant_id = tenant_id.trim();
        if tenant_id.is_empty()
            || tenant_id == PUBLIC_NAMESPACE
            || tenant_id == LEGACY_NAMESPACE
        {
            return Err(Status::invalid_argument(format!(
                "invalid or protected tenant_id {tenant_id:?}"
            )));
        }

        let _evict_guard = self
            .pin_evict_gate
            .write()
            .expect("pin_evict_gate poisoned");

        let (rust_action_entries_deleted, c_action_entries_deleted) = self
            .action_cache
            .purge_namespace(tenant_id)
            .map_err(|err| {
                Status::internal(format!(
                    "failed to purge action cache for tenant {tenant_id}: {err}"
                ))
            })?;
        self.in_flight_compiles.evict_namespace(tenant_id);

        let mut cas_visibility_entries_removed = 0u64;
        let mut cas_bytes_reclaimed = 0u64;
        let mut local_cas_blobs_deleted = 0u64;
        let mut skipped_pinned_blobs = 0u64;
        let mut s3_digests_to_delete = Vec::new();

        if let Some(ref vis) = self.cas_visibility {
            let vis_res = vis
                .purge_namespace(tenant_id, |d| {
                    self.cas.is_pinned(d) || self.is_session_s3_pinned(d)
                })
                .map_err(|err| {
                    Status::internal(format!(
                        "failed to purge cas_visibility for tenant {tenant_id}: {err}"
                    ))
                })?;

            cas_visibility_entries_removed = vis_res.removed_blobs;
            cas_bytes_reclaimed = vis_res.removed_bytes;
            skipped_pinned_blobs = vis_res.skipped_pinned_blobs;

            for digest in vis_res.unreferenced_digests {
                if self
                    .cas
                    .delete_if_unpinned_if(&digest, || !vis.is_referenced(&digest))
                {
                    self.hot_cache.remove(&digest);
                    local_cas_blobs_deleted += 1;
                }
                if let Some(ref s3) = self.s3_cas
                    && s3.contains(&digest)
                    && !self.is_session_s3_pinned(&digest)
                    && !self.cas.is_pinned(&digest)
                    && !vis.is_referenced(&digest)
                {
                    // Claim the in-flight S3 slot and eagerly remove from the local S3 index
                    // before any HTTP DELETE so `pin_or_verify_blob_any_tier` cannot hand out
                    // an S3 URL about to be deleted and `enqueue_s3_spill` cannot race a PUT
                    // against the DELETE.
                    let claimed = self
                        .s3_spill_inflight
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(digest.clone());
                    if claimed {
                        let guard = S3InflightGuard {
                            digest: digest.clone(),
                            inflight: Arc::clone(&self.s3_spill_inflight),
                        };
                        match s3.remove_digest(&digest) {
                            Ok(()) => s3_digests_to_delete.push(guard),
                            Err(err) => {
                                drop(guard);
                                tracing::warn!(
                                    tenant_id,
                                    %digest,
                                    error = %err,
                                    "failed to remove S3 CAS index entry during tenant cache purge"
                                );
                            }
                        }
                    }
                }
            }
        }
        drop(_evict_guard);

        self.admin_events.record(
            AdminEventSeverity::Warn,
            AdminEventCategory::System,
            None,
            Some(tenant_id.to_string()),
            None,
            format!(
                "purged tenant cache: rust_ac={rust_action_entries_deleted}, c_ac={c_action_entries_deleted}, cas_vis={cas_visibility_entries_removed}, cas_bytes={cas_bytes_reclaimed}, local_cas_blobs={local_cas_blobs_deleted}, s3_queued={}, skipped_pinned={skipped_pinned_blobs}",
                s3_digests_to_delete.len()
            ),
        );

        Ok(PurgeTenantCacheOutcome {
            tenant_id: tenant_id.to_string(),
            rust_action_entries_deleted,
            c_action_entries_deleted,
            cas_visibility_entries_removed,
            cas_bytes_reclaimed,
            local_cas_blobs_deleted,
            skipped_pinned_blobs,
            s3_digests_to_delete,
        })
    }

    pub fn pin_or_verify_blob_any_tier(
        &self,
        digest: &str,
        grace: Duration,
    ) -> Result<(Option<PinGuard>, u64), CasError> {
        match self
            .cas
            .pin_with_size(&CasBlobKey::new(digest, false), grace)
        {
            Ok((pin, size)) => Ok((Some(pin), size)),
            Err(CasError::NotFound(_)) => {
                if let Some(meta) = self.s3_cas.as_ref().and_then(|s3| s3.get_meta(digest)) {
                    Ok((None, meta.raw_size_bytes))
                } else {
                    Err(CasError::NotFound(digest.to_string()))
                }
            }
            Err(err) => Err(err),
        }
    }

    pub fn record_pending_presigned_upload(
        &self,
        caller_key: &str,
        digest: &str,
        raw_size_bytes: u64,
        ttl: Duration,
    ) -> bool {
        let now = Instant::now();
        let expires_at = now + ttl;
        let mut pending = self
            .pending_presigned_uploads
            .lock()
            .expect("pending_presigned_uploads mutex poisoned");
        if pending.len() >= PENDING_PRESIGNED_PRUNE_THRESHOLD {
            pending.retain(|_, v| v.expires_at > now);
        }
        let key = (caller_key.to_string(), digest.to_string());
        if pending.len() >= PENDING_PRESIGNED_MAX_ENTRIES && !pending.contains_key(&key) {
            return false;
        }
        pending.insert(
            key,
            PendingPresignedUpload {
                raw_size_bytes,
                expires_at,
            },
        );
        true
    }

    pub fn take_pending_presigned_upload(&self, caller_key: &str, digest: &str) -> Option<u64> {
        let now = Instant::now();
        let mut pending = self
            .pending_presigned_uploads
            .lock()
            .expect("pending_presigned_uploads mutex poisoned");
        let entry = pending.remove(&(caller_key.to_string(), digest.to_string()))?;
        (entry.expires_at > now).then_some(entry.raw_size_bytes)
    }

    pub fn enqueue_s3_spill(&self, digest: String, raw_size_bytes: u64) {
        let Some(ref s3) = self.s3_cas else {
            return;
        };
        if raw_size_bytes < s3.tier_threshold_bytes() || s3.contains(&digest) {
            return;
        }
        {
            let mut inflight = self
                .s3_spill_inflight
                .lock()
                .expect("s3_spill_inflight mutex poisoned");
            if !inflight.insert(digest.clone()) {
                return;
            }
        }
        let tx = {
            let mut tx_guard = self.s3_spill_tx.lock().expect("s3_spill_tx mutex poisoned");
            if tx_guard.as_ref().is_some_and(|tx| tx.is_closed()) {
                *tx_guard = None;
            }
            if let Some(ref existing) = *tx_guard {
                Some(existing.clone())
            } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let (tx, rx) = mpsc::channel::<(String, u64)>(S3_SPILL_CHANNEL_CAPACITY);
                let cas = Arc::clone(&self.cas);
                let s3 = Arc::clone(s3);
                let inflight = Arc::clone(&self.s3_spill_inflight);
                let admin_events = Arc::clone(&self.admin_events);
                handle.spawn(run_s3_spill_dispatcher(rx, cas, s3, inflight, admin_events));
                *tx_guard = Some(tx.clone());
                Some(tx)
            } else {
                None
            }
        };
        let Some(tx) = tx else {
            self.s3_spill_inflight
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&digest);
            return;
        };
        if tx.try_send((digest.clone(), raw_size_bytes)).is_err() {
            self.s3_spill_inflight
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&digest);
        }
    }
    /// Immediately reclaims unreferenced binary-only output blobs from evicted linked-binary
    /// ActionCache entries in `namespace`, removing them from `cas_visibility`, local `CasStore`,
    /// `hot_cache`, and eagerly claiming `S3InflightGuard` slots + removing local S3 index entries.
    pub(crate) fn reclaim_evicted_binary_blobs(
        &self,
        namespace: &str,
        evicted_results: &[ActionResult],
        retained_digests: &HashSet<String>,
    ) -> (u64, Vec<S3InflightGuard>) {
        let Some(ref vis) = self.cas_visibility else {
            return (0, Vec::new());
        };
        let mut reclaimed_bytes = 0u64;
        let mut s3_guards = Vec::new();
        let mut seen = HashSet::new();

        for res in evicted_results {
            for out in &res.outputs {
                let digest = out.digest.as_str();
                if digest.is_empty() || !seen.insert(digest) {
                    continue;
                }
                if retained_digests.contains(digest) {
                    continue;
                }
                let _evict_guard = self
                    .pin_evict_gate
                    .write()
                    .expect("pin_evict_gate poisoned");
                if self.cas.is_pinned(digest) || self.is_session_s3_pinned(digest) {
                    continue;
                }
                match vis.remove_namespace_digest_if_linked_binary(namespace, digest) {
                    Ok(Some((size_bytes, is_now_unreferenced))) => {
                        reclaimed_bytes = reclaimed_bytes.saturating_add(size_bytes);
                        if is_now_unreferenced {
                            if self
                                .cas
                                .delete_if_unpinned_if(digest, || !vis.is_referenced(digest))
                            {
                                self.hot_cache.remove(digest);
                            }
                            if let Some(ref s3) = self.s3_cas
                                && s3.contains(digest)
                                && !self.is_session_s3_pinned(digest)
                                && !self.cas.is_pinned(digest)
                                && !vis.is_referenced(digest)
                            {
                                let claimed = self
                                    .s3_spill_inflight
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .insert(digest.to_string());
                                if claimed {
                                    let guard = S3InflightGuard {
                                        digest: digest.to_string(),
                                        inflight: Arc::clone(&self.s3_spill_inflight),
                                    };
                                    match s3.remove_digest(digest) {
                                        Ok(()) => s3_guards.push(guard),
                                        Err(err) => {
                                            drop(guard);
                                            tracing::warn!(
                                                namespace,
                                                %digest,
                                                error = %err,
                                                "failed to remove S3 CAS index entry during evicted binary blob reclamation"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            namespace,
                            %digest,
                            error = %err,
                            "failed to remove evicted binary blob from cas_visibility"
                        );
                    }
                }
            }
        }

        (reclaimed_bytes, s3_guards)
    }
}

pub(crate) fn extract_crate_name_from_execute_request(req: &ExecuteRequest) -> String {
    let mut args = req.normalized_args.iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        if arg == "--crate-name" {
            if let Some(val) = args.next()
                && !val.is_empty()
            {
                return val.clone();
            }
        } else if let Some(val) = arg.strip_prefix("--crate-name=")
            && !val.is_empty()
        {
            return val.to_string();
        }
    }
    for env in &req.normalized_env {
        if env.key == "CARGO_CRATE_NAME" && !env.value.is_empty() {
            return env.value.clone();
        }
    }
    if let Some(name) = req.crates_io_hints.first().map(|h| h.crate_name.as_str())
        && !name.is_empty()
    {
        return name.to_string();
    }
    String::new()
}

fn non_system_tenant(ns: &str) -> Option<String> {
    if ns.is_empty() || ns == PUBLIC_NAMESPACE || ns == LEGACY_NAMESPACE {
        None
    } else {
        Some(ns.to_string())
    }
}

fn build_admin_workers_locked(inner: &RegistryInner) -> (Vec<AdminWorkerSnapshot>, u64, u32) {
    let mut workers = Vec::with_capacity(inner.workers.len());
    let mut ready_occupied_slots = 0u64;
    let mut cluster_cores = 0u32;
    for w in inner.workers.values() {
        let occupied = worker_active_load(w);
        if !w.draining {
            ready_occupied_slots = ready_occupied_slots.saturating_add(occupied as u64);
            cluster_cores = cluster_cores.saturating_add(w.max_concurrent_jobs);
        }
        workers.push(AdminWorkerSnapshot {
            worker_id: w.worker_id.clone(),
            pool: w.tenant_pool.clone(),
            sandbox_mode: w.sandbox_mode.clone(),
            cpu_cores: w.cpu_cores,
            max_concurrent_jobs: w.max_concurrent_jobs,
            active_jobs: u32::try_from(w.active_jobs.len()).unwrap_or(u32::MAX),
            active_bitcode_tasks: u32::try_from(w.active_bitcode_tasks.len())
                .unwrap_or(u32::MAX),
            occupied_slots: u32::try_from(occupied).unwrap_or(u32::MAX),
            draining: w.draining,
            connected_at_unix_secs: w.connected_at_unix_secs,
            idle_since_unix_secs: w.idle_since_unix_secs.unwrap_or(0),
        });
    }
    workers.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));
    (workers, ready_occupied_slots, cluster_cores)
}

fn compute_dispatchable_wait_queue_depth_locked(inner: &RegistryInner) -> usize {
    let mut queued_by_ns: HashMap<&str, (usize, Option<u32>)> = HashMap::new();
    for waiter in inner.wait_queue.values() {
        let entry = queued_by_ns
            .entry(waiter.access.namespace.as_str())
            .or_insert((0, waiter.access.max_concurrent_jobs));
        entry.0 += 1;
        entry.1 = match (entry.1, waiter.access.max_concurrent_jobs) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
    }
    let mut dispatchable = 0usize;
    for (ns, (queued, cap_opt)) in queued_by_ns {
        let add = match cap_opt {
            Some(cap) => {
                let active = inner.tenant_active_jobs.get(ns).copied().unwrap_or(0);
                let remaining = (cap as usize).saturating_sub(active);
                queued.min(remaining)
            }
            None => queued,
        };
        dispatchable = dispatchable.saturating_add(add);
    }
    dispatchable
}

fn effective_advertised_burst_cores(
    configured: u32,
    cluster_cores: u32,
    slot_cap: Option<u32>,
) -> u32 {
    if configured == 0 || cluster_cores == 0 {
        return 0;
    }
    match slot_cap {
        Some(cap) => configured.min(cap),
        None => configured,
    }
}

fn ns_allows_pin_locked(
    leases: &SessionLeaseInner,
    namespace: &str,
    digest: &str,
    size_bytes: u64,
    max_ns_pin_bytes: Option<u64>,
) -> bool {
    let Some(cap) = max_ns_pin_bytes else {
        return true;
    };
    if leases
        .ns_pinned_blobs
        .get(namespace)
        .is_some_and(|m| m.contains_key(digest))
    {
        return true;
    }
    let current = leases.ns_pinned_bytes.get(namespace).copied().unwrap_or(0);
    current.saturating_add(size_bytes) <= cap
}

fn record_ns_pin_locked(
    leases: &mut SessionLeaseInner,
    namespace: &str,
    digest: &str,
    size_bytes: u64,
) {
    let ns_map = leases
        .ns_pinned_blobs
        .entry(namespace.to_string())
        .or_default();
    match ns_map.entry(digest.to_string()) {
        Entry::Occupied(mut occ) => {
            occ.get_mut().1 += 1;
        }
        Entry::Vacant(vac) => {
            vac.insert((size_bytes, 1));
            let total = leases
                .ns_pinned_bytes
                .entry(namespace.to_string())
                .or_insert(0);
            *total = total.saturating_add(size_bytes);
        }
    }
}

fn maybe_warn_session_pin_cap(
    leases: &mut SessionLeaseInner,
    now: Instant,
    session_id: &str,
    digest: &str,
    size_bytes: u64,
    cap_bytes: u64,
    is_ns_cap: bool,
) {
    let should_warn = leases
        .last_cap_warn
        .is_none_or(|prev| now.saturating_duration_since(prev) >= Duration::from_secs(30));
    if should_warn {
        leases.last_cap_warn = Some(now);
        tracing::warn!(
            session_id = %session_id,
            digest = %digest,
            size_bytes,
            total_pinned_bytes = leases.total_pinned_bytes,
            cap_bytes,
            is_ns_cap,
            "session CAS lease pin cap reached; leaving blob with grace TTL only"
        );
    }
}

fn record_s3_pin_locked(
    leases: &mut SessionLeaseInner,
    key: &(String, String),
    namespace: &str,
    digest: String,
    size_bytes: u64,
) -> bool {
    let inserted = leases
        .sessions
        .get_mut(key)
        .expect("checked above")
        .s3_digests
        .insert(digest.clone());
    if inserted {
        record_ns_pin_locked(leases, namespace, &digest, size_bytes);
        *leases.s3_pinned_digests.entry(digest).or_insert(0) += 1;
    }
    inserted
}

fn release_ns_pin_locked(leases: &mut SessionLeaseInner, namespace: &str, digest: &str) {
    if let Some(ns_map) = leases.ns_pinned_blobs.get_mut(namespace) {
        if let Some((size_bytes, ns_ref)) = ns_map.get_mut(digest) {
            *ns_ref = ns_ref.saturating_sub(1);
            if *ns_ref == 0 {
                let sz = *size_bytes;
                ns_map.remove(digest);
                if let Some(total) = leases.ns_pinned_bytes.get_mut(namespace) {
                    *total = total.saturating_sub(sz);
                    if *total == 0 {
                        leases.ns_pinned_bytes.remove(namespace);
                    }
                }
            }
        }
        if ns_map.is_empty() {
            leases.ns_pinned_blobs.remove(namespace);
        }
    }
}

fn release_s3_pin_locked(leases: &mut SessionLeaseInner, namespace: &str, digest: &str) {
    release_ns_pin_locked(leases, namespace, digest);
    if let Some(ref_count) = leases.s3_pinned_digests.get_mut(digest) {
        *ref_count = ref_count.saturating_sub(1);
        if *ref_count == 0 {
            leases.s3_pinned_digests.remove(digest);
        }
    }
}

fn release_local_pin_locked(
    leases: &mut SessionLeaseInner,
    namespace: &str,
    digest: &str,
    freed_guards: &mut Vec<PinnedSessionBlob>,
) {
    release_ns_pin_locked(leases, namespace, digest);
    if let Some(blob) = leases.pinned_blobs.get_mut(digest) {
        blob.ref_count = blob.ref_count.saturating_sub(1);
        if blob.ref_count == 0
            && let Some(removed_blob) = leases.pinned_blobs.remove(digest)
        {
            leases.total_pinned_bytes =
                leases.total_pinned_bytes.saturating_sub(removed_blob.size_bytes);
            freed_guards.push(removed_blob);
        }
    }
}

fn release_session_digests_locked(
    leases: &mut SessionLeaseInner,
    namespace: &str,
    removed: ActiveSessionLease,
    freed_guards: &mut Vec<PinnedSessionBlob>,
) {
    for digest in removed.s3_digests {
        release_s3_pin_locked(leases, namespace, &digest);
    }
    for digest in removed.digests {
        release_local_pin_locked(leases, namespace, &digest, freed_guards);
    }
}

fn glibc_at_least(worker: Option<&GlibcVersion>, client: Option<&GlibcVersion>) -> bool {
    match (worker, client) {
        (Some(w), Some(c)) => (w.major, w.minor) >= (c.major, c.minor),
        _ => false,
    }
}

fn glibc_at_most(worker: Option<&GlibcVersion>, max_glibc: Option<&GlibcVersion>) -> bool {
    match (worker, max_glibc) {
        (Some(w), Some(m)) => (w.major, w.minor) <= (m.major, m.minor),
        _ => false,
    }
}

const WORKER_RANK_DEFAULT_WALL_MS: f64 = 400.0;
const WORKER_RANK_LOAD_PENALTY: f64 = 0.5;
const WORKER_RANK_RTT_MULTIPLIER: f64 = 6.0;
pub(crate) const WARM_VM_AFFINITY_BONUS_MS: f64 = 50.0;

fn effective_worker_speed(speed_score: f64) -> f64 {
    if speed_score.is_finite() && speed_score > 0.0 {
        speed_score
    } else {
        1.0
    }
}

fn effective_worker_rtt_ms(rtt_ms: f64) -> f64 {
    if rtt_ms.is_finite() && rtt_ms > 0.0 {
        rtt_ms
    } else {
        0.0
    }
}

/// Converts a request's wall-clock `estimated_duration_ms` (measured at the best eligible
/// worker's speed) into unit-speed work milliseconds across `candidates`.
/// When `estimated_duration_ms == 0` (unknown crate), uses `WORKER_RANK_DEFAULT_WALL_MS`.
fn request_unit_work_ms(estimated_duration_ms: u64, candidates: &[&WorkerSessionEntry]) -> f64 {
    let max_speed = candidates
        .iter()
        .map(|w| effective_worker_speed(w.last_speed_score))
        .reduce(f64::max)
        .unwrap_or(1.0);
    let wall_ms = if estimated_duration_ms > 0 {
        estimated_duration_ms as f64
    } else {
        WORKER_RANK_DEFAULT_WALL_MS
    };
    wall_ms * max_speed
}

/// Predicted completion time in milliseconds (lower is better).
/// When `tenant_ns` is non-empty and the worker does NOT have that tenant warm,
/// adds `WARM_VM_AFFINITY_BONUS_MS` (50 ms cold-restore credit) so warm workers
/// beat otherwise-equal cold workers while preserving speed/RTT ranking between
/// two warm workers even for `< 50ms` crates.
fn predicted_worker_completion_ms(
    w: &WorkerSessionEntry,
    unit_work_ms: f64,
    active_jobs: usize,
    slot_cap: usize,
    tenant_ns: Option<&str>,
) -> f64 {
    let cap = slot_cap.max(1) as f64;
    let utilization = ((active_jobs as f64) / cap).clamp(0.0, 1.0);
    let load_factor = 1.0 + WORKER_RANK_LOAD_PENALTY * utilization;
    let speed = effective_worker_speed(w.last_speed_score);
    let rtt = effective_worker_rtt_ms(w.last_rtt_ms);
    let network_overhead_ms = rtt * WORKER_RANK_RTT_MULTIPLIER * (1.0 + utilization);
    let base_ms = network_overhead_ms + (unit_work_ms / speed) * load_factor;
    let cold_penalty = if tenant_ns
        .filter(|ns| !ns.is_empty())
        .is_some_and(|ns| !w.warm_tenants.contains(ns))
    {
        WARM_VM_AFFINITY_BONUS_MS
    } else {
        0.0
    };
    base_ms + cold_penalty
}

/// Orders `a` before `b` when `a` is a better candidate (lower predicted completion time,
/// then higher free slots, then `worker_id` asc).
fn cmp_single_job_worker(
    a: &WorkerSessionEntry,
    a_free: usize,
    b: &WorkerSessionEntry,
    b_free: usize,
    unit_work_ms: f64,
    tenant_ns: Option<&str>,
) -> std::cmp::Ordering {
    let a_cap = a.max_concurrent_jobs.max(1) as usize;
    let b_cap = b.max_concurrent_jobs.max(1) as usize;
    let a_active = a_cap.saturating_sub(a_free);
    let b_active = b_cap.saturating_sub(b_free);
    let pa = predicted_worker_completion_ms(a, unit_work_ms, a_active, a_cap, tenant_ns);
    let pb = predicted_worker_completion_ms(b, unit_work_ms, b_active, b_cap, tenant_ns);
    pa.total_cmp(&pb)
        .then_with(|| b_free.cmp(&a_free))
        .then_with(|| a.worker_id.cmp(&b.worker_id))
}

fn cmp_shard_worker(
    a: &WorkerSessionEntry,
    b: &WorkerSessionEntry,
    unit_work_ms: f64,
    tenant_ns: Option<&str>,
) -> std::cmp::Ordering {
    let a_cap = a.max_concurrent_jobs.min(a.cpu_cores).max(1) as usize;
    let b_cap = b.max_concurrent_jobs.min(b.cpu_cores).max(1) as usize;
    let a_load = worker_active_load(a);
    let b_load = worker_active_load(b);
    let a_free = a_cap.saturating_sub(a_load);
    let b_free = b_cap.saturating_sub(b_load);
    let pa = predicted_worker_completion_ms(a, unit_work_ms, a_load, a_cap, tenant_ns);
    let pb = predicted_worker_completion_ms(b, unit_work_ms, b_load, b_cap, tenant_ns);
    pa.total_cmp(&pb)
        .then_with(|| b_free.cmp(&a_free))
        .then_with(|| b.cpu_cores.cmp(&a.cpu_cores))
        .then_with(|| a.worker_id.cmp(&b.worker_id))
}

fn free_worker_slot_counts(
    workers: &HashMap<String, WorkerSessionEntry>,
    resume_waiters: &VecDeque<DtltoResumeWaiter>,
) -> HashMap<String, usize> {
    workers
        .iter()
        .filter_map(|(id, w)| {
            if w.draining {
                return None;
            }
            let pending = pending_resume_waiters_for_worker(resume_waiters, id);
            let free = (w.max_concurrent_jobs as usize)
                .saturating_sub(worker_active_load(w))
                .saturating_sub(pending);
            (free > 0).then(|| (id.clone(), free))
        })
        .collect()
}

fn reserve_waiter_slot(
    workers: &HashMap<String, WorkerSessionEntry>,
    free_counts: &mut HashMap<String, usize>,
    est_ms: u64,
    waiter: &QueuedWaiter,
) -> Option<String> {
    let matching: Vec<&WorkerSessionEntry> = workers
        .values()
        .filter(|w| {
            free_counts.get(&w.worker_id).copied().unwrap_or(0) > 0
                && waiter_matches_worker(waiter, w)
        })
        .collect();
    if matching.is_empty() {
        return None;
    }
    let unit_work_ms = request_unit_work_ms(est_ms, &matching);
    let prefer_larger_memory = matches!(
        &waiter.kind,
        WaiterKind::Rust(spec) if spec.min_job_memory_bytes > 0 || spec.prefer_high_memory
    );
    let chosen_id = matching
        .iter()
        .copied()
        .min_by(|a, b| {
            let mem_ord = if prefer_larger_memory {
                b.max_job_memory_bytes.cmp(&a.max_job_memory_bytes)
            } else {
                std::cmp::Ordering::Equal
            };
            mem_ord.then_with(|| {
                cmp_single_job_worker(
                    a,
                    free_counts[&a.worker_id],
                    b,
                    free_counts[&b.worker_id],
                    unit_work_ms,
                    Some(waiter.access.namespace.as_str()),
                )
            })
        })
        .map(|w| w.worker_id.clone())?;
    if let Some(free) = free_counts.get_mut(&chosen_id) {
        *free -= 1;
    }
    Some(chosen_id)
}

#[allow(clippy::too_many_arguments)]
fn toolchain_matches_spec(
    tc: &ToolchainInfo,
    rustc_release: &str,
    rustc_commit_hash: &str,
    host_triple: &str,
    llvm_version: &str,
    target_triple: &str,
    parsed_link_mode: crate::proto::LinkMode,
    requires_host_abi: bool,
    require_cgu_sharding: bool,
    require_cranelift: bool,
    require_bitcode_target_arch: Option<&str>,
    require_clippy: bool,
    require_rustdoc: bool,
    require_bundled_rust_lld: bool,
) -> bool {
    tc.commit_hash != "unknown"
        && tc.rustc_release == rustc_release
        && tc.commit_hash == rustc_commit_hash
        && (!requires_host_abi || tc.host_triple == host_triple)
        && (parsed_link_mode != crate::proto::LinkMode::WorkerNativeLibc
            || tc.host_triple == target_triple)
        && (parsed_link_mode != crate::proto::LinkMode::ClientVirtualSysroot
            || if require_bundled_rust_lld {
                !crate::worker::toolchain::is_darwin_target(target_triple)
                    && !crate::worker::toolchain::is_windows_msvc_target(target_triple)
                    && tc.supports_bundled_rust_lld
            } else if crate::worker::toolchain::is_darwin_target(target_triple) {
                tc.supports_darwin_lld_linking
            } else if crate::worker::toolchain::is_windows_msvc_target(target_triple) {
                tc.supports_msvc_lld_linking
            } else {
                tc.supports_sysroot_lld_linking
            })
        && tc.llvm_version == llvm_version
        && tc.target_triples.iter().any(|t| t == target_triple)
        && (!require_cgu_sharding || tc.cgu_sharding_supported)
        && (!require_cranelift || tc.cranelift_supported)
        && (!require_clippy || tc.clippy_supported)
        && (!require_rustdoc || tc.rustdoc_supported)
        && require_bitcode_target_arch.is_none_or(|arch| {
            tc.bitcode_sharding_supported && tc.llvm_targets.iter().any(|t| t == arch)
        })
}

fn worker_supports_parallel_frontend(
    worker: &WorkerSessionEntry,
    req: &ExecuteRequest,
    require_bitcode_target_arch: Option<&str>,
) -> bool {
    let Ok(parsed_link_mode) = crate::proto::LinkMode::try_from(req.link_mode) else {
        return false;
    };
    let requires_host_abi = request_requires_host_abi(req);
    let require_cranelift = request_requires_cranelift(req);
    let require_bundled_rust_lld = crate::action_key::request_requires_bundled_rust_lld(req);
    let matches = |tc: &&ToolchainInfo, require_host: bool| -> bool {
        toolchain_matches_spec(
            tc,
            &req.rustc_release,
            &req.rustc_commit_hash,
            &req.host_triple,
            &req.llvm_version,
            &req.target_triple,
            parsed_link_mode,
            require_host,
            false,
            require_cranelift,
            require_bitcode_target_arch,
            false,
            false,
            require_bundled_rust_lld,
        )
    };
    // Prefer exact host_triple match when present; fall back to cross-host match when
    // !requires_host_abi (mirroring worker::runner::find_matching_toolchain_inner).
    worker
        .toolchains
        .iter()
        .find(|tc| matches(tc, true))
        .or_else(|| {
            if requires_host_abi {
                None
            } else {
                worker.toolchains.iter().find(|tc| matches(tc, false))
            }
        })
        .is_some_and(|tc| tc.parallel_frontend_supported)
}

#[allow(clippy::too_many_arguments)]
fn worker_matches_spec(
    worker: &WorkerSessionEntry,
    rustc_release: &str,
    rustc_commit_hash: &str,
    host_triple: &str,
    llvm_version: &str,
    target_triple: &str,
    min_worker_glibc: Option<&GlibcVersion>,
    max_worker_glibc: Option<&GlibcVersion>,
    link_mode: i32,
    needs_glibc: bool,
    requires_host_abi: bool,
    requires_tree_bundles: bool,
    requires_manifest_dir_mount: bool,
    requires_out_dir_mount: bool,
    requires_workspace_layout: bool,
    requires_ws_manifest: bool,
    requires_real_ws_manifest: bool,
    requires_ws_extra_files: bool,
    require_cgu_sharding: bool,
    require_cranelift: bool,
    require_bitcode_target_arch: Option<&str>,
    require_darwin_dsymutil: bool,
    require_darwin_llvm_ar: bool,
    require_clippy: bool,
    require_rustdoc: bool,
    require_bundled_rust_lld: bool,
) -> bool {
    if worker.max_concurrent_jobs == 0 {
        return false;
    }
    if requires_tree_bundles && !worker.supports_tree_bundles {
        return false;
    }
    if requires_manifest_dir_mount && !worker.supports_manifest_dir_mount {
        return false;
    }
    if requires_out_dir_mount && !worker.supports_out_dir_mount {
        return false;
    }
    if requires_workspace_layout && !worker.supports_workspace_layout {
        return false;
    }
    if requires_ws_manifest && !worker.supports_ws_manifest {
        return false;
    }
    if requires_real_ws_manifest && !worker.supports_real_ws_manifest {
        return false;
    }
    if requires_ws_extra_files && !worker.supports_ws_extra_files {
        return false;
    }
    if (require_darwin_dsymutil && !worker.supports_darwin_dsymutil)
        || (require_darwin_llvm_ar && !worker.supports_darwin_llvm_ar)
    {
        return false;
    }
    if rustc_commit_hash == "unknown" || rustc_commit_hash.is_empty() {
        return false;
    }
    if require_bitcode_target_arch.is_some_and(str::is_empty) {
        return false;
    }
    if needs_glibc && !glibc_at_least(worker.glibc_version.as_ref(), min_worker_glibc) {
        return false;
    }
    let parsed_link_mode = match crate::proto::LinkMode::try_from(link_mode) {
        Ok(crate::proto::LinkMode::None) => crate::proto::LinkMode::None,
        Ok(crate::proto::LinkMode::WorkerNativeLibc) => {
            if !worker.supports_native_linking {
                return false;
            }
            if target_triple != host_triple {
                return false;
            }
            if !glibc_at_most(worker.glibc_version.as_ref(), max_worker_glibc) {
                return false;
            }
            crate::proto::LinkMode::WorkerNativeLibc
        }
        Ok(crate::proto::LinkMode::ClientVirtualSysroot) => {
            if !worker.supports_tree_bundles {
                return false;
            }
            crate::proto::LinkMode::ClientVirtualSysroot
        }
        Ok(crate::proto::LinkMode::SelfContained) => {
            if !worker.supports_self_contained_linking
                || !crate::worker::toolchain::is_self_contained_wasm_target(target_triple)
            {
                return false;
            }
            crate::proto::LinkMode::SelfContained
        }
        Err(_) => return false,
    };
    worker.toolchains.iter().any(|tc| {
        toolchain_matches_spec(
            tc,
            rustc_release,
            rustc_commit_hash,
            host_triple,
            llvm_version,
            target_triple,
            parsed_link_mode,
            requires_host_abi,
            require_cgu_sharding,
            require_cranelift,
            require_bitcode_target_arch,
            require_clippy,
            require_rustdoc,
            require_bundled_rust_lld,
        )
    })
}

fn worker_matches_bitcode_cgu(
    worker: &WorkerSessionEntry,
    commit_hash: &str,
    llvm_version: &str,
    target_arch: &str,
) -> bool {
    !commit_hash.is_empty()
        && commit_hash != "unknown"
        && !llvm_version.is_empty()
        && llvm_version != "unknown"
        && !target_arch.is_empty()
        && worker.toolchains.iter().any(|tc| {
            tc.bitcode_sharding_supported
                && tc.commit_hash == commit_hash
                && tc.llvm_version == llvm_version
                && tc.llvm_targets.iter().any(|t| t == target_arch)
        })
}

fn drain_worker_orphans_locked(
    inner: &mut RegistryInner,
    old: WorkerSessionEntry,
    job_senders: &mut Vec<mpsc::UnboundedSender<JobEvent>>,
    bitcode_orphans: &mut Vec<OrphanedBitcodeTask>,
    credits: &mut Vec<(String, u64)>,
    dtlto_cleanup: &mut DtltoCleanupWork,
) -> usize {
    if !old.active_jobs.is_empty()
        || !old.active_bitcode_tasks.is_empty()
        || !old.active_dtlto_tasks.is_empty()
    {
        inner.last_cluster_activity_unix_secs = current_unix_secs();
    }
    let session_id = old.session_id;
    let old_worker_id = old.worker_id.clone();
    inner.dtlto_resume_waiters.retain(|rw| {
        !(rw.worker_id == old_worker_id && rw.session_id == session_id)
    });
    for job_id in old.active_jobs {
        if let Some(existing) = inner.in_flight_jobs.get(&job_id)
            && existing.session_id == session_id
            && let Some(mut job) = inner.in_flight_jobs.remove(&job_id)
        {
            if let Some(credit) = dec_tenant_active(inner, &job.namespace, job.reserved_slots) {
                credits.push(credit);
            }
            cleanup_in_flight_job_dtlto_locked(inner, &job_id, &mut job, dtlto_cleanup, credits);
            job_senders.push(job.event_tx);
        }
    }
    for task_id in old.active_bitcode_tasks {
        if let Some(existing) = inner.bitcode_tasks.get(&task_id)
            && existing.session_id == session_id
            && let Some(task) = inner.bitcode_tasks.remove(&task_id)
        {
            if let Some(credit) = dec_tenant_active(inner, &task.namespace, 1) {
                credits.push(credit);
            }
            bitcode_orphans.push(OrphanedBitcodeTask {
                task_id,
                parent_job_id: task.parent_job_id,
                cgu_id: task.cgu_id,
                done_tx: task.done_tx,
            });
        }
    }
    let mut dtlto_orphan_count = 0usize;
    for task_id in old.active_dtlto_tasks {
        if let Some(existing) = inner.in_flight_dtlto_tasks.get(&task_id)
            && existing.session_id == session_id
            && let Some(mut task) = inner.in_flight_dtlto_tasks.remove(&task_id)
        {
            dtlto_orphan_count += 1;
            if let Some(credit) = dec_tenant_active(inner, &task.namespace, 1) {
                credits.push(credit);
            }
            if inner.dtlto_batches.contains_key(&task.batch_id) {
                if task.attempts < crate::dtlto_validate::DTLTO_MAX_PEER_ATTEMPTS {
                    task.excluded_workers.insert(old_worker_id.clone());
                    inner.dtlto_task_queue.push_back(QueuedDtltoTask {
                        batch_id: task.batch_id,
                        parent_job_id: task.parent_job_id,
                        job_spec: task.job_spec,
                        attempts: task.attempts,
                        required_min_memory_bytes: task.required_min_memory_bytes,
                        target_min_memory_bytes: task.target_min_memory_bytes,
                        excluded_workers: task.excluded_workers,
                        seq: task.seq,
                    });
                } else {
                    if let Some((leader_worker_id, leader_session_id)) = inner
                        .dtlto_batches
                        .get(&task.batch_id)
                        .map(|b| (b.leader_worker_id.clone(), b.leader_session_id))
                        && let Some(leader) = inner.workers.get(&leader_worker_id)
                        && leader.session_id == leader_session_id
                    {
                        let msg = CoordinatorToWorker {
                            msg: Some(coordinator_to_worker::Msg::ThinLtoJobResult(
                                ThinLtoJobResult {
                                    batch_id: task.batch_id.clone(),
                                    parent_job_id: task.parent_job_id.clone(),
                                    job_index: task.job_spec.job_index,
                                    compile_locally: true,
                                    obj_digest: String::new(),
                                    obj_raw_size: 0,
                                    obj_zstd_inline: Vec::new(),
                                    error: "peer worker disconnected".to_string(),
                                    from_cache: false,
                                },
                            )),
                        };
                        let _ = send_reliable_to_worker(leader, msg);
                    }
                    mark_dtlto_job_finished_locked(inner, &task.batch_id, dtlto_cleanup);
                }
            }
        }
    }
    dtlto_orphan_count
}

fn cancel_dtlto_batch_locked(
    inner: &mut RegistryInner,
    batch_id: &str,
    reason: &str,
    cleanup: &mut DtltoCleanupWork,
    credits: &mut Vec<(String, u64)>,
) {
    let Some(batch) = inner.dtlto_batches.remove(batch_id) else {
        return;
    };
    inner.dtlto_task_queue.retain(|t| t.batch_id != batch_id);
    let in_flight_ids: Vec<String> = inner
        .in_flight_dtlto_tasks
        .iter()
        .filter(|(_, t)| t.batch_id == batch_id)
        .map(|(id, _)| id.clone())
        .collect();
    let now_secs = current_unix_secs();
    if !in_flight_ids.is_empty() {
        inner.last_cluster_activity_unix_secs = now_secs;
    }
    for task_id in in_flight_ids {
        if let Some(task) = inner.in_flight_dtlto_tasks.remove(&task_id) {
            if let Some(credit) = dec_tenant_active(inner, &task.namespace, 1) {
                credits.push(credit);
            }
            if let Some(peer) = inner.workers.get_mut(&task.worker_id)
                && peer.session_id == task.session_id
            {
                peer.active_dtlto_tasks.remove(&task_id);
                refresh_worker_idle_locked(peer, now_secs);
                cleanup.cancel_peer_tasks.push((
                    task_id,
                    reason.to_string(),
                    peer.reliable_tx.clone(),
                    peer.tx.clone(),
                ));
            }
        }
    }
    for peer_token_id in batch.authorized_peer_tokens {
        cleanup
            .remove_worker_auths
            .push((peer_token_id, batch.unique_digests.clone()));
    }
    let pins: Vec<PinGuard> = batch.batch_pins.into_values().collect();
    if !pins.is_empty() || !batch.unique_digests.is_empty() {
        cleanup.transient_releases.push((pins, batch.unique_digests));
    }
}

fn cleanup_in_flight_job_dtlto_locked(
    inner: &mut RegistryInner,
    job_id: &str,
    job: &mut InFlightJob,
    cleanup: &mut DtltoCleanupWork,
    credits: &mut Vec<(String, u64)>,
) {
    let batch_ids: Vec<String> = inner
        .dtlto_batches
        .iter()
        .filter(|(_, b)| b.parent_job_id == job_id)
        .map(|(id, _)| id.clone())
        .collect();
    for batch_id in batch_ids {
        cancel_dtlto_batch_locked(
            inner,
            &batch_id,
            "parent link job ended",
            cleanup,
            credits,
        );
    }
    if !job.dtlto_output_pins.is_empty() {
        cleanup
            .drop_output_pins
            .append(&mut job.dtlto_output_pins);
    }
    if let Some(ref tok) = job.leader_token_id
        && !job.dtlto_leader_output_digests.is_empty()
    {
        cleanup.remove_worker_auths.push((
            tok.clone(),
            std::mem::take(&mut job.dtlto_leader_output_digests),
        ));
    }
}

fn mark_dtlto_job_finished_locked(
    inner: &mut RegistryInner,
    batch_id: &str,
    cleanup: &mut DtltoCleanupWork,
) {
    let finished = if let Some(batch) = inner.dtlto_batches.get_mut(batch_id) {
        batch.remaining_jobs = batch.remaining_jobs.saturating_sub(1);
        batch.remaining_jobs == 0
    } else {
        false
    };
    if finished && let Some(batch) = inner.dtlto_batches.remove(batch_id) {
        for peer_token_id in batch.authorized_peer_tokens {
            cleanup
                .remove_worker_auths
                .push((peer_token_id, batch.unique_digests.clone()));
        }
        let pins: Vec<PinGuard> = batch.batch_pins.into_values().collect();
        if !pins.is_empty() || !batch.unique_digests.is_empty() {
            cleanup.transient_releases.push((pins, batch.unique_digests));
        }
    }
}

fn worker_compatible_for_dtlto(
    w: &WorkerSessionEntry,
    batch: &DtltoBatchState,
    required_min_memory_bytes: u64,
) -> bool {
    if w.draining
        || w.max_concurrent_jobs == 0
        || w.sandbox_mode != crate::config::SANDBOX_MODE_LINUX_NS
    {
        return false;
    }
    if batch.require_microvm && !is_microvm_mode(&w.sandbox_mode) {
        return false;
    }
    if let Some(ref pools) = batch.allowed_pools
        && !pools.iter().any(|p| p == &w.tenant_pool)
    {
        return false;
    }
    let has_backend = w.dtlto_clang_backends.iter().any(|b| {
        b.llvm_major == batch.llvm_major
            && b.supported_targets.iter().any(|t| t == &batch.target_triple)
    });
    if !has_backend {
        return false;
    }
    required_min_memory_bytes == 0
        || w.max_job_memory_bytes == 0
        || w.max_job_memory_bytes >= required_min_memory_bytes
}

fn notify_worker_orphans(
    job_senders: Vec<mpsc::UnboundedSender<JobEvent>>,
    bitcode_orphans: Vec<OrphanedBitcodeTask>,
    reason: &str,
) {
    for event_tx in job_senders {
        let _ = event_tx.send(JobEvent::Failed(reason.to_string()));
    }
    for orphan in bitcode_orphans {
        let _ = orphan.done_tx.send(BitcodeCguDone {
            task_id: orphan.task_id,
            parent_job_id: orphan.parent_job_id,
            cgu_id: orphan.cgu_id,
            ok: false,
            error: reason.to_string(),
            ..Default::default()
        });
    }
}

fn matches_requirements(
    worker: &WorkerSessionEntry,
    req: &ExecuteRequest,
    needs_glibc: bool,
    requires_host_abi: bool,
    requires_tree_bundles: bool,
    require_cgu_sharding: bool,
    require_cranelift: bool,
) -> bool {
    let effective_min_glibc = req.min_worker_glibc.as_ref().or(req.client_glibc.as_ref());
    let requires_manifest_dir_mount = requested_manifest_dir_mount(req).is_some();
    let requires_out_dir_mount = requested_out_dir_mount(req).is_some();
    let requires_workspace_layout = canonical_ws_rel_dir(req).is_some();
    let requires_real_ws_manifest = crate::action_key::request_requires_real_ws_manifest(req);
    let requires_ws_manifest = request_has_ws_manifest(req) && !requires_real_ws_manifest;
    let requires_ws_extra_files = crate::action_key::request_has_ws_extra_files(req);
    let require_darwin_dsymutil = crate::action_key::request_requires_darwin_dsymutil(req);
    let require_clippy = request_requires_clippy(req);
    let require_rustdoc = request_requires_rustdoc(req);
    let require_bundled_rust_lld = crate::action_key::request_requires_bundled_rust_lld(req);
    worker_matches_spec(
        worker,
        &req.rustc_release,
        &req.rustc_commit_hash,
        &req.host_triple,
        &req.llvm_version,
        &req.target_triple,
        effective_min_glibc,
        req.max_worker_glibc.as_ref(),
        req.link_mode,
        needs_glibc,
        requires_host_abi,
        requires_tree_bundles,
        requires_manifest_dir_mount,
        requires_out_dir_mount,
        requires_workspace_layout,
        requires_ws_manifest,
        requires_real_ws_manifest,
        requires_ws_extra_files,
        require_cgu_sharding,
        require_cranelift,
        None,
        require_darwin_dsymutil,
        false,
        require_clippy,
        require_rustdoc,
        require_bundled_rust_lld,
    )
}

fn worker_supports_c_job(w: &WorkerSessionEntry, target_triple: &str, language: &str) -> bool {
    w.max_concurrent_jobs > 0
        && w.clang.as_ref().is_some_and(|c| {
            crate::coordinator::validate::clang_supports_target_lang(c, target_triple, language)
        })
}

fn allow_tenant_auto_install_locked(
    quota_map: &mut TenantAutoInstallQuotaMap,
    tenant_id: &str,
    tuple: TenantAutoInstallTuple,
    limit: u32,
    now: Instant,
) -> bool {
    if limit == 0 {
        return false;
    }
    let entries = quota_map.entry(tenant_id.to_string()).or_default();
    entries.retain(|(ts, _)| now.saturating_duration_since(*ts) < TENANT_AUTO_INSTALL_WINDOW);
    if entries.iter().any(|(_, k)| k == &tuple) {
        return true;
    }
    if entries.len() >= limit as usize {
        return false;
    }
    entries.push((now, tuple));
    true
}

fn worker_matches_access(w: &WorkerSessionEntry, access: &DispatchAccess) -> bool {
    (!access.require_sandboxed || is_sandboxed_mode(&w.sandbox_mode))
        && (!access.require_microvm || is_microvm_mode(&w.sandbox_mode))
        && access
            .allowed_pools
            .as_ref()
            .is_none_or(|pools| pools.iter().any(|p| p == &w.tenant_pool))
}

fn worker_eligible_for_auto_install(
    w: &WorkerSessionEntry,
    req: &ExecuteRequest,
    access: &DispatchAccess,
) -> bool {
    if w.draining || !w.auto_install_toolchains || !worker_matches_access(w, access) {
        return false;
    }
    let needs_glibc = request_needs_glibc(req);
    let requires_host_abi = request_requires_host_abi(req);
    let requires_tree_bundles = request_has_tree_bundles(req);
    let requires_manifest_dir_mount = requested_manifest_dir_mount(req).is_some();
    let requires_out_dir_mount = requested_out_dir_mount(req).is_some();
    let requires_workspace_layout = canonical_ws_rel_dir(req).is_some();
    let requires_real_ws_manifest = crate::action_key::request_requires_real_ws_manifest(req);
    let requires_ws_manifest = request_has_ws_manifest(req) && !requires_real_ws_manifest;
    let requires_ws_extra_files = crate::action_key::request_has_ws_extra_files(req);
    let require_rustdoc = request_requires_rustdoc(req);
    let effective_min_glibc = req.min_worker_glibc.as_ref().or(req.client_glibc.as_ref());
    let requires_darwin_dsymutil = crate::action_key::request_requires_darwin_dsymutil(req);

    if requires_tree_bundles && !w.supports_tree_bundles {
        return false;
    }
    if requires_manifest_dir_mount && !w.supports_manifest_dir_mount {
        return false;
    }
    if requires_out_dir_mount && !w.supports_out_dir_mount {
        return false;
    }
    if requires_workspace_layout && !w.supports_workspace_layout {
        return false;
    }
    if requires_ws_manifest && !w.supports_ws_manifest {
        return false;
    }
    if requires_real_ws_manifest && !w.supports_real_ws_manifest {
        return false;
    }
    if requires_ws_extra_files && !w.supports_ws_extra_files {
        return false;
    }
    if requires_darwin_dsymutil && !w.supports_darwin_dsymutil {
        return false;
    }
    if needs_glibc && !glibc_at_least(w.glibc_version.as_ref(), effective_min_glibc) {
        return false;
    }
    match crate::proto::LinkMode::try_from(req.link_mode) {
        Ok(crate::proto::LinkMode::None) => {}
        Ok(crate::proto::LinkMode::WorkerNativeLibc) => {
            if !w.supports_native_linking
                || req.target_triple != req.host_triple
                || !glibc_at_most(w.glibc_version.as_ref(), req.max_worker_glibc.as_ref())
            {
                return false;
            }
            if !w.toolchains.is_empty()
                && !w
                    .toolchains
                    .iter()
                    .any(|tc| tc.host_triple == req.target_triple)
            {
                return false;
            }
        }
        Ok(crate::proto::LinkMode::ClientVirtualSysroot) => {
            if !w.supports_tree_bundles {
                return false;
            }
            let require_bundled_rust_lld =
                crate::action_key::request_requires_bundled_rust_lld(req);
            let is_darwin = crate::worker::toolchain::is_darwin_target(&req.target_triple);
            let is_windows_msvc =
                crate::worker::toolchain::is_windows_msvc_target(&req.target_triple);
            if require_bundled_rust_lld && (is_darwin || is_windows_msvc) {
                return false;
            }
            if !w.toolchains.is_empty()
                && !w.toolchains.iter().any(|tc| {
                    if require_bundled_rust_lld {
                        tc.supports_bundled_rust_lld
                    } else if is_darwin {
                        tc.supports_darwin_lld_linking
                    } else if is_windows_msvc {
                        tc.supports_msvc_lld_linking
                    } else {
                        tc.supports_sysroot_lld_linking
                    }
                })
            {
                return false;
            }
        }
        Ok(crate::proto::LinkMode::SelfContained) => {
            if !w.supports_self_contained_linking
                || !crate::worker::toolchain::is_self_contained_wasm_target(&req.target_triple)
            {
                return false;
            }
        }
        Err(_) => return false,
    }
    if requires_host_abi
        && !w.toolchains.is_empty()
        && !w
            .toolchains
            .iter()
            .any(|tc| tc.host_triple == req.host_triple)
    {
        return false;
    }
    if require_rustdoc
        && !w.toolchains.is_empty()
        && !w.toolchains.iter().any(|tc| tc.rustdoc_supported)
    {
        return false;
    }
    true
}

fn worker_eligible_for_auto_install_spec(
    w: &WorkerSessionEntry,
    spec: &RustWaiterSpec,
    access: &DispatchAccess,
) -> bool {
    if w.draining || !w.auto_install_toolchains || !worker_matches_access(w, access) {
        return false;
    }
    if spec.min_job_memory_bytes > 0 && w.max_job_memory_bytes < spec.min_job_memory_bytes {
        return false;
    }
    if spec.requires_tree_bundles && !w.supports_tree_bundles {
        return false;
    }
    if spec.requires_manifest_dir_mount && !w.supports_manifest_dir_mount {
        return false;
    }
    if spec.requires_out_dir_mount && !w.supports_out_dir_mount {
        return false;
    }
    if spec.requires_workspace_layout && !w.supports_workspace_layout {
        return false;
    }
    if spec.requires_ws_manifest && !w.supports_ws_manifest {
        return false;
    }
    if spec.requires_real_ws_manifest && !w.supports_real_ws_manifest {
        return false;
    }
    if spec.requires_ws_extra_files && !w.supports_ws_extra_files {
        return false;
    }
    if spec.require_darwin_dsymutil && !w.supports_darwin_dsymutil {
        return false;
    }
    if spec.needs_glibc && !glibc_at_least(w.glibc_version.as_ref(), spec.min_worker_glibc.as_ref())
    {
        return false;
    }
    match crate::proto::LinkMode::try_from(spec.link_mode) {
        Ok(crate::proto::LinkMode::None) => {}
        Ok(crate::proto::LinkMode::WorkerNativeLibc) => {
            if !w.supports_native_linking
                || spec.target_triple != spec.host_triple
                || !glibc_at_most(w.glibc_version.as_ref(), spec.max_worker_glibc.as_ref())
            {
                return false;
            }
            if !w.toolchains.is_empty()
                && !w
                    .toolchains
                    .iter()
                    .any(|tc| tc.host_triple == spec.target_triple)
            {
                return false;
            }
        }
        Ok(crate::proto::LinkMode::ClientVirtualSysroot) => {
            if !w.supports_tree_bundles {
                return false;
            }
            let require_bundled_rust_lld = spec.require_bundled_rust_lld;
            let is_darwin = crate::worker::toolchain::is_darwin_target(&spec.target_triple);
            let is_windows_msvc =
                crate::worker::toolchain::is_windows_msvc_target(&spec.target_triple);
            if require_bundled_rust_lld && (is_darwin || is_windows_msvc) {
                return false;
            }
            if !w.toolchains.is_empty()
                && !w.toolchains.iter().any(|tc| {
                    if require_bundled_rust_lld {
                        tc.supports_bundled_rust_lld
                    } else if is_darwin {
                        tc.supports_darwin_lld_linking
                    } else if is_windows_msvc {
                        tc.supports_msvc_lld_linking
                    } else {
                        tc.supports_sysroot_lld_linking
                    }
                })
            {
                return false;
            }
        }
        Ok(crate::proto::LinkMode::SelfContained) => {
            if !w.supports_self_contained_linking
                || !crate::worker::toolchain::is_self_contained_wasm_target(&spec.target_triple)
            {
                return false;
            }
        }
        Err(_) => return false,
    }
    if spec.requires_host_abi
        && !w.toolchains.is_empty()
        && !w
            .toolchains
            .iter()
            .any(|tc| tc.host_triple == spec.host_triple)
    {
        return false;
    }
    if spec.require_rustdoc
        && !w.toolchains.is_empty()
        && !w.toolchains.iter().any(|tc| tc.rustdoc_supported)
    {
        return false;
    }
    true
}

fn waiter_matches_worker(waiter: &QueuedWaiter, worker: &WorkerSessionEntry) -> bool {
    if !worker_matches_access(worker, &waiter.access) {
        return false;
    }
    if waiter
        .exclude_worker_id
        .as_deref()
        .is_some_and(|ex| worker.worker_id == ex)
    {
        return false;
    }
    match &waiter.kind {
        WaiterKind::Rust(spec) => {
            (spec.min_job_memory_bytes == 0
                || worker.max_job_memory_bytes >= spec.min_job_memory_bytes)
                && worker_matches_spec(
                    worker,
                    &spec.rustc_release,
                    &spec.rustc_commit_hash,
                    &spec.host_triple,
                    &spec.llvm_version,
                    &spec.target_triple,
                    spec.min_worker_glibc.as_ref(),
                    spec.max_worker_glibc.as_ref(),
                    spec.link_mode,
                    spec.needs_glibc,
                    spec.requires_host_abi,
                    spec.requires_tree_bundles,
                    spec.requires_manifest_dir_mount,
                    spec.requires_out_dir_mount,
                    spec.requires_workspace_layout,
                    spec.requires_ws_manifest,
                    spec.requires_real_ws_manifest,
                    spec.requires_ws_extra_files,
                    false,
                    spec.require_cranelift,
                    None,
                    spec.require_darwin_dsymutil,
                    false,
                    spec.require_clippy,
                    spec.require_rustdoc,
                    spec.require_bundled_rust_lld,
                )
        }
        WaiterKind::C {
            target_triple,
            language,
        } => worker_supports_c_job(worker, target_triple, language),
    }
}

enum FairShareSimOutcome {
    NoWaiters,
    Won {
        free_counts: HashMap<String, usize>,
        remaining_keys: Vec<u64>,
        sim_active: HashMap<String, usize>,
    },
    Yielded {
        tenant_at_cap: bool,
    },
}

fn simulate_fair_share_for_candidate(
    workers: &HashMap<String, WorkerSessionEntry>,
    wait_queue: &BTreeMap<u64, QueuedWaiter>,
    tenant_active_jobs: &HashMap<String, usize>,
    resume_waiters: &VecDeque<DtltoResumeWaiter>,
    free_candidates: &[&WorkerSessionEntry],
    access: &DispatchAccess,
    clamped_est_ms: u64,
    waiter_guard: Option<&QueueWaiterGuard>,
) -> FairShareSimOutcome {
    if wait_queue.is_empty() {
        return FairShareSimOutcome::NoWaiters;
    }

    let mut free_counts = free_worker_slot_counts(workers, resume_waiters);
    let mut sim_active = tenant_active_jobs.clone();
    for rw in resume_waiters {
        if !rw.namespace.is_empty() {
            *sim_active.entry(rw.namespace.clone()).or_insert(0) += 1;
        }
    }
    let mut remaining_keys: Vec<u64> = wait_queue.keys().copied().collect();
    let virtual_pending = waiter_guard.is_none();
    let mut picked_self = false;

    loop {
        if free_counts.values().all(|&c| c == 0) {
            break;
        }

        enum SimWinner {
            Waiter(usize),
            VirtualSelf,
        }

        let mut best: Option<(SimWinner, &str, u32, u64, u64)> = None;

        for (idx, &k) in remaining_keys.iter().enumerate() {
            let w = &wait_queue[&k];
            let ns = w.access.namespace.as_str();
            let cap_ok = w
                .access
                .max_concurrent_jobs
                .is_none_or(|cap| sim_active.get(ns).copied().unwrap_or(0) < cap as usize);
            if !cap_ok {
                continue;
            }
            let has_free = workers.values().any(|worker| {
                free_counts.get(&worker.worker_id).copied().unwrap_or(0) > 0
                    && waiter_matches_worker(w, worker)
            });
            if !has_free {
                continue;
            }
            let cand = FairShareCandidateKey {
                namespace: ns,
                fair_share_weight: w.access.fair_share_weight,
                clamped_est_ms: w.clamped_est_ms,
                seq: w.seq,
            };
            let replace = match &best {
                None => true,
                Some(cur) => cmp_fair_share_candidate(
                    &sim_active,
                    cand,
                    FairShareCandidateKey {
                        namespace: cur.1,
                        fair_share_weight: cur.2,
                        clamped_est_ms: cur.3,
                        seq: cur.4,
                    },
                )
                .is_lt(),
            };
            if replace {
                best = Some((
                    SimWinner::Waiter(idx),
                    ns,
                    w.access.fair_share_weight,
                    w.clamped_est_ms,
                    w.seq,
                ));
            }
        }

        if virtual_pending {
            let ns = access.namespace.as_str();
            let cap_ok = access
                .max_concurrent_jobs
                .is_none_or(|cap| sim_active.get(ns).copied().unwrap_or(0) < cap as usize);
            let has_free = cap_ok
                && free_candidates
                    .iter()
                    .any(|w| free_counts.get(&w.worker_id).copied().unwrap_or(0) > 0);
            if has_free {
                let cand = FairShareCandidateKey {
                    namespace: ns,
                    fair_share_weight: access.fair_share_weight,
                    clamped_est_ms,
                    seq: u64::MAX,
                };
                let replace = match &best {
                    None => true,
                    Some(cur) => cmp_fair_share_candidate(
                        &sim_active,
                        cand,
                        FairShareCandidateKey {
                            namespace: cur.1,
                            fair_share_weight: cur.2,
                            clamped_est_ms: cur.3,
                            seq: cur.4,
                        },
                    )
                    .is_lt(),
                };
                if replace {
                    best = Some((
                        SimWinner::VirtualSelf,
                        ns,
                        access.fair_share_weight,
                        clamped_est_ms,
                        u64::MAX,
                    ));
                }
            }
        }

        let Some((winner, ..)) = best else {
            break;
        };

        match winner {
            SimWinner::VirtualSelf => {
                picked_self = true;
                break;
            }
            SimWinner::Waiter(idx) => {
                let key = remaining_keys.swap_remove(idx);
                if waiter_guard.is_some_and(|g| g.key == key) {
                    picked_self = true;
                    break;
                }
                let w = &wait_queue[&key];
                let _ = reserve_waiter_slot(workers, &mut free_counts, w.clamped_est_ms, w);
                if !w.access.namespace.is_empty() {
                    *sim_active.entry(w.access.namespace.clone()).or_insert(0) += 1;
                }
            }
        }
    }

    if !picked_self {
        let tenant_at_cap = access
            .max_concurrent_jobs
            .is_some_and(|cap| sim_active.get(&access.namespace).copied().unwrap_or(0) >= cap as usize);
        return FairShareSimOutcome::Yielded { tenant_at_cap };
    }

    FairShareSimOutcome::Won {
        free_counts,
        remaining_keys,
        sim_active,
    }
}

fn reset_waiter_woken_and_wake_locked(
    inner: &mut RegistryInner,
    waiter_guard: Option<&QueueWaiterGuard>,
) {
    if let Some(g) = waiter_guard
        && let Some(w) = inner.wait_queue.get_mut(&g.key)
    {
        w.woken = false;
    }
    wake_eligible_waiters_locked(inner);
}

fn tenant_active_for(inner: &RegistryInner, ns: &str) -> usize {
    if ns.is_empty() {
        0
    } else {
        inner.tenant_active_jobs.get(ns).copied().unwrap_or(0)
    }
}

fn release_job_slots_locked(
    inner: &mut RegistryInner,
    session_id: u64,
    job_id: &str,
    max_to_release: usize,
    max_cpu_slots_per_job: u32,
) -> usize {
    if max_to_release == 0 {
        return 0;
    }
    let Some(job) = inner.in_flight_jobs.get_mut(job_id) else {
        return 0;
    };
    if job.session_id != session_id {
        return 0;
    }
    let actual = max_to_release.min(job.reserved_slots.saturating_sub(1));
    if actual == 0 {
        return 0;
    }
    job.reserved_slots -= actual;
    job.early_release_extra_slots = job
        .early_release_extra_slots
        .min(job.reserved_slots.saturating_sub(1));
    let worker_id = job.worker_id.clone();
    let ns = job.namespace.clone();
    if let Some(worker) = inner.workers.get_mut(&worker_id)
        && worker.session_id == session_id
    {
        worker.last_heartbeat = Instant::now();
        if let Entry::Occupied(mut entry) = worker.reserved_extra_slots.entry(job_id.to_string()) {
            let new_val = entry.get().saturating_sub(actual);
            if new_val == 0 {
                entry.remove();
            } else {
                *entry.get_mut() = new_val;
            }
        }
    }
    let _ = dec_tenant_active(inner, &ns, actual);
    drain_dtlto_resume_waiters_locked(inner, max_cpu_slots_per_job);
    wake_eligible_waiters_locked(inner);
    actual
}

fn inc_tenant_active(inner: &mut RegistryInner, ns: &str, delta: usize) {
    if ns.is_empty() || delta == 0 {
        return;
    }
    let entry = inner.tenant_active_jobs.entry(ns.to_string()).or_insert(0);
    let prev = *entry;
    *entry += delta;
    if prev == 0 {
        inner
            .tenant_active_since
            .insert(ns.to_string(), Instant::now());
    }
}

fn dec_tenant_active(inner: &mut RegistryInner, ns: &str, delta: usize) -> Option<(String, u64)> {
    if ns.is_empty() || delta == 0 {
        return None;
    }
    if let Some(count) = inner.tenant_active_jobs.get_mut(ns) {
        *count = count.saturating_sub(delta);
        if *count == 0 {
            inner.tenant_active_jobs.remove(ns);
            if let Some(started) = inner.tenant_active_since.remove(ns) {
                let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                return Some((ns.to_string(), elapsed_ms));
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
struct FairShareCandidateKey<'a> {
    namespace: &'a str,
    fair_share_weight: u32,
    clamped_est_ms: u64,
    seq: u64,
}

fn cmp_fair_share_candidate(
    sim_active: &HashMap<String, usize>,
    a: FairShareCandidateKey<'_>,
    b: FairShareCandidateKey<'_>,
) -> std::cmp::Ordering {
    let a_act = sim_active.get(a.namespace).copied().unwrap_or(0) as u128;
    let b_act = sim_active.get(b.namespace).copied().unwrap_or(0) as u128;
    let a_w = a.fair_share_weight.max(1) as u128;
    let b_w = b.fair_share_weight.max(1) as u128;
    (a_act * b_w)
        .cmp(&(b_act * a_w))
        .then_with(|| b.clamped_est_ms.cmp(&a.clamped_est_ms))
        .then_with(|| a.seq.cmp(&b.seq))
}

fn remove_waiter_locked(inner: &mut RegistryInner, key: u64) -> Option<QueuedWaiter> {
    let removed = inner.wait_queue.remove(&key)?;
    if !removed.access.namespace.is_empty()
        && let Some(count) = inner
            .tenant_queued_waiters
            .get_mut(&removed.access.namespace)
    {
        *count = count.saturating_sub(1);
        if *count == 0 {
            inner
                .tenant_queued_waiters
                .remove(&removed.access.namespace);
        }
    }
    Some(removed)
}

fn drain_dtlto_resume_waiters_locked(inner: &mut RegistryInner, max_cpu_slots_per_job: u32) {
    if inner.dtlto_resume_waiters.is_empty() {
        return;
    }
    let mut pending = std::mem::take(&mut inner.dtlto_resume_waiters);
    let mut retained = VecDeque::new();
    let per_job_extra_cap = (max_cpu_slots_per_job.max(1) as usize).saturating_sub(1);

    while let Some(waiter) = pending.pop_front() {
        let Some((ns, tenant_cap, job_worker_id, job_session_id, reserved_slots)) = inner
            .in_flight_jobs
            .get(&waiter.job_id)
            .map(|j| {
                (
                    j.namespace.clone(),
                    j.tenant_max_concurrent_jobs,
                    j.worker_id.clone(),
                    j.session_id,
                    j.reserved_slots,
                )
            })
        else {
            continue;
        };
        if job_worker_id != waiter.worker_id
            || job_session_id != waiter.session_id
            || reserved_slots != 0
        {
            continue;
        }
        let Some((worker_free, cpu_cap, max_concurrent_jobs)) = inner
            .workers
            .get(&waiter.worker_id)
            .filter(|w| w.session_id == waiter.session_id)
            .map(|w| {
                let free = (w.max_concurrent_jobs as usize).saturating_sub(worker_active_load(w));
                let cap = if w.cpu_cores > 0 {
                    w.cpu_cores
                } else {
                    w.max_concurrent_jobs.max(1)
                };
                (free, cap, w.max_concurrent_jobs)
            })
        else {
            continue;
        };
        if max_concurrent_jobs == 0 || tenant_cap == Some(0) {
            continue;
        }
        let tenant_free = tenant_cap
            .map_or(usize::MAX, |c| (c as usize).saturating_sub(tenant_active_for(inner, &ns)));
        if worker_free == 0 || tenant_free == 0 {
            retained.push_back(waiter);
            continue;
        }
        let other_waiters_remain = !pending.is_empty() || !retained.is_empty();
        let extra = if other_waiters_remain || !inner.wait_queue.is_empty() {
            0
        } else {
            (waiter.desired_extra_slots as usize)
                .min(worker_free - 1)
                .min(tenant_free - 1)
                .min((cpu_cap as usize).saturating_sub(1))
                .min(per_job_extra_cap)
        };
        let granted_slots = 1 + extra;
        if let Some(job) = inner.in_flight_jobs.get_mut(&waiter.job_id) {
            job.reserved_slots = granted_slots;
        }
        if let Some(worker) = inner.workers.get_mut(&waiter.worker_id) {
            worker.parked_dtlto_leaders.remove(&waiter.job_id);
            if extra > 0 {
                worker
                    .reserved_extra_slots
                    .insert(waiter.job_id.clone(), extra);
            }
            worker.last_heartbeat = Instant::now();
            let msg = CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::DtltoLeaderResumeGrant(
                    DtltoLeaderResumeGrant {
                        job_id: waiter.job_id.clone(),
                        granted_slots: granted_slots as u32,
                    },
                )),
            };
            let _ = send_reliable_to_worker(worker, msg);
        }
        inc_tenant_active(inner, &ns, granted_slots);
    }
    inner.dtlto_resume_waiters = retained;
}

fn wake_eligible_waiters_locked(inner: &mut RegistryInner) {
    if inner.wait_queue.is_empty() {
        return;
    }

    // Pass 1: fast-fail disconnect wake — wake every waiter matching zero connected workers
    // regardless of tenant concurrency cap.
    let mut remaining_keys = Vec::with_capacity(inner.wait_queue.len());
    {
        let RegistryInner {
            workers,
            wait_queue,
            ..
        } = inner;
        for (&key, waiter) in wait_queue.iter_mut() {
            let any_matching_worker = workers.values().any(|w| waiter_matches_worker(waiter, w));
            if !any_matching_worker {
                if !waiter.woken {
                    waiter.woken = true;
                    waiter.notify.notify_one();
                }
            } else {
                remaining_keys.push(key);
            }
        }
    }

    if remaining_keys.is_empty() {
        return;
    }

    // Pass 2: weighted fair-share simulation (including already-woken waiters in slot/cap
    // reservation so a second wake cannot double-book slots or tenant concurrency caps).
    let mut free_counts = free_worker_slot_counts(&inner.workers, &inner.dtlto_resume_waiters);
    let mut sim_active = inner.tenant_active_jobs.clone();
    for rw in &inner.dtlto_resume_waiters {
        if !rw.namespace.is_empty() {
            *sim_active.entry(rw.namespace.clone()).or_insert(0) += 1;
        }
    }
    let RegistryInner {
        workers,
        wait_queue,
        ..
    } = inner;

    loop {
        if remaining_keys.is_empty() || free_counts.values().all(|&c| c == 0) {
            break;
        }

        let mut best_pos: Option<usize> = None;
        for (pos, &key) in remaining_keys.iter().enumerate() {
            let w = &wait_queue[&key];
            let ns = w.access.namespace.as_str();
            let cap_ok = w
                .access
                .max_concurrent_jobs
                .is_none_or(|cap| sim_active.get(ns).copied().unwrap_or(0) < cap as usize);
            if !cap_ok {
                continue;
            }
            let has_free = workers.values().any(|worker| {
                free_counts.get(&worker.worker_id).copied().unwrap_or(0) > 0
                    && waiter_matches_worker(w, worker)
            });
            if !has_free {
                continue;
            }
            let replace = match best_pos {
                None => true,
                Some(bpos) => {
                    let cur = &wait_queue[&remaining_keys[bpos]];
                    cmp_fair_share_candidate(
                        &sim_active,
                        FairShareCandidateKey {
                            namespace: ns,
                            fair_share_weight: w.access.fair_share_weight,
                            clamped_est_ms: w.clamped_est_ms,
                            seq: w.seq,
                        },
                        FairShareCandidateKey {
                            namespace: cur.access.namespace.as_str(),
                            fair_share_weight: cur.access.fair_share_weight,
                            clamped_est_ms: cur.clamped_est_ms,
                            seq: cur.seq,
                        },
                    )
                    .is_lt()
                }
            };
            if replace {
                best_pos = Some(pos);
            }
        }

        let Some(pos) = best_pos else {
            break;
        };
        let winner_key = remaining_keys.swap_remove(pos);
        let waiter = wait_queue.get_mut(&winner_key).expect("key from wait_queue");
        if reserve_waiter_slot(workers, &mut free_counts, waiter.clamped_est_ms, waiter).is_some() {
            if !waiter.access.namespace.is_empty() {
                *sim_active.entry(waiter.access.namespace.clone()).or_insert(0) += 1;
            }
            if !waiter.woken {
                waiter.woken = true;
                waiter.notify.notify_one();
            }
        }
    }
}

fn remove_waiter_and_maybe_wake(
    inner: &mut RegistryInner,
    waiter_guard: Option<&QueueWaiterGuard>,
) {
    if let Some(g) = waiter_guard
        && let Some(removed) = remove_waiter_locked(inner, g.key)
        && removed.woken
        && !inner.wait_queue.is_empty()
    {
        wake_eligible_waiters_locked(inner);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SANDBOX_MODE_LINUX_NS;
    use crate::proto::PROTOCOL_VERSION;
    use tempfile::TempDir;

    fn test_state() -> (TempDir, Arc<CoordinatorState>) {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        (dir, state)
    }

    fn sharding_toolchain(supported: bool) -> ToolchainInfo {
        ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "abcdef1234567890".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec!["aarch64-apple-darwin".to_string()],
            cgu_sharding_supported: supported,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        }
    }

    fn sharding_request() -> ExecuteRequest {
        ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: "1.99.0-nightly".to_string(),
            rustc_commit_hash: "abcdef1234567890".to_string(),
            rustc_commit_date: "2026-11-03".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            llvm_version: "21.1".to_string(),
            normalized_args: vec![
                "--crate-type".to_string(),
                "rlib".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            normalized_env: Vec::new(),
            input_manifest: Vec::new(),
            no_cache: false,
            client_glibc: None,
            local_idle_slots: 0,
            rustup_toolchain_hint: None,
            local_speed_score: 0.0,
            inline_inputs: Vec::new(),
            estimated_duration_ms: 5000,
            allow_cgu_sharding: true,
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
            real_ws_manifest_root: String::new(),
        }
    }

    fn register_test_worker(
        state: &CoordinatorState,
        worker_id: &str,
        cpu_cores: u32,
        max_concurrent_jobs: u32,
        speed_score: f64,
        cgu_sharding_supported: bool,
    ) -> (u64, mpsc::Receiver<Result<CoordinatorToWorker, Status>>) {
        let session_id = state.alloc_session_id();
        let (tx, rx) = mpsc::channel(32);
        let (shutdown_tx, _shutdown_rx) = oneshot::channel();
        state.register_worker(
            session_id,
            WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores,
                max_concurrent_jobs,
                toolchains: vec![sharding_toolchain(cgu_sharding_supported)],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            },
            tx,
            shutdown_tx,
        );
        (session_id, rx)
    }

    #[test]
    fn coordinator_sharded_assignment_respects_queue_budget_and_cgu_cap() {
        let (_dir, state) = test_state();
        let req = sharding_request();

        // 1. Two idle sharding-capable workers shard regardless of speed_score.
        let (s0, _rx0) = register_test_worker(&state, "w0", 4, 4, 10.0, true);
        let (s1, _rx1) = register_test_worker(&state, "w1", 4, 4, 5.0, true);

        // 2. Non-empty wait_queue blocks sharding (None).
        {
            let waiter = state.register_queue_waiter(&req, None);
            assert!(state.try_assign_sharded_job(&req, None).is_none());
            drop(waiter);
        }

        // 3. cgu_sharding_supported = false workers are excluded.
        let (s_no_cgu, _rx_no_cgu) = register_test_worker(&state, "w-nocgu", 8, 8, 20.0, false);
        let assigned = state
            .try_assign_sharded_job(&req, None)
            .expect("should shard across w0 and w1, ignoring w-nocgu");
        assert_eq!(assigned.shard_total, 2);
        assert_eq!(assigned.shards.len(), 2);
        assert_eq!(assigned.shards[0].worker_id, "w0");
        assert_eq!(assigned.shards[1].worker_id, "w1");
        assert_eq!(assigned.shards[0].job_id, assigned.parent_job_id);
        assert_ne!(assigned.shards[1].job_id, assigned.parent_job_id);

        state.finish_job(
            s0,
            &assigned.shards[0].job_id,
            JobEvent::Completed {
                result: ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: Vec::new(),
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                },
                inline_outputs: Vec::new(),
                duration_ms: 1200,
            },
        );
        state.finish_job(
            s1,
            &assigned.shards[1].job_id,
            JobEvent::ShardCompleted(ShardCompleted {
                job_id: assigned.shards[1].job_id.clone(),
                shard_index: 1,
                all_cgu_names: vec!["cgu0".to_string()],
                artifacts: Vec::new(),
                inline_outputs: Vec::new(),
                duration_ms: 900,
                env_dep_lines: Vec::new(),
            }),
        );
        state.unregister_worker_session("w-nocgu", s_no_cgu);

        // 4. explicit_codegen_units = Some(2) caps 4 idle workers to K = 2.
        let (s2, _rx2) = register_test_worker(&state, "w2", 4, 4, 8.0, true);
        let (s3, _rx3) = register_test_worker(&state, "w3", 4, 4, 9.0, true);
        let capped = state
            .try_assign_sharded_job(&req, Some(2))
            .expect("4 workers with cgu=2 should assign K=2");
        assert_eq!(capped.shard_total, 2);
        assert_eq!(capped.shards[0].worker_id, "w0");
        assert_eq!(capped.shards[1].worker_id, "w3");
        for shard in &capped.shards {
            let sid = match shard.worker_id.as_str() {
                "w0" => s0,
                "w3" => s3,
                other => panic!("unexpected shard worker {other}"),
            };
            state.finish_job(sid, &shard.job_id, JobEvent::Failed("cleanup".to_string()));
        }

        // 5. Worker budget cap (max_concurrent_jobs = 4, cpu_cores = 2, active_jobs.len() == 2)
        // excludes worker from sharding.
        state.unregister_worker_session("w1", s1);
        state.unregister_worker_session("w2", s2);
        state.unregister_worker_session("w3", s3);
        let (_s_cap, _rx_cap) = register_test_worker(&state, "w-capped", 2, 4, 10.0, true);
        {
            let mut inner = state.inner.lock().unwrap();
            let w = inner.workers.get_mut("w-capped").unwrap();
            w.active_jobs.insert("j1".to_string());
            w.active_jobs.insert("j2".to_string());
        }
        assert!(state.try_assign_sharded_job(&req, None).is_none());

        // Free one slot on w-capped (1/2) -> now 2 eligible workers -> Some(K=2).
        {
            let mut inner = state.inner.lock().unwrap();
            inner
                .workers
                .get_mut("w-capped")
                .unwrap()
                .active_jobs
                .remove("j2");
        }
        let ok = state
            .try_assign_sharded_job(&req, None)
            .expect("freeing one slot should allow sharding across w0 and w-capped");
        assert_eq!(ok.shard_total, 2);
    }

    #[test]
    fn coordinator_client_shards_respects_exclude_worker_and_caps() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.cgu_max_shards = 4; // remote cap = cgu_max_shards - 1 = 3
        let state = CoordinatorState::open(&cfg).unwrap();

        let mut req = sharding_request();
        req.local_speed_score = 10.0;

        // 1. exclude_worker_id skips co-located worker cleanly.
        let (s_local, _rx_local) = register_test_worker(&state, "w-local", 4, 4, 20.0, true);
        assert!(
            state
                .try_assign_client_shards(&req, Some("w-local"), 4, None)
                .is_none()
        );

        // 2. Any eligible idle remote worker is assigned without speed-floor rejection.
        let (s1, _rx1) = register_test_worker(&state, "w1", 4, 4, 5.0, true);
        let assigned = state
            .try_assign_client_shards(&req, Some("w-local"), 4, None)
            .expect("eligible idle worker w1 should be assigned");
        assert_eq!(assigned.shard_total, 2);
        assert_eq!(assigned.shards.len(), 1);
        assert_eq!(assigned.shards[0].shard_index, 1);
        assert_eq!(assigned.shards[0].worker_id, "w1");
        state.finish_job(
            s1,
            &assigned.shards[0].job_id,
            JobEvent::Failed("cleanup".to_string()),
        );

        // 3. Wait queue non-empty blocks client sharding.
        {
            let waiter = state.register_queue_waiter(&req, None);
            assert!(
                state
                    .try_assign_client_shards(&req, Some("w-local"), 4, None)
                    .is_none()
            );
            drop(waiter);
        }

        // 4. Add more workers to verify max_remote_shards, cgu_max_shards - 1, and explicit_codegen_units - 1.
        let (s2, _rx2) = register_test_worker(&state, "w2", 4, 4, 15.0, true);
        let (s3, _rx3) = register_test_worker(&state, "w3", 4, 4, 15.0, true);
        let (s4, _rx4) = register_test_worker(&state, "w4", 4, 4, 15.0, true);

        // 4 eligible remote workers (w1..w4), max_remote_shards = 10 -> capped by cgu_max_shards - 1 = 3.
        let cap_cgu_max = state
            .try_assign_client_shards(&req, Some("w-local"), 10, None)
            .expect("should assign up to cgu_max_shards - 1 = 3 remote shards");
        assert_eq!(cap_cgu_max.shard_total, 4);
        assert_eq!(cap_cgu_max.shards.len(), 3);
        assert_eq!(cap_cgu_max.shards[0].shard_index, 1);
        assert_eq!(cap_cgu_max.shards[1].shard_index, 2);
        assert_eq!(cap_cgu_max.shards[2].shard_index, 3);
        for shard in &cap_cgu_max.shards {
            let sid = match shard.worker_id.as_str() {
                "w1" => s1,
                "w2" => s2,
                "w3" => s3,
                "w4" => s4,
                other => panic!("unexpected worker {other}"),
            };
            state.finish_job(sid, &shard.job_id, JobEvent::Failed("cleanup".to_string()));
        }

        // max_remote_shards = 2 caps M = 2 (shard_total = 3).
        let cap_remote = state
            .try_assign_client_shards(&req, Some("w-local"), 2, None)
            .expect("should cap by max_remote_shards = 2");
        assert_eq!(cap_remote.shard_total, 3);
        assert_eq!(cap_remote.shards.len(), 2);
        for shard in &cap_remote.shards {
            let sid = match shard.worker_id.as_str() {
                "w1" => s1,
                "w2" => s2,
                "w3" => s3,
                "w4" => s4,
                other => panic!("unexpected worker {other}"),
            };
            state.finish_job(sid, &shard.job_id, JobEvent::Failed("cleanup".to_string()));
        }

        // explicit_codegen_units = Some(2) caps M = 1 (shard_total = 2); Some(1) -> None.
        assert!(
            state
                .try_assign_client_shards(&req, Some("w-local"), 4, Some(1))
                .is_none()
        );
        let cap_explicit = state
            .try_assign_client_shards(&req, Some("w-local"), 4, Some(2))
            .expect("explicit_codegen_units = 2 should cap to 1 remote shard");
        assert_eq!(cap_explicit.shard_total, 2);
        assert_eq!(cap_explicit.shards.len(), 1);
        for shard in &cap_explicit.shards {
            let sid = match shard.worker_id.as_str() {
                "w1" => s1,
                "w2" => s2,
                "w3" => s3,
                "w4" => s4,
                other => panic!("unexpected worker {other}"),
            };
            state.finish_job(sid, &shard.job_id, JobEvent::Failed("cleanup".to_string()));
        }

        // 5. Budget cap: active_jobs < min(max_concurrent_jobs, cpu_cores).
        state.unregister_worker_session("w1", s1);
        state.unregister_worker_session("w2", s2);
        state.unregister_worker_session("w3", s3);
        state.unregister_worker_session("w4", s4);
        state.unregister_worker_session("w-local", s_local);

        let (s_cap, _rx_cap) = register_test_worker(&state, "w-capped", 2, 4, 12.0, true);
        {
            let mut inner = state.inner.lock().unwrap();
            let w = inner.workers.get_mut("w-capped").unwrap();
            w.active_jobs.insert("j1".to_string());
            w.active_jobs.insert("j2".to_string());
        }
        assert!(
            state
                .try_assign_client_shards(&req, None, 2, None)
                .is_none()
        );
        {
            let mut inner = state.inner.lock().unwrap();
            inner
                .workers
                .get_mut("w-capped")
                .unwrap()
                .active_jobs
                .remove("j2");
        }
        let budget_ok = state
            .try_assign_client_shards(&req, None, 2, None)
            .expect("freeing slot under min(max_concurrent_jobs, cpu_cores) makes worker eligible");
        assert_eq!(budget_ok.shard_total, 2);
        state.finish_job(
            s_cap,
            &budget_ok.shards[0].job_id,
            JobEvent::Failed("cleanup".to_string()),
        );
    }

    #[test]
    fn coordinator_touch_worker_liveness_prevents_eviction() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.lease_ttl_secs = 2;
        let state = CoordinatorState::open(&cfg).unwrap();

        let (s_live, _rx_live) = register_test_worker(&state, "w-live", 4, 4, 10.0, true);
        let (_s_stale, _rx_stale) = register_test_worker(&state, "w-stale", 4, 4, 10.0, true);

        let (initial_live_hb, stale_hb) = {
            let inner = state.inner.lock().unwrap();
            (
                inner.workers["w-live"].last_heartbeat,
                inner.workers["w-stale"].last_heartbeat,
            )
        };

        std::thread::sleep(Duration::from_millis(30));

        // Stale session_id or unknown worker_id must be ignored.
        state.touch_worker_liveness("w-live", s_live + 999);
        state.touch_worker_liveness("w-unknown", s_live);
        assert_eq!(
            state.inner.lock().unwrap().workers["w-live"].last_heartbeat,
            initial_live_hb
        );

        // Matching session_id refreshes last_heartbeat.
        state.touch_worker_liveness("w-live", s_live);
        let refreshed_live_hb = state.inner.lock().unwrap().workers["w-live"].last_heartbeat;
        assert!(refreshed_live_hb > initial_live_hb);

        // At stale_hb + lease_ttl + 5ms, w-stale has expired while w-live survives.
        let check_now = stale_hb + Duration::from_secs(cfg.coordinator.lease_ttl_secs) + Duration::from_millis(5);
        let evicted = state.expire_stale_workers(check_now);
        assert_eq!(evicted, vec!["w-stale".to_string()]);
        let inner = state.inner.lock().unwrap();
        assert!(inner.workers.contains_key("w-live"));
        assert!(!inner.workers.contains_key("w-stale"));
    }

    #[test]
    fn coordinator_slot_pool_ranks_by_speed_and_rtt_without_local_override() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        // High-RTT / low-speed worker is never rejected by TryLocal while idle.
        let (s_wan, _rx_wan) = register_test_worker(&state, "w-wan", 4, 4, 1.0, true);
        state.update_heartbeat(
            "w-wan",
            s_wan,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 1.0,
                rtt_ms: 2_500.0,
                ping_seq: 0,
                warm_tenants: Vec::new(),
            },
        );
        let mut req = sharding_request();
        req.estimated_duration_ms = 50;
        req.local_idle_slots = 4;
        req.local_speed_score = 10.0;
        let j1 = match state.try_assign_job(&req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-wan");
                a.job_id
            }
            other => panic!("expected Assigned on w-wan, got {other:?}"),
        };

        // Add w-b (2 slots, speed=0.5, rtt=0.0ms): w-b wins jobs 2 and 3 over w-wan because
        // w-wan's 2500ms RTT yields 2556.25ms vs w-b's 100ms / 125ms.
        let (s_b, _rx_b) = register_test_worker(&state, "w-b", 2, 2, 0.5, true);
        let j2 = match state.try_assign_job(&req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-b");
                a.job_id
            }
            other => panic!("expected Assigned on w-b (lower predicted completion), got {other:?}"),
        };
        let j3 = match state.try_assign_job(&req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-b");
                a.job_id
            }
            other => panic!("expected Assigned on w-b (125ms < 2556.25ms), got {other:?}"),
        };

        // Once w-b is full (2/2), job 4 overflows back to w-wan.
        let j4 = match state.try_assign_job(&req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-wan");
                a.job_id
            }
            other => panic!("expected overflow Assigned on w-wan, got {other:?}"),
        };

        state.finish_job(s_wan, &j1, JobEvent::Failed("cleanup".to_string()));
        state.finish_job(s_b, &j2, JobEvent::Failed("cleanup".to_string()));
        state.finish_job(s_b, &j3, JobEvent::Failed("cleanup".to_string()));
        state.finish_job(s_wan, &j4, JobEvent::Failed("cleanup".to_string()));
    }

    fn register_test_worker_caps(
        state: &CoordinatorState,
        worker_id: &str,
        max_concurrent_jobs: u32,
        cgu_sharding_supported: bool,
        auto_install_toolchains: bool,
        supports_tree_bundles: bool,
    ) -> (u64, mpsc::Receiver<Result<CoordinatorToWorker, Status>>) {
        let session_id = state.alloc_session_id();
        let (tx, rx) = mpsc::channel(32);
        let (shutdown_tx, _shutdown_rx) = oneshot::channel();
        state.register_worker(
            session_id,
            WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores: max_concurrent_jobs,
                max_concurrent_jobs,
                toolchains: vec![sharding_toolchain(cgu_sharding_supported)],
                glibc_version: None,
                auto_install_toolchains,
                speed_score: 10.0,
                rtt_ms: 0.0,
                supports_tree_bundles,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            },
            tx,
            shutdown_tx,
        );
        (session_id, rx)
    }

    #[tokio::test]
    async fn coordinator_state_tree_bundle_filtering_assignment_wait_queue_and_auto_install() {
        use crate::proto::{InputFile, InputKind};

        let (_dir, state) = test_state();

        let (s_legacy, _rx_legacy) =
            register_test_worker_caps(&state, "w-legacy", 4, true, false, false);
        let (s_bundle, _rx_bundle) =
            register_test_worker_caps(&state, "w-bundle", 1, true, false, true);

        let status = state.cluster_status(None).unwrap();
        let legacy_summary = status
            .workers
            .iter()
            .find(|w| w.worker_id == "w-legacy")
            .unwrap();
        let bundle_summary = status
            .workers
            .iter()
            .find(|w| w.worker_id == "w-bundle")
            .unwrap();
        assert!(!legacy_summary.supports_tree_bundles);
        assert!(bundle_summary.supports_tree_bundles);

        let mut tree_req = sharding_request();
        tree_req.input_manifest = vec![InputFile {
            canonical_path: "src".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        }];

        let mut regular_req = sharding_request();
        regular_req.estimated_duration_ms = 100;
        regular_req.input_manifest = vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "b".repeat(64),
            symlink_target: String::new(),
        }];

        // 1. Direct assignment routes tree_req only to w-bundle; when w-bundle is busy,
        // tree_req gets Busy instead of falling back to idle w-legacy.
        let j_bundle = match state.try_assign_job(&tree_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-bundle");
                a.job_id
            }
            other => panic!("expected Assigned on w-bundle, got {other:?}"),
        };
        assert!(matches!(
            state.try_assign_job(&tree_req, None),
            AssignDecision::Busy
        ));

        // 2. wait_queue: queued tree_req waiter does not block regular_req from taking w-legacy,
        // ignores newly registered legacy workers, and wakes when w-bundle frees a slot.
        let waiter = state.register_queue_waiter(&tree_req, None);
        let j_reg = match state.try_assign_job(&regular_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-legacy");
                a.job_id
            }
            other => panic!("expected regular_req assigned on w-legacy, got {other:?}"),
        };
        state.finish_job(s_legacy, &j_reg, JobEvent::Failed("cleanup".to_string()));

        let (s_legacy2, _rx_legacy2) =
            register_test_worker_caps(&state, "w-legacy-2", 2, true, false, false);
        assert!(matches!(
            state.try_assign_job_for_waiter(&tree_req, None, Some(&waiter), true),
            AssignDecision::Busy
        ));
        state.unregister_worker_session("w-legacy-2", s_legacy2);

        let notified = waiter.notified_owned();
        state.finish_job(s_bundle, &j_bundle, JobEvent::Failed("cleanup".to_string()));
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("tree_req waiter must wake when w-bundle finishes");
        let j_bundle2 = match state.try_assign_job_for_waiter(&tree_req, None, Some(&waiter), true) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-bundle");
                a.job_id
            }
            other => panic!("expected woken tree_req assigned to w-bundle, got {other:?}"),
        };
        drop(waiter);
        state.finish_job(s_bundle, &j_bundle2, JobEvent::Failed("cleanup".to_string()));

        // 3. auto_install_targets: legacy auto-install worker is skipped for tree_req
        // (receiving regular_req only), while bundle-capable auto-install worker receives tree_req.
        let (s_inst_legacy, _rx_inst_legacy) =
            register_test_worker_caps(&state, "w-inst-legacy", 2, false, true, false);
        let mut missing_tc_tree = tree_req.clone();
        missing_tc_tree.target_triple = "x86_64-unknown-linux-gnu".to_string();
        let mut missing_tc_reg = regular_req.clone();
        missing_tc_reg.target_triple = "x86_64-unknown-linux-gnu".to_string();

        match state.try_assign_job(&missing_tc_tree, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert!(
                auto_install_targets.is_empty(),
                "legacy worker must not receive auto-install for TreeBundle request"
            ),
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }
        match state.try_assign_job(&missing_tc_reg, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert_eq!(auto_install_targets.len(), 1),
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }
        let (s_inst_bundle, _rx_inst_bundle) =
            register_test_worker_caps(&state, "w-inst-bundle", 2, false, true, true);
        match state.try_assign_job(&missing_tc_tree, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert_eq!(auto_install_targets.len(), 1),
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }
        state.unregister_worker_session("w-inst-legacy", s_inst_legacy);
        state.unregister_worker_session("w-inst-bundle", s_inst_bundle);

        // 4. Sharded rlib: with only 1 bundle worker (+1 legacy worker), tree_req cannot shard,
        // whereas regular_req can. Adding a second bundle worker shards tree_req across bundle workers only.
        assert!(state.try_assign_sharded_job(&tree_req, None).is_none());
        let reg_sharded = state
            .try_assign_sharded_job(&regular_req, None)
            .expect("regular_req should shard across w-bundle and w-legacy");
        assert_eq!(reg_sharded.shard_total, 2);
        for shard in &reg_sharded.shards {
            let sid = if shard.worker_id == "w-bundle" {
                s_bundle
            } else {
                s_legacy
            };
            state.finish_job(sid, &shard.job_id, JobEvent::Failed("cleanup".to_string()));
        }

        let (s_bundle2, _rx_bundle2) =
            register_test_worker_caps(&state, "w-bundle-2", 2, true, false, true);
        let tree_sharded = state
            .try_assign_sharded_job(&tree_req, None)
            .expect("tree_req should shard across w-bundle and w-bundle-2");
        assert_eq!(tree_sharded.shard_total, 2);
        let sharded_workers: HashSet<&str> = tree_sharded
            .shards
            .iter()
            .map(|s| s.worker_id.as_str())
            .collect();
        assert!(!sharded_workers.contains("w-legacy"));
        assert!(sharded_workers.contains("w-bundle"));
        assert!(sharded_workers.contains("w-bundle-2"));
        for shard in &tree_sharded.shards {
            let sid = if shard.worker_id == "w-bundle" {
                s_bundle
            } else {
                s_bundle2
            };
            state.finish_job(sid, &shard.job_id, JobEvent::Failed("cleanup".to_string()));
        }

        // 5. Client shards: exclude w-bundle; tree_req picks only w-bundle-2 (never w-legacy),
        // and returns None when only w-legacy remains while regular_req still assigns w-legacy.
        let tree_client_shards = state
            .try_assign_client_shards(&tree_req, Some("w-bundle"), 4, None)
            .expect("tree_req client shards should assign w-bundle-2");
        assert_eq!(tree_client_shards.shard_total, 2);
        assert_eq!(tree_client_shards.shards.len(), 1);
        assert_eq!(tree_client_shards.shards[0].worker_id, "w-bundle-2");
        state.finish_job(
            s_bundle2,
            &tree_client_shards.shards[0].job_id,
            JobEvent::Failed("cleanup".to_string()),
        );

        state.unregister_worker_session("w-bundle-2", s_bundle2);
        assert!(
            state
                .try_assign_client_shards(&tree_req, Some("w-bundle"), 4, None)
                .is_none()
        );
        let reg_client_shards = state
            .try_assign_client_shards(&regular_req, Some("w-bundle"), 4, None)
            .expect("regular_req client shards should still assign w-legacy");
        assert_eq!(reg_client_shards.shards[0].worker_id, "w-legacy");
        state.finish_job(
            s_legacy,
            &reg_client_shards.shards[0].job_id,
            JobEvent::Failed("cleanup".to_string()),
        );
    }

    #[test]
    fn cluster_status_reflects_crates_io_fetcher_state() {
        let (_dir, state_enabled) = test_state();
        assert!(
            state_enabled
                .cluster_status(None)
                .unwrap()
                .supports_crates_io_fetch
        );

        let dir_disabled = TempDir::new().unwrap();
        let mut cfg_disabled = Config {
            data_dir: Some(dir_disabled.path().to_path_buf()),
            ..Config::default()
        };
        cfg_disabled.coordinator.crates_io_fetch = false;
        let state_disabled = CoordinatorState::open(&cfg_disabled).unwrap();
        assert!(
            !state_disabled
                .cluster_status(None)
                .unwrap()
                .supports_crates_io_fetch
        );

        let dir_bad_url = TempDir::new().unwrap();
        let mut cfg_bad_url = Config {
            data_dir: Some(dir_bad_url.path().to_path_buf()),
            ..Config::default()
        };
        cfg_bad_url.coordinator.crates_io_base_url = "not-a-url".to_string();
        let state_bad_url = CoordinatorState::open(&cfg_bad_url).unwrap();
        assert!(
            !state_bad_url
                .cluster_status(None)
                .unwrap()
                .supports_crates_io_fetch
        );
    }

    #[test]
    fn coordinator_speed_rtt_ranking_prefers_fast_worker_for_heavy_and_low_rtt_for_tiny() {
        let (_dir, state) = test_state();
        let (s_x86, _rx_x86) = register_test_worker(&state, "w-x86", 10, 10, 5.94, true);
        state.update_heartbeat(
            "w-x86",
            s_x86,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 5.94,
                rtt_ms: 0.4,
                ping_seq: 0,
                warm_tenants: Vec::new(),
            },
        );
        let (s_arm, _rx_arm) = register_test_worker(&state, "w-arm", 10, 10, 9.37, true);
        state.update_heartbeat(
            "w-arm",
            s_arm,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 9.37,
                rtt_ms: 93.0,
                ping_seq: 0,
                warm_tenants: Vec::new(),
            },
        );

        let mut tiny_req = sharding_request();
        tiny_req.estimated_duration_ms = 50;
        let j_tiny = match state.try_assign_job(&tiny_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-x86");
                a.job_id
            }
            other => panic!("expected tiny crate assigned to w-x86, got {other:?}"),
        };

        let mut heavy_req = sharding_request();
        heavy_req.estimated_duration_ms = 5000;
        let j_heavy = match state.try_assign_job(&heavy_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-arm");
                a.job_id
            }
            other => panic!("expected heavy crate assigned to w-arm, got {other:?}"),
        };

        state.finish_job(s_x86, &j_tiny, JobEvent::Failed("cleanup".to_string()));
        state.finish_job(s_arm, &j_heavy, JobEvent::Failed("cleanup".to_string()));
    }

    #[test]
    fn coordinator_speed_rtt_ranking_avoids_high_rtt_worker_for_unknown_cold_crates() {
        let (_dir, state) = test_state();
        let (s_local, _rx_local) = register_test_worker(&state, "w-local", 10, 10, 5.0, true);
        state.update_heartbeat(
            "w-local",
            s_local,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 5.0,
                rtt_ms: 0.4,
                ping_seq: 0,
                warm_tenants: Vec::new(),
            },
        );
        let (s_wifi, _rx_wifi) = register_test_worker(&state, "w-wifi", 10, 10, 9.37, true);
        state.update_heartbeat(
            "w-wifi",
            s_wifi,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 9.37,
                rtt_ms: 80.0,
                ping_seq: 0,
                warm_tenants: Vec::new(),
            },
        );

        let mut unknown_req = sharding_request();
        unknown_req.estimated_duration_ms = 0;
        let j1 = match state.try_assign_job(&unknown_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(
                    a.worker_id, "w-local",
                    "unknown cold crate should prefer low-RTT local worker over 80ms high-RTT worker"
                );
                a.job_id
            }
            other => panic!("expected unknown crate assigned to w-local, got {other:?}"),
        };
        state.finish_job(s_local, &j1, JobEvent::Failed("cleanup".to_string()));

        // Same fast worker on low-RTT LAN (1ms) wins even for unknown crates.
        state.update_heartbeat(
            "w-wifi",
            s_wifi,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 9.37,
                rtt_ms: 1.0,
                ping_seq: 1,
                warm_tenants: Vec::new(),
            },
        );
        let j2 = match state.try_assign_job(&unknown_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(
                    a.worker_id, "w-wifi",
                    "fast worker on low-RTT LAN should win unknown crates"
                );
                a.job_id
            }
            other => panic!("expected unknown crate assigned to w-wifi on LAN, got {other:?}"),
        };
        state.finish_job(s_wifi, &j2, JobEvent::Failed("cleanup".to_string()));
    }

    #[test]
    fn coordinator_speed_ranking_spreads_parallel_wave_across_similar_speed_workers() {
        let (_dir, state) = test_state();
        let (s_a, _rx_a) = register_test_worker(&state, "w-a", 2, 2, 5.5, true);
        let (s_b, _rx_b) = register_test_worker(&state, "w-b", 2, 2, 6.0, true);

        let mut req = sharding_request();
        req.estimated_duration_ms = 1000;

        let j1 = match state.try_assign_job(&req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-b");
                a.job_id
            }
            other => panic!("expected job 1 on w-b, got {other:?}"),
        };
        let j2 = match state.try_assign_job(&req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-a");
                a.job_id
            }
            other => panic!("expected job 2 spread to w-a, got {other:?}"),
        };

        state.finish_job(s_b, &j1, JobEvent::Failed("cleanup".to_string()));
        state.finish_job(s_a, &j2, JobEvent::Failed("cleanup".to_string()));
    }

    #[test]
    fn coordinator_wait_queue_reservation_uses_speed_ranking_for_higher_priority_waiter() {
        let (_dir, state) = test_state();
        let (s_slow, _rx_slow) = register_test_worker(&state, "w-a-slow", 1, 1, 2.0, true);
        let (s_fast, _rx_fast) = register_test_worker(&state, "w-z-fast", 1, 1, 10.0, true);

        let mut req_hi = sharding_request();
        req_hi.estimated_duration_ms = 5000;
        let mut req_low = sharding_request();
        req_low.estimated_duration_ms = 100;

        // Fill both workers so a higher-priority waiter enters wait_queue.
        let j_init_fast = match state.try_assign_job(&req_low, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-z-fast");
                a.job_id
            }
            other => panic!("expected initial job on w-z-fast, got {other:?}"),
        };
        let j_init_slow = match state.try_assign_job(&req_low, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-a-slow");
                a.job_id
            }
            other => panic!("expected initial job on w-a-slow, got {other:?}"),
        };

        let waiter_hi = state.register_queue_waiter(&req_hi, None);

        // Free w-z-fast only: waiter_hi reserves it, so lower-priority req_low gets Busy.
        state.finish_job(s_fast, &j_init_fast, JobEvent::Failed("cleanup".to_string()));
        assert!(matches!(
            state.try_assign_job(&req_low, None),
            AssignDecision::Busy
        ));

        // Free w-a-slow too: waiter_hi reserves w-z-fast (10.0), leaving w-a-slow (2.0) for req_low.
        state.finish_job(s_slow, &j_init_slow, JobEvent::Failed("cleanup".to_string()));
        let j_low = match state.try_assign_job(&req_low, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-a-slow");
                a.job_id
            }
            other => panic!("expected req_low assigned to w-a-slow, got {other:?}"),
        };
        let j_hi = match state.try_assign_job_for_waiter(&req_hi, None, Some(&waiter_hi), true) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-z-fast");
                a.job_id
            }
            other => panic!("expected waiter_hi assigned to w-z-fast, got {other:?}"),
        };

        drop(waiter_hi);
        state.finish_job(s_slow, &j_low, JobEvent::Failed("cleanup".to_string()));
        state.finish_job(s_fast, &j_hi, JobEvent::Failed("cleanup".to_string()));
    }

    #[tokio::test]
    async fn live_upload_registry_ring_eviction_retry_override_and_abort_notification() {
        use crate::cas::encode_blob_chunks;
        use crate::proto::CHUNK_SIZE_BYTES;

        let total_size = 10 * 1024 * 1024;
        let mut raw = vec![0u8; total_size];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for chunk in raw.chunks_mut(8) {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }

        let digest = blake3::hash(&raw).to_hex().to_string();
        let chunks = encode_blob_chunks(&digest, &raw).unwrap();
        assert!(chunks.len() >= 10);
        assert_eq!(chunks[0].raw_len as usize, CHUNK_SIZE_BYTES);

        let registry = LiveUploadRegistry::default();
        let tmp1 = PathBuf::from("/tmp/fake-live-1.tmp");
        let mut c0 = chunks[0].clone();
        c0.session_id = "secret-session".to_string();
        let entry1 = registry.register(digest.clone(), total_size as u64, tmp1, c0);
        assert!(registry.verify_active(&digest, total_size as u64));
        assert!(!registry.verify_active(&digest, (total_size + 1) as u64));

        // Pushing >= 10 MiB incompressible chunks must evict old chunks to stay <= 8 MiB.
        let mut written = chunks[0].raw_len as u64;
        for chunk in chunks.iter().skip(1) {
            written += chunk.raw_len as u64;
            entry1.push_chunk(chunk.clone(), written);
        }

        {
            let inner = entry1.inner.lock().unwrap();
            assert!(
                inner.ring_bytes <= LIVE_UPLOAD_RING_MAX_BYTES,
                "ring_bytes {} exceeded limit {}",
                inner.ring_bytes,
                LIVE_UPLOAD_RING_MAX_BYTES
            );
            assert!(inner.ring_start_offset > 0);
            assert_eq!(inner.written_bytes, total_size as u64);
        }
        // Manual Debug must omit raw zstd_data payload bytes.
        let dbg_str = format!("{entry1:?} {registry:?}");
        assert!(!dbg_str.contains("zstd_data"));

        match entry1.poll_chunk_or_state(0, false, false) {
            LiveReadStep::FailoverToDisk {
                written_bytes,
                terminal,
            } => {
                assert_eq!(written_bytes, total_size as u64);
                assert!(terminal.is_none());
            }
            other => panic!("expected FailoverToDisk at offset 0, got {other:?}"),
        }

        // Duplicate digest registration: latest registration wins and old mark_aborted must not
        // remove the newer entry.
        let tmp2 = PathBuf::from("/tmp/fake-live-2.tmp");
        let entry2 = registry.register(digest.clone(), total_size as u64, tmp2, chunks[0].clone());
        assert_ne!(entry1.upload_id, entry2.upload_id);
        assert_eq!(registry.get(&digest).unwrap().upload_id, entry2.upload_id);

        // Waiter on entry2 wakes up when mark_aborted is called.
        let notified = entry2.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        assert!(matches!(
            entry2.poll_chunk_or_state(chunks[0].raw_len as u64, true, false),
            LiveReadStep::WaitForMore
        ));

        // Aborting entry1 does not remove entry2 from registry.
        entry1.mark_aborted(&registry, "stale upload".to_string());
        assert_eq!(registry.get(&digest).unwrap().upload_id, entry2.upload_id);
        assert!(registry.verify_active(&digest, total_size as u64));

        // Aborting entry2 wakes waiter and removes entry2 from registry.
        entry2.mark_aborted(&registry, "network reset".to_string());
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("reader should wake on mark_aborted");
        assert!(registry.get(&digest).is_none());
        assert!(!registry.verify_active(&digest, total_size as u64));
        match entry2.poll_chunk_or_state(chunks[0].raw_len as u64, true, false) {
            LiveReadStep::Aborted(reason) => assert_eq!(reason, "network reset"),
            other => panic!("expected Aborted, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bitcode_cgu_worker_matching_ignores_host_abi_glibc_and_respects_load_and_eviction() {
        use crate::proto::{InputFile, InputKind};

        let (_dir, state) = test_state();

        let commit = "abcdef1234567890".to_string();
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
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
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
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };

        let mut req = sharding_request();
        req.rustc_release = "1.99.0".to_string();
        req.rustc_commit_hash = commit.clone();
        req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        req.llvm_version = llvm_ver.clone();
        req.client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });
        req.input_manifest = vec![InputFile {
            canonical_path: "deps/libpm.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        }];

        // Only x86 Shard 0 worker connected -> no other bitcode CGU worker -> None.
        let s_x86 = state.alloc_session_id();
        let (x86_tx, _x86_rx) = mpsc::channel(32);
        let (x86_sd_tx, _x86_sd_rx) = oneshot::channel();
        state.register_worker(
            s_x86,
            WorkerRegister {
                worker_id: "w-x86".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![x86_tc],
                glibc_version: Some(GlibcVersion {
                    major: 2,
                    minor: 39,
                }),
                auto_install_toolchains: false,
                speed_score: 5.0,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            },
            x86_tx,
            x86_sd_tx,
        );
        assert!(state.try_assign_bitcode_shard0(&req).is_none());

        // Register aarch64 worker with max_concurrent_jobs = 2, cpu_cores = 1 -> slot_cap = 1,
        // glibc_version = None, host_triple = aarch64-unknown-linux-gnu.
        let s_arm = state.alloc_session_id();
        let (arm_tx, _arm_rx) = mpsc::channel(32);
        let (arm_sd_tx, _arm_sd_rx) = oneshot::channel();
        state.register_worker(
            s_arm,
            WorkerRegister {
                worker_id: "w-arm".to_string(),
                cpu_cores: 1,
                max_concurrent_jobs: 2,
                toolchains: vec![arm_tc.clone()],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 10.0,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            },
            arm_tx,
            arm_sd_tx,
        );

        let shard0 = state
            .try_assign_bitcode_shard0(&req)
            .expect("x86 worker should be chosen for Shard 0 even with proc-macro .so");
        assert_eq!(shard0.worker_id, "w-x86");

        let mut emit_rx = state.register_bitcode_parent(shard0.job_id.clone());
        let emit = BitcodeCguEmit {
            parent_job_id: shard0.job_id.clone(),
            cgu_id: "cgu.0".to_string(),
            bc_digest: "b".repeat(64),
            bc_raw_size: 10,
            bc_zstd_inline: vec![1, 2, 3],
        };
        // Wrong session must not deliver emit.
        state.deliver_bitcode_cgu_emit(s_x86 + 999, emit.clone());
        assert!(emit_rx.try_recv().is_err());
        // Valid session delivers emit.
        state.deliver_bitcode_cgu_emit(s_x86, emit);
        assert_eq!(emit_rx.try_recv().unwrap().cgu_id, "cgu.0");

        // Assign CGU task to aarch64 worker (ignoring host_triple / glibc / target_triples).
        let assigned1 = state
            .try_assign_bitcode_cgu_task(
                &shard0.job_id,
                "cgu.0",
                &shard0.worker_id,
                None,
                &commit,
                &llvm_ver,
                "x86_64",
            )
            .expect("aarch64 worker should accept x86_64 bitcode CGU task");
        assert_eq!(assigned1.worker_id, "w-arm");

        // Active bitcode task counts against slot_cap (1) and cluster_status.
        assert!(
            state
                .try_assign_bitcode_cgu_task(
                    &shard0.job_id,
                    "cgu.1",
                    &shard0.worker_id,
                    None,
                    &commit,
                    &llvm_ver,
                    "x86_64",
                )
                .is_none(),
            "slot_cap = min(max_concurrent_jobs=2, cpu_cores=1) = 1 must block second task"
        );
        let status = state.cluster_status(None).unwrap();
        assert_eq!(status.total_active_jobs, 2); // 1 Shard 0 job + 1 bitcode task
        let arm_summary = status
            .workers
            .iter()
            .find(|w| w.worker_id == "w-arm")
            .unwrap();
        assert_eq!(arm_summary.active_jobs, 1);

        // Unregistering worker immediately fails in-flight done_rx.
        state.unregister_worker_session("w-arm", s_arm);
        let done_ev = assigned1
            .done_rx
            .await
            .expect("done_rx should receive failure on unregister");
        assert!(!done_ev.ok);
        assert_eq!(done_ev.cgu_id, "cgu.0");
        assert!(done_ev.error.contains("disconnected"));

        // Re-register w-arm and verify cleanup_bitcode_parent_and_tasks prevents further assignments.
        let s_arm2 = state.alloc_session_id();
        let (arm_tx2, mut arm_rx2) = mpsc::channel(32);
        let (arm_sd_tx2, _arm_sd_rx2) = oneshot::channel();
        state.register_worker(
            s_arm2,
            WorkerRegister {
                worker_id: "w-arm".to_string(),
                cpu_cores: 2,
                max_concurrent_jobs: 2,
                toolchains: vec![arm_tc],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 10.0,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            },
            arm_tx2,
            arm_sd_tx2,
        );
        let assigned2 = state
            .try_assign_bitcode_cgu_task(
                &shard0.job_id,
                "cgu.1",
                &shard0.worker_id,
                None,
                &commit,
                &llvm_ver,
                "x86_64",
            )
            .expect("re-registered w-arm should accept task");
        state.cleanup_bitcode_parent_and_tasks(&shard0.job_id, "parent finished");
        assert!(
            state
                .try_assign_bitcode_cgu_task(
                    &shard0.job_id,
                    "cgu.2",
                    &shard0.worker_id,
                    None,
                    &commit,
                    &llvm_ver,
                    "x86_64",
                )
                .is_none(),
            "cleanup must block any subsequent CGU task assignment for the parent"
        );
        let cancel_msg = arm_rx2.try_recv().unwrap().unwrap();
        match cancel_msg.msg {
            Some(coordinator_to_worker::Msg::CancelJob(c)) => {
                assert_eq!(c.job_id, assigned2.task_id);
                assert_eq!(c.reason, "parent finished");
            }
            other => panic!("expected CancelJob, got {other:?}"),
        }
        assert!(assigned2.done_rx.await.is_err());

        // Cleanup shard0 job.
        state.finish_job(s_x86, &shard0.job_id, JobEvent::Failed("done".to_string()));
    }

    #[test]
    fn register_worker_rotates_direct_fetch_secret_validates_url_and_mints_session_scoped_hints() {
        use crate::direct_fetch::{current_unix_secs, verify_direct_fetch_token};

        let (_dir, state) = test_state();
        let make_reg = |url: &str| WorkerRegister {
            worker_id: "w-direct".to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains: vec![sharding_toolchain(false)],
            glibc_version: None,
            auto_install_toolchains: false,
            speed_score: 10.0,
            rtt_ms: 0.0,
            supports_tree_bundles: false,
            supports_native_linking: false,
            cas_advertise_url: url.to_string(),
            supports_conditional_overlapped_upload: false,
            ..Default::default()
        };

        // 1. Valid advertise URL mints a 32-byte secret and session-scoped verifiable hints.
        let s1 = state.alloc_session_id();
        let (tx1, _rx1) = mpsc::channel(8);
        let (sd_tx1, _sd_rx1) = oneshot::channel();
        let secret1 = state
            .register_worker(s1, make_reg("http://192.168.1.50:9900/"), tx1, sd_tx1)
            .expect("valid cas_advertise_url must mint secret");
        assert_eq!(secret1.as_bytes().len(), 32);

        let d_stub = "a".repeat(64);
        let d_skip = "b".repeat(64);
        let d_keep = "c".repeat(64);
        let outputs = vec![
            OutputFile {
                rel_path: "libfoo.rlib".to_string(),
                digest: d_stub.clone(),
                size_bytes: 1024,
                is_executable: false,
            },
            OutputFile {
                rel_path: "libfoo.d".to_string(),
                digest: d_skip.clone(),
                size_bytes: 2048,
                is_executable: false,
            },
            OutputFile {
                rel_path: "bin_app".to_string(),
                digest: d_keep.clone(),
                size_bytes: 4096,
                is_executable: true,
            },
            // Duplicate digest of d_stub under a non-stub path: must still get a hint because
            // stub skipping happens before inserting into `seen`.
            OutputFile {
                rel_path: "libfoo_copy.a".to_string(),
                digest: d_stub.clone(),
                size_bytes: 1024,
                is_executable: false,
            },
            // Duplicate digest of d_keep: deduped.
            OutputFile {
                rel_path: "bin_app_dup".to_string(),
                digest: d_keep.clone(),
                size_bytes: 4096,
                is_executable: true,
            },
        ];
        let mut skip = HashSet::new();
        skip.insert(d_skip);

        let hints = state.mint_direct_blob_hints("w-direct", s1, &outputs, &skip, true);
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].digest, d_keep);
        assert_eq!(hints[0].url, "http://192.168.1.50:9900");
        assert!(verify_direct_fetch_token(
            secret1.as_bytes(),
            "w-direct",
            &d_keep,
            &hints[0].token,
            current_unix_secs(),
        ));
        assert_eq!(hints[1].digest, d_stub);
        assert!(verify_direct_fetch_token(
            secret1.as_bytes(),
            "w-direct",
            &d_stub,
            &hints[1].token,
            current_unix_secs(),
        ));

        // 2. Re-registration rotates the secret and invalidates stale session_id hint minting.
        let s2 = state.alloc_session_id();
        let (tx2, _rx2) = mpsc::channel(8);
        let (sd_tx2, _sd_rx2) = oneshot::channel();
        let secret2 = state
            .register_worker(s2, make_reg("https://10.0.0.2:8443"), tx2, sd_tx2)
            .expect("re-register with valid URL must mint rotated secret");
        assert_ne!(secret1.as_bytes(), secret2.as_bytes());
        assert!(
            state
                .mint_direct_blob_hints("w-direct", s1, &outputs, &HashSet::new(), false)
                .is_empty(),
            "stale session_id must not mint hints"
        );
        let hints2 = state.mint_direct_blob_hints("w-direct", s2, &outputs, &HashSet::new(), false);
        assert!(!hints2.is_empty());
        assert!(verify_direct_fetch_token(
            secret2.as_bytes(),
            "w-direct",
            &hints2[0].digest,
            &hints2[0].token,
            current_unix_secs(),
        ));
        assert!(!verify_direct_fetch_token(
            secret1.as_bytes(),
            "w-direct",
            &hints2[0].digest,
            &hints2[0].token,
            current_unix_secs(),
        ));

        // 3. Invalid SSRF URL disables direct fetch without failing registration.
        let s3 = state.alloc_session_id();
        let (tx3, _rx3) = mpsc::channel(8);
        let (sd_tx3, _sd_rx3) = oneshot::channel();
        let secret3 = state.register_worker(
            s3,
            make_reg("http://user:pass@127.0.0.1:9900/bad"),
            tx3,
            sd_tx3,
        );
        assert!(secret3.is_none());
        assert!(
            state
                .mint_direct_blob_hints("w-direct", s3, &outputs, &HashSet::new(), false)
                .is_empty(),
            "invalid cas_advertise_url must disable direct fetch hints"
        );
        assert_eq!(state.cluster_status(None).unwrap().workers.len(), 1);
    }

    #[test]
    fn should_try_bitcode_sharding_cold_heuristics_and_measured_precedence() {
        let mut cfg = CoordinatorConfig::default();
        let mut req = sharding_request();
        req.estimated_duration_ms = 0;
        req.is_workspace_crate = true;
        req.source_bytes = 64 * 1024 - 1;
        assert!(!should_try_bitcode_sharding(&cfg, &req));

        req.source_bytes = 64 * 1024;
        assert!(should_try_bitcode_sharding(&cfg, &req));

        req.is_workspace_crate = false;
        req.source_bytes = 512 * 1024 - 1;
        assert!(!should_try_bitcode_sharding(&cfg, &req));

        req.source_bytes = 512 * 1024;
        assert!(should_try_bitcode_sharding(&cfg, &req));

        // Measured duration takes precedence over cold source_bytes heuristic.
        req.is_workspace_crate = true;
        req.source_bytes = 1024 * 1024;
        req.estimated_duration_ms = 500;
        assert!(!should_try_bitcode_sharding(&cfg, &req));
        req.estimated_duration_ms = 2000;
        assert!(should_try_bitcode_sharding(&cfg, &req));

        // Threshold 0 disables the corresponding cold arm.
        req.estimated_duration_ms = 0;
        req.source_bytes = 128 * 1024;
        cfg.cold_shard_min_workspace_source_bytes = 0;
        assert!(!should_try_bitcode_sharding(&cfg, &req));
        req.source_bytes = 1024 * 1024;
        cfg.cold_shard_min_registry_source_bytes = 0;
        assert!(!should_try_bitcode_sharding(&cfg, &req));

        // cgu_shard_min_duration_ms == 0 always enables sharding.
        cfg.cgu_shard_min_duration_ms = 0;
        req.source_bytes = 0;
        req.is_workspace_crate = false;
        assert!(should_try_bitcode_sharding(&cfg, &req));
    }

    #[tokio::test]
    async fn parallel_frontend_reserves_extra_slots_and_releases_on_pipelined_metadata_and_bitcode_emit() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.parallel_frontend_threads = 6;
        let state = CoordinatorState::open(&cfg).unwrap();

        let mut tc = sharding_toolchain(true);
        tc.bitcode_sharding_supported = true;
        tc.llvm_targets = vec!["aarch64".to_string()];
        tc.parallel_frontend_supported = true;

        let sid = state.alloc_session_id();
        let (tx, _rx) = mpsc::channel(32);
        let (sd_tx, _sd_rx) = oneshot::channel();
        // cpu_cores=4, max_concurrent_jobs=6 -> k clamped by cpu_cores to 4 (reserves 3 extra slots).
        state.register_worker(
            sid,
            WorkerRegister {
                worker_id: "w-pf".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 6,
                toolchains: vec![tc.clone()],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 10.0,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                supports_darwin_llvm_ar: true,
                ..Default::default()
            },
            tx,
            sd_tx,
        );

        let mut heavy_req = sharding_request();
        heavy_req.estimated_duration_ms = 0;
        heavy_req.is_workspace_crate = true;
        heavy_req.source_bytes = 128 * 1024;
        heavy_req.parallel_frontend_threads = 4;
        heavy_req.normalized_args = vec!["-C".to_string(), "codegen-units=1".to_string()];

        // Multi-CGU heavy job holds codegen slots past emit_pipelined_metadata.
        let mut multi_cgu_req = sharding_request();
        multi_cgu_req.estimated_duration_ms = 0;
        multi_cgu_req.is_workspace_crate = true;
        multi_cgu_req.source_bytes = 128 * 1024;
        multi_cgu_req.parallel_frontend_threads = 4;
        multi_cgu_req.normalized_args = vec!["-C".to_string(), "codegen-units=4".to_string()];
        let j_multi = match state.try_assign_job(&multi_cgu_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.cpu_slots, 4);
                assert_eq!(a.parallel_frontend_threads, 4);
                a.job_id
            }
            other => panic!("expected Assigned, got {other:?}"),
        };
        state.emit_pipelined_metadata(
            sid,
            JobPipelinedMetadata {
                job_id: j_multi.clone(),
                metadata: None,
                json_artifact_line: Vec::new(),
                inline_blob: None,
            },
        );
        {
            let inner = state.inner.lock().unwrap();
            let w = &inner.workers["w-pf"];
            assert_eq!(w.reserved_extra_slots.get(&j_multi).copied(), Some(3));
            assert_eq!(worker_active_load(w), 4);
        }
        state.finish_job(sid, &j_multi, JobEvent::Failed("done".to_string()));

        // Higher-priority queued waiter reserves 1 slot, leaving 5 free slots (then cpu_cap=4).
        let waiter = state.register_queue_waiter(&sharding_request(), None);
        let j1 = match state.try_assign_job(&heavy_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.parallel_frontend_threads, 4);
                assert_eq!(a.cpu_slots, 4);
                a.job_id
            }
            other => panic!("expected Assigned, got {other:?}"),
        };
        {
            let inner = state.inner.lock().unwrap();
            let w = &inner.workers["w-pf"];
            assert_eq!(worker_active_load(w), 4);
            assert_eq!(w.reserved_extra_slots.get(&j1).copied(), Some(3));
        }

        // Next heavy job sees 2 free slots (6 - 4 = 2), minus 1 reserved for higher-priority waiter = 1 free!
        // With available_free == 1 < 2, parallel_frontend_threads must be 0.
        let j2 = match state.try_assign_job(&heavy_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.parallel_frontend_threads, 0);
                a.job_id
            }
            other => panic!("expected Assigned, got {other:?}"),
        };
        {
            let inner = state.inner.lock().unwrap();
            assert_eq!(worker_active_load(&inner.workers["w-pf"]), 5);
        }

        // Now release j1's 3 extra slots early via emit_pipelined_metadata -> wakes waiter!
        let notified = waiter.notified_owned();
        state.emit_pipelined_metadata(
            sid,
            JobPipelinedMetadata {
                job_id: j1.clone(),
                metadata: None,
                json_artifact_line: Vec::new(),
                inline_blob: None,
            },
        );
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("emit_pipelined_metadata must wake queued waiter when releasing reserved slots");
        {
            let inner = state.inner.lock().unwrap();
            let w = &inner.workers["w-pf"];
            assert!(!w.reserved_extra_slots.contains_key(&j1));
            assert_eq!(worker_active_load(w), 2);
        }
        drop(waiter);
        state.finish_job(sid, &j1, JobEvent::Failed("done".to_string()));
        state.finish_job(sid, &j2, JobEvent::Failed("done".to_string()));

        // Also test bitcode Shard 0 reservation + early release on deliver_bitcode_cgu_emit, plus cancel_job.
        let sid2 = state.alloc_session_id();
        let (tx2, _rx2) = mpsc::channel(32);
        let (sd_tx2, _sd_rx2) = oneshot::channel();
        state.register_worker(
            sid2,
            WorkerRegister {
                worker_id: "w-cgu".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![tc],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 5.0,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                supports_darwin_llvm_ar: true,
                ..Default::default()
            },
            tx2,
            sd_tx2,
        );

        let shard0 = state
            .try_assign_bitcode_shard0(&heavy_req)
            .expect("bitcode shard0 should assign");
        let shard0_id = shard0.job_id.clone();
        let shard0_worker = shard0.worker_id.clone();
        let shard0_sid = shard0.session_id;
        assert_eq!(shard0.parallel_frontend_threads, 4);
        {
            let inner = state.inner.lock().unwrap();
            assert_eq!(worker_active_load(&inner.workers[&shard0_worker]), 4);
        }
        let _emit_rx = state.register_bitcode_parent(shard0_id.clone());
        state.deliver_bitcode_cgu_emit(
            shard0_sid,
            BitcodeCguEmit {
                parent_job_id: shard0_id.clone(),
                cgu_id: "cgu0".to_string(),
                bc_digest: "0".repeat(64),
                bc_raw_size: 10,
                bc_zstd_inline: Vec::new(),
            },
        );
        {
            let inner = state.inner.lock().unwrap();
            let w = &inner.workers[&shard0_worker];
            assert!(!w.reserved_extra_slots.contains_key(&shard0_id));
            assert_eq!(worker_active_load(w), 1);
        }
        state.cleanup_bitcode_parent_and_tasks(&shard0_id, "cleanup");
        state.finish_job(shard0_sid, &shard0_id, JobEvent::Failed("cleanup".to_string()));

        // Verify cancel_job removes reserved_extra_slots as well.
        let j3 = match state.try_assign_job(&heavy_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.parallel_frontend_threads, 4);
                a.job_id
            }
            other => panic!("expected Assigned, got {other:?}"),
        };
        state.cancel_job(&j3, "cancel test").await;
        {
            let inner = state.inner.lock().unwrap();
            for w in inner.workers.values() {
                assert!(w.reserved_extra_slots.is_empty());
                assert_eq!(worker_active_load(w), 0);
            }
        }
    }

    #[test]
    fn worker_supports_parallel_frontend_prefers_exact_host_triple_over_cross_host() {
        let base_tc = ToolchainInfo {
            rustc_release: "1.88.0".to_string(),
            commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            commit_date: "2025-06-23".to_string(),
            host_triple: "aarch64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.5".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: true,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };
        let exact_no_pf = ToolchainInfo {
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            parallel_frontend_supported: false,
            ..base_tc.clone()
        };
        let exact_with_pf = ToolchainInfo {
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            parallel_frontend_supported: true,
            ..base_tc.clone()
        };
        let cross_no_pf = ToolchainInfo {
            parallel_frontend_supported: false,
            ..base_tc.clone()
        };

        let make_worker = |toolchains: Vec<ToolchainInfo>| -> WorkerSessionEntry {
            let (tx, _rx) = mpsc::channel(1);
            let (sd_tx, _sd_rx) = oneshot::channel();
            WorkerSessionEntry {
                session_id: 1,
                worker_id: "w".to_string(),
                owner_token_id: None,
                tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                cpu_cores: 8,
                max_concurrent_jobs: 8,
                max_job_memory_bytes: 0,
                active_jobs: HashSet::new(),
                active_bitcode_tasks: HashSet::new(),
                active_dtlto_tasks: HashSet::new(),
                parked_dtlto_leaders: HashSet::new(),
                reserved_extra_slots: HashMap::new(),
                toolchains,
                clang: None,
                glibc_version: None,
                auto_install_toolchains: false,
                last_speed_score: 1.0,
                last_rtt_ms: 0.0,
                warm_tenants: HashSet::new(),
                supports_tree_bundles: false,
                supports_native_linking: false,
                supports_manifest_dir_mount: false,
                supports_out_dir_mount: false,
                supports_workspace_layout: false,
                supports_ws_manifest: false,
                supports_real_ws_manifest: false,
                supports_ws_extra_files: false,
                supports_self_contained_linking: false,
                cas_advertise_url: None,
                direct_fetch_hmac_secret: None,
                supports_conditional_overlapped_upload: false,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                dtlto_clang_backends: Vec::new(),
                last_heartbeat: Instant::now(),
                draining: false,
                connected_at_unix_secs: 0,
                idle_since_unix_secs: Some(0),
                tx,
                reliable_tx: None,
                dtlto_dispatch_ready: true,
                shutdown_tx: Some(sd_tx),
            }
        };

        let req = ExecuteRequest {
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.5".to_string(),
            link_mode: crate::proto::LinkMode::None as i32,
            ..Default::default()
        };

        // Cross-host appears first with parallel_frontend=true, exact host appears second with false:
        // worker picks exact host, so worker_supports_parallel_frontend must return false.
        let w_exact_false = make_worker(vec![base_tc.clone(), exact_no_pf]);
        assert!(!worker_supports_parallel_frontend(&w_exact_false, &req, None));

        // Cross-host appears first with false, exact host appears second with true -> true.
        let w_exact_true = make_worker(vec![cross_no_pf, exact_with_pf]);
        assert!(worker_supports_parallel_frontend(&w_exact_true, &req, None));

        // Only cross-host present and !requires_host_abi -> falls back to cross-host.
        let w_cross_only = make_worker(vec![base_tc]);
        assert!(worker_supports_parallel_frontend(&w_cross_only, &req, None));
    }

    #[test]
    fn register_worker_for_principal_enforces_pool_prefix_anti_hijack_and_suppresses_direct_fetch() {
        use crate::coordinator::auth::{TenantQuotas, TokenStore};
        use tonic::Code;

        let dir = TempDir::new().unwrap();
        let auth_db_path = dir.path().join("coordinator").join("auth.db");
        let conflict_cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                auth_token_file: Some(dir.path().join("legacy.token")),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        assert!(CoordinatorState::open(&conflict_cfg).is_err());
        assert!(
            !auth_db_path.exists(),
            "misconfigured CoordinatorState::open must not create orphan auth.db"
        );

        let mt_cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                crates_io_fetch: true,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&mt_cfg).unwrap();
        assert!(state.is_multi_tenant());
        assert!(state.auth_store.is_some());
        assert!(state.crates_io_fetcher.is_some());
        assert!(TokenStore::open(&auth_db_path).is_ok());

        let worker_a = AuthPrincipal::Worker {
            token_id: "tok_worker_a".to_string(),
            allowed_pools: vec!["enterprise".to_string(), "default".to_string()],
            worker_id_prefix: Some("ent-".to_string()),
        };
        let worker_b = AuthPrincipal::Worker {
            token_id: "tok_worker_b".to_string(),
            allowed_pools: vec!["default".to_string(), "enterprise".to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_tenant".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };

        let make_reg = |worker_id: &str, pool: &str, url: &str| WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            toolchains: vec![sharding_toolchain(false)],
            glibc_version: None,
            auto_install_toolchains: false,
            speed_score: 2.0,
            rtt_ms: 1.5,
            supports_tree_bundles: true,
            supports_native_linking: true,
            cas_advertise_url: url.to_string(),
            supports_conditional_overlapped_upload: false,
            tenant_pool: pool.to_string(),
            ..Default::default()
        };

        // Non-worker principal is rejected.
        let (tx, _rx) = mpsc::channel(4);
        let (sd_tx, _sd_rx) = oneshot::channel();
        let err = state
            .register_worker_for_principal(
                &tenant,
                state.alloc_session_id(),
                make_reg("ent-1", "default", ""),
                tx,
                sd_tx,
            )
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        // Disallowed pool is rejected.
        let (tx, _rx) = mpsc::channel(4);
        let (sd_tx, _sd_rx) = oneshot::channel();
        let err = state
            .register_worker_for_principal(
                &worker_a,
                state.alloc_session_id(),
                make_reg("ent-1", "gpu-other", ""),
                tx,
                sd_tx,
            )
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        // Invalid pool syntax is rejected with InvalidArgument.
        let (tx, _rx) = mpsc::channel(4);
        let (sd_tx, _sd_rx) = oneshot::channel();
        let err = state
            .register_worker_for_principal(
                &worker_a,
                state.alloc_session_id(),
                make_reg("ent-1", "bad pool!", ""),
                tx,
                sd_tx,
            )
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // Disallowed worker_id_prefix is rejected.
        let (tx, _rx) = mpsc::channel(4);
        let (sd_tx, _sd_rx) = oneshot::channel();
        let err = state
            .register_worker_for_principal(
                &worker_a,
                state.alloc_session_id(),
                make_reg("other-1", "enterprise", ""),
                tx,
                sd_tx,
            )
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        // Valid registration succeeds and suppresses direct_fetch_hmac_secret in multi-tenant mode.
        let s1 = state.alloc_session_id();
        let (tx1, _rx1) = mpsc::channel(4);
        let (sd_tx1, mut sd_rx1) = oneshot::channel();
        let secret1 = state
            .register_worker_for_principal(
                &worker_a,
                s1,
                make_reg("ent-1", "enterprise", "http://192.168.1.50:9900"),
                tx1,
                sd_tx1,
            )
            .unwrap();
        assert!(
            secret1.is_none(),
            "multi-tenant mode must suppress direct_fetch_hmac_secret"
        );
        let outputs = vec![OutputFile {
            rel_path: "bin_app".to_string(),
            digest: "a".repeat(64),
            size_bytes: 128,
            is_executable: true,
        }];
        assert!(
            state
                .mint_direct_blob_hints("ent-1", s1, &outputs, &HashSet::new(), false)
                .is_empty(),
            "multi-tenant mode must suppress DirectBlobHint minting"
        );

        // Anti-hijack: different token trying to register same worker_id is rejected and does NOT
        // displace or disconnect the active session.
        let (tx_hijack, _rx_hijack) = mpsc::channel(4);
        let (sd_hijack, _sd_rx_hijack) = oneshot::channel();
        let hijack_err = state
            .register_worker_for_principal(
                &worker_b,
                state.alloc_session_id(),
                make_reg("ent-1", "enterprise", ""),
                tx_hijack,
                sd_hijack,
            )
            .unwrap_err();
        assert_eq!(hijack_err.code(), Code::PermissionDenied);
        assert!(sd_rx1.try_recv().is_err(), "existing worker must stay alive");

        // Anti-hijack: same token in a DIFFERENT pool cannot hijack its own active worker_id.
        let (tx_pool_hijack, _rx_pool_hijack) = mpsc::channel(4);
        let (sd_pool_hijack, _sd_rx_pool_hijack) = oneshot::channel();
        let pool_hijack_err = state
            .register_worker_for_principal(
                &worker_a,
                state.alloc_session_id(),
                make_reg("ent-1", "default", ""),
                tx_pool_hijack,
                sd_pool_hijack,
            )
            .unwrap_err();
        assert_eq!(pool_hijack_err.code(), Code::PermissionDenied);
        assert!(sd_rx1.try_recv().is_err(), "existing worker must stay alive");

        // Same token + same pool reconnect succeeds cleanly and replaces old session.
        let s2 = state.alloc_session_id();
        let (tx2, _rx2) = mpsc::channel(4);
        let (sd_tx2, _sd_rx2) = oneshot::channel();
        state
            .register_worker_for_principal(
                &worker_a,
                s2,
                make_reg("ent-1", "enterprise", ""),
                tx2,
                sd_tx2,
            )
            .unwrap();
        assert!(sd_rx1.try_recv().is_ok(), "old session must be shut down on same-owner reconnect");
    }

    #[test]
    fn cluster_status_for_principal_anonymizes_and_caps_tenant_view() {
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        // Populate CAS and action cache stats so Admin sees non-zero stats while Tenant sees zeros.
        let digest = state
            .cas
            .put_bytes(None, false, b"hello cas", Duration::from_secs(60))
            .unwrap();
        state.record_cache_hit();
        state.record_cache_miss();
        assert!(!digest.is_empty());

        let worker_default_token = AuthPrincipal::Worker {
            token_id: "tok_w_def".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let worker_ent_token = AuthPrincipal::Worker {
            token_id: "tok_w_ent".to_string(),
            allowed_pools: vec!["enterprise".to_string()],
            worker_id_prefix: None,
        };

        let make_worker_reg = |id: &str, pool: &str, cores: u32, slots: u32, speed: f64| {
            WorkerRegister {
                worker_id: id.to_string(),
                cpu_cores: cores,
                max_concurrent_jobs: slots,
                toolchains: vec![sharding_toolchain(true)],
                glibc_version: Some(GlibcVersion {
                    major: 2,
                    minor: 35,
                }),
                auto_install_toolchains: true,
                speed_score: speed,
                rtt_ms: 12.5,
                supports_tree_bundles: true,
                supports_native_linking: true,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                tenant_pool: pool.to_string(),
                sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                supports_manifest_dir_mount: false,
                supports_workspace_layout: false,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                supports_out_dir_mount: false,
                supports_ws_manifest: false,
                max_job_memory_bytes: 0,
                supports_real_ws_manifest: false,
                supports_self_contained_linking: false,
                supports_ws_extra_files: false,
                dtlto_clang_backends: Vec::new(),
            }
        };

        let (tx1, _rx1) = mpsc::channel(4);
        let (sd1, _sdr1) = oneshot::channel();
        state
            .register_worker_for_principal(
                &worker_default_token,
                state.alloc_session_id(),
                make_worker_reg("real-def-1", "default", 32, 32, 4.0),
                tx1,
                sd1,
            )
            .unwrap();

        let (tx2, _rx2) = mpsc::channel(4);
        let (sd2, _sdr2) = oneshot::channel();
        state
            .register_worker_for_principal(
                &worker_default_token,
                state.alloc_session_id(),
                make_worker_reg("real-def-2", "default", 32, 32, 6.5),
                tx2,
                sd2,
            )
            .unwrap();

        let (tx3, _rx3) = mpsc::channel(4);
        let (sd3, _sdr3) = oneshot::channel();
        state
            .register_worker_for_principal(
                &worker_ent_token,
                state.alloc_session_id(),
                make_worker_reg("real-ent-1", "enterprise", 64, 64, 9.0),
                tx3,
                sd3,
            )
            .unwrap();

        // Admin sees all 3 real worker IDs and global CAS/AC stats.
        let admin = AuthPrincipal::Admin {
            token_id: "tok_admin".to_string(),
        };
        let admin_status = state.cluster_status_for_principal(&admin, None).unwrap();
        assert_eq!(admin_status.workers.len(), 3);
        let admin_ids: Vec<&str> = admin_status
            .workers
            .iter()
            .map(|w| w.worker_id.as_str())
            .collect();
        assert_eq!(admin_ids, vec!["real-def-1", "real-def-2", "real-ent-1"]);
        assert_eq!(admin_status.cas_blob_count, 1);
        assert_eq!(admin_status.action_cache_hits, 1);
        assert_eq!(admin_status.action_cache_misses, 1);

        // Worker principal is denied.
        assert!(
            state
                .cluster_status_for_principal(&worker_default_token, None)
                .is_err()
        );

        // Tenant in ["default"] with max_concurrent_jobs=16 sees only anonymized "pool-0"
        // collapsed from the two identical default workers, capped to 16 slots and 16 cpu_cores.
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let tenant_status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(tenant_status.workers.len(), 1);
        let w = &tenant_status.workers[0];
        assert_eq!(w.worker_id, "pool-0");
        assert_eq!(w.max_concurrent_jobs, 16);
        assert_eq!(w.cpu_cores, 16);
        assert!(!w.auto_install_toolchains);
        assert_eq!(w.rtt_ms, 0.0);
        assert_eq!(w.active_jobs, 0);
        assert_eq!(w.speed_score, 6.5);
        assert_eq!(tenant_status.cluster_cores, 16);
        assert_eq!(tenant_status.total_active_jobs, 0);
        assert_eq!(tenant_status.cas_blob_count, 0);
        assert_eq!(tenant_status.cas_total_bytes, 0);
        assert_eq!(tenant_status.action_cache_entries, 0);
        assert_eq!(tenant_status.action_cache_hits, 0);
        assert_eq!(tenant_status.action_cache_misses, 0);

        // Multi-group proportional scaling + floor-1 check:
        // Add a distinct capability group in "default" (cgu_sharding_supported = false)
        // and verify Tenant with max_concurrent_jobs = 16 scales across both groups with floor >= 1.
        let (tx4, _rx4) = mpsc::channel(4);
        let (sd4, _sdr4) = oneshot::channel();
        let mut distinct_reg = make_worker_reg("real-def-3", "default", 32, 32, 3.0);
        distinct_reg.toolchains = vec![sharding_toolchain(false)];
        state
            .register_worker_for_principal(
                &worker_default_token,
                state.alloc_session_id(),
                distinct_reg,
                tx4,
                sd4,
            )
            .unwrap();

        let scaled_status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(scaled_status.workers.len(), 2);
        assert_eq!(scaled_status.workers[0].worker_id, "pool-0");
        assert_eq!(scaled_status.workers[1].worker_id, "pool-1");
        assert!(scaled_status.workers.iter().all(|g| g.max_concurrent_jobs >= 1));
        assert!(scaled_status.workers.iter().all(|g| g.cpu_cores >= 1 && g.cpu_cores <= g.max_concurrent_jobs));
        let sum_slots: u32 = scaled_status.workers.iter().map(|g| g.max_concurrent_jobs).sum();
        assert_eq!(sum_slots, 16);
        assert_eq!(scaled_status.cluster_cores, 16);
    }

    #[test]
    fn worker_cas_auth_provenance_live_upload_and_scoped_session_leases() {
        use crate::cas::CasBlobKey;
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                cas_max_bytes: 4096,
                cas_public_reserved_bytes: 2048,
                max_sessions_per_tenant: 2,
                session_lease_ttl_secs: 60,
                session_lease_max_fraction: 1.0,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let vis = state.cas_visibility.as_ref().expect("vis enabled");

        // 1. WorkerDigestLease refcounts, Drop cleanup, and public visibility download check.
        let d_priv = "1".repeat(64);
        let d_pub = "2".repeat(64);
        let d_other = "3".repeat(64);
        vis.record_blob(PUBLIC_NAMESPACE, &d_pub, 64).unwrap();

        assert!(!state.can_worker_download_digest("tok_w1", &d_priv));
        assert!(state.can_worker_download_digest("tok_w1", &d_pub));
        {
            let lease1 = state.authorize_worker_digests("tok_w1", &[d_priv.clone(), d_priv.clone()]);
            assert!(state.can_worker_download_digest("tok_w1", &d_priv));
            assert!(!state.can_worker_download_digest("tok_w2", &d_priv));
            {
                let lease2 = state.authorize_worker_digests("tok_w1", std::slice::from_ref(&d_priv));
                assert!(state.can_worker_download_digest("tok_w1", &d_priv));
                drop(lease1);
                // lease2 still holds refcount = 1.
                assert!(state.can_worker_download_digest("tok_w1", &d_priv));
                drop(lease2);
            }
            assert!(!state.can_worker_download_digest("tok_w1", &d_priv));
        }

        // 2. Output provenance & disconnect-safe assigned.owner_token_id.
        assert!(!state.verify_worker_output_provenance(&["tok_w1"], "tenant-a", &d_priv));
        state.record_worker_uploaded_digest("tok_w1", &d_priv);
        assert!(state.verify_worker_output_provenance(&["tok_w1"], "tenant-a", &d_priv));
        assert!(!state.verify_worker_output_provenance(&["tok_w2"], "tenant-a", &d_priv));
        // Visible in caller namespace or public satisfies provenance even without worker upload.
        assert!(state.verify_worker_output_provenance(&["tok_w2"], "tenant-a", &d_pub));
        vis.record_blob("tenant-a", &d_other, 32).unwrap();
        assert!(state.verify_worker_output_provenance(&["tok_w2"], "tenant-a", &d_other));
        assert!(!state.verify_worker_output_provenance(&["tok_w2"], "tenant-b", &d_other));

        // Expired provenance entry (> 15 min) is pruned on subsequent insert and rejected on lookup.
        {
            let mut cas_auth = state.worker_cas_auth.lock().unwrap();
            let stale_ts = Instant::now() - Duration::from_secs(16 * 60);
            let stale_digest = "4".repeat(64);
            let tracker = cas_auth
                .uploaded_digests
                .entry("tok_w1".to_string())
                .or_default();
            tracker.entries.insert(stale_digest.clone(), stale_ts);
            tracker.order.push_front((stale_ts, stale_digest));
            // Also verify a refreshed entry whose older timestamp is at the front of `order` is NOT dropped.
            tracker.order.push_front((stale_ts, d_priv.clone()));
        }
        let d_fresh = "6".repeat(64);
        state.record_worker_uploaded_digest("tok_w1", &d_fresh);
        assert!(!state.verify_worker_output_provenance(&["tok_w1"], "tenant-a", &"4".repeat(64)));
        assert!(state.verify_worker_output_provenance(&["tok_w1"], "tenant-a", &d_priv));
        assert!(state.verify_worker_output_provenance(&["tok_w1"], "tenant-a", &d_fresh));

        // Worker registration sets worker.owner_token_id, anti-hijack keeps original owner, and
        // assigned.owner_token_id survives worker disconnect cleanly.
        let s1 = state.alloc_session_id();
        let w1_principal = AuthPrincipal::Worker {
            token_id: "tok_w1".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let w2_principal = AuthPrincipal::Worker {
            token_id: "tok_w2".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let (tx1, _rx1) = mpsc::channel(4);
        let (sd1, _sdr1) = oneshot::channel();
        state
            .register_worker_for_principal(
                &w1_principal,
                s1,
                WorkerRegister {
                    worker_id: "w-prov-1".to_string(),
                    cpu_cores: 2,
                    max_concurrent_jobs: 2,
                    toolchains: vec![sharding_toolchain(false)],
                    tenant_pool: "default".to_string(),
                    sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                    ..Default::default()
                },
                tx1,
                sd1,
            )
            .unwrap();
        // Anti-hijack rejection must NOT replace the registered worker's owner_token_id.
        let s_hijack = state.alloc_session_id();
        let (tx_h, _rx_h) = mpsc::channel(4);
        let (sd_h, _sdr_h) = oneshot::channel();
        assert!(
            state
                .register_worker_for_principal(
                    &w2_principal,
                    s_hijack,
                    WorkerRegister {
                        worker_id: "w-prov-1".to_string(),
                        cpu_cores: 2,
                        max_concurrent_jobs: 2,
                        toolchains: vec![sharding_toolchain(false)],
                        tenant_pool: "default".to_string(),
                        sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                        ..Default::default()
                    },
                    tx_h,
                    sd_h,
                )
                .is_err()
        );
        let assigned = match state.try_assign_job(&sharding_request(), None) {
            AssignDecision::Assigned(job) => job,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(assigned.owner_token_id.as_deref(), Some("tok_w1"));
        state.unregister_worker_session("w-prov-1", s1);
        assert_eq!(assigned.owner_token_id.as_deref(), Some("tok_w1"));

        // 3. Per-uploader isolated LiveUploadRegistry + begin_commit_namespaces.
        let live_digest = "5".repeat(64);
        let make_chunk0 = || BlobChunk {
            digest: live_digest.clone(),
            session_id: String::new(),
            offset: 0,
            raw_len: 4,
            total_size: 8,
            zstd_data: vec![1, 2, 3, 4],
        };
        let e_w1 = state.live_uploads.register_for_worker(
            live_digest.clone(),
            8,
            PathBuf::from("/tmp/w1.tmp"),
            make_chunk0(),
            Some("tok_w1".to_string()),
            None,
        );
        let e_w2 = state.live_uploads.register_for_worker(
            live_digest.clone(),
            8,
            PathBuf::from("/tmp/w2.tmp"),
            make_chunk0(),
            Some("tok_w2".to_string()),
            None,
        );
        assert_ne!(e_w1.upload_id, e_w2.upload_id);
        assert!(state.live_uploads.get_for_namespace(&live_digest, "tenant-a").is_none());
        assert!(state.live_uploads.get_for_namespace(&live_digest, "tenant-b").is_none());

        // Size mismatch or wrong worker token rejected.
        assert!(!state.live_uploads.verify_and_authorize_for_worker(
            &live_digest,
            99,
            &["tok_w2"],
            "tenant-b",
            true,
            false
        ));
        assert!(!state.live_uploads.verify_and_authorize_for_worker(
            &live_digest,
            8,
            &["tok_w3"],
            "tenant-b",
            true,
            false
        ));

        // Authorize W2 for tenant-b; W1 cannot be read by tenant-b or tenant-a.
        assert!(state.live_uploads.verify_and_authorize_for_worker(
            &live_digest,
            8,
            &["tok_w2"],
            "tenant-b",
            true,
            true
        ));
        // Duplicate authorization with is_linked_binary=false downgrades to false (MIN semantics).
        assert!(state.live_uploads.verify_and_authorize_for_worker(
            &live_digest,
            8,
            &["tok_w2"],
            "tenant-b",
            true,
            false
        ));
        assert_eq!(
            state
                .live_uploads
                .get_for_namespace(&live_digest, "tenant-b")
                .unwrap()
                .upload_id,
            e_w2.upload_id
        );
        assert!(state.live_uploads.get_for_namespace(&live_digest, "tenant-a").is_none());

        // W1 aborting does NOT affect W2.
        e_w1.mark_aborted(&state.live_uploads, "w1 aborted".to_string());
        assert_eq!(
            state
                .live_uploads
                .get_for_namespace(&live_digest, "tenant-b")
                .unwrap()
                .upload_id,
            e_w2.upload_id
        );

        // begin_commit_namespaces blocks further authorizations on W2.
        let ns_list = e_w2.begin_commit_namespaces();
        assert_eq!(ns_list, vec![("tenant-b".to_string(), false)]);
        assert!(!state.live_uploads.verify_and_authorize_for_worker(
            &live_digest,
            8,
            &["tok_w2"],
            "tenant-c",
            true,
            false
        ));
        e_w2.mark_committed(&state.live_uploads);
        assert!(state.live_uploads.get_for_namespace(&live_digest, "tenant-b").is_none());

        // 4. Scoped session leases: validation, isolation, expiry reaping, and max_ns_pin_bytes.
        let t0 = Instant::now();
        assert_eq!(
            state.renew_session_lease_in("tenant-a", "", t0),
            Err(SessionLeaseError::EmptySessionId)
        );
        assert_eq!(
            state.renew_session_lease_in("tenant-a", &"x".repeat(MAX_SESSION_ID_LEN + 1), t0),
            Err(SessionLeaseError::TooLongSessionId)
        );
        assert_eq!(
            state.renew_session_lease_in("tenant-a", &"x".repeat(MAX_SESSION_ID_LEN), t0),
            Ok(60)
        );
        assert_eq!(
            state.renew_session_lease_in("tenant-a", "bad\nsess", t0),
            Err(SessionLeaseError::InvalidControlChars)
        );

        // Tenant A has 1 active (128-char) + "sess-1" = 2 (at max_sessions_per_tenant = 2).
        assert_eq!(state.renew_session_lease_in("tenant-a", "sess-1", t0), Ok(60));
        assert_eq!(
            state.renew_session_lease_in("tenant-a", "sess-2", t0),
            Err(SessionLeaseError::TenantSessionLimitExceeded)
        );
        // Tenant B can still renew identical "sess-1" independently.
        assert_eq!(state.renew_session_lease_in("tenant-b", "sess-1", t0), Ok(60));
        // Releasing Tenant A's "sess-1" does not release Tenant B's "sess-1".
        assert!(state.release_session_lease_in("tenant-a", "sess-1"));
        assert!(!state.release_session_lease_in("tenant-a", "sess-1"));
        assert!(state.release_session_lease_in("tenant-b", "sess-1"));

        // Reaping expired sessions before enforcing max_sessions_per_tenant.
        let t1 = t0 + Duration::from_secs(61);
        assert_eq!(state.renew_session_lease_in("tenant-a", "sess-new-1", t1), Ok(60));
        assert_eq!(state.renew_session_lease_in("tenant-a", "sess-new-2", t1), Ok(60));
        assert_eq!(
            state.renew_session_lease_in("tenant-a", "sess-new-3", t1),
            Err(SessionLeaseError::TenantSessionLimitExceeded)
        );

        // max_ns_pin_bytes enforced on BOTH new CAS blobs and shared global pinned blobs.
        let payload_pub = vec![0xAAu8; 100];
        let digest_pub = state
            .cas
            .put_bytes(None, false, &payload_pub, Duration::from_secs(60))
            .unwrap();
        let payload_priv = vec![0xBBu8; 80];
        let digest_priv = state
            .cas
            .put_bytes(None, false, &payload_priv, Duration::from_secs(60))
            .unwrap();
        assert!(state.cas.pin(&CasBlobKey::new(&digest_pub, false), Duration::from_secs(60)).is_ok());
        vis.record_blob(PUBLIC_NAMESPACE, &digest_pub, 100).unwrap();

        let t2 = t1 + Duration::from_secs(61);
        assert_eq!(state.renew_session_lease_in("tenant-a", "pin-a", t2), Ok(60));
        assert_eq!(state.renew_session_lease_in("tenant-b", "pin-b1", t2), Ok(60));
        assert_eq!(state.renew_session_lease_in("tenant-b", "pin-b2", t2), Ok(60));

        // Tenant A pins 100-byte shared blob into global pinned_blobs.
        state.pin_digests_for_session_in("tenant-a", "pin-a", Some(200), [digest_pub.as_str()]);
        assert_eq!(state.session_lease_pinned_bytes(), 100);
        // Tenant B with cap 50 cannot pin already-globally-pinned 100-byte blob!
        state.pin_digests_for_session_in("tenant-b", "pin-b1", Some(50), [digest_pub.as_str()]);
        {
            let leases = state.session_leases.lock().unwrap();
            assert_eq!(leases.ns_pinned_bytes.get("tenant-b").copied().unwrap_or(0), 0);
            assert_eq!(leases.pinned_blobs.get(&digest_pub).unwrap().ref_count, 1);
        }
        // Tenant B with cap 150 CAN pin digest_pub, then 80-byte digest_priv (total 180 > 150) is skipped!
        state.pin_digests_for_session_in(
            "tenant-b",
            "pin-b1",
            Some(150),
            [digest_pub.as_str(), digest_priv.as_str()],
        );
        // Second session in Tenant B pinning digest_pub succeeds without double-counting ns_pinned_bytes.
        state.pin_digests_for_session_in("tenant-b", "pin-b2", Some(150), [digest_pub.as_str()]);
        {
            let leases = state.session_leases.lock().unwrap();
            assert_eq!(leases.ns_pinned_bytes.get("tenant-a").copied(), Some(100));
            assert_eq!(leases.ns_pinned_bytes.get("tenant-b").copied(), Some(100));
            assert!(!leases.pinned_blobs.contains_key(&digest_priv));
            assert_eq!(leases.pinned_blobs.get(&digest_pub).unwrap().ref_count, 3);
        }
        assert!(state.release_session_lease_in("tenant-a", "pin-a"));
        assert!(state.release_session_lease_in("tenant-b", "pin-b1"));
        assert!(state.release_session_lease_in("tenant-b", "pin-b2"));
        assert_eq!(state.session_lease_pinned_bytes(), 0);

        // ClusterStatus reflects per-tenant cas_visibility & partitioned action_cache counts.
        vis.record_blob("acme", &digest_priv, 80).unwrap();
        state
            .action_cache
            .put_in("acme", "k1", &ActionResult::default())
            .unwrap();
        let acme = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 4,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let status = state.cluster_status_for_principal(&acme, None).unwrap();
        assert_eq!(status.cas_blob_count, 1);
        assert_eq!(status.cas_total_bytes, 80);
        assert_eq!(status.action_cache_entries, 1);

        // Eviction hook + protected "public" policy wired in with_auth_and_visibility:
        // evicting to 0 bytes past CAS_PIN_GRACE evicts digest_priv (and prunes vis) while
        // keeping digest_pub protected within cas_public_reserved_bytes.
        let evicted_count = state
            .cas
            .evict_to_bytes_at(0, Instant::now() + Duration::from_secs(120));
        assert_eq!(evicted_count, 1);
        assert!(!vis.is_visible("acme", &digest_priv));
        assert!(vis.is_public(&digest_pub));

        // 5. Legacy LAN mode (multi_tenant = false) keeps LEGACY_NAMESPACE sessions unbounded.
        let lan_dir = TempDir::new().unwrap();
        let lan_cfg = Config {
            data_dir: Some(lan_dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: false,
                max_sessions_per_tenant: 1,
                session_lease_ttl_secs: 60,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let lan_state = CoordinatorState::open(&lan_cfg).unwrap();
        assert_eq!(lan_state.renew_session_lease("lan-s1", t0), Ok(60));
        assert_eq!(lan_state.renew_session_lease("lan-s2", t0), Ok(60));
        assert_eq!(lan_state.renew_session_lease("lan-s3", t0), Ok(60));
    }

    #[test]
    fn dispatch_enforces_sandbox_mode_pools_and_blocks_tenant_auto_install_across_all_5_paths() {
        use crate::coordinator::auth::TenantQuotas;
        use tonic::Code;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                cgu_max_shards: 4,
                tenant_auto_install_max_per_day: 0,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let w_def_tok = AuthPrincipal::Worker {
            token_id: "tok_w_def".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let w_ent_tok = AuthPrincipal::Worker {
            token_id: "tok_w_ent".to_string(),
            allowed_pools: vec!["enterprise".to_string()],
            worker_id_prefix: None,
        };

        let make_tc = |commit: &str| ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: commit.to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };

        let register = |principal: &AuthPrincipal,
                        id: &str,
                        pool: &str,
                        sandbox_mode: &str,
                        commit: &str,
                        auto_install: bool| {
            let (tx, rx) = mpsc::channel(16);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    principal,
                    state.alloc_session_id(),
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![make_tc(commit)],
                        auto_install_toolchains: auto_install,
                        speed_score: 5.0,
                        tenant_pool: pool.to_string(),
                        sandbox_mode: sandbox_mode.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .map(|_| rx)
        };

        // Unknown sandbox_mode is rejected with InvalidArgument.
        let err = register(&w_def_tok, "w-bad", "default", "docker", "c-1", false).unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // Register workers across ("default", "none"), ("default", "linux-ns"), ("enterprise", "linux-ns").
        let _rx_def_none = register(&w_def_tok, "w-def-none", "default", "none", "c-main", true).unwrap();
        let _rx_def_ns_1 = register(&w_def_tok, "w-def-ns-1", "default", " LINUX-NS ", "c-main", true).unwrap();
        let _rx_ent_ns = register(&w_ent_tok, "w-ent-ns", "enterprise", "linux-ns", "c-main", true).unwrap();

        let tenant_def = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let prewarmer_def = AuthPrincipal::Prewarmer {
            token_id: "tok_pw".to_string(),
            allowed_pools: vec!["default".to_string()],
        };
        let access_tenant_def = state.dispatch_access_for_principal(&tenant_def);
        let access_pw_def = state.dispatch_access_for_principal(&prewarmer_def);
        assert!(access_tenant_def.require_sandboxed);
        assert!(!access_tenant_def.allow_auto_install);
        assert!(access_pw_def.require_sandboxed);
        assert!(access_pw_def.allow_auto_install);

        // cluster_status_for_principal: Tenant in "default" sees only w-def-ns-1 (not w-def-none or w-ent-ns).
        let st = state.cluster_status_for_principal(&tenant_def, None).unwrap();
        assert_eq!(st.workers.len(), 1);
        assert_eq!(st.workers[0].cpu_cores, 4);

        let mut req = sharding_request();
        req.rustc_commit_hash = "c-main".to_string();
        req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req.target_triple = "x86_64-unknown-linux-gnu".to_string();

        // Path 1: single-job dispatch picks only ("default", "linux-ns").
        let assigned_1 = match state.try_assign_job_for_waiter_with_access(
            &req,
            None,
            None,
            true,
            &access_tenant_def,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(assigned_1.worker_id, "w-def-ns-1");
        state.finish_job(
            assigned_1.session_id,
            &assigned_1.job_id,
            JobEvent::Failed("cleanup".to_string()),
        );

        // Excluding w-def-ns-1 leaves only ("default", "none") and ("enterprise", "linux-ns") -> NoEligibleWorker!
        assert!(matches!(
            state.try_assign_job_for_waiter_with_access(
                &req,
                Some("w-def-ns-1"),
                None,
                true,
                &access_tenant_def,
            ),
            AssignDecision::NoEligibleWorker { ref auto_install_targets } if auto_install_targets.is_empty()
        ));

        // Path 2 & 3: CGU sharded & client shards fail with only 1 ("default", "linux-ns") worker (even though w-def-none and w-ent-ns exist).
        assert!(
            state
                .try_assign_sharded_job_with_access(&req, None, &access_tenant_def)
                .is_none()
        );
        assert!(
            state
                .try_assign_client_shards_with_access(
                    &req,
                    Some("w-def-ns-1"),
                    4,
                    None,
                    &access_tenant_def
                )
                .is_none()
        );

        // Path 4: Bitcode shard0 requires a matching peer in ("default", "linux-ns"); w-def-none & w-ent-ns do NOT satisfy peer check.
        assert!(
            state
                .try_assign_bitcode_shard0_with_access(&req, &access_tenant_def)
                .is_none()
        );

        // Register second ("default", "linux-ns") worker; now Paths 2, 3, 4, 5 succeed strictly within ("default", "linux-ns").
        let _rx_def_ns_2 = register(&w_def_tok, "w-def-ns-2", "default", "linux-ns", "c-main", true).unwrap();

        let sharded = state
            .try_assign_sharded_job_with_access(&req, None, &access_tenant_def)
            .expect("2 linux-ns workers in default pool should shard");
        let shard_wids: HashSet<String> = sharded.shards.iter().map(|s| s.worker_id.clone()).collect();
        assert_eq!(
            shard_wids,
            HashSet::from(["w-def-ns-1".to_string(), "w-def-ns-2".to_string()])
        );

        let client_shards = state
            .try_assign_client_shards_with_access(
                &req,
                Some("w-def-ns-1"),
                4,
                None,
                &access_tenant_def,
            )
            .expect("w-def-ns-2 should serve client shard");
        assert_eq!(client_shards.shards.len(), 1);
        assert_eq!(client_shards.shards[0].worker_id, "w-def-ns-2");

        let shard0 = state
            .try_assign_bitcode_shard0_with_access(&req, &access_tenant_def)
            .expect("w-def-ns-1 and w-def-ns-2 should enable bitcode shard0");
        assert!(shard0.worker_id == "w-def-ns-1" || shard0.worker_id == "w-def-ns-2");
        let expected_peer = if shard0.worker_id == "w-def-ns-1" {
            "w-def-ns-2"
        } else {
            "w-def-ns-1"
        };

        // Path 5: bitcode CGU task only assigns to matching ("default", "linux-ns") peer; excluding expected_peer returns None!
        let _emit_rx = state.register_bitcode_parent(shard0.job_id.clone());
        assert!(
            state
                .try_assign_bitcode_cgu_task_with_access(
                    &shard0.job_id,
                    "cgu.0",
                    &shard0.worker_id,
                    Some(expected_peer),
                    "c-main",
                    "21.1",
                    "x86_64",
                    &access_tenant_def,
                )
                .is_none()
        );
        let cgu_task = state
            .try_assign_bitcode_cgu_task_with_access(
                &shard0.job_id,
                "cgu.0",
                &shard0.worker_id,
                None,
                "c-main",
                "21.1",
                "x86_64",
                &access_tenant_def,
            )
            .expect("matching linux-ns peer in default pool should accept bitcode CGU task");
        assert_eq!(cgu_task.worker_id, expected_peer);

        // waiter_matches_worker enforces access on queued waiters.
        let waiter_def = state.register_queue_waiter_with_access(&req, None, access_tenant_def.clone());
        {
            let inner = state.inner.lock().unwrap();
            let q_waiter = inner.wait_queue.get(&waiter_def.key).unwrap();
            assert!(!waiter_matches_worker(q_waiter, &inner.workers["w-def-none"]));
            assert!(!waiter_matches_worker(q_waiter, &inner.workers["w-ent-ns"]));
            assert!(waiter_matches_worker(q_waiter, &inner.workers["w-def-ns-1"]));
        }
        drop(waiter_def);

        // auto_install_targets: Tenant gets 0 targets; Prewarmer gets ONLY ("default", "linux-ns") targets (2 workers).
        let mut missing_tc_req = req;
        missing_tc_req.rustc_commit_hash = "c-missing-tc".to_string();
        match state.try_assign_job_for_waiter_with_access(
            &missing_tc_req,
            None,
            None,
            true,
            &access_tenant_def,
        ) {
            AssignDecision::NoEligibleWorker { auto_install_targets } => {
                assert!(
                    auto_install_targets.is_empty(),
                    "Tenant must NEVER trigger auto_install_toolchains"
                );
            }
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }
        match state.try_assign_job_for_waiter_with_access(
            &missing_tc_req,
            None,
            None,
            true,
            &access_pw_def,
        ) {
            AssignDecision::NoEligibleWorker { auto_install_targets } => {
                assert_eq!(
                    auto_install_targets.len(),
                    2,
                    "Prewarmer must trigger auto_install only on matching default+linux-ns workers"
                );
            }
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }
    }

    #[test]
    fn cluster_status_for_principal_legacy_filters_unsandboxed_when_required() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: false,
                require_sandboxed_workers: Some(true),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let tc = ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "c-main".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };

        let register = |id: &str, sandbox_mode: &str| {
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &AuthPrincipal::Legacy,
                    state.alloc_session_id(),
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc.clone()],
                        sandbox_mode: sandbox_mode.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            rx
        };

        let _rx_none = register("w-none", "none");
        let _rx_ns = register("w-ns", "linux-ns");

        let legacy_status = state
            .cluster_status_for_principal(&AuthPrincipal::Legacy, None)
            .unwrap();
        assert_eq!(legacy_status.workers.len(), 1);
        assert_eq!(legacy_status.workers[0].worker_id, "w-ns");
        assert_eq!(legacy_status.cluster_cores, 4);

        let admin = AuthPrincipal::Admin {
            token_id: "tok_admin".to_string(),
        };
        let admin_status = state.cluster_status_for_principal(&admin, None).unwrap();
        assert_eq!(admin_status.workers.len(), 2);
        assert_eq!(admin_status.cluster_cores, 8);
    }

    #[tokio::test]
    async fn weighted_fair_share_burst_cap_queue_cap_and_soft_lru_eviction() {
        use crate::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                max_queued_jobs_per_tenant: 2,
                max_estimated_duration_ms: 10_000,
                parallel_frontend_threads: 4,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let store = state.auth_store.as_ref().unwrap();

        let worker_tok_str = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "w".to_string(),
            })
            .unwrap()
            .plaintext_token;
        let worker_principal = store
            .authenticate(
                worker_tok_str.as_str(),
                crate::coordinator::auth::now_unix_secs(),
            )
            .unwrap();

        let starter_principal = AuthPrincipal::Tenant {
            tenant_id: "starter-co".to_string(),
            token_id: "tok-s".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let pro_principal = AuthPrincipal::Tenant {
            tenant_id: "pro-co".to_string(),
            token_id: "tok-p".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::pro(),
            suspended: false,
        };
        let starter_access = state.dispatch_access_for_principal(&starter_principal);
        let pro_access = state.dispatch_access_for_principal(&pro_principal);

        let mut tc = sharding_toolchain(true);
        tc.bitcode_sharding_supported = true;
        tc.llvm_targets = vec!["x86_64".to_string()];
        tc.parallel_frontend_supported = true;

        let reg_worker = |id: &str, max_jobs: u32| {
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state
                .register_worker_for_principal(
                    &worker_principal,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: max_jobs,
                        max_concurrent_jobs: max_jobs,
                        toolchains: vec![tc.clone()],
                        sandbox_mode: "linux-ns".to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (sid, rx)
        };

        let (sid1, _rx1) = reg_worker("w-big-1", 128);
        let (sid2, _rx2) = reg_worker("w-big-2", 64);

        let mut req = sharding_request();
        req.estimated_duration_ms = 500;
        req.parallel_frontend_threads = 0;

        // (a) Elastic burst up to Starter cap (32) and Pro cap (128).
        let mut starter_jobs = Vec::new();
        for _ in 0..32 {
            match state.try_assign_job_for_waiter_with_access(
                &req,
                None,
                None,
                false,
                &starter_access,
            ) {
                AssignDecision::Assigned(j) => starter_jobs.push(j),
                other => panic!("expected Assigned up to starter cap, got {other:?}"),
            }
        }
        assert_eq!(state.tenant_active_job_count("starter-co"), 32);
        // 33rd starter job hits cap -> Busy (matching worker exists), NOT NoEligibleWorker!
        assert!(matches!(
            state.try_assign_job_for_waiter_with_access(&req, None, None, false, &starter_access),
            AssignDecision::Busy
        ));
        // Even at cap, a request matching zero workers returns NoEligibleWorker!
        let mut no_match_req = req.clone();
        no_match_req.rustc_commit_hash = "nonexistent-commit".to_string();
        assert!(matches!(
            state.try_assign_job_for_waiter_with_access(
                &no_match_req,
                None,
                None,
                false,
                &starter_access
            ),
            AssignDecision::NoEligibleWorker { .. }
        ));
        // Sharding/bitcode paths also respect tenant cap.
        assert!(
            state
                .try_assign_sharded_job_with_access(&req, None, &starter_access)
                .is_none()
        );
        assert!(
            state
                .try_assign_client_shards_with_access(&req, None, 4, None, &starter_access)
                .is_none()
        );
        assert!(
            state
                .try_assign_bitcode_shard0_with_access(&req, &starter_access)
                .is_none()
        );

        // Pro can burst up to 128 on remaining capacity.
        let mut pro_jobs = Vec::new();
        for _ in 0..128 {
            match state.try_assign_job_for_waiter_with_access(&req, None, None, false, &pro_access)
            {
                AssignDecision::Assigned(j) => pro_jobs.push(j),
                other => panic!("expected Assigned up to pro cap, got {other:?}"),
            }
        }
        assert_eq!(state.tenant_active_job_count("pro-co"), 128);
        assert!(matches!(
            state.try_assign_job_for_waiter_with_access(&req, None, None, false, &pro_access),
            AssignDecision::Busy
        ));

        for j in starter_jobs {
            state.finish_job(j.session_id, &j.job_id, JobEvent::Failed("done".to_string()));
        }
        for j in pro_jobs {
            state.finish_job(j.session_id, &j.job_id, JobEvent::Failed("done".to_string()));
        }
        assert_eq!(state.tenant_active_job_count("starter-co"), 0);
        assert_eq!(state.tenant_active_job_count("pro-co"), 0);

        state.unregister_worker_session("w-big-1", sid1);
        state.unregister_worker_session("w-big-2", sid2);

        // (b) Weighted fair-share ~4:1 under contention even when Starter spoofs est_ms = u64::MAX.
        let (sid_c, _rx_c) = reg_worker("w-contention", 5);
        // Saturate w-contention with 5 background jobs on a tiny 3rd tenant, or use wait queue directly.
        let mut spoofed_starter_req = req.clone();
        spoofed_starter_req.estimated_duration_ms = u64::MAX;
        let pro_req = req.clone();

        // Fill 5 slots on w-contention with 5 initial jobs from an idle helper tenant ("filler").
        let filler_access = DispatchAccess {
            allowed_pools: Some(vec!["default".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "filler".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: Some(32),
        };
        let mut filler_jobs = Vec::new();
        for _ in 0..5 {
            match state.try_assign_job_for_waiter_with_access(
                &req,
                None,
                None,
                false,
                &filler_access,
            ) {
                AssignDecision::Assigned(j) => filler_jobs.push(j),
                other => panic!("expected Assigned for filler, got {other:?}"),
            }
        }

        // Queue 2 Starter waiters (max_queued_jobs_per_tenant = 2) and 2 Pro waiters.
        let s_w1 = state
            .try_register_queue_waiter_with_access(&spoofed_starter_req, None, starter_access.clone())
            .expect("starter waiter 1");
        let s_w2 = state
            .try_register_queue_waiter_with_access(&spoofed_starter_req, None, starter_access.clone())
            .expect("starter waiter 2");
        // (d) 3rd queued waiter for Starter is rejected by max_queued_jobs_per_tenant = 2.
        assert!(
            state
                .try_register_queue_waiter_with_access(
                    &spoofed_starter_req,
                    None,
                    starter_access.clone()
                )
                .is_none()
        );
        let p_w1 = state
            .try_register_queue_waiter_with_access(&pro_req, None, pro_access.clone())
            .expect("pro waiter 1");
        let p_w2 = state
            .try_register_queue_waiter_with_access(&pro_req, None, pro_access.clone())
            .expect("pro waiter 2");
        {
            let inner = state.inner.lock().unwrap();
            assert_eq!(inner.tenant_queued_waiters.get("starter-co").copied(), Some(2));
            assert_eq!(inner.tenant_queued_waiters.get("pro-co").copied(), Some(2));
        }

        // Release all 5 filler slots -> 5 slots available for 2 Starter + 2 Pro -> Pro gets both first (4:1),
        // let's check step-by-step with 1 slot at a time across 5 releases with fresh waiters to see 4:1 ratio!
        drop(s_w1);
        drop(s_w2);
        drop(p_w1);
        drop(p_w2);
        {
            let inner = state.inner.lock().unwrap();
            assert!(!inner.tenant_queued_waiters.contains_key("starter-co"));
            assert!(!inner.tenant_queued_waiters.contains_key("pro-co"));
        }

        // Simulate 1-slot-per-round fair share contention with 10 rounds:
        // First fill 4 slots permanently with filler, leaving 1 contending slot on w-contention.
        for j in filler_jobs.drain(..1) {
            state.finish_job(j.session_id, &j.job_id, JobEvent::Failed("free-1".to_string()));
        }
        // Now 1 free slot! Hold 1 Starter active + 0 Pro active -> Pro wins; hold until 4:1.
        let mut starter_wins = 0usize;
        let mut pro_wins = 0usize;
        let mut held_s = Vec::new();
        let mut held_p = Vec::new();
        // Saturate the 1 free slot temporarily with a helper, queue 1 starter & 1 pro, free slot, see who gets woken!
        for _round in 0..5 {
            let blocker = match state.try_assign_job_for_waiter_with_access(
                &req,
                None,
                None,
                false,
                &filler_access,
            ) {
                AssignDecision::Assigned(j) => j,
                other => panic!("expected blocker Assigned, got {other:?}"),
            };
            let sw = state
                .try_register_queue_waiter_with_access(
                    &spoofed_starter_req,
                    None,
                    starter_access.clone(),
                )
                .unwrap();
            let pw = state
                .try_register_queue_waiter_with_access(&pro_req, None, pro_access.clone())
                .unwrap();
            state.finish_job(
                blocker.session_id,
                &blocker.job_id,
                JobEvent::Failed("release".to_string()),
            );
            // Try Pro first, then Starter: only the fair-share winner can take the 1 free slot!
            match state.try_assign_job_for_waiter_with_access(
                &pro_req,
                None,
                Some(&pw),
                false,
                &pro_access,
            ) {
                AssignDecision::Assigned(j) => {
                    pro_wins += 1;
                    held_p.push(j);
                    drop(sw);
                }
                AssignDecision::Busy => {
                    drop(pw);
                    match state.try_assign_job_for_waiter_with_access(
                        &spoofed_starter_req,
                        None,
                        Some(&sw),
                        false,
                        &starter_access,
                    ) {
                        AssignDecision::Assigned(j) => {
                            starter_wins += 1;
                            held_s.push(j);
                        }
                        other => panic!("expected starter to win when pro was Busy, got {other:?}"),
                    }
                }
                other => panic!("unexpected decision: {other:?}"),
            }
            // Free 1 slot so next round has 1 contending slot while keeping active counts intact:
            // actually w-contention only has 5 slots total; if we finish 1 filler job? We have 4 filler jobs!
            if let Some(fj) = filler_jobs.pop() {
                state.finish_job(fj.session_id, &fj.job_id, JobEvent::Failed("free".to_string()));
            }
        }
        // In 5 rounds starting from (starter=0, pro=0):
        // R1: 0/1 == 0/4, Starter has spoofed est_ms = 10_000 > Pro 500 -> Starter wins! (S=1, P=0)
        // R2: P=0/4 < S=1/1 -> Pro wins! (S=1, P=1)
        // R3: P=1/4 < S=1/1 -> Pro wins! (S=1, P=2)
        // R4: P=2/4 < S=1/1 -> Pro wins! (S=1, P=3)
        // R5: P=3/4 < S=1/1 -> Pro wins! (S=1, P=4)
        assert_eq!((pro_wins, starter_wins), (4, 1));

        // (c) waiter_guard = None idle Pro preempts queued Starter; legacy LAN keeps longest-first preemption.
        // Put 1 slot free, keep Starter at 1 active (ratio 1/1), Pro at 0 active after cleanup.
        for j in held_s.drain(..).chain(held_p.drain(..)).chain(filler_jobs.drain(..)) {
            state.finish_job(j.session_id, &j.job_id, JobEvent::Failed("cleanup".to_string()));
        }
        // Hold 4 slots on w-contention with Starter jobs, 1 slot blocked -> queue Starter, free blocker -> idle Pro preempts!
        for _ in 0..4 {
            match state.try_assign_job_for_waiter_with_access(&req, None, None, false, &starter_access) {
                AssignDecision::Assigned(j) => held_s.push(j),
                other => panic!("expected Assigned, got {other:?}"),
            }
        }
        let blocker = match state.try_assign_job_for_waiter_with_access(&req, None, None, false, &filler_access) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        let queued_starter = state
            .try_register_queue_waiter_with_access(&spoofed_starter_req, None, starter_access.clone())
            .unwrap();
        state.finish_job(blocker.session_id, &blocker.job_id, JobEvent::Failed("unblock".to_string()));
        // Now 1 free slot, Starter is queued with active=4, Pro arrives with waiter_guard=None and active=0 -> preempts!
        let preempted_pro = match state.try_assign_job_for_waiter_with_access(&pro_req, None, None, false, &pro_access) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected idle Pro to preempt queued Starter, got {other:?}"),
        };
        state.finish_job(preempted_pro.session_id, &preempted_pro.job_id, JobEvent::Failed("done".to_string()));
        drop(queued_starter);
        for j in held_s.drain(..) {
            state.finish_job(j.session_id, &j.job_id, JobEvent::Failed("done".to_string()));
        }
        state.unregister_worker_session("w-contention", sid_c);

        // Legacy LAN longest-first preemption check.
        let legacy_dir = TempDir::new().unwrap();
        let legacy_state = CoordinatorState::open(&Config {
            data_dir: Some(legacy_dir.path().to_path_buf()),
            ..Config::default()
        })
        .unwrap();
        let (sid_leg, _rx_leg) = register_test_worker(&legacy_state, "w-leg", 2, 2, 1.0, false);
        let mut short_req = sharding_request();
        short_req.estimated_duration_ms = 100;
        let mut long_req = sharding_request();
        long_req.estimated_duration_ms = 5_000;
        let leg_j1 = match legacy_state.try_assign_job(&short_req, None) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        let leg_j2 = match legacy_state.try_assign_job(&short_req, None) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        let short_waiter = legacy_state.register_queue_waiter(&short_req, None);
        legacy_state.finish_job(leg_j1.session_id, &leg_j1.job_id, JobEvent::Failed("done".to_string()));
        // Arriving long_req (waiter_guard = None) preempts queued short_waiter!
        let leg_long = match legacy_state.try_assign_job(&long_req, None) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected legacy longest-first preemption, got {other:?}"),
        };
        drop(short_waiter);
        legacy_state.finish_job(leg_j2.session_id, &leg_j2.job_id, JobEvent::Failed("done".to_string()));
        legacy_state.finish_job(leg_long.session_id, &leg_long.job_id, JobEvent::Failed("done".to_string()));
        legacy_state.unregister_worker_session("w-leg", sid_leg);

        // (e) parallel_frontend_threads and cpu_slots strictly respect tenant remaining cap (cap - tenant_active).
        let (sid_pf, _rx_pf) = reg_worker("w-pf-cap", 8);
        let cap2_access = DispatchAccess {
            allowed_pools: Some(vec!["default".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "cap2-tenant".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: Some(3),
        };
        let mut pf_req = sharding_request();
        pf_req.estimated_duration_ms = 5_000;
        pf_req.is_workspace_crate = true;
        pf_req.source_bytes = 128 * 1024;
        pf_req.parallel_frontend_threads = 2;
        pf_req.normalized_args = vec!["-C".to_string(), "codegen-units=2".to_string()];
        // 1st job: tenant_active = 0, cap = 3 -> cgu_cap = 2, pf = 2 -> cpu_slots = 2, tenant_active = 2.
        let pf1 = match state.try_assign_job_for_waiter_with_access(&pf_req, None, None, true, &cap2_access) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(pf1.parallel_frontend_threads, 2);
        assert_eq!(pf1.cpu_slots, 2);
        assert_eq!(state.tenant_active_job_count("cap2-tenant"), 2);
        // 2nd job: tenant_active = 2, cap = 3 -> remaining = 1 < 2 -> cpu_slots = 1, parallel_frontend_threads = 0!
        let pf2 = match state.try_assign_job_for_waiter_with_access(&pf_req, None, None, true, &cap2_access) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(pf2.parallel_frontend_threads, 0);
        assert_eq!(pf2.cpu_slots, 1);
        assert!(pf1.cpu_slots + pf2.cpu_slots <= 3);
        assert_eq!(state.tenant_active_job_count("cap2-tenant"), 3);
        // 3rd job: tenant_active = 3 == cap -> Busy!
        assert!(matches!(
            state.try_assign_job_for_waiter_with_access(&pf_req, None, None, true, &cap2_access),
            AssignDecision::Busy
        ));

        // (f) Worker disconnect fast-fails queued waiters even when tenant is at concurrency cap!
        let cap_waiter = state
            .try_register_queue_waiter_with_access(&req, None, cap2_access.clone())
            .unwrap();
        let cap_notified = cap_waiter.notified_owned();
        state.unregister_worker_session("w-pf-cap", sid_pf);
        tokio::time::timeout(Duration::from_secs(1), cap_notified)
            .await
            .expect("queued waiter at tenant cap must fast-fail wake on worker disconnect");
        assert!(matches!(
            state.try_assign_job_for_waiter_with_access(&req, None, Some(&cap_waiter), false, &cap2_access),
            AssignDecision::NoEligibleWorker { .. }
        ));
        // Clean up remaining active count from pf1..pf3 (drained by unregister_worker_session!).
        assert_eq!(state.tenant_active_job_count("cap2-tenant"), 0);

        // (g) Paginated enforce_tenant_private_cas_quota skips >256 pinned blobs and evicts unpinned
        // private blobs while preserving "public" and shared blobs!
        let vis = state.cas_visibility.as_ref().unwrap();
        let mut pin_guards = Vec::new();
        for i in 0..300u32 {
            let payload = format!("pinned-blob-{i}");
            let (digest, guard) = state
                .cas
                .put_bytes_and_pin(None, false, payload.as_bytes(), Duration::from_secs(60))
                .unwrap();
            vis.record_blob("soft-lru-t", &digest, payload.len() as u64)
                .unwrap();
            pin_guards.push((digest, guard));
        }
        let mut unpinned_only_digests = Vec::new();
        for i in 0..8u32 {
            let payload = format!("unpinned-only-{i}-padding-bytes");
            let digest = state
                .cas
                .put_bytes(None, false, payload.as_bytes(), Duration::from_secs(60))
                .unwrap();
            vis.record_blob("soft-lru-t", &digest, payload.len() as u64)
                .unwrap();
            unpinned_only_digests.push(digest);
        }
        // Shared blob referenced by both "soft-lru-t" and "other-t": visibility removed from soft-lru-t,
        // physical CAS file preserved because other-t still references it!
        let shared_payload = b"shared-between-tenants-padding";
        let shared_digest = state
            .cas
            .put_bytes(None, false, shared_payload, Duration::from_secs(60))
            .unwrap();
        vis.record_blob("soft-lru-t", &shared_digest, shared_payload.len() as u64)
            .unwrap();
        vis.record_blob("other-t", &shared_digest, shared_payload.len() as u64)
            .unwrap();

        // Public blob: never touched by enforce_tenant_private_cas_quota.
        let pub_payload = b"public-blob-must-survive";
        let pub_digest = state
            .cas
            .put_bytes(None, false, pub_payload, Duration::from_secs(60))
            .unwrap();
        vis.record_blob(PUBLIC_NAMESPACE, &pub_digest, pub_payload.len() as u64)
            .unwrap();

        let pinned_total_bytes: u64 = pin_guards
            .iter()
            .map(|(d, _)| state.cas.read_bytes(&crate::cas::CasBlobKey::new(d, false)).unwrap().len() as u64)
            .sum();

        // Set cap equal to pinned_total_bytes: forces scanning past all 300 pinned blobs (>256 page size)
        // and evicting all 8 unpinned-only blobs + soft-lru-t's reference to shared_digest!
        let evicted = state.enforce_tenant_private_cas_quota("soft-lru-t", pinned_total_bytes, &[]);
        assert_eq!(evicted, 9);
        assert_eq!(vis.namespace_stats("soft-lru-t").1, pinned_total_bytes);
        for d in &unpinned_only_digests {
            assert!(!vis.is_visible("soft-lru-t", d));
            assert!(
                state
                    .cas
                    .read_bytes(&crate::cas::CasBlobKey::new(d, false))
                    .is_err(),
                "unreferenced unpinned blob {d} should be physically unlinked"
            );
        }
        assert!(!vis.is_visible("soft-lru-t", &shared_digest));
        assert!(vis.is_visible("other-t", &shared_digest));
        assert!(
            state
                .cas
                .read_bytes(&crate::cas::CasBlobKey::new(&shared_digest, false))
                .is_ok(),
            "shared blob still referenced by other-t must remain on disk"
        );
        assert!(vis.is_public(&pub_digest));
        assert!(
            state
                .cas
                .read_bytes(&crate::cas::CasBlobKey::new(&pub_digest, false))
                .is_ok()
        );
        drop(pin_guards);
    }

    #[test]
    fn startup_seeds_tenant_cas_quotas_and_cancel_waiters_and_release_leases() {
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                session_lease_ttl_secs: 60,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };

        // Pre-populate durable tenant_policies before CoordinatorState::open().
        {
            let auth_store = TokenStore::open(&cfg.coordinator_auth_db_path()).unwrap();
            auth_store
                .update_tenant_quotas(
                    "acme",
                    TenantQuotas {
                        fair_share_weight: 3,
                        max_concurrent_jobs: 16,
                        max_private_cas_bytes: 123_456,
                        max_session_pin_bytes: 32_768,
                        max_active_compile_ms: None,
                        trial_expires_at_unix_secs: None,
                    },
                )
                .unwrap();
            auth_store.set_tenant_suspended("beta", true).unwrap();
        }

        let state = CoordinatorState::open(&cfg).unwrap();
        assert_eq!(state.tenant_cas_quota("acme"), Some(123_456));
        assert_eq!(
            state.tenant_cas_quota("beta"),
            Some(TenantQuotas::starter().max_private_cas_bytes)
        );
        assert!(!state.is_tenant_suspended("acme"));
        assert!(state.is_tenant_suspended("beta"));

        // Waiter cancellation marks is_canceled, removes only the target tenant's waiters,
        // wakes them, and stays idempotent when their QueueWaiterGuards drop.
        let acme_principal = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok-acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let other_principal = AuthPrincipal::Tenant {
            tenant_id: "other".to_string(),
            token_id: "tok-other".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let req = sharding_request();
        let acme_w1 = state
            .try_register_queue_waiter_with_access(
                &req,
                None,
                state.dispatch_access_for_principal(&acme_principal),
            )
            .unwrap();
        let acme_w2 = state
            .try_register_queue_waiter_with_access(
                &req,
                None,
                state.dispatch_access_for_principal(&acme_principal),
            )
            .unwrap();
        let other_w = state
            .try_register_queue_waiter_with_access(
                &req,
                None,
                state.dispatch_access_for_principal(&other_principal),
            )
            .unwrap();
        let acme_notified = acme_w1.notified_owned();

        assert_eq!(state.queued_waiter_count(), 3);
        assert!(!acme_w1.is_canceled());
        assert!(!acme_w2.is_canceled());
        assert!(!other_w.is_canceled());

        assert_eq!(state.cancel_tenant_queued_waiters("acme"), 2);
        assert!(acme_w1.is_canceled());
        assert!(acme_w2.is_canceled());
        assert!(!other_w.is_canceled());
        assert_eq!(state.queued_waiter_count(), 1);
        assert_eq!(state.cancel_tenant_queued_waiters("acme"), 0);

        // Notified future resolves immediately after cancellation.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(1), acme_notified)
                .await
                .expect("canceled waiter notify should resolve immediately");
        });

        drop(acme_w1);
        drop(acme_w2);
        assert_eq!(state.queued_waiter_count(), 1);
        drop(other_w);
        assert_eq!(state.queued_waiter_count(), 0);

        // Session lease release frees only the target tenant's leases and drops PinGuards cleanly.
        let payload = b"lease-release-test-blob";
        let digest = state
            .cas
            .put_bytes(None, false, payload, Duration::from_secs(60))
            .unwrap();
        let t0 = Instant::now();
        assert_eq!(state.renew_session_lease_in("acme", "s1", t0), Ok(60));
        assert_eq!(state.renew_session_lease_in("acme", "s2", t0), Ok(60));
        assert_eq!(state.renew_session_lease_in("other", "s3", t0), Ok(60));
        state.pin_digests_for_session_in("acme", "s1", Some(4096), [digest.as_str()]);
        state.pin_digests_for_session_in("acme", "s2", Some(4096), [digest.as_str()]);
        state.pin_digests_for_session_in("other", "s3", Some(4096), [digest.as_str()]);
        assert!(state.session_lease_pinned_bytes_in("acme") > 0);
        assert!(state.session_lease_pinned_bytes_in("other") > 0);

        assert_eq!(state.release_all_session_leases_in("acme"), 2);
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 0);
        assert!(state.session_lease_pinned_bytes_in("other") > 0);
        assert_eq!(state.release_all_session_leases_in("acme"), 0);
        assert_eq!(state.release_all_session_leases_in("other"), 1);
        assert_eq!(state.session_lease_pinned_bytes_in("other"), 0);
    }

    #[tokio::test]
    async fn scheduler_routes_cranelift_only_to_cranelift_capable_worker_and_triggers_separate_auto_install() {
        let (_dir, state) = test_state();

        let make_tc = |target: &str, cranelift_supported: bool| ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "abcdef1234567890".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec![target.to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };
        let register_worker_tc =
            |worker_id: &str, speed: f64, auto_install: bool, tc: ToolchainInfo| {
                let sid = state.alloc_session_id();
                let (tx, rx) = mpsc::channel(32);
                let (sd_tx, _sd_rx) = oneshot::channel();
                state.register_worker(
                    sid,
                    WorkerRegister {
                        worker_id: worker_id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 1,
                        toolchains: vec![tc],
                        glibc_version: None,
                        auto_install_toolchains: auto_install,
                        speed_score: speed,
                        rtt_ms: 0.0,
                        supports_tree_bundles: false,
                        supports_native_linking: false,
                        cas_advertise_url: String::new(),
                        supports_conditional_overlapped_upload: false,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                );
                (sid, rx)
            };

        let mut clif_req = sharding_request();
        clif_req.normalized_args.splice(
            0..0,
            ["-Z".to_string(), "codegen-backend=cranelift".to_string()],
        );
        let mut llvm_req = sharding_request();
        llvm_req.normalized_args.splice(
            0..0,
            ["-Z".to_string(), "codegen-backend=llvm".to_string()],
        );

        // Register an auto-installable worker that only has a DIFFERENT target triple so
        // an LLVM request puts (w-llvm, commit, target, false) in auto_install_history,
        // or even has the matching target triple without cranelift_supported.
        let (s_llvm, _rx_llvm) = register_worker_tc(
            "w-llvm",
            20.0,
            true,
            make_tc("aarch64-apple-darwin", false),
        );

        // First trigger an LLVM auto-install cooldown for a missing target on w-llvm:
        // (w-llvm, commit, "x86_64-unknown-linux-gnu", false) enters auto_install_history.
        let mut llvm_missing_target = llvm_req.clone();
        llvm_missing_target.target_triple = "x86_64-unknown-linux-gnu".to_string();
        match state.try_assign_job(&llvm_missing_target, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert_eq!(auto_install_targets.len(), 1),
            other => panic!("expected NoEligibleWorker for llvm_missing_target, got {other:?}"),
        }
        // Second identical LLVM request hits cooldown (0 targets).
        match state.try_assign_job(&llvm_missing_target, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert!(auto_install_targets.is_empty()),
            other => panic!("expected cooldown empty auto_install_targets, got {other:?}"),
        }

        // Now send a Cranelift request for the same (commit, "x86_64-unknown-linux-gnu"):
        // must NOT be blocked by the LLVM (.., false) cooldown key!
        let mut clif_missing_target = clif_req.clone();
        clif_missing_target.target_triple = "x86_64-unknown-linux-gnu".to_string();
        match state.try_assign_job(&clif_missing_target, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert_eq!(
                auto_install_targets.len(),
                1,
                "cranelift auto-install must use separate cooldown key from LLVM"
            ),
            other => panic!("expected NoEligibleWorker for clif_missing_target, got {other:?}"),
        }

        // Also for the matching target triple where w-llvm has cranelift_supported = false:
        // Cranelift skips w-llvm and triggers auto_install_targets = [w-llvm].
        match state.try_assign_job(&clif_req, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert_eq!(auto_install_targets.len(), 1),
            other => panic!("expected NoEligibleWorker when only non-cranelift worker exists, got {other:?}"),
        }

        // Register a slower Cranelift-capable worker w-clif (1 slot).
        let (s_clif, _rx_clif) = register_worker_tc(
            "w-clif",
            2.0,
            false,
            make_tc("aarch64-apple-darwin", true),
        );

        // Cranelift request routes to w-clif (never faster w-llvm).
        let j_clif1 = match state.try_assign_job(&clif_req, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-clif");
                a.job_id
            }
            other => panic!("expected Assigned on w-clif, got {other:?}"),
        };

        // While w-clif is busy (1/1), a second Cranelift request gets Busy and queues a waiter.
        let waiter = state.register_queue_waiter(&clif_req, None);
        assert!(matches!(
            state.try_assign_job_for_waiter(&clif_req, None, Some(&waiter), true),
            AssignDecision::Busy
        ));

        // Updating w-llvm toolchains (still cranelift_supported = false) or registering another
        // non-Cranelift worker must NOT wake the Cranelift waiter.
        state.update_toolchains("w-llvm", s_llvm, vec![make_tc("aarch64-apple-darwin", false)]);
        let clif_notified = waiter.notified_owned();
        tokio::pin!(clif_notified);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut clif_notified)
                .await
                .is_err(),
            "non-Cranelift update must not wake Cranelift waiter"
        );

        // Updating w-llvm to cranelift_supported = true wakes the Cranelift waiter and routes to it.
        state.update_toolchains("w-llvm", s_llvm, vec![make_tc("aarch64-apple-darwin", true)]);
        tokio::time::timeout(Duration::from_secs(1), &mut clif_notified)
            .await
            .expect("Cranelift waiter must wake when cranelift_supported=true worker arrives");
        let j_clif2 = match state.try_assign_job_for_waiter(&clif_req, None, Some(&waiter), true) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-llvm");
                a.job_id
            }
            other => panic!("expected Assigned to w-llvm after cranelift update, got {other:?}"),
        };
        drop(waiter);
        state.finish_job(s_clif, &j_clif1, JobEvent::Failed("cleanup".to_string()));
        state.finish_job(s_llvm, &j_clif2, JobEvent::Failed("cleanup".to_string()));
    }

    #[test]
    fn canonical_toolchain_key_preserves_cranelift_supported() {
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };

        let make_reg = |id: &str, cranelift_supported: bool| {
            let mut tc = sharding_toolchain(true);
            tc.cranelift_supported = cranelift_supported;
            WorkerRegister {
                worker_id: id.to_string(),
                cpu_cores: 8,
                max_concurrent_jobs: 8,
                toolchains: vec![tc],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 5.0,
                rtt_ms: 1.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                tenant_pool: "default".to_string(),
                sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                supports_manifest_dir_mount: false,
                supports_workspace_layout: false,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                supports_out_dir_mount: false,
                supports_ws_manifest: false,
                max_job_memory_bytes: 0,
                supports_real_ws_manifest: false,
                supports_self_contained_linking: false,
                supports_ws_extra_files: false,
                dtlto_clang_backends: Vec::new(),
            }
        };

        let (tx1, _rx1) = mpsc::channel(4);
        let (sd1, _sdr1) = oneshot::channel();
        state
            .register_worker_for_principal(
                &worker_token,
                state.alloc_session_id(),
                make_reg("w-no-clif", false),
                tx1,
                sd1,
            )
            .unwrap();

        let (tx2, _rx2) = mpsc::channel(4);
        let (sd2, _sdr2) = oneshot::channel();
        state
            .register_worker_for_principal(
                &worker_token,
                state.alloc_session_id(),
                make_reg("w-clif", true),
                tx2,
                sd2,
            )
            .unwrap();

        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(
            status.workers.len(),
            2,
            "workers differing only by cranelift_supported must not merge in anonymized cluster_status"
        );
        let clif_flags: Vec<bool> = status
            .workers
            .iter()
            .map(|w| w.toolchains[0].cranelift_supported)
            .collect();
        assert!(clif_flags.contains(&true));
        assert!(clif_flags.contains(&false));
    }

    #[test]
    fn register_worker_clamps_supports_manifest_dir_mount_to_linux_ns() {
        let (_dir, state) = test_state();

        let (tx1, _rx1) = mpsc::channel(4);
        let (sd1, _sdr1) = oneshot::channel();
        state.register_worker(
            state.alloc_session_id(),
            WorkerRegister {
                worker_id: "w-none-claim".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![sharding_toolchain(false)],
                sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                supports_manifest_dir_mount: true,
                ..Default::default()
            },
            tx1,
            sd1,
        );

        let (tx2, _rx2) = mpsc::channel(4);
        let (sd2, _sdr2) = oneshot::channel();
        state.register_worker(
            state.alloc_session_id(),
            WorkerRegister {
                worker_id: "w-ns-claim".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![sharding_toolchain(false)],
                sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                supports_manifest_dir_mount: true,
                ..Default::default()
            },
            tx2,
            sd2,
        );

        let status = state.cluster_status(None).unwrap();
        let none_w = status
            .workers
            .iter()
            .find(|w| w.worker_id == "w-none-claim")
            .expect("w-none-claim present");
        let ns_w = status
            .workers
            .iter()
            .find(|w| w.worker_id == "w-ns-claim")
            .expect("w-ns-claim present");
        assert!(
            !none_w.supports_manifest_dir_mount,
            "non-linux-ns worker must clamp supports_manifest_dir_mount to false"
        );
        assert!(
            ns_w.supports_manifest_dir_mount,
            "linux-ns worker must expose supports_manifest_dir_mount=true"
        );
    }

    #[tokio::test]
    async fn scheduler_routes_real_manifest_dir_request_only_to_mount_capable_worker() {
        use crate::coordinator::auth::TenantQuotas;
        use crate::proto::EnvVar;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);

        let reg_worker = |id: &str, supports_manifest_dir_mount: bool, speed: f64| {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 1,
                        toolchains: vec![sharding_toolchain(false)],
                        auto_install_toolchains: true,
                        speed_score: speed,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                        supports_manifest_dir_mount,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            sid
        };

        // Only non-mount worker online: real-manifest request gets NoEligibleWorker
        // AND auto_install_targets must NOT target w-no-mount despite auto_install_toolchains=true.
        let _sid_no = reg_worker("w-no-mount", false, 100.0);

        let mut real_req = sharding_request();
        real_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/home/alice/repo/crates/demo".to_string(),
        }];
        let mut missing_tc_real_req = real_req.clone();
        missing_tc_real_req.rustc_commit_hash = "deadbeefdeadbeef".to_string();

        match state.try_assign_job_for_waiter_with_access(
            &missing_tc_real_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert!(
                    auto_install_targets.is_empty(),
                    "auto_install_targets must skip workers without supports_manifest_dir_mount"
                );
            }
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }

        // Register a slower mount-capable worker: real-manifest request routes ONLY to w-mount,
        // while canonical request still routes to faster w-no-mount.
        let sid_yes = reg_worker("w-mount", true, 1.0);

        let mut canonical_req = sharding_request();
        canonical_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        }];
        let canonical_job = match state.try_assign_job_for_waiter_with_access(
            &canonical_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected canonical job Assigned, got {other:?}"),
        };
        assert_eq!(canonical_job.worker_id, "w-no-mount");

        let real_job = match state.try_assign_job_for_waiter_with_access(
            &real_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected real manifest job Assigned, got {other:?}"),
        };
        assert_eq!(real_job.worker_id, "w-mount");

        // Now w-mount is at capacity (1/1). Enqueue a waiter for real_req.
        // Freeing w-no-mount must NOT wake the waiter; freeing w-mount MUST wake it.
        let waiter = state.register_queue_waiter_with_access(&real_req, None, access.clone());
        let notified = waiter.notified_owned();
        tokio::pin!(notified);

        state.finish_job(
            _sid_no,
            &canonical_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut notified)
                .await
                .is_err(),
            "freeing non-mount worker must not wake real-manifest waiter"
        );

        state.finish_job(
            sid_yes,
            &real_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing mount-capable worker must wake real-manifest waiter");
        drop(waiter);

        // cluster_status_for_principal must NOT merge workers differing only by supports_manifest_dir_mount.
        let status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(
            status.workers.len(),
            2,
            "workers differing only by supports_manifest_dir_mount must stay distinct in grouped status"
        );
        let flags: Vec<bool> = status
            .workers
            .iter()
            .map(|w| w.supports_manifest_dir_mount)
            .collect();
        assert!(flags.contains(&true));
        assert!(flags.contains(&false));
    }

    #[tokio::test]
    async fn register_worker_clamps_supports_out_dir_mount_to_sandboxed_and_preserves_grouping_and_scheduling() {
        use crate::config::SANDBOX_MODE_KVM_MICROVM;
        use crate::coordinator::auth::TenantQuotas;
        use crate::proto::EnvVar;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);

        let reg_worker = |id: &str, sandbox_mode: &str, supports_out_dir_mount: bool, speed: f64| {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 1,
                        toolchains: vec![sharding_toolchain(false)],
                        auto_install_toolchains: true,
                        speed_score: speed,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: sandbox_mode.to_string(),
                        supports_out_dir_mount,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            sid
        };

        // Non-sandboxed worker must clamp supports_out_dir_mount to false.
        let _sid_none = reg_worker("w-none", crate::config::SANDBOX_MODE_NONE, true, 100.0);
        // Fast linux-ns worker without supports_out_dir_mount.
        let _sid_ns_no = reg_worker("w-ns-no", SANDBOX_MODE_LINUX_NS, false, 50.0);
        // kvm-microvm worker preserves supports_out_dir_mount=true.
        let sid_kvm = reg_worker("w-kvm-yes", SANDBOX_MODE_KVM_MICROVM, true, 10.0);

        let admin_st = state.cluster_status(None).unwrap();
        assert!(!admin_st.workers.iter().find(|w| w.worker_id == "w-none").unwrap().supports_out_dir_mount);
        assert!(!admin_st.workers.iter().find(|w| w.worker_id == "w-ns-no").unwrap().supports_out_dir_mount);
        assert!(admin_st.workers.iter().find(|w| w.worker_id == "w-kvm-yes").unwrap().supports_out_dir_mount);

        // Tenant grouped status must NOT merge workers differing only by supports_out_dir_mount.
        let tenant_st = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(tenant_st.workers.len(), 2);
        let flags: Vec<bool> = tenant_st.workers.iter().map(|w| w.supports_out_dir_mount).collect();
        assert!(flags.contains(&true));
        assert!(flags.contains(&false));

        // Request needing real OUT_DIR mount routes ONLY to w-kvm-yes, skipping faster w-none and w-ns-no.
        let mut real_req = sharding_request();
        real_req.normalized_env = vec![EnvVar {
            key: "OUT_DIR".to_string(),
            value: "/scratch/target/debug/build/foo/out".to_string(),
        }];
        let assigned = match state.try_assign_job_for_waiter_with_access(&real_req, None, None, false, &access) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(assigned.worker_id, "w-kvm-yes");

        // Also verify linux-ns worker preserves supports_out_dir_mount=true and wakes queued waiters.
        let sid_ns_yes = reg_worker("w-ns-yes", SANDBOX_MODE_LINUX_NS, true, 20.0);
        let admin_st2 = state.cluster_status(None).unwrap();
        assert!(admin_st2.workers.iter().find(|w| w.worker_id == "w-ns-yes").unwrap().supports_out_dir_mount);

        // Occupy w-ns-yes too, then enqueue waiter and verify only w-kvm-yes/w-ns-yes wake it.
        let assigned2 = match state.try_assign_job_for_waiter_with_access(&real_req, None, None, false, &access) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned to w-ns-yes, got {other:?}"),
        };
        assert_eq!(assigned2.worker_id, "w-ns-yes");

        let waiter = state.register_queue_waiter_with_access(&real_req, None, access.clone());
        let notified = waiter.notified_owned();
        tokio::pin!(notified);
        state.finish_job(sid_kvm, &assigned.job_id, JobEvent::Failed("done".to_string()));
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing out-dir-mount-capable worker must wake waiter");
        drop(waiter);
        state.finish_job(sid_ns_yes, &assigned2.job_id, JobEvent::Failed("done".to_string()));
    }

    #[test]
    fn effective_codegen_slot_cap_parses_emit_and_cgu_flags() {
        let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();

        assert_eq!(effective_codegen_slot_cap(&[]), 16);
        assert_eq!(effective_codegen_slot_cap(&s(&["--emit=metadata"])), 1);
        assert_eq!(
            effective_codegen_slot_cap(&s(&["--emit", "dep-info,metadata"])),
            1
        );
        assert_eq!(
            effective_codegen_slot_cap(&s(&["-C", "codegen-units=8", "--emit=metadata"])),
            1
        );
        assert_eq!(
            effective_codegen_slot_cap(&s(&["--emit=metadata,link"])),
            16
        );
        assert_eq!(
            effective_codegen_slot_cap(&s(&["--emit", "obj", "-C", "codegen-units=4"])),
            4
        );
        assert_eq!(
            effective_codegen_slot_cap(&s(&["-Ccodegen-units=6"])),
            6
        );
        assert_eq!(
            effective_codegen_slot_cap(&s(&["-C", "codegen-units=0"])),
            1
        );
        assert_eq!(
            effective_codegen_slot_cap(&s(&[
                "-C",
                "codegen-units=8",
                "--",
                "-C",
                "codegen-units=2",
                "--emit=metadata",
            ])),
            8
        );
    }

    #[tokio::test]
    async fn cpu_slot_budget_solo_burst_shared_split_and_waiter_headroom() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.max_cpu_slots_per_job = 12;
        let state = CoordinatorState::open(&cfg).unwrap();

        let sid = state.alloc_session_id();
        let (tx, _rx) = mpsc::channel(32);
        let (sd_tx, _sd_rx) = oneshot::channel();
        state.register_worker(
            sid,
            WorkerRegister {
                worker_id: "w-burst".to_string(),
                cpu_cores: 16,
                max_concurrent_jobs: 16,
                toolchains: vec![sharding_toolchain(false)],
                sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                tenant_pool: "default".to_string(),
                ..Default::default()
            },
            tx,
            sd_tx,
        );

        let access_a = DispatchAccess {
            allowed_pools: Some(vec!["default".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "tenant-a".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: Some(16),
        };
        let access_b_capped = DispatchAccess {
            allowed_pools: Some(vec!["default".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "tenant-b".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: Some(1),
        };

        // Light crate always gets 1 CPU slot.
        let mut light_req = sharding_request();
        light_req.estimated_duration_ms = 500;
        light_req.is_workspace_crate = false;
        light_req.source_bytes = 4 * 1024;
        let light = match state.try_assign_job_for_waiter_with_access(
            &light_req,
            None,
            None,
            false,
            &access_a,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(light.cpu_slots, 1);
        assert_eq!(state.tenant_active_job_count("tenant-a"), 1);
        state.finish_job(sid, &light.job_id, JobEvent::Failed("done".to_string()));
        assert_eq!(state.tenant_active_job_count("tenant-a"), 0);

        // Solo heavy crate bursts up to min(max_cpu_slots_per_job=12, cgu_cap=16, cpu_cap=16) = 12.
        let mut heavy_req = sharding_request();
        heavy_req.estimated_duration_ms = 5_000;
        heavy_req.is_workspace_crate = true;
        heavy_req.source_bytes = 128 * 1024;
        let solo_heavy = match state.try_assign_job_for_waiter_with_access(
            &heavy_req,
            None,
            None,
            false,
            &access_a,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(solo_heavy.cpu_slots, 12);
        assert_eq!(state.tenant_active_job_count("tenant-a"), 12);
        state.finish_job(sid, &solo_heavy.job_id, JobEvent::Failed("done".to_string()));

        // Shared worker/tenant: job 1 takes 1 slot, then job 2 is non-solo -> capped at <= min(16/2, 16/2) = 8.
        let blocker = match state.try_assign_job_for_waiter_with_access(
            &light_req,
            None,
            None,
            false,
            &access_a,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        let shared_heavy = match state.try_assign_job_for_waiter_with_access(
            &heavy_req,
            None,
            None,
            false,
            &access_a,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(shared_heavy.cpu_slots, 8);
        assert_eq!(state.tenant_active_job_count("tenant-a"), 9);
        state.finish_job(sid, &blocker.job_id, JobEvent::Failed("done".to_string()));
        state.finish_job(sid, &shared_heavy.job_id, JobEvent::Failed("done".to_string()));

        // Cross-tenant waiter isolation & over-cap waiter bounding:
        // Tenant B (cap = 1) has 5 queued waiters, and Tenant A has cap = 8 on a 16-core worker.
        // Tenant B's 5 waiters can only take 1 simulated slot (because Tenant B's cap is 1!),
        // and MUST NOT reduce Tenant A's tenant_free (8)!
        let mut b_waiters = Vec::new();
        for _ in 0..5 {
            b_waiters.push(
                state
                    .try_register_queue_waiter_with_access(&light_req, None, access_b_capped.clone())
                    .unwrap(),
            );
        }
        let access_a_cap8 = DispatchAccess {
            max_concurrent_jobs: Some(8),
            ..access_a.clone()
        };
        // Tenant A has fair_share_active=0 < Tenant B's wait? Wait: B has active=0 too, so B's first waiter
        // wins 1 slot in simulation (bringing B to 1/1), then B's remaining 4 waiters are blocked by B's cap=1,
        // so VirtualSelf (Tenant A) wins!
        // Worker had 16 free - 1 simulated B waiter = 15 free, unsimulated B waiters all over B's cap=1 -> 0!
        // Tenant A is not solo (had_simulated_worker_waiters = true), so A gets min(12, 16, 15, 8, 16/2, 8/2) = 4
        // (and notably NOT reduced below 4 by B's 5 queued waiters!).
        let a_with_b_waiters = match state.try_assign_job_for_waiter_with_access(
            &heavy_req,
            None,
            None,
            false,
            &access_a_cap8,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned for tenant-a despite over-cap tenant-b waiters, got {other:?}"),
        };
        assert_eq!(a_with_b_waiters.cpu_slots, 4);
        state.finish_job(
            sid,
            &a_with_b_waiters.job_id,
            JobEvent::Failed("done".to_string()),
        );
        drop(b_waiters);
    }

    #[tokio::test]
    async fn release_and_grant_job_slots_respect_caps_queue_max_per_job_and_prevent_double_release() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.max_cpu_slots_per_job = 6;
        let state = CoordinatorState::open(&cfg).unwrap();

        let sid = state.alloc_session_id();
        let (tx, _rx) = mpsc::channel(32);
        let (sd_tx, _sd_rx) = oneshot::channel();
        state.register_worker(
            sid,
            WorkerRegister {
                worker_id: "w-rg".to_string(),
                cpu_cores: 8,
                max_concurrent_jobs: 8,
                toolchains: vec![sharding_toolchain(false)],
                sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                tenant_pool: "default".to_string(),
                ..Default::default()
            },
            tx,
            sd_tx,
        );

        let access = DispatchAccess {
            allowed_pools: Some(vec!["default".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "rg-tenant".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: Some(5),
        };
        let mut heavy_req = sharding_request();
        heavy_req.estimated_duration_ms = 5_000;
        heavy_req.is_workspace_crate = true;
        heavy_req.source_bytes = 128 * 1024;

        let job = match state.try_assign_job_for_waiter_with_access(
            &heavy_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        // Solo clamped by tenant cap 5 (< max_cpu_slots_per_job=6).
        assert_eq!(job.cpu_slots, 5);
        assert_eq!(state.tenant_active_job_count("rg-tenant"), 5);

        // Wrong session or 0 slots -> no-op.
        assert_eq!(state.release_job_slots(sid + 1, &job.job_id, 2), 0);
        assert_eq!(state.release_job_slots(sid, &job.job_id, 0), 0);
        assert_eq!(state.release_job_slots(sid, "missing-job", 2), 0);

        // Enqueue waiter at tenant cap 5/5, then release 3 slots -> wakes waiter!
        let waiter = state
            .try_register_queue_waiter_with_access(&heavy_req, None, access.clone())
            .unwrap();
        let notified = waiter.notified_owned();
        assert_eq!(state.release_job_slots(sid, &job.job_id, 3), 3);
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("release_job_slots must wake queued waiter");
        assert_eq!(state.tenant_active_job_count("rg-tenant"), 2);

        // While waiter is in wait_queue, grant_extra_job_slots must return 0!
        let (granted_queued, tx_opt) = state.grant_extra_job_slots(sid, &job.job_id, 4);
        assert_eq!(granted_queued, 0);
        assert!(tx_opt.is_some());
        drop(waiter);

        // Now wait queue is empty: grant_extra_job_slots grants up to tenant_free (5 - 2 = 3, total 5 <= max_per_job=6).
        let (granted, _) = state.grant_extra_job_slots(sid, &job.job_id, 10);
        assert_eq!(granted, 3);
        assert_eq!(state.tenant_active_job_count("rg-tenant"), 5);

        // Double release / over-release cannot go below 1 slot for the running job (5 -> 1 releases 4, second release returns 0).
        assert_eq!(state.release_job_slots(sid, &job.job_id, 10), 4);
        assert_eq!(state.release_job_slots(sid, &job.job_id, 1), 0);
        assert_eq!(state.tenant_active_job_count("rg-tenant"), 1);
        {
            let inner = state.inner.lock().unwrap();
            let w = &inner.workers["w-rg"];
            assert!(!w.reserved_extra_slots.contains_key(&job.job_id));
            assert_eq!(worker_active_load(w), 1);
        }

        // Now release/boost on a larger tenant cap to verify max_cpu_slots_per_job (6) cap in grant_extra_job_slots.
        let wide_access = DispatchAccess {
            namespace: "wide-tenant".to_string(),
            max_concurrent_jobs: Some(16),
            ..access
        };
        let mut light_req = sharding_request();
        light_req.estimated_duration_ms = 500;
        light_req.is_workspace_crate = false;
        light_req.source_bytes = 1024;
        let light = match state.try_assign_job_for_waiter_with_access(
            &light_req,
            None,
            None,
            false,
            &wide_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(light.cpu_slots, 1);
        // worker_free = 8 - 2 = 6, cpu_headroom = 8 - 1 = 7, per_job_headroom = 6 - 1 = 5 -> granted = 5!
        let (granted_wide, _) = state.grant_extra_job_slots(sid, &light.job_id, 10);
        assert_eq!(granted_wide, 5);
        assert_eq!(state.tenant_active_job_count("wide-tenant"), 6);

        state.finish_job(sid, &job.job_id, JobEvent::Failed("done".to_string()));
        state.finish_job(sid, &light.job_id, JobEvent::Failed("done".to_string()));
        assert_eq!(state.tenant_active_job_count("rg-tenant"), 0);
        assert_eq!(state.tenant_active_job_count("wide-tenant"), 0);
    }

    #[tokio::test]
    async fn cpu_slot_tenant_accounting_symmetric_on_finish_cancel_early_release_boost_and_disconnect() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.parallel_frontend_threads = 4;
        let state = CoordinatorState::open(&cfg).unwrap();

        let mut tc = sharding_toolchain(true);
        tc.bitcode_sharding_supported = true;
        tc.llvm_targets = vec!["aarch64".to_string()];
        tc.parallel_frontend_supported = true;

        let reg = |wid: &str| {
            let sid = state.alloc_session_id();
            let (tx, _rx) = mpsc::channel(32);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state.register_worker(
                sid,
                WorkerRegister {
                    worker_id: wid.to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    toolchains: vec![tc.clone()],
                    sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                    tenant_pool: "default".to_string(),
                    supports_darwin_llvm_ar: true,
                    ..Default::default()
                },
                tx,
                sd_tx,
            );
            sid
        };
        let sid1 = reg("w-sym-1");
        let _sid2 = reg("w-sym-2");

        let access = DispatchAccess {
            allowed_pools: Some(vec!["default".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "sym-tenant".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: Some(32),
        };

        let mut req_1cgu_pf = sharding_request();
        req_1cgu_pf.estimated_duration_ms = 5_000;
        req_1cgu_pf.is_workspace_crate = true;
        req_1cgu_pf.source_bytes = 128 * 1024;
        req_1cgu_pf.parallel_frontend_threads = 4;
        req_1cgu_pf.normalized_args = vec!["-C".to_string(), "codegen-units=1".to_string()];

        // 1. 1-CGU PF early release on emit_pipelined_metadata + boost + finish_job.
        let j1 = match state.try_assign_job_for_waiter_with_access(
            &req_1cgu_pf,
            None,
            None,
            true,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(j1.cpu_slots, 4);
        assert_eq!(state.tenant_active_job_count("sym-tenant"), 4);

        state.emit_pipelined_metadata(
            j1.session_id,
            JobPipelinedMetadata {
                job_id: j1.job_id.clone(),
                metadata: None,
                json_artifact_line: Vec::new(),
                inline_blob: None,
            },
        );
        assert_eq!(state.tenant_active_job_count("sym-tenant"), 1);

        let (granted, _) = state.grant_extra_job_slots(j1.session_id, &j1.job_id, 3);
        assert_eq!(granted, 3);
        assert_eq!(state.tenant_active_job_count("sym-tenant"), 4);

        state.finish_job(j1.session_id, &j1.job_id, JobEvent::Failed("done".to_string()));
        assert_eq!(state.tenant_active_job_count("sym-tenant"), 0);

        // 2. Bitcode shard 0 early release on deliver_bitcode_cgu_emit + cancel_job.
        let shard0 = state
            .try_assign_bitcode_shard0_with_access(&req_1cgu_pf, &access)
            .expect("bitcode shard0 should assign");
        assert_eq!(shard0.cpu_slots, 4);
        assert_eq!(state.tenant_active_job_count("sym-tenant"), 4);
        let _emit_rx = state.register_bitcode_parent(shard0.job_id.clone());
        state.deliver_bitcode_cgu_emit(
            shard0.session_id,
            BitcodeCguEmit {
                parent_job_id: shard0.job_id.clone(),
                cgu_id: "cgu0".to_string(),
                bc_digest: "0".repeat(64),
                bc_raw_size: 10,
                bc_zstd_inline: Vec::new(),
            },
        );
        assert_eq!(state.tenant_active_job_count("sym-tenant"), 1);
        state.cleanup_bitcode_parent_and_tasks(&shard0.job_id, "cleanup");
        state.cancel_job(&shard0.job_id, "cancel").await;
        assert_eq!(state.tenant_active_job_count("sym-tenant"), 0);

        // 3. Worker disconnect drains multi-slot + boosted job back to exact 0.
        let mut heavy_req = sharding_request();
        heavy_req.estimated_duration_ms = 5_000;
        heavy_req.is_workspace_crate = true;
        heavy_req.source_bytes = 128 * 1024;
        let j3 = match state.try_assign_job_for_waiter_with_access(
            &heavy_req,
            Some("w-sym-2"),
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned on w-sym-1, got {other:?}"),
        };
        assert_eq!(j3.worker_id, "w-sym-1");
        assert_eq!(j3.cpu_slots, 8);
        assert_eq!(state.tenant_active_job_count("sym-tenant"), 8);
        state.unregister_worker_session("w-sym-1", sid1);
        assert_eq!(state.tenant_active_job_count("sym-tenant"), 0);
    }

    #[tokio::test]
    async fn register_and_schedule_respect_supports_workspace_layout_across_non_ns_and_grouping() {
        use crate::coordinator::auth::TenantQuotas;
        use crate::proto::EnvVar;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);

        let reg_worker = |id: &str,
                          sandbox_mode: &str,
                          supports_workspace_layout: bool,
                          speed: f64| {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 1,
                        toolchains: vec![sharding_toolchain(false)],
                        auto_install_toolchains: true,
                        speed_score: speed,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: sandbox_mode.to_string(),
                        supports_workspace_layout,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            sid
        };

        // 1. Only worker without supports_workspace_layout online:
        //    /__shardc__/ws/sub gets NoEligibleWorker AND auto_install_targets skips it.
        let sid_no = reg_worker("w-no-ws", crate::config::SANDBOX_MODE_NONE, false, 100.0);

        let mut ws_req = sharding_request();
        ws_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws/sub".to_string(),
        }];
        let mut missing_tc_ws_req = ws_req.clone();
        missing_tc_ws_req.rustc_commit_hash = "deadbeefdeadbeef".to_string();

        match state.try_assign_job_for_waiter_with_access(
            &missing_tc_ws_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert!(
                    auto_install_targets.is_empty(),
                    "auto_install_targets must skip workers without supports_workspace_layout"
                );
            }
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }

        // 2. Register a non-ns worker with supports_workspace_layout=true:
        //    it must NOT be clamped to false (unlike supports_manifest_dir_mount).
        let sid_yes = reg_worker("w-non-ns-ws", crate::config::SANDBOX_MODE_NONE, true, 1.0);
        let admin_status = state.cluster_status(None).unwrap();
        let non_ns_summary = admin_status
            .workers
            .iter()
            .find(|w| w.worker_id == "w-non-ns-ws")
            .expect("w-non-ns-ws present");
        assert!(
            non_ns_summary.supports_workspace_layout,
            "non-ns worker must keep supports_workspace_layout=true (not clamped)"
        );

        // Canonical /__shardc__/src request still routes to faster w-no-ws;
        // /__shardc__/ws/sub routes ONLY to w-non-ns-ws.
        let mut canonical_req = sharding_request();
        canonical_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        }];
        let canonical_job = match state.try_assign_job_for_waiter_with_access(
            &canonical_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected canonical job Assigned, got {other:?}"),
        };
        assert_eq!(canonical_job.worker_id, "w-no-ws");

        let ws_job = match state.try_assign_job_for_waiter_with_access(
            &ws_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected ws job Assigned, got {other:?}"),
        };
        assert_eq!(ws_job.worker_id, "w-non-ns-ws");

        // 3. Queue waiter for ws_req wakes ONLY when w-non-ns-ws frees, not when w-no-ws frees.
        let waiter = state.register_queue_waiter_with_access(&ws_req, None, access.clone());
        let notified = waiter.notified_owned();
        tokio::pin!(notified);

        state.finish_job(
            sid_no,
            &canonical_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut notified)
                .await
                .is_err(),
            "freeing non-ws worker must not wake workspace-layout waiter"
        );

        state.finish_job(
            sid_yes,
            &ws_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing ws-capable worker must wake workspace-layout waiter");
        drop(waiter);

        // 4. cluster_status_for_principal keeps workers differing only by supports_workspace_layout distinct.
        let status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(
            status.workers.len(),
            2,
            "workers differing only by supports_workspace_layout must stay distinct in grouped status"
        );
        let flags: Vec<bool> = status
            .workers
            .iter()
            .map(|w| w.supports_workspace_layout)
            .collect();
        assert!(flags.contains(&true));
        assert!(flags.contains(&false));
    }

    #[test]
    fn toolchain_matches_spec_requires_darwin_lld_for_darwin_and_preserves_in_canonical_key() {
        let gnu_only_tc = ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "abcdef1234567890".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-apple-darwin".to_string(),
            ],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: true,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };
        let darwin_capable_tc = ToolchainInfo {
            supports_darwin_lld_linking: true,
            supports_msvc_lld_linking: false,
            ..gnu_only_tc.clone()
        };

        // 1. ClientVirtualSysroot targeting Darwin requires supports_darwin_lld_linking.
        assert!(!toolchain_matches_spec(
            &gnu_only_tc,
            "1.99.0-nightly",
            "abcdef1234567890",
            "aarch64-apple-darwin",
            "21.1",
            "aarch64-apple-darwin",
            crate::proto::LinkMode::ClientVirtualSysroot,
            false,
            false,
            false,
            None,
            false,
            false,
            false,
        ));
        assert!(toolchain_matches_spec(
            &darwin_capable_tc,
            "1.99.0-nightly",
            "abcdef1234567890",
            "aarch64-apple-darwin",
            "21.1",
            "aarch64-apple-darwin",
            crate::proto::LinkMode::ClientVirtualSysroot,
            false,
            false,
            false,
            None,
            false,
            false,
            false,
        ));

        // Linux ClientVirtualSysroot accepts GNU-only lld as well as Darwin-capable lld.
        assert!(toolchain_matches_spec(
            &gnu_only_tc,
            "1.99.0-nightly",
            "abcdef1234567890",
            "x86_64-unknown-linux-gnu",
            "21.1",
            "x86_64-unknown-linux-gnu",
            crate::proto::LinkMode::ClientVirtualSysroot,
            false,
            false,
            false,
            None,
            false,
            false,
            false,
        ));

        // LinkMode::None does not require supports_darwin_lld_linking.
        assert!(toolchain_matches_spec(
            &gnu_only_tc,
            "1.99.0-nightly",
            "abcdef1234567890",
            "aarch64-apple-darwin",
            "21.1",
            "aarch64-apple-darwin",
            crate::proto::LinkMode::None,
            false,
            false,
            false,
            None,
            false,
            false,
            false,
        ));

        // 2. CanonicalToolchainKey preserves supports_darwin_lld_linking in multi-tenant GetClusterStatus.
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            worker_id_prefix: None,
        };

        let register = |id: &str, tc: ToolchainInfo| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc],
                        glibc_version: None,
                        auto_install_toolchains: false,
                        speed_score: 1.0,
                        rtt_ms: 0.0,
                        supports_tree_bundles: true,
                        supports_native_linking: false,
                        cas_advertise_url: String::new(),
                        supports_conditional_overlapped_upload: false,
                        tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (rx, sd_rx)
        };
        let _r1 = register("w-gnu-only", gnu_only_tc);
        let _r2 = register("w-darwin-lld", darwin_capable_tc);

        let tenant = AuthPrincipal::Tenant {
            token_id: "tok_t1".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            quotas: Default::default(),
            suspended: false,
        };
        let status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(status.workers.len(), 2);
        let darwin_flags: Vec<bool> = status
            .workers
            .iter()
            .flat_map(|w| w.toolchains.iter().map(|tc| tc.supports_darwin_lld_linking))
            .collect();
        assert!(darwin_flags.contains(&true));
        assert!(darwin_flags.contains(&false));
    }

    #[tokio::test]
    async fn worker_clang_capability_matches_target_and_language_and_survives_tenant_anonymization()
    {
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(true),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_def_tok = AuthPrincipal::Worker {
            token_id: "tok_w_def".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let worker_ent_tok = AuthPrincipal::Worker {
            token_id: "tok_w_ent".to_string(),
            allowed_pools: vec!["enterprise".to_string()],
            worker_id_prefix: None,
        };

        let clang_19_a = ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "Ubuntu clang version 19.1.7".to_string(),
            supported_targets: vec![
                "aarch64-apple-darwin".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
            ],
            supported_languages: vec![
                "c".to_string(),
                "c++".to_string(),
                "objective-c".to_string(),
                "objective-c++".to_string(),
            ],
            target_capabilities: Vec::new(),
        };
        let clang_19_b = ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "Ubuntu clang version 19.1.7".to_string(),
            supported_targets: vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-apple-darwin".to_string(),
            ],
            supported_languages: vec![
                "objective-c++".to_string(),
                "objective-c".to_string(),
                "c++".to_string(),
                "c".to_string(),
            ],
            target_capabilities: Vec::new(),
        };
        let clang_20_ent = ClangToolchainInfo {
            clang_version: "20.1.0".to_string(),
            version_banner: "Debian clang version 20.1.0".to_string(),
            supported_targets: vec!["aarch64-apple-darwin".to_string()],
            supported_languages: vec!["c".to_string()],
            target_capabilities: Vec::new(),
        };

        let register = |tok: &AuthPrincipal,
                        id: &str,
                        pool: &str,
                        speed: f64,
                        slots: u32,
                        clang: Option<ClangToolchainInfo>| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    tok,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: slots,
                        max_concurrent_jobs: slots,
                        toolchains: vec![sharding_toolchain(true)],
                        glibc_version: None,
                        auto_install_toolchains: false,
                        speed_score: speed,
                        rtt_ms: 0.0,
                        supports_tree_bundles: true,
                        supports_native_linking: false,
                        cas_advertise_url: String::new(),
                        supports_conditional_overlapped_upload: false,
                        tenant_pool: pool.to_string(),
                        sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                        supports_manifest_dir_mount: false,
                        supports_workspace_layout: false,
                        clang,
                        supports_darwin_dsymutil: false,
                        supports_darwin_llvm_ar: false,
                        supports_out_dir_mount: false,
                        supports_ws_manifest: false,
                        max_job_memory_bytes: 0,
                        supports_real_ws_manifest: false,
                        supports_self_contained_linking: false,
                        supports_ws_extra_files: false,
                        dtlto_clang_backends: Vec::new(),
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (sid, rx, sd_rx)
        };

        let (sid_a, _rx_a, _sd_a) =
            register(&worker_def_tok, "w-clang-a", "default", 4.0, 1, Some(clang_19_a));
        let (sid_b, mut rx_b, _sd_b) =
            register(&worker_def_tok, "w-clang-b", "default", 7.0, 1, Some(clang_19_b));
        let (_sid_c, _rx_c, _sd_c) =
            register(&worker_def_tok, "w-no-clang", "default", 9.0, 1, None);
        let (_sid_e, _rx_e, _sd_e) = register(
            &worker_ent_tok,
            "w-ent-clang",
            "enterprise",
            10.0,
            1,
            Some(clang_20_ent),
        );

        let tenant = AuthPrincipal::Tenant {
            token_id: "tok_acme".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 2,
                max_private_cas_bytes: 1024 * 1024,
                max_session_pin_bytes: 1024 * 1024,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(status.workers.len(), 2, "w-clang-a and w-clang-b collapse into one group, w-no-clang in second group");
        let clang_groups: Vec<&ClangToolchainInfo> = status
            .workers
            .iter()
            .filter_map(|w| w.clang.as_ref())
            .collect();
        assert_eq!(clang_groups.len(), 1);
        assert_eq!(clang_groups[0].clang_version, "19.1.7");
        assert_eq!(
            clang_groups[0].supported_targets,
            vec![
                "aarch64-apple-darwin".to_string(),
                "x86_64-unknown-linux-gnu".to_string()
            ]
        );
        assert_eq!(
            clang_groups[0].supported_languages,
            vec![
                "c".to_string(),
                "c++".to_string(),
                "objective-c".to_string(),
                "objective-c++".to_string()
            ]
        );

        let access = state.dispatch_access_for_principal(&tenant);
        let infos =
            state.distinct_online_clang_infos(&access, "aarch64-apple-darwin", "objective-c");
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].clang_version, "19.1.7");
        assert!(
            state
                .distinct_online_clang_infos(&access, "aarch64-apple-darwin", "fortran")
                .is_empty()
        );

        assert!(matches!(
            state.try_assign_c_job(&access, "wasm32-unknown-unknown", "c", None, None),
            AssignCJobOutcome::NoMatchingWorker
        ));

        // Fastest matching worker (w-clang-b) is assigned first.
        let job_b = match state.try_assign_c_job(
            &access,
            "aarch64-apple-darwin",
            "objective-c",
            None,
            None,
        ) {
            AssignCJobOutcome::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(job_b.worker_id, "w-clang-b");
        assert_eq!(job_b.session_id, sid_b);
        assert_eq!(job_b.worker_clang.clang_version, "19.1.7");

        // Second C job goes to w-clang-a.
        let job_a = match state.try_assign_c_job(
            &access,
            "aarch64-apple-darwin",
            "objective-c",
            None,
            None,
        ) {
            AssignCJobOutcome::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(job_a.worker_id, "w-clang-a");
        assert_eq!(job_a.session_id, sid_a);

        // Tenant is now at max_concurrent_jobs (2) -> TenantAtCapacity.
        assert!(matches!(
            state.try_assign_c_job(&access, "aarch64-apple-darwin", "objective-c", None, None),
            AssignCJobOutcome::TenantAtCapacity
        ));

        // Enqueue a C waiter, then cancel job_b synchronously and confirm waiter wakes + CancelJob sent.
        let waiter = state
            .enqueue_c_waiter(access.clone(), "aarch64-apple-darwin", "objective-c", None)
            .unwrap();
        let notified = waiter.notified_owned();
        state.cancel_job_sync(&job_b.job_id, "client disconnected");
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("C waiter should wake when job_b is cancelled");
        match rx_b.try_recv() {
            Ok(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::CancelJob(c)),
            })) => {
                assert_eq!(c.job_id, job_b.job_id);
                assert_eq!(c.reason, "client disconnected");
            }
            other => panic!("expected CancelJob on worker channel, got {other:?}"),
        }

        // Re-assign via waiter guard, then finish cleanly via finish_job.
        let mut job_b2 = match state.try_assign_c_job(
            &access,
            "aarch64-apple-darwin",
            "objective-c",
            None,
            Some(&waiter),
        ) {
            AssignCJobOutcome::Assigned(j) => j,
            other => panic!("expected Assigned for woken waiter, got {other:?}"),
        };
        drop(waiter);
        state.finish_job(
            sid_b,
            &job_b2.job_id,
            JobEvent::CCompleted {
                result: crate::proto::CObjectResult::default(),
                inline_object: None,
                duration_ms: 12,
                embeds_canonical_path: false,
            },
        );
        assert!(matches!(
            job_b2.event_rx.recv().await,
            Some(JobEvent::CCompleted { duration_ms: 12, .. })
        ));
        state.cancel_job_sync(&job_a.job_id, "cleanup");
    }

    #[test]
    fn worker_supports_c_job_uses_target_scoped_capabilities_and_preserves_darwin_objc() {
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(true),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let worker_tok = AuthPrincipal::Worker {
            token_id: "tok_w_scoped".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let scoped_clang = ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "Ubuntu clang version 19.1.7".to_string(),
            supported_targets: vec![
                "aarch64-apple-darwin".to_string(),
                "x86_64-pc-windows-msvc".to_string(),
            ],
            supported_languages: vec!["c".to_string(), "c++".to_string()],
            target_capabilities: vec![
                ClangTargetCapability {
                    target_triple: "aarch64-apple-darwin".to_string(),
                    languages: vec![
                        "c".to_string(),
                        "c++".to_string(),
                        "objective-c".to_string(),
                        "objective-c++".to_string(),
                    ],
                },
                ClangTargetCapability {
                    target_triple: "x86_64-pc-windows-msvc".to_string(),
                    languages: vec!["c".to_string(), "c++".to_string()],
                },
            ],
        };
        let sid = state.alloc_session_id();
        let (tx, _rx) = mpsc::channel(4);
        let (sd_tx, _sd_rx) = oneshot::channel();
        state
            .register_worker_for_principal(
                &worker_tok,
                sid,
                WorkerRegister {
                    worker_id: "w-scoped".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![sharding_toolchain(true)],
                    glibc_version: None,
                    auto_install_toolchains: false,
                    speed_score: 5.0,
                    rtt_ms: 0.0,
                    supports_tree_bundles: true,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: Some(scoped_clang),
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    supports_out_dir_mount: false,
                    supports_ws_manifest: false,
                    max_job_memory_bytes: 0,
                    supports_real_ws_manifest: false,
                    supports_self_contained_linking: false,
                    supports_ws_extra_files: false,
                    dtlto_clang_backends: Vec::new(),
                },
                tx,
                sd_tx,
            )
            .unwrap();

        let tenant = AuthPrincipal::Tenant {
            token_id: "tok".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 4,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 1024,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);
        // Darwin keeps objective-c / objective-c++ via target_capabilities even though flat supported_languages only has c/c++
        assert!(matches!(
            state.try_assign_c_job(&access, "aarch64-apple-darwin", "objective-c", None, None),
            AssignCJobOutcome::Assigned(_)
        ));
        // MSVC allows c and c++, rejects objective-c
        assert!(matches!(
            state.try_assign_c_job(&access, "x86_64-pc-windows-msvc", "c++", None, None),
            AssignCJobOutcome::Assigned(_)
        ));
        assert!(matches!(
            state.try_assign_c_job(&access, "x86_64-pc-windows-msvc", "objective-c", None, None),
            AssignCJobOutcome::NoMatchingWorker
        ));
        // Anonymized cluster status preserves target_capabilities
        let status = state.cluster_status_for_principal(&tenant, None).unwrap();
        let clang_out = status.workers[0].clang.as_ref().unwrap();
        assert_eq!(clang_out.target_capabilities.len(), 2);
    }

    #[test]
    fn worker_matching_enforces_darwin_dsymutil_and_llvm_ar_and_preserves_in_anonymized_status() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            worker_id_prefix: None,
        };
        let darwin_tc = ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: "abcdef1234567890".to_string(),
            commit_date: "2026-01-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1.0".to_string(),
            target_triples: vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-apple-darwin".to_string(),
            ],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: true,
            supports_darwin_lld_linking: true,
            supports_msvc_lld_linking: false,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string(), "aarch64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };

        let register = |id: &str, dsymutil: bool, llvm_ar: bool| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 8,
                        max_concurrent_jobs: 8,
                        toolchains: vec![darwin_tc.clone()],
                        glibc_version: None,
                        auto_install_toolchains: false,
                        speed_score: if !dsymutil && !llvm_ar { 10.0 } else { 4.0 },
                        rtt_ms: 0.0,
                        supports_tree_bundles: true,
                        supports_native_linking: false,
                        cas_advertise_url: String::new(),
                        supports_conditional_overlapped_upload: false,
                        tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                        sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                        supports_manifest_dir_mount: false,
                        supports_workspace_layout: false,
                        clang: None,
                        supports_darwin_dsymutil: dsymutil,
                        supports_darwin_llvm_ar: llvm_ar,
                        supports_out_dir_mount: false,
                        supports_ws_manifest: false,
                        max_job_memory_bytes: 0,
                        supports_real_ws_manifest: false,
                        supports_self_contained_linking: false,
                        supports_ws_extra_files: false,
                        dtlto_clang_backends: Vec::new(),
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (sid, rx, sd_rx)
        };

        // Fastest worker lacks both dsymutil and llvm-ar; two others provide one each.
        let (_sid_plain, _rx_plain, _sd_plain) = register("w-darwin-plain", false, false);
        let (sid_dsym, _rx_dsym, _sd_dsym) = register("w-darwin-dsym", true, false);
        let (sid_ar, _rx_ar, _sd_ar) = register("w-darwin-ar", false, true);

        let tenant = AuthPrincipal::Tenant {
            token_id: "tok_acme".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            quotas: Default::default(),
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);

        // 1. Darwin debug packed link requires supports_darwin_dsymutil (routes to w-darwin-dsym).
        let dsym_req = ExecuteRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            rustc_release: "1.99.1".to_string(),
            rustc_commit_hash: "abcdef1234567890".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            llvm_version: "21.1.0".to_string(),
            link_mode: crate::proto::LinkMode::ClientVirtualSysroot as i32,
            normalized_args: vec![
                "-C".to_string(),
                "debuginfo=2".to_string(),
                "-C".to_string(),
                "split-debuginfo=packed".to_string(),
            ],
            ..Default::default()
        };
        match state.try_assign_job_for_waiter_with_access(&dsym_req, None, None, false, &access) {
            AssignDecision::Assigned(job) => {
                assert_eq!(job.worker_id, "w-darwin-dsym");
                assert_eq!(job.session_id, sid_dsym);
                state.cancel_job_sync(&job.job_id, "test cleanup");
            }
            other => panic!("expected w-darwin-dsym assignment, got {other:?}"),
        }

        // Waiter matching also enforces require_darwin_dsymutil.
        let waiter = state.register_queue_waiter_with_access(&dsym_req, None, access.clone());
        {
            let inner = state.inner.lock().unwrap();
            let q_waiter = inner.wait_queue.get(&waiter.key).unwrap();
            assert!(!waiter_matches_worker(q_waiter, &inner.workers["w-darwin-plain"]));
            assert!(!waiter_matches_worker(q_waiter, &inner.workers["w-darwin-ar"]));
            assert!(waiter_matches_worker(q_waiter, &inner.workers["w-darwin-dsym"]));
        }
        drop(waiter);

        // 2. Darwin debuginfo=0 link does not require dsymutil (routes to fastest w-darwin-plain).
        let nodbg_req = ExecuteRequest {
            normalized_args: vec!["-C".to_string(), "debuginfo=0".to_string()],
            ..dsym_req.clone()
        };
        match state.try_assign_job_for_waiter_with_access(&nodbg_req, None, None, false, &access) {
            AssignDecision::Assigned(job) => {
                assert_eq!(job.worker_id, "w-darwin-plain");
                state.cancel_job_sync(&job.job_id, "test cleanup");
            }
            other => panic!("expected w-darwin-plain assignment, got {other:?}"),
        }

        // 3. Darwin .rlib bitcode Shard 0 requires supports_darwin_llvm_ar (routes to w-darwin-ar).
        let darwin_rlib_req = ExecuteRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            rustc_release: "1.99.1".to_string(),
            rustc_commit_hash: "abcdef1234567890".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            llvm_version: "21.1.0".to_string(),
            link_mode: crate::proto::LinkMode::None as i32,
            ..Default::default()
        };
        let shard0 = state
            .try_assign_bitcode_shard0_with_access(&darwin_rlib_req, &access)
            .expect("darwin rlib shard0 should assign to llvm-ar worker");
        assert_eq!(shard0.worker_id, "w-darwin-ar");
        assert_eq!(shard0.session_id, sid_ar);
        state.cancel_job_sync(&shard0.job_id, "test cleanup");

        // Linux .rlib bitcode Shard 0 does not require supports_darwin_llvm_ar (fastest wins).
        let linux_rlib_req = ExecuteRequest {
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            ..darwin_rlib_req
        };
        let linux_shard0 = state
            .try_assign_bitcode_shard0_with_access(&linux_rlib_req, &access)
            .expect("linux rlib shard0 should assign");
        assert_eq!(linux_shard0.worker_id, "w-darwin-plain");
        state.cancel_job_sync(&linux_shard0.job_id, "test cleanup");

        // 4. Both capability flags propagate in Admin cluster_status and stay distinct in anonymized GroupKey.
        let admin_status = state
            .cluster_status_for_principal(&AuthPrincipal::Admin { token_id: "adm".to_string() }, None)
            .unwrap();
        assert_eq!(admin_status.workers.len(), 3);
        let admin_dsym = admin_status
            .workers
            .iter()
            .find(|w| w.worker_id == "w-darwin-dsym")
            .unwrap();
        assert!(admin_dsym.supports_darwin_dsymutil);
        assert!(!admin_dsym.supports_darwin_llvm_ar);
        let admin_ar = admin_status
            .workers
            .iter()
            .find(|w| w.worker_id == "w-darwin-ar")
            .unwrap();
        assert!(!admin_ar.supports_darwin_dsymutil);
        assert!(admin_ar.supports_darwin_llvm_ar);

        let tenant_status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(
            tenant_status.workers.len(),
            3,
            "workers differing only in (supports_darwin_dsymutil, supports_darwin_llvm_ar) must not collapse"
        );
        let flags: Vec<(bool, bool)> = tenant_status
            .workers
            .iter()
            .map(|w| (w.supports_darwin_dsymutil, w.supports_darwin_llvm_ar))
            .collect();
        assert!(flags.contains(&(false, false)));
        assert!(flags.contains(&(true, false)));
        assert!(flags.contains(&(false, true)));
    }

    #[tokio::test]
    async fn drain_worker_excludes_all_dispatch_paths_and_preserves_waiters_and_slot_grants() {
        let (_dir, state) = test_state();

        let commit = "abcdef1234567890".to_string();
        let llvm_ver = "21.1".to_string();
        let tc = ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: commit.clone(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            llvm_version: llvm_ver.clone(),
            target_triples: vec!["aarch64-apple-darwin".to_string()],
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["aarch64".to_string()],
            parallel_frontend_supported: true,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };
        let clang = ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "clang 19.1.7".to_string(),
            supported_targets: vec!["aarch64-apple-darwin".to_string()],
            supported_languages: vec!["c".to_string()],
            target_capabilities: Vec::new(),
        };

        let reg = |id: &str, auto_install: bool| {
            let sid = state.alloc_session_id();
            let (tx, _rx) = mpsc::channel(16);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state.register_worker(
                sid,
                WorkerRegister {
                    worker_id: id.to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![tc.clone()],
                    clang: Some(clang.clone()),
                    auto_install_toolchains: auto_install,
                    speed_score: 5.0,
                    ..Default::default()
                },
                tx,
                sd_tx,
            );
            sid
        };

        // 1. Unknown worker drain returns found: false; stale session_id mark_worker_draining returns false.
        let missing = state.drain_worker("w-missing");
        assert!(!missing.found);
        assert!(!missing.draining);
        assert!(missing.worker_tx.is_none());

        let s1 = reg("w-1", true);
        let s2 = reg("w-2", false);
        assert!(!state.mark_worker_draining("w-1", s1 + 999));

        // 2. Start a job on w-1 and a bitcode parent/task on w-1 -> w-2 before draining w-2.
        let mut req = sharding_request();
        req.estimated_duration_ms = 100;
        req.parallel_frontend_threads = 2;
        let access = state.dispatch_access_for_principal(&AuthPrincipal::Legacy);

        let running_job = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-2"),
            None,
            true,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned on w-1, got {other:?}"),
        };
        assert_eq!(running_job.worker_id, "w-1");

        // Drain w-1: idempotent, reports active_jobs = 1, excludes w-1 from free_worker_slot_counts & cluster_status.
        let d1 = state.drain_worker("w-1");
        assert!(d1.found);
        assert!(d1.draining);
        assert_eq!(d1.active_jobs, 1);
        assert!(d1.worker_tx.is_some());
        let d1_again = state.drain_worker("w-1");
        assert!(d1_again.found && d1_again.draining);

        {
            let inner = state.inner.lock().unwrap();
            let free = free_worker_slot_counts(&inner.workers, &inner.dtlto_resume_waiters);
            assert!(!free.contains_key("w-1"));
            assert!(free.contains_key("w-2"));
        }
        let status = state.cluster_status(None).unwrap();
        assert_eq!(status.workers.len(), 1);
        assert_eq!(status.workers[0].worker_id, "w-2");

        // Already-running job on draining w-1 still receives grant_extra_job_slots.
        let (granted, grant_tx) = state.grant_extra_job_slots(s1, &running_job.job_id, 1);
        assert_eq!(granted, 1);
        assert!(grant_tx.is_some());

        // Sharded & client-shards & bitcode shard0 require non-draining workers:
        // With w-1 draining and w-2 ready, sharded has <2 ready workers -> None;
        // client_shards excluding w-2 -> None; bitcode shard0 has no ready secondary worker -> None.
        assert!(
            state
                .try_assign_sharded_job_with_access(&req, None, &access)
                .is_none()
        );
        assert!(
            state
                .try_assign_client_shards_with_access(&req, Some("w-2"), 2, None, &access)
                .is_none()
        );
        assert!(
            state
                .try_assign_bitcode_shard0_with_access(&req, &access)
                .is_none()
        );

        // With w-1 draining, bitcode CGU task cannot be assigned to w-1 (even if w-2 is parent).
        let _emit_rx = state.register_bitcode_parent("bc-parent".to_string());
        assert!(
            state
                .try_assign_bitcode_cgu_task_with_access(
                    "bc-parent",
                    "cgu.0",
                    "w-2",
                    None,
                    &commit,
                    &llvm_ver,
                    "aarch64",
                    &access,
                )
                .is_none()
        );
        state.cleanup_bitcode_parent_and_tasks("bc-parent", "cleanup");

        // Now mark w-2 draining via mark_worker_draining with matching session_id.
        assert!(state.mark_worker_draining("w-2", s2));

        // Both workers draining:
        // - Rust dispatch returns Busy (preserving waiter, not NoEligibleWorker)
        // - C dispatch returns AllWorkersBusy (not NoMatchingWorker)
        // - Unmatched Rust toolchain does NOT send auto_install to draining w-1
        assert!(matches!(
            state.try_assign_job_for_waiter_with_access(&req, None, None, false, &access),
            AssignDecision::Busy
        ));
        assert!(matches!(
            state.try_assign_c_job(&access, "aarch64-apple-darwin", "c", None, None),
            AssignCJobOutcome::AllWorkersBusy
        ));
        let mut unmatched_req = req.clone();
        unmatched_req.rustc_commit_hash = "9999999999999999".to_string();
        match state.try_assign_job_for_waiter_with_access(
            &unmatched_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert!(
                auto_install_targets.is_empty(),
                "draining workers must not receive auto_install_targets"
            ),
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }

        // Queued waiter is NOT fast-failed while matching draining worker is connected,
        // and wakes when a replacement ready worker registers.
        let waiter = state.register_queue_waiter_with_access(&req, None, access.clone());
        let notified = waiter.notified_owned();
        // Finishing running_job on draining w-1 calls wake_eligible_waiters_locked:
        // Pass 1 keeps waiter queued (not woken), Pass 2 sees 0 free ready slots.
        state.finish_job(s1, &running_job.job_id, JobEvent::Failed("done".to_string()));
        assert!(
            tokio::time::timeout(Duration::from_millis(25), notified)
                .await
                .is_err(),
            "waiter must stay queued while matching draining worker is connected"
        );
        let notified2 = waiter.notified_owned();
        let _s3 = reg("w-3", false);
        tokio::time::timeout(Duration::from_secs(1), notified2)
            .await
            .expect("waiter should wake when replacement ready worker connects");
        drop(waiter);
    }

    #[test]
    fn list_workers_admin_tracks_idleness_bitcode_occupied_slots_and_dispatchable_queue() {
        use crate::coordinator::auth::TenantQuotas;
        let (_dir, state) = test_state();

        let commit = "abcdef1234567890".to_string();
        let llvm_ver = "21.1".to_string();
        let tc = ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: commit.clone(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            llvm_version: llvm_ver.clone(),
            target_triples: vec!["aarch64-apple-darwin".to_string()],
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["aarch64".to_string()],
            parallel_frontend_supported: true,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };

        let reg = |id: &str| {
            let sid = state.alloc_session_id();
            let (tx, _rx) = mpsc::channel(16);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state.register_worker(
                sid,
                WorkerRegister {
                    worker_id: id.to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    toolchains: vec![tc.clone()],
                    speed_score: 5.0,
                    ..Default::default()
                },
                tx,
                sd_tx,
            );
            sid
        };

        let s_a = reg("w-a");
        let s_b = reg("w-b");

        // Connected workers start idle with non-zero idle_since_unix_secs.
        let snap0 = state.list_workers_admin();
        assert_eq!(snap0.workers.len(), 2);
        assert!(snap0.workers[0].connected_at_unix_secs > 0);
        assert_eq!(
            snap0.workers[0].idle_since_unix_secs,
            snap0.workers[0].connected_at_unix_secs
        );
        assert_eq!(snap0.ready_occupied_slots, 0);

        // Assign a job on w-a and grant 2 extra slots -> idle_since becomes 0, occupied_slots = 3.
        let mut req = sharding_request();
        req.estimated_duration_ms = 100;
        req.parallel_frontend_threads = 2;
        let legacy_access = state.dispatch_access_for_principal(&AuthPrincipal::Legacy);
        let job_a = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-b"),
            None,
            false,
            &legacy_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned on w-a, got {other:?}"),
        };
        let (granted, _) = state.grant_extra_job_slots(s_a, &job_a.job_id, 2);
        assert_eq!(granted, 2);

        let snap1 = state.list_workers_admin();
        let wa1 = snap1.workers.iter().find(|w| w.worker_id == "w-a").unwrap();
        assert_eq!(wa1.active_jobs, 1);
        assert_eq!(wa1.occupied_slots, 3);
        assert_eq!(wa1.idle_since_unix_secs, 0);
        assert_eq!(snap1.ready_occupied_slots, 3);

        // Drain w-a while job is active -> ready_occupied_slots excludes draining w-a.
        assert!(state.drain_worker("w-a").draining);
        let snap2 = state.list_workers_admin();
        let wa2 = snap2.workers.iter().find(|w| w.worker_id == "w-a").unwrap();
        assert!(wa2.draining);
        assert_eq!(wa2.occupied_slots, 3);
        assert_eq!(snap2.ready_occupied_slots, 0);

        // Finish job_a -> w-a idle_since_unix_secs restored (> 0).
        state.finish_job(s_a, &job_a.job_id, JobEvent::Failed("done".to_string()));
        let snap3 = state.list_workers_admin();
        let wa3 = snap3.workers.iter().find(|w| w.worker_id == "w-a").unwrap();
        assert_eq!(wa3.active_jobs, 0);
        assert_eq!(wa3.occupied_slots, 0);
        assert!(wa3.idle_since_unix_secs > 0);

        // Bitcode CGU task on w-b clears idle_since_unix_secs and restores on finish.
        let _emit_rx = state.register_bitcode_parent("bc-p".to_string());
        let bc_task = state
            .try_assign_bitcode_cgu_task_with_access(
                "bc-p",
                "cgu.0",
                "w-a",
                None,
                &commit,
                &llvm_ver,
                "aarch64",
                &legacy_access,
            )
            .expect("w-b should take bitcode CGU task");
        let snap4 = state.list_workers_admin();
        let wb4 = snap4.workers.iter().find(|w| w.worker_id == "w-b").unwrap();
        assert_eq!(wb4.active_bitcode_tasks, 1);
        assert_eq!(wb4.occupied_slots, 1);
        assert_eq!(wb4.idle_since_unix_secs, 0);
        assert_eq!(snap4.ready_occupied_slots, 1);

        state.finish_bitcode_cgu_task(
            s_b,
            BitcodeCguDone {
                task_id: bc_task.task_id,
                parent_job_id: "bc-p".to_string(),
                cgu_id: "cgu.0".to_string(),
                ok: true,
                ..Default::default()
            },
        );
        state.cleanup_bitcode_parent_and_tasks("bc-p", "done");
        let snap5 = state.list_workers_admin();
        let wb5 = snap5.workers.iter().find(|w| w.worker_id == "w-b").unwrap();
        assert_eq!(wb5.active_bitcode_tasks, 0);
        assert_eq!(wb5.occupied_slots, 0);
        assert!(wb5.idle_since_unix_secs > 0);

        // Dispatchable wait queue depth:
        // - Starter tenant "sat" at 32/32 active + 50 queued -> 0 dispatchable
        // - Starter tenant "part" at 30/32 active + 5 queued -> 2 dispatchable
        // - Pro tenant "pro" at 10/128 active + 4 queued -> 4 dispatchable
        // - Legacy (uncapped) + 3 queued -> 3 dispatchable
        // Total wait_queue_depth = 62, dispatchable_wait_queue_depth = 9.
        {
            let mut inner = state.inner.lock().unwrap();
            inner.tenant_active_jobs.insert("sat".to_string(), 32);
            inner.tenant_active_jobs.insert("part".to_string(), 30);
            inner.tenant_active_jobs.insert("pro".to_string(), 10);
        }
        let mk_tenant_access = |ns: &str, quotas: TenantQuotas| {
            state.dispatch_access_for_principal(&AuthPrincipal::Tenant {
                token_id: format!("tok-{ns}"),
                tenant_id: ns.to_string(),
                allowed_pools: vec!["default".to_string()],
                quotas,
                suspended: false,
            })
        };
        let sat_access = mk_tenant_access("sat", TenantQuotas::starter());
        let part_access = mk_tenant_access("part", TenantQuotas::starter());
        let pro_access = mk_tenant_access("pro", TenantQuotas::pro());

        let mut guards = Vec::new();
        for _ in 0..50 {
            guards.push(state.register_queue_waiter_with_access(&req, None, sat_access.clone()));
        }
        for _ in 0..5 {
            guards.push(state.register_queue_waiter_with_access(&req, None, part_access.clone()));
        }
        for _ in 0..4 {
            guards.push(state.register_queue_waiter_with_access(&req, None, pro_access.clone()));
        }
        for _ in 0..3 {
            guards.push(state.register_queue_waiter_with_access(&req, None, legacy_access.clone()));
        }

        let snap6 = state.list_workers_admin();
        assert_eq!(snap6.wait_queue_depth, 62);
        assert_eq!(snap6.dispatchable_wait_queue_depth, 9);
        drop(guards);
    }

    #[test]
    fn advertised_burst_cores_respects_roles_quotas_host_triple_and_draining() {
        use crate::config::SANDBOX_MODE_NONE;
        use crate::coordinator::auth::TenantQuotas;
        let dir = TempDir::new().unwrap();
        let make_state_with_burst = |advertised_burst_cores: u32, sub: &str| {
            let mut cfg = Config {
                data_dir: Some(dir.path().join(sub)),
                ..Config::default()
            };
            cfg.coordinator.advertised_burst_cores = advertised_burst_cores;
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.require_sandboxed_workers = Some(false);
            CoordinatorState::open(&cfg).unwrap()
        };

        let tc_x86 = ToolchainInfo {
            rustc_release: "1.99.0".to_string(),
            commit_hash: "abcdef1234567890".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            ..Default::default()
        };

        let admin = AuthPrincipal::Admin {
            token_id: "tok_admin".to_string(),
        };
        let prewarmer = AuthPrincipal::Prewarmer {
            token_id: "tok_pw".to_string(),
            allowed_pools: vec!["default".to_string()],
        };
        let starter = AuthPrincipal::Tenant {
            token_id: "tok_starter".to_string(),
            tenant_id: "t-starter".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let pro = AuthPrincipal::Tenant {
            token_id: "tok_pro".to_string(),
            tenant_id: "t-pro".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::pro(),
            suspended: false,
        };

        // 1. Disabled (advertised_burst_cores == 0) returns 0 even with a matching worker online.
        let disabled_state = make_state_with_burst(0, "disabled");
        let worker_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let sid_dis = disabled_state.alloc_session_id();
        let (tx_dis, _rx_dis) = mpsc::channel(8);
        let (sd_dis, _sd_rx_dis) = oneshot::channel();
        disabled_state
            .register_worker_for_principal(
                &worker_tok,
                sid_dis,
                WorkerRegister {
                    worker_id: "w-dis".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![tc_x86.clone()],
                    tenant_pool: "default".to_string(),
                    sandbox_mode: SANDBOX_MODE_NONE.to_string(),
                    ..Default::default()
                },
                tx_dis,
                sd_dis,
            )
            .unwrap();
        assert_eq!(
            disabled_state
                .cluster_status_for_principal(&pro, Some("x86_64-unknown-linux-gnu"))
                .unwrap()
                .advertised_burst_cores,
            0
        );

        // 2. Enabled (128), 0 workers -> 0 for all roles.
        let state = make_state_with_burst(128, "enabled");
        for p in [&admin, &prewarmer, &starter, &pro, &AuthPrincipal::Legacy] {
            let st = state
                .cluster_status_for_principal(p, Some("x86_64-unknown-linux-gnu"))
                .unwrap();
            assert_eq!(st.cluster_cores, 0);
            assert_eq!(st.advertised_burst_cores, 0);
        }

        // 3. Connect 4-core x86_64 worker ->
        //    mismatched host_triple returns 0; matching host_triple returns:
        //    Starter = min(128, 32) = 32, Pro = 128, Admin/Prewarmer/Legacy = 128.
        let sid = state.alloc_session_id();
        let (tx, _rx) = mpsc::channel(8);
        let (sd_tx, _sd_rx) = oneshot::channel();
        state
            .register_worker_for_principal(
                &worker_tok,
                sid,
                WorkerRegister {
                    worker_id: "w-base".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![tc_x86],
                    tenant_pool: "default".to_string(),
                    sandbox_mode: SANDBOX_MODE_NONE.to_string(),
                    ..Default::default()
                },
                tx,
                sd_tx,
            )
            .unwrap();

        for p in [&admin, &prewarmer, &starter, &pro, &AuthPrincipal::Legacy] {
            let mismatched = state
                .cluster_status_for_principal(p, Some("aarch64-unknown-linux-gnu"))
                .unwrap();
            assert_eq!(mismatched.cluster_cores, 0);
            assert_eq!(mismatched.advertised_burst_cores, 0);
        }

        assert_eq!(
            state
                .cluster_status_for_principal(&starter, Some("x86_64-unknown-linux-gnu"))
                .unwrap()
                .advertised_burst_cores,
            32
        );
        assert_eq!(
            state
                .cluster_status_for_principal(&pro, Some("x86_64-unknown-linux-gnu"))
                .unwrap()
                .advertised_burst_cores,
            128
        );
        for p in [&admin, &prewarmer, &AuthPrincipal::Legacy] {
            let st = state
                .cluster_status_for_principal(p, Some("x86_64-unknown-linux-gnu"))
                .unwrap();
            assert_eq!(st.cluster_cores, 4);
            assert_eq!(st.advertised_burst_cores, 128);
        }

        // 4. Once sole worker is draining -> cluster_cores == 0 and advertised_burst_cores == 0.
        assert!(state.drain_worker("w-base").draining);
        for p in [&admin, &prewarmer, &starter, &pro, &AuthPrincipal::Legacy] {
            let st = state
                .cluster_status_for_principal(p, Some("x86_64-unknown-linux-gnu"))
                .unwrap();
            assert_eq!(st.cluster_cores, 0);
            assert_eq!(st.advertised_burst_cores, 0);
        }
    }

    fn test_s3_config(endpoint_url: Option<String>, tier_threshold_bytes: u64) -> S3CasConfig {
        S3CasConfig {
            bucket: "test-bucket".to_string(),
            region: "us-east-1".to_string(),
            endpoint_url,
            prefix: "cas/".to_string(),
            tier_threshold_bytes,
            presign_ttl_secs: 300,
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: crate::transport::AuthTokenSecret::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            )
            .unwrap(),
            session_token: None,
        }
    }

    #[test]
    fn s3_backed_blob_survives_ssd_eviction_and_visibility_reconcile() {
        let dir = TempDir::new().unwrap();
        let cas = CasStore::open(dir.path().join("cas"), CasKeyMode::DigestOnly, 1024 * 1024).unwrap();
        let ac = Arc::new(ActionCache::open(&dir.path().join("ac.db"), 100, 1024 * 1024).unwrap());
        let vis = CasVisibilityStore::open(&dir.path().join("vis.db")).unwrap();
        let s3 = S3CasStore::open(
            &dir.path().join("s3_cas_index.db"),
            test_s3_config(Some("http://127.0.0.1:9".to_string()), 128 * 1024),
        )
        .unwrap();

        let state = CoordinatorState::with_auth_visibility_usage_builds_prewarm_and_s3_cas(
            Arc::clone(&cas),
            Arc::clone(&ac),
            CoordinatorConfig {
                multi_tenant: true,
                ..CoordinatorConfig::default()
            },
            None,
            None,
            Some(Arc::clone(&vis)),
            UsageStore::in_memory(),
            BuildStore::in_memory(),
            PrewarmQueueStore::in_memory(16, 2),
            Some(Arc::clone(&s3)),
        );

        let s3_payload = b"s3-backed-evictable-from-ssd";
        let ssd_payload = b"ssd-only-evictable-payload";
        let d_s3 = cas.put_bytes(None, false, s3_payload, Duration::from_secs(60)).unwrap();
        let d_ssd = cas.put_bytes(None, false, ssd_payload, Duration::from_secs(60)).unwrap();
        vis.record_blob("acme", &d_s3, s3_payload.len() as u64).unwrap();
        vis.record_blob("acme", &d_ssd, ssd_payload.len() as u64).unwrap();
        s3.record_uploaded(&d_s3, s3_payload.len() as u64, 16).unwrap();

        state.hot_cache.insert(
            d_s3.clone(),
            Arc::new(vec![BlobChunk {
                digest: d_s3.clone(),
                total_size: s3_payload.len() as u64,
                offset: 0,
                raw_len: s3_payload.len() as u32,
                zstd_data: s3_payload.to_vec(),
                session_id: String::new(),
            }]),
        );
        state.hot_cache.insert(
            d_ssd.clone(),
            Arc::new(vec![BlobChunk {
                digest: d_ssd.clone(),
                total_size: ssd_payload.len() as u64,
                offset: 0,
                raw_len: ssd_payload.len() as u32,
                zstd_data: ssd_payload.to_vec(),
                session_id: String::new(),
            }]),
        );
        assert!(state.hot_cache.get(&d_s3).is_some());
        assert!(state.hot_cache.get(&d_ssd).is_some());

        // Evict all SSD blobs past CAS_PIN_GRACE: visibility must survive for d_s3,
        // be pruned for d_ssd, and hot_cache must be cleared for BOTH.
        let evicted = cas.evict_to_bytes_at(0, Instant::now() + Duration::from_secs(120));
        assert_eq!(evicted, 2);
        assert!(vis.is_visible("acme", &d_s3));
        assert!(!vis.is_visible("acme", &d_ssd));
        assert!(state.hot_cache.get(&d_s3).is_none());
        assert!(state.hot_cache.get(&d_ssd).is_none());

        // Restart-safe visibility reconciliation via CoordinatorState::open unions SSD + S3 index.
        let restart_dir = TempDir::new().unwrap();
        let mut restart_cfg = Config {
            data_dir: Some(restart_dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                cas_max_bytes: 0, // also verify S3-only session pin works when max_pin_bytes == 0
                s3_bucket: Some("test-bucket".to_string()),
                s3_region: "us-east-1".to_string(),
                s3_endpoint_url: Some("http://127.0.0.1:9".to_string()),
                s3_access_key_id: Some("AKIAIOSFODNN7EXAMPLE".to_string()),
                s3_secret_access_key: Some(
                    crate::transport::AuthTokenSecret::new(
                        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
                    )
                    .unwrap(),
                ),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        restart_cfg.coordinator.session_lease_ttl_secs = 60;

        let s3_only_pinned = blake3::hash(b"restart-s3-only-pinned").to_hex().to_string();
        let s3_only_unpinned = blake3::hash(b"restart-s3-only-unpinned").to_hex().to_string();
        let dangling_digest = blake3::hash(b"restart-dangling").to_hex().to_string();
        {
            let pre_s3 = S3CasStore::open(
                &restart_cfg.coordinator_s3_index_path(),
                S3CasConfig::from_coordinator_config(&restart_cfg.coordinator).unwrap().unwrap(),
            )
            .unwrap();
            pre_s3.record_uploaded(&s3_only_pinned, 500, 120).unwrap();
            pre_s3.record_uploaded(&s3_only_unpinned, 500, 120).unwrap();

            let pre_vis =
                CasVisibilityStore::open(&restart_cfg.coordinator_cas_visibility_path()).unwrap();
            pre_vis.record_blob("acme", &s3_only_pinned, 500).unwrap();
            pre_vis.record_blob("acme", &s3_only_unpinned, 500).unwrap();
            pre_vis.record_blob("acme", &dangling_digest, 500).unwrap();
        }

        let reopened = CoordinatorState::open(&restart_cfg).unwrap();
        let reopened_vis = reopened.cas_visibility.as_ref().unwrap();
        assert!(reopened_vis.is_visible("acme", &s3_only_pinned));
        assert!(reopened_vis.is_visible("acme", &s3_only_unpinned));
        assert!(!reopened_vis.is_visible("acme", &dangling_digest));

        // Active thin ./target session S3-only pin works even when cas_max_bytes == 0,
        // deduplicates repeated pins in the same session, and survives soft-LRU quota eviction.
        let t0 = Instant::now();
        assert_eq!(reopened.renew_session_lease_in("acme", "s1", t0), Ok(60));
        reopened.pin_digests_for_session_in("acme", "s1", None, [s3_only_pinned.as_str()]);
        reopened.pin_digests_for_session_in("acme", "s1", None, [s3_only_pinned.as_str()]);
        assert!(reopened.is_session_s3_pinned(&s3_only_pinned));
        assert_eq!(reopened.session_lease_pinned_bytes(), 0);
        {
            let leases = reopened.session_leases.lock().unwrap();
            assert_eq!(leases.s3_pinned_digests.get(&s3_only_pinned).copied(), Some(1));
        }

        // Second session pins the same digest (refcount -> 2), then expires/releases.
        assert_eq!(reopened.renew_session_lease_in("acme", "s2", t0), Ok(60));
        reopened.pin_digests_for_session_in("acme", "s2", None, [s3_only_pinned.as_str()]);
        {
            let leases = reopened.session_leases.lock().unwrap();
            assert_eq!(leases.s3_pinned_digests.get(&s3_only_pinned).copied(), Some(2));
        }

        // Soft-LRU eviction with 1-byte cap evicts s3_only_unpinned but preserves s3_only_pinned.
        let soft_evicted = reopened.enforce_tenant_private_cas_quota("acme", 1, &[]);
        assert_eq!(soft_evicted, 1);
        assert!(reopened_vis.is_visible("acme", &s3_only_pinned));
        assert!(!reopened_vis.is_visible("acme", &s3_only_unpinned));

        // Missing/expired session lease exits pin_digests_for_session_in cleanly without pinning.
        reopened.pin_digests_for_session_in("acme", "missing-sess", None, [s3_only_unpinned.as_str()]);
        assert!(!reopened.is_session_s3_pinned(&s3_only_unpinned));

        // Releasing both sessions drops s3_pinned_digests refcount to 0, allowing eviction.
        assert!(reopened.release_session_lease_in("acme", "s1"));
        assert!(reopened.is_session_s3_pinned(&s3_only_pinned));
        assert!(reopened.release_session_lease_in("acme", "s2"));
        assert!(!reopened.is_session_s3_pinned(&s3_only_pinned));
        let final_evicted = reopened.enforce_tenant_private_cas_quota("acme", 1, &[]);
        assert_eq!(final_evicted, 1);
        assert!(!reopened_vis.is_visible("acme", &s3_only_pinned));
    }

    #[tokio::test]
    async fn s3_spill_uploads_large_blob_and_skips_small_blob() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uploaded_puts = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
        let puts_srv = Arc::clone(&uploaded_puts);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let puts = Arc::clone(&puts_srv);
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
                    let path = parts.next().unwrap_or("").to_string();
                    let mut content_length = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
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
                    if method == "PUT" {
                        puts.lock().unwrap().push((path, body));
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    } else {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });

        let dir = TempDir::new().unwrap();
        let cas = CasStore::open(dir.path().join("cas"), CasKeyMode::DigestOnly, 4 * 1024 * 1024)
            .unwrap();
        let ac = Arc::new(ActionCache::open(&dir.path().join("ac.db"), 100, 1024 * 1024).unwrap());
        let s3 = S3CasStore::open(
            &dir.path().join("s3_cas_index.db"),
            test_s3_config(Some(format!("http://{addr}")), 1024),
        )
        .unwrap();
        let state = CoordinatorState::with_s3_cas(
            Arc::clone(&cas),
            ac,
            CoordinatorConfig::default(),
            Some(Arc::clone(&s3)),
        );

        let small_payload = vec![0x11u8; 512];
        let large_payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let small_digest = cas
            .put_bytes(None, false, &small_payload, Duration::from_secs(60))
            .unwrap();
        let large_digest = cas
            .put_bytes(None, false, &large_payload, Duration::from_secs(60))
            .unwrap();

        state.enqueue_s3_spill(small_digest.clone(), small_payload.len() as u64);
        // Enqueue large blob twice to verify in-flight deduplication.
        state.enqueue_s3_spill(large_digest.clone(), large_payload.len() as u64);
        state.enqueue_s3_spill(large_digest.clone(), large_payload.len() as u64);

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let done = s3.contains(&large_digest)
                && state.s3_spill_inflight.lock().unwrap().is_empty();
            if done {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for background S3 spill upload"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        assert!(!s3.contains(&small_digest));
        let puts = uploaded_puts.lock().unwrap();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].0.contains(&large_digest));
        let decoded = zstd::stream::decode_all(&puts[0].1[..]).unwrap();
        assert_eq!(decoded, large_payload);

        let snap = state.metrics_snapshot();
        assert_eq!(snap.s3_cas_blobs, 1);
        assert_eq!(snap.s3_cas_bytes, large_payload.len() as u64);

        srv.abort();
    }

    #[test]
    fn pin_or_verify_blob_any_tier_and_pending_upload_tickets() {
        let dir = TempDir::new().unwrap();
        let cas = CasStore::open(dir.path().join("cas"), CasKeyMode::DigestOnly, 1024 * 1024).unwrap();
        let ac = Arc::new(ActionCache::open(&dir.path().join("ac.db"), 100, 1024 * 1024).unwrap());
        let s3 = S3CasStore::open(
            &dir.path().join("s3_cas_index.db"),
            test_s3_config(Some("http://127.0.0.1:9".to_string()), 128 * 1024),
        )
        .unwrap();
        let state = CoordinatorState::with_s3_cas(
            Arc::clone(&cas),
            ac,
            CoordinatorConfig::default(),
            Some(Arc::clone(&s3)),
        );

        let ssd_payload = b"tier1-ssd-blob";
        let ssd_digest = cas
            .put_bytes(None, false, ssd_payload, Duration::from_secs(60))
            .unwrap();
        let s3_only_digest = blake3::hash(b"tier2-s3-only-blob").to_hex().to_string();
        s3.record_uploaded(&s3_only_digest, 200_000, 42_000).unwrap();
        let missing_digest = blake3::hash(b"not-anywhere").to_hex().to_string();

        let (ssd_pin, ssd_size) = state
            .pin_or_verify_blob_any_tier(&ssd_digest, Duration::from_secs(5))
            .unwrap();
        assert!(ssd_pin.is_some());
        assert_eq!(ssd_size, ssd_payload.len() as u64);
        drop(ssd_pin);

        let (s3_pin, s3_size) = state
            .pin_or_verify_blob_any_tier(&s3_only_digest, Duration::from_secs(5))
            .unwrap();
        assert!(s3_pin.is_none());
        assert_eq!(s3_size, 200_000);

        assert!(matches!(
            state.pin_or_verify_blob_any_tier(&missing_digest, Duration::from_secs(5)),
            Err(CasError::NotFound(_))
        ));
        assert!(matches!(
            state.pin_or_verify_blob_any_tier("not-a-valid-digest", Duration::from_secs(5)),
            Err(CasError::InvalidDigest(_))
        ));

        // Enqueueing spill outside a Tokio runtime returns cleanly without leaking inflight.
        state.enqueue_s3_spill(ssd_digest.clone(), 256 * 1024);
        assert!(state.s3_spill_inflight.lock().unwrap().is_empty());

        // Pending pre-signed upload tickets: single-use, TTL expiry, pruning, and hard cap.
        assert!(state.record_pending_presigned_upload("w-1", &s3_only_digest, 1234, Duration::from_secs(60)));
        assert_eq!(state.take_pending_presigned_upload("w-1", &s3_only_digest), Some(1234));
        assert_eq!(state.take_pending_presigned_upload("w-1", &s3_only_digest), None);

        assert!(state.record_pending_presigned_upload("w-1", &s3_only_digest, 555, Duration::ZERO));
        assert_eq!(state.take_pending_presigned_upload("w-1", &s3_only_digest), None);

        // Expired entries >= 4096 are pruned on insert.
        for i in 0..PENDING_PRESIGNED_PRUNE_THRESHOLD {
            assert!(state.record_pending_presigned_upload(
                "w-prune",
                &format!("expired-{i}"),
                10,
                Duration::ZERO,
            ));
        }
        assert_eq!(
            state.pending_presigned_uploads.lock().unwrap().len(),
            PENDING_PRESIGNED_PRUNE_THRESHOLD
        );
        assert!(state.record_pending_presigned_upload("w-prune", "fresh", 99, Duration::from_secs(60)));
        assert_eq!(state.pending_presigned_uploads.lock().unwrap().len(), 1);
        assert_eq!(state.take_pending_presigned_upload("w-prune", "fresh"), Some(99));

        // Hard cap at 16,384 live entries rejects new keys while allowing updates to existing keys.
        for i in 0..PENDING_PRESIGNED_MAX_ENTRIES {
            assert!(state.record_pending_presigned_upload(
                "w-cap",
                &format!("k-{i}"),
                i as u64,
                Duration::from_secs(60),
            ));
        }
        assert!(!state.record_pending_presigned_upload(
            "w-cap",
            "overflow",
            1,
            Duration::from_secs(60),
        ));
        assert!(state.record_pending_presigned_upload(
            "w-cap",
            "k-0",
            777,
            Duration::from_secs(60),
        ));
        assert_eq!(state.take_pending_presigned_upload("w-cap", "k-0"), Some(777));
    }

    #[tokio::test]
    async fn active_compile_ms_unions_overlapping_multi_slot_jobs_and_excludes_wait_queue() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(true);
        cfg.coordinator.parallel_frontend_threads = 4;
        let state = CoordinatorState::open(&cfg).unwrap();
        let store = state.auth_store.as_ref().unwrap();
        let trial_quotas = crate::coordinator::auth::TenantQuotas {
            max_active_compile_ms: Some(60_000),
            trial_expires_at_unix_secs: Some(u64::MAX / 4),
            ..crate::coordinator::auth::TenantQuotas::starter()
        };
        store.update_tenant_quotas("acme", trial_quotas).unwrap();

        let access = DispatchAccess {
            allowed_pools: Some(vec!["default".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "acme".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: Some(8),
        };
        let mut req = sharding_request();
        req.estimated_duration_ms = 5_000;
        req.is_workspace_crate = true;
        req.source_bytes = 128 * 1024;
        req.parallel_frontend_threads = 2;
        req.normalized_args = vec!["-C".to_string(), "codegen-units=2".to_string()];

        // Wait-queue dwell time must NOT accrue active_compile_ms.
        let waiter = state
            .try_register_queue_waiter_with_access(&req, None, access.clone())
            .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(state.live_in_flight_active_compile_ms("acme"), 0);
        assert_eq!(state.live_trial_status("acme").active_compile_ms, 0);
        drop(waiter);

        // Register a sandboxed worker with 8 slots and dispatch two overlapping multi-slot jobs.
        let mut tc = sharding_toolchain(true);
        tc.parallel_frontend_supported = true;
        let sid = state.alloc_session_id();
        let (tx, _rx) = mpsc::channel(32);
        let (sd_tx, _sd_rx) = oneshot::channel();
        let worker_principal = AuthPrincipal::Worker {
            token_id: "wtok".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        state
            .register_worker_for_principal(
                &worker_principal,
                sid,
                WorkerRegister {
                    worker_id: "w-union".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    toolchains: vec![tc],
                    speed_score: 10.0,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                    ..Default::default()
                },
                tx,
                sd_tx,
            )
            .unwrap();
        let j1 = match state.try_assign_job_for_waiter_with_access(&req, None, None, true, &access) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned j1, got {other:?}"),
        };
        let j2 = match state.try_assign_job_for_waiter_with_access(&req, None, None, true, &access) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned j2, got {other:?}"),
        };
        assert_eq!(j1.cpu_slots, 2);
        assert_eq!(j2.cpu_slots, 2);
        assert_eq!(state.tenant_active_job_count("acme"), 4);

        tokio::time::sleep(Duration::from_millis(30)).await;
        let before_j1_finish = state.live_trial_status("acme").active_compile_ms;
        assert!(before_j1_finish >= 20);

        // Finishing j1 while j2 is still active must NOT credit or clear the union interval.
        state.finish_job(sid, &j1.job_id, JobEvent::Failed("done".to_string()));
        assert_eq!(state.tenant_active_job_count("acme"), 2);
        assert!(state.live_in_flight_active_compile_ms("acme") >= 20);
        assert_eq!(
            store.get_tenant_policy("acme").unwrap().trial_active_compile_ms,
            0
        );

        // Checkpointing advances the cursor without dipping live_trial_status.
        state.checkpoint_active_compile_ms(Some("acme"));
        let after_checkpoint = state.live_trial_status("acme").active_compile_ms;
        assert!(after_checkpoint >= before_j1_finish);
        assert!(store.get_tenant_policy("acme").unwrap().trial_active_compile_ms >= 20);

        tokio::time::sleep(Duration::from_millis(25)).await;
        state.finish_job(sid, &j2.job_id, JobEvent::Failed("done".to_string()));
        assert_eq!(state.tenant_active_job_count("acme"), 0);
        assert_eq!(state.live_in_flight_active_compile_ms("acme"), 0);

        let final_trial_ms = state.live_trial_status("acme").active_compile_ms;
        assert!(final_trial_ms >= after_checkpoint);
        let (totals, _) = state.usage.query_usage("acme", None, None, 24).unwrap();
        assert_eq!(totals.active_compile_ms, final_trial_ms);

        state.unregister_worker_session("w-union", sid);
    }

    #[test]
    fn tenant_auto_install_rate_limit_enforces_daily_cap_and_deduplicates_across_workers() {
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                cgu_max_shards: 4,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        assert_eq!(cfg.coordinator.tenant_auto_install_max_per_day, 5);
        let state = CoordinatorState::open(&cfg).unwrap();

        let w_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let make_tc = |commit: &str| ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: commit.to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };
        let reg_worker = |id: &str| {
            let (tx, rx) = mpsc::channel(16);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &w_tok,
                    state.alloc_session_id(),
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![make_tc("c-baked")],
                        auto_install_toolchains: true,
                        speed_score: 5.0,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            rx
        };

        let acme = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let beta = AuthPrincipal::Tenant {
            tenant_id: "beta".to_string(),
            token_id: "tok_beta".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let prewarmer = AuthPrincipal::Prewarmer {
            token_id: "tok_pw".to_string(),
            allowed_pools: vec!["default".to_string()],
        };
        let acme_access = state.dispatch_access_for_principal(&acme);
        let beta_access = state.dispatch_access_for_principal(&beta);
        let pw_access = state.dispatch_access_for_principal(&prewarmer);
        let legacy_access = state.dispatch_access_for_principal(&AuthPrincipal::Legacy);

        assert!(acme_access.allow_auto_install);
        assert_eq!(acme_access.auto_install_daily_limit, Some(5));
        assert!(pw_access.allow_auto_install);
        assert_eq!(pw_access.auto_install_daily_limit, None);
        assert!(legacy_access.allow_auto_install);
        assert_eq!(legacy_access.auto_install_daily_limit, None);

        // 0 eligible workers -> must NOT burn a daily slot.
        let mut req_no_workers = sharding_request();
        req_no_workers.rustc_commit_hash = "c-no-worker".to_string();
        req_no_workers.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req_no_workers.target_triple = "x86_64-unknown-linux-gnu".to_string();
        match state.try_assign_job_for_waiter_with_access(
            &req_no_workers,
            None,
            None,
            true,
            &acme_access,
        ) {
            AssignDecision::NoEligibleWorker { auto_install_targets } => {
                assert!(auto_install_targets.is_empty());
            }
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }

        // Register 2 matching workers.
        let _rx1 = reg_worker("w-1");
        let _rx2 = reg_worker("w-2");

        // 1. Distinct commits c1..=c5 each trigger InstallToolchain across BOTH workers (1 slot each).
        for i in 1..=5 {
            let mut req = sharding_request();
            req.rustc_commit_hash = format!("c{i}");
            req.host_triple = "x86_64-unknown-linux-gnu".to_string();
            req.target_triple = "x86_64-unknown-linux-gnu".to_string();
            match state.try_assign_job_for_waiter_with_access(&req, None, None, true, &acme_access)
            {
                AssignDecision::NoEligibleWorker { auto_install_targets } => {
                    assert_eq!(
                        auto_install_targets.len(),
                        2,
                        "commit c{i} should fan out to both workers"
                    );
                }
                other => panic!("expected NoEligibleWorker for c{i}, got {other:?}"),
            }
        }

        // 2. A 3rd worker joining for already-approved c1 gets InstallToolchain without burning a 6th slot.
        let _rx3 = reg_worker("w-3");
        let mut req_c1 = sharding_request();
        req_c1.rustc_commit_hash = "c1".to_string();
        req_c1.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req_c1.target_triple = "x86_64-unknown-linux-gnu".to_string();
        match state.try_assign_job_for_waiter_with_access(&req_c1, None, None, true, &acme_access) {
            AssignDecision::NoEligibleWorker { auto_install_targets } => {
                assert_eq!(
                    auto_install_targets.len(),
                    1,
                    "burst worker w-3 must receive InstallToolchain for already-approved c1"
                );
            }
            other => panic!("expected NoEligibleWorker for c1 burst worker, got {other:?}"),
        }

        // 3. Distinct commit c6 is denied for acme and does NOT pollute auto_install_history.
        let mut req_c6 = sharding_request();
        req_c6.rustc_commit_hash = "c6".to_string();
        req_c6.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req_c6.target_triple = "x86_64-unknown-linux-gnu".to_string();
        match state.try_assign_job_for_waiter_with_access(&req_c6, None, None, true, &acme_access) {
            AssignDecision::NoEligibleWorker { auto_install_targets } => {
                assert!(
                    auto_install_targets.is_empty(),
                    "6th distinct commit c6 must be denied for acme"
                );
            }
            other => panic!("expected NoEligibleWorker for c6, got {other:?}"),
        }

        // 4. Tenant beta has its own independent 5/day quota and CAN install c6 on all 3 workers.
        match state.try_assign_job_for_waiter_with_access(&req_c6, None, None, true, &beta_access) {
            AssignDecision::NoEligibleWorker { auto_install_targets } => {
                assert_eq!(
                    auto_install_targets.len(),
                    3,
                    "beta must still install c6 across all 3 workers because acme denial did not pollute auto_install_history"
                );
            }
            other => panic!("expected NoEligibleWorker for beta c6, got {other:?}"),
        }

        // 5. Verify 24h rolling window expiry directly by advancing time forward.
        let mut quota_map = HashMap::new();
        let t0 = Instant::now();
        for i in 1..=5 {
            assert!(allow_tenant_auto_install_locked(
                &mut quota_map,
                "acme",
                (
                    format!("c{i}"),
                    "x86_64-unknown-linux-gnu".to_string(),
                    false,
                    false,
                ),
                5,
                t0,
            ));
        }
        // Same tuple still allowed, 6th distinct tuple denied before 24h expires.
        assert!(allow_tenant_auto_install_locked(
            &mut quota_map,
            "acme",
            (
                "c1".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
                false,
                false,
            ),
            5,
            t0 + Duration::from_secs(60),
        ));
        assert!(!allow_tenant_auto_install_locked(
            &mut quota_map,
            "acme",
            (
                "c6".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
                false,
                false,
            ),
            5,
            t0 + TENANT_AUTO_INSTALL_WINDOW - Duration::from_secs(1),
        ));
        // At t0 + TENANT_AUTO_INSTALL_WINDOW, old entries expire and c6 succeeds.
        assert!(allow_tenant_auto_install_locked(
            &mut quota_map,
            "acme",
            (
                "c6".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
                false,
                false,
            ),
            5,
            t0 + TENANT_AUTO_INSTALL_WINDOW,
        ));
        // limit == 0 always denies.
        assert!(!allow_tenant_auto_install_locked(
            &mut quota_map,
            "zero",
            (
                "c1".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
                false,
                false,
            ),
            0,
            t0,
        ));
    }

    #[test]
    fn kvm_microvm_satisfies_require_sandboxed_and_supports_manifest_dir_mount() {
        use crate::config::SANDBOX_MODE_KVM_MICROVM;
        use crate::coordinator::auth::TenantQuotas;
        use crate::proto::EnvVar;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(true),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let w_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let mut tc = sharding_toolchain(false);
        tc.host_triple = "x86_64-unknown-linux-gnu".to_string();
        tc.target_triples = vec!["x86_64-unknown-linux-gnu".to_string()];

        let (tx, _rx) = mpsc::channel(8);
        let (sd_tx, _sd_rx) = oneshot::channel();
        state
            .register_worker_for_principal(
                &w_tok,
                state.alloc_session_id(),
                WorkerRegister {
                    worker_id: "w-kvm".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![tc],
                    tenant_pool: "default".to_string(),
                    sandbox_mode: SANDBOX_MODE_KVM_MICROVM.to_string(),
                    supports_manifest_dir_mount: true,
                    ..Default::default()
                },
                tx,
                sd_tx,
            )
            .unwrap();

        // Admin status exposes sandbox_mode and preserves supports_manifest_dir_mount.
        let admin_st = state.cluster_status(None).unwrap();
        assert_eq!(admin_st.workers.len(), 1);
        assert_eq!(admin_st.workers[0].sandbox_mode, SANDBOX_MODE_KVM_MICROVM);
        assert!(admin_st.workers[0].supports_manifest_dir_mount);

        // Legacy and Tenant ClusterStatus both include kvm-microvm under require_sandboxed_workers=true.
        let legacy_st = state
            .cluster_status_for_principal(&AuthPrincipal::Legacy, None)
            .unwrap();
        assert_eq!(legacy_st.workers.len(), 1);
        assert_eq!(legacy_st.workers[0].sandbox_mode, SANDBOX_MODE_KVM_MICROVM);

        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let tenant_st = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(tenant_st.workers.len(), 1);
        assert!(tenant_st.workers[0].supports_manifest_dir_mount);
        assert_eq!(tenant_st.workers[0].sandbox_mode, "");

        let access = state.dispatch_access_for_principal(&tenant);
        let mut req = sharding_request();
        req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/home/alice/project".to_string(),
        }];
        match state.try_assign_job_for_waiter_with_access(&req, None, None, true, &access) {
            AssignDecision::Assigned(job) => {
                assert_eq!(job.worker_id, "w-kvm");
                state.cancel_job_sync(&job.job_id, "test cleanup");
            }
            other => panic!("expected Assigned to w-kvm, got {other:?}"),
        }
    }

    #[test]
    fn require_microvm_workers_filters_dispatch_and_status_without_blocking_register() {
        use crate::config::{SANDBOX_MODE_KVM_MICROVM, SANDBOX_MODE_NONE};
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                cgu_max_shards: 4,
                require_microvm_workers: true,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let w_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let mut tc = sharding_toolchain(true);
        tc.host_triple = "x86_64-unknown-linux-gnu".to_string();
        tc.target_triples = vec!["x86_64-unknown-linux-gnu".to_string()];
        tc.bitcode_sharding_supported = true;
        tc.llvm_targets = vec!["x86_64".to_string()];
        let clang = ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "clang 19.1.7".to_string(),
            supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            supported_languages: vec!["c".to_string()],
            target_capabilities: Vec::new(),
        };

        let reg = |id: &str, mode: &str| {
            let (tx, _rx) = mpsc::channel(16);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &w_tok,
                    state.alloc_session_id(),
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc.clone()],
                        clang: Some(clang.clone()),
                        tenant_pool: "default".to_string(),
                        sandbox_mode: mode.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
        };

        reg("w-none", SANDBOX_MODE_NONE);
        reg("w-ns", SANDBOX_MODE_LINUX_NS);
        reg("w-kvm-1", SANDBOX_MODE_KVM_MICROVM);

        // Admin views keep all 3 registered workers with accurate sandbox_mode.
        let admin_list = state.list_workers_admin();
        assert_eq!(admin_list.workers.len(), 3);
        let admin_modes: HashMap<String, String> = admin_list
            .workers
            .into_iter()
            .map(|w| (w.worker_id, w.sandbox_mode))
            .collect();
        assert_eq!(admin_modes.get("w-none").map(String::as_str), Some(SANDBOX_MODE_NONE));
        assert_eq!(admin_modes.get("w-ns").map(String::as_str), Some(SANDBOX_MODE_LINUX_NS));
        assert_eq!(
            admin_modes.get("w-kvm-1").map(String::as_str),
            Some(SANDBOX_MODE_KVM_MICROVM)
        );

        let admin_st = state.cluster_status(None).unwrap();
        assert_eq!(admin_st.workers.len(), 3);

        // Legacy and Tenant ClusterStatus filter to kvm-microvm only.
        let legacy_st = state
            .cluster_status_for_principal(&AuthPrincipal::Legacy, None)
            .unwrap();
        assert_eq!(legacy_st.workers.len(), 1);
        assert_eq!(legacy_st.workers[0].worker_id, "w-kvm-1");
        assert_eq!(legacy_st.workers[0].sandbox_mode, SANDBOX_MODE_KVM_MICROVM);

        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let tenant_st = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(tenant_st.workers.len(), 1);
        assert_eq!(tenant_st.workers[0].max_concurrent_jobs, 4);
        assert_eq!(tenant_st.workers[0].sandbox_mode, "");

        let access = state.dispatch_access_for_principal(&tenant);
        assert!(access.require_microvm);
        let mut req = sharding_request();
        req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req.target_triple = "x86_64-unknown-linux-gnu".to_string();

        // Single-job Rust + C dispatch pick only w-kvm-1.
        match state.try_assign_job_for_waiter_with_access(&req, None, None, true, &access) {
            AssignDecision::Assigned(j) => {
                assert_eq!(j.worker_id, "w-kvm-1");
                state.cancel_job_sync(&j.job_id, "cleanup");
            }
            other => panic!("expected Assigned, got {other:?}"),
        }
        match state.try_assign_c_job(&access, "x86_64-unknown-linux-gnu", "c", None, None) {
            AssignCJobOutcome::Assigned(j) => {
                assert_eq!(j.worker_id, "w-kvm-1");
                state.cancel_job_sync(&j.job_id, "cleanup");
            }
            other => panic!("expected Assigned C job, got {other:?}"),
        }

        // Sharded, client-shard, and bitcode shard0 require >=2 matching workers; w-none/w-ns do not qualify.
        assert!(
            state
                .try_assign_sharded_job_with_access(&req, None, &access)
                .is_none()
        );
        assert!(
            state
                .try_assign_client_shards_with_access(&req, Some("w-kvm-1"), 4, None, &access)
                .is_none()
        );
        assert!(
            state
                .try_assign_bitcode_shard0_with_access(&req, &access)
                .is_none()
        );

        // Register second kvm-microvm worker -> sharded & bitcode paths now use only kvm-microvm workers.
        reg("w-kvm-2", SANDBOX_MODE_KVM_MICROVM);
        let sharded = state
            .try_assign_sharded_job_with_access(&req, None, &access)
            .expect("2 kvm-microvm workers enable sharding");
        let shard_ids: HashSet<String> = sharded.shards.iter().map(|s| s.worker_id.clone()).collect();
        assert_eq!(
            shard_ids,
            HashSet::from(["w-kvm-1".to_string(), "w-kvm-2".to_string()])
        );
        for s in sharded.shards {
            state.cancel_job_sync(&s.job_id, "cleanup");
        }

        let shard0 = state
            .try_assign_bitcode_shard0_with_access(&req, &access)
            .expect("2 kvm-microvm workers enable bitcode shard0");
        assert!(shard0.worker_id == "w-kvm-1" || shard0.worker_id == "w-kvm-2");
        let peer = if shard0.worker_id == "w-kvm-1" {
            "w-kvm-2"
        } else {
            "w-kvm-1"
        };
        let _emit_rx = state.register_bitcode_parent(shard0.job_id.clone());
        assert!(
            state
                .try_assign_bitcode_cgu_task_with_access(
                    &shard0.job_id,
                    "cgu.0",
                    &shard0.worker_id,
                    Some(peer),
                    &req.rustc_commit_hash,
                    &req.llvm_version,
                    "x86_64",
                    &access,
                )
                .is_none()
        );
        let cgu = state
            .try_assign_bitcode_cgu_task_with_access(
                &shard0.job_id,
                "cgu.0",
                &shard0.worker_id,
                None,
                &req.rustc_commit_hash,
                &req.llvm_version,
                "x86_64",
                &access,
            )
            .expect("peer kvm-microvm worker accepts CGU task");
        assert_eq!(cgu.worker_id, peer);
        state.cleanup_bitcode_parent_and_tasks(&shard0.job_id, "cleanup");

        // When require_microvm_workers = false, anonymized Tenant ClusterStatus merges
        // identical linux-ns and kvm-microvm workers into one group with empty sandbox_mode.
        let dir2 = TempDir::new().unwrap();
        let cfg2 = Config {
            data_dir: Some(dir2.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_microvm_workers: false,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state2 = CoordinatorState::open(&cfg2).unwrap();
        for (id, mode) in [
            ("w-ns", SANDBOX_MODE_LINUX_NS),
            ("w-kvm", SANDBOX_MODE_KVM_MICROVM),
        ] {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state2
                .register_worker_for_principal(
                    &w_tok,
                    state2.alloc_session_id(),
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc.clone()],
                        tenant_pool: "default".to_string(),
                        sandbox_mode: mode.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
        }
        let merged_st = state2.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(merged_st.workers.len(), 1);
        assert_eq!(merged_st.workers[0].max_concurrent_jobs, 8);
        assert_eq!(merged_st.workers[0].sandbox_mode, "");
    }

    #[test]
    fn update_heartbeat_caps_validates_warm_tenants_and_computes_scoped_pressure_hint() {
        use crate::config::SANDBOX_MODE_KVM_MICROVM;
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let w_def_tok = AuthPrincipal::Worker {
            token_id: "tok_w_def".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let w_ent_tok = AuthPrincipal::Worker {
            token_id: "tok_w_ent".to_string(),
            allowed_pools: vec!["enterprise".to_string()],
            worker_id_prefix: None,
        };
        let mut tc = sharding_toolchain(false);
        tc.host_triple = "x86_64-unknown-linux-gnu".to_string();
        tc.target_triples = vec!["x86_64-unknown-linux-gnu".to_string()];
        let clang = ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "clang 19.1.7".to_string(),
            supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            supported_languages: vec!["c".to_string()],
            target_capabilities: Vec::new(),
        };

        let sid1 = state.alloc_session_id();
        let (tx1, _rx1) = mpsc::channel(8);
        let (sd1, _sdr1) = oneshot::channel();
        state
            .register_worker_for_principal(
                &w_def_tok,
                sid1,
                WorkerRegister {
                    worker_id: "w-1".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![tc.clone()],
                    clang: Some(clang.clone()),
                    tenant_pool: "default".to_string(),
                    sandbox_mode: SANDBOX_MODE_KVM_MICROVM.to_string(),
                    ..Default::default()
                },
                tx1,
                sd1,
            )
            .unwrap();

        // Drops invalid namespaces and caps at MAX_WARM_TENANTS_PER_HEARTBEAT.
        let mut mixed_warm = vec![
            "".to_string(),
            "PUBLIC".to_string(),
            "Legacy".to_string(),
            "bad/slash".to_string(),
            "bad space".to_string(),
            "a".repeat(65),
            "legacy".to_string(),
            "public".to_string(),
            "acme".to_string(),
        ];
        let hint_init = state.update_heartbeat(
            "w-1",
            sid1,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 5.0,
                rtt_ms: 1.0,
                ping_seq: 0,
                warm_tenants: mixed_warm.clone(),
            },
        );
        assert!(!hint_init);
        assert_eq!(
            state.worker_warm_tenants("w-1"),
            Some(vec![
                "acme".to_string(),
                "legacy".to_string(),
                "public".to_string()
            ])
        );

        let many_warm: Vec<String> = (0..(MAX_WARM_TENANTS_PER_HEARTBEAT + 25))
            .map(|i| format!("tenant-{i:04}"))
            .collect();
        state.update_heartbeat(
            "w-1",
            sid1,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 5.0,
                rtt_ms: 1.0,
                ping_seq: 0,
                warm_tenants: many_warm,
            },
        );
        assert_eq!(
            state.worker_warm_tenants("w-1").unwrap().len(),
            MAX_WARM_TENANTS_PER_HEARTBEAT
        );

        // Restore small warm set containing only "acme".
        mixed_warm = vec!["acme".to_string()];
        state.update_heartbeat(
            "w-1",
            sid1,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 5.0,
                rtt_ms: 1.0,
                ping_seq: 0,
                warm_tenants: mixed_warm,
            },
        );

        let hb_ping = |seq: u64| {
            state.update_heartbeat(
                "w-1",
                sid1,
                WorkerHeartbeat {
                    active_jobs: 0,
                    speed_score: 5.0,
                    rtt_ms: 1.0,
                    ping_seq: seq,
                    warm_tenants: vec!["acme".to_string()],
                },
            )
        };

        let access_for = |ns: &str, pool: &str, cap: u32| {
            let principal = AuthPrincipal::Tenant {
                tenant_id: ns.to_string(),
                token_id: format!("tok_{ns}"),
                allowed_pools: vec![pool.to_string()],
                quotas: TenantQuotas {
                    max_concurrent_jobs: cap,
                    ..TenantQuotas::starter()
                },
                suspended: false,
            };
            state.dispatch_access_for_principal(&principal)
        };

        let mut req = sharding_request();
        req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req.target_triple = "x86_64-unknown-linux-gnu".to_string();

        // 1. Waiter for already-warm tenant "acme" -> false.
        let acme_waiter = state.register_queue_waiter_with_access(
            &req,
            None,
            access_for("acme", "default", 4),
        );
        assert!(!hb_ping(1));
        drop(acme_waiter);

        // 2. Waiter in a different pool -> false.
        let ent_waiter = state.register_queue_waiter_with_access(
            &req,
            None,
            access_for("beta", "enterprise", 4),
        );
        assert!(!hb_ping(2));
        drop(ent_waiter);

        // 3. Waiter with incompatible capability (different target_triple) -> false.
        let mut incompatible_req = req.clone();
        incompatible_req.target_triple = "x86_64-pc-windows-msvc".to_string();
        let incompat_waiter = state.register_queue_waiter_with_access(
            &incompatible_req,
            None,
            access_for("beta", "default", 4),
        );
        assert!(!hb_ping(3));
        drop(incompat_waiter);

        // 4. Waiter for "beta" while "beta" is already at its max_concurrent_jobs cap (1) -> false.
        let sid2 = state.alloc_session_id();
        let (tx2, _rx2) = mpsc::channel(8);
        let (sd2, _sdr2) = oneshot::channel();
        state
            .register_worker_for_principal(
                &w_ent_tok,
                sid2,
                WorkerRegister {
                    worker_id: "w-ent".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![tc],
                    tenant_pool: "enterprise".to_string(),
                    sandbox_mode: SANDBOX_MODE_KVM_MICROVM.to_string(),
                    ..Default::default()
                },
                tx2,
                sd2,
            )
            .unwrap();
        let beta_ent_access = access_for("beta", "enterprise", 1);
        let beta_active = match state.try_assign_job_for_waiter_with_access(
            &req,
            None,
            None,
            true,
            &beta_ent_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned on w-ent, got {other:?}"),
        };
        let beta_cap_waiter = state.register_queue_waiter_with_access(
            &req,
            None,
            access_for("beta", "default", 1),
        );
        assert!(!hb_ping(4));
        state.cancel_job_sync(&beta_active.job_id, "cleanup");
        // Now beta has 0 active jobs -> same waiter IS dispatchable -> true!
        assert!(hb_ping(5));
        // ping_seq == 0 still returns false even with dispatchable waiter queued.
        assert!(!state.update_heartbeat(
            "w-1",
            sid1,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 5.0,
                rtt_ms: 1.0,
                ping_seq: 0,
                warm_tenants: vec!["acme".to_string()],
            },
        ));
        drop(beta_cap_waiter);

        // 5. Dispatchable C waiter for "beta" -> true.
        let c_waiter = state
            .enqueue_c_waiter(
                access_for("beta", "default", 4),
                "x86_64-unknown-linux-gnu",
                "c",
                None,
            )
            .unwrap();
        assert!(hb_ping(6));

        // 6. Draining worker always receives false.
        let _ = state.drain_worker("w-1");
        assert!(!hb_ping(7));
        drop(c_waiter);
    }

    #[test]
    fn warm_vm_affinity_prefers_warm_worker_but_preserves_speed_and_parallel_fanout() {
        use crate::config::SANDBOX_MODE_KVM_MICROVM;
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_microvm_workers: true,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let w_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let mut tc = sharding_toolchain(true);
        tc.host_triple = "x86_64-unknown-linux-gnu".to_string();
        tc.target_triples = vec!["x86_64-unknown-linux-gnu".to_string()];
        tc.bitcode_sharding_supported = true;
        tc.llvm_targets = vec!["x86_64".to_string()];
        let clang = ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "clang 19.1.7".to_string(),
            supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            supported_languages: vec!["c".to_string()],
            target_capabilities: Vec::new(),
        };

        let reg = |id: &str, speed: f64| {
            let sid = state.alloc_session_id();
            let (tx, _rx) = mpsc::channel(16);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &w_tok,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc.clone()],
                        clang: Some(clang.clone()),
                        speed_score: speed,
                        rtt_ms: 1.0,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: SANDBOX_MODE_KVM_MICROVM.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            sid
        };

        let sid_a = reg("w-a", 5.0);
        let sid_b = reg("w-b", 5.0);
        state.update_heartbeat(
            "w-b",
            sid_b,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 5.0,
                rtt_ms: 1.0,
                ping_seq: 0,
                warm_tenants: vec!["tenant-alpha".to_string()],
            },
        );

        let tenant = AuthPrincipal::Tenant {
            tenant_id: "tenant-alpha".to_string(),
            token_id: "tok_alpha".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::starter(),
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);

        let mut req = sharding_request();
        req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        req.estimated_duration_ms = 5_000;

        // 1. Single-job AssignJob prefers warm w-b over lexicographically earlier cold w-a.
        let j1 = match state.try_assign_job_for_waiter_with_access(&req, None, None, true, &access) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        assert_eq!(j1.worker_id, "w-b");
        state.cancel_job_sync(&j1.job_id, "cleanup");

        // 2. AssignCJob prefers warm w-b over cold w-a.
        let c1 = match state.try_assign_c_job(&access, "x86_64-unknown-linux-gnu", "c", None, None)
        {
            AssignCJobOutcome::Assigned(j) => j,
            other => panic!("expected Assigned C job, got {other:?}"),
        };
        assert_eq!(c1.worker_id, "w-b");
        state.cancel_job_sync(&c1.job_id, "cleanup");

        // 3. Bitcode Shard 0 prefers warm w-b over cold w-a.
        let shard0 = state
            .try_assign_bitcode_shard0_with_access(&req, &access)
            .expect("bitcode shard0 assigned");
        assert_eq!(shard0.worker_id, "w-b");
        state.cancel_job_sync(&shard0.job_id, "cleanup");

        // 4. BitcodeCguTask prefers warm peer w-b over cold peer w-a (with w-0 holding Shard 0).
        let _sid_0 = reg("w-0", 1.0);
        let _emit_rx = state.register_bitcode_parent("bc-warm-parent".to_string());
        let cgu_task = state
            .try_assign_bitcode_cgu_task_with_access(
                "bc-warm-parent",
                "cgu.0",
                "w-0",
                None,
                &req.rustc_commit_hash,
                &req.llvm_version,
                "x86_64",
                &access,
            )
            .expect("bitcode CGU task assigned");
        assert_eq!(cgu_task.worker_id, "w-b");
        state.cleanup_bitcode_parent_and_tasks("bc-warm-parent", "cleanup");
        state.unregister_worker_session("w-0", _sid_0);

        // 5. Parallel fan-out: once warm w-b takes load on a large crate, the next job fans out
        // to idle cold w-a instead of queuing/piling onto w-b.
        let first_heavy =
            match state.try_assign_job_for_waiter_with_access(&req, None, None, true, &access) {
                AssignDecision::Assigned(j) => j,
                other => panic!("expected Assigned heavy job 1, got {other:?}"),
            };
        assert_eq!(first_heavy.worker_id, "w-b");
        let second_heavy =
            match state.try_assign_job_for_waiter_with_access(&req, None, None, true, &access) {
                AssignDecision::Assigned(j) => j,
                other => panic!("expected Assigned heavy job 2, got {other:?}"),
            };
        assert_eq!(second_heavy.worker_id, "w-a");
        state.cancel_job_sync(&first_heavy.job_id, "cleanup");
        state.cancel_job_sync(&second_heavy.job_id, "cleanup");

        // 6. Much faster cold worker still beats a slow warm worker.
        state.update_heartbeat(
            "w-a",
            sid_a,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 50.0,
                rtt_ms: 1.0,
                ping_seq: 0,
                warm_tenants: Vec::new(),
            },
        );
        state.update_heartbeat(
            "w-b",
            sid_b,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 1.0,
                rtt_ms: 1.0,
                ping_seq: 0,
                warm_tenants: vec!["tenant-alpha".to_string()],
            },
        );
        let fast_cold =
            match state.try_assign_job_for_waiter_with_access(&req, None, None, true, &access) {
                AssignDecision::Assigned(j) => j,
                other => panic!("expected Assigned to fast cold w-a, got {other:?}"),
            };
        assert_eq!(fast_cold.worker_id, "w-a");
        state.cancel_job_sync(&fast_cold.job_id, "cleanup");
    }

    #[test]
    fn admin_overview_snapshot_tracks_workers_rust_c_bitcode_jobs_and_tenants() {
        use crate::coordinator::auth::{TenantQuotas, TokenStore};

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };

        {
            let auth_store = TokenStore::open(&cfg.coordinator_auth_db_path()).unwrap();
            auth_store
                .update_tenant_quotas("acme", TenantQuotas::pro())
                .unwrap();
            auth_store.set_tenant_suspended("beta", true).unwrap();
        }

        let state = CoordinatorState::open(&cfg).unwrap();
        let worker_tok = AuthPrincipal::Worker {
            token_id: "tok-worker".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };

        let mut tc = sharding_toolchain(true);
        tc.bitcode_sharding_supported = true;
        tc.llvm_targets = vec!["aarch64".to_string()];
        let clang = ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "clang 19.1.7".to_string(),
            supported_targets: vec!["aarch64-apple-darwin".to_string()],
            supported_languages: vec!["c".to_string()],
            target_capabilities: Vec::new(),
        };

        let reg = |id: &str, with_clang: Option<ClangToolchainInfo>| {
            let sid = state.alloc_session_id();
            let (tx, _rx) = mpsc::channel(16);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &worker_tok,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 8,
                        max_concurrent_jobs: 8,
                        toolchains: vec![tc.clone()],
                        speed_score: 5.0,
                        clang: with_clang,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            sid
        };

        let s_rust = reg("w-rust", None);
        let s_c = reg("w-c", Some(clang));

        let acme_access = state.dispatch_access_for_principal(&AuthPrincipal::Tenant {
            token_id: "tok-acme".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas::pro(),
            suspended: false,
        });

        let mut req = sharding_request();
        req.estimated_duration_ms = 100;
        req.normalized_args = vec![
            "--crate-name".to_string(),
            "serde".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        let rust_job = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-c"),
            None,
            false,
            &acme_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned Rust job, got {other:?}"),
        };

        let c_job = match state.try_assign_c_job_with_label(
            &acme_access,
            "aarch64-apple-darwin",
            "c",
            "sqlite3.o",
            None,
            None,
        ) {
            AssignCJobOutcome::Assigned(j) => j,
            other => panic!("expected Assigned C job, got {other:?}"),
        };

        let _emit_rx = state.register_bitcode_parent("bc-parent".to_string());
        let bc_task = state
            .try_assign_bitcode_cgu_task_with_access(
                "bc-parent",
                "serde.rcgu.0",
                "w-rust",
                None,
                &req.rustc_commit_hash,
                &req.llvm_version,
                "aarch64",
                &acme_access,
            )
            .expect("w-c should accept bitcode CGU task");

        let snap = state.admin_overview_snapshot();
        assert_eq!(snap.coordinator_started_at_unix_secs, state.started_at_unix_secs());
        assert_eq!(snap.cluster_cores, 16);
        assert_eq!(snap.workers.len(), 2);
        assert_eq!(snap.active_jobs.len(), 3);

        let rust_snap = snap
            .active_jobs
            .iter()
            .find(|j| j.job_id == rust_job.job_id)
            .unwrap();
        assert_eq!(rust_snap.label, "serde");
        assert_eq!(rust_snap.kind, ActiveJobKindSnapshot::Rust);
        assert_eq!(rust_snap.tenant_id, "acme");
        assert_eq!(rust_snap.worker_id, "w-rust");
        assert_eq!(rust_snap.cpu_slots, rust_job.cpu_slots);
        assert!(rust_snap.started_at_unix_secs > 0);

        let c_snap = snap
            .active_jobs
            .iter()
            .find(|j| j.job_id == c_job.job_id)
            .unwrap();
        assert_eq!(c_snap.label, "sqlite3.o");
        assert_eq!(c_snap.kind, ActiveJobKindSnapshot::C);
        assert_eq!(c_snap.tenant_id, "acme");
        assert_eq!(c_snap.worker_id, "w-c");
        assert_eq!(c_snap.cpu_slots, 1);

        let bc_snap = snap
            .active_jobs
            .iter()
            .find(|j| j.job_id == bc_task.task_id)
            .unwrap();
        assert_eq!(bc_snap.label, "serde.rcgu.0");
        assert_eq!(bc_snap.kind, ActiveJobKindSnapshot::CguShard);
        assert_eq!(bc_snap.tenant_id, "acme");
        assert_eq!(bc_snap.worker_id, "w-c");
        assert_eq!(bc_snap.cpu_slots, 1);

        let acme_summary = snap.tenants.iter().find(|t| t.tenant_id == "acme").unwrap();
        assert!(!acme_summary.suspended);
        assert_eq!(acme_summary.quotas, Some(TenantQuotas::pro()));
        assert_eq!(
            acme_summary.active_jobs,
            rust_job.cpu_slots + 2,
        );

        let beta_summary = snap.tenants.iter().find(|t| t.tenant_id == "beta").unwrap();
        assert!(beta_summary.suspended);
        assert_eq!(beta_summary.active_jobs, 0);

        // Clean up in-flight state.
        state.finish_job(s_rust, &rust_job.job_id, JobEvent::Failed("done".to_string()));
        state.finish_job(s_c, &c_job.job_id, JobEvent::Failed("done".to_string()));
        state.finish_bitcode_cgu_task(
            s_c,
            BitcodeCguDone {
                task_id: bc_task.task_id,
                parent_job_id: "bc-parent".to_string(),
                cgu_id: "serde.rcgu.0".to_string(),
                ok: true,
                ..Default::default()
            },
        );
        state.cleanup_bitcode_parent_and_tasks("bc-parent", "done");
    }

    #[test]
    fn worker_disconnect_events_ignore_clean_drain_and_flag_unexpected_or_orphans() {
        let (_dir, state) = test_state();

        // (a) Draining worker with 0 active jobs unregisters cleanly with 0 events.
        let (s_drain, _rx_drain) = register_test_worker(&state, "w-drain", 4, 4, 5.0, false);
        assert!(state.mark_worker_draining("w-drain", s_drain));
        state.unregister_worker_session("w-drain", s_drain);
        assert_eq!(state.admin_events.list(None, None, 100).0.len(), 0);

        // (b) Non-draining worker disconnect records WorkerDisconnect:
        // Error when another ready worker remains, Critical when last ready worker drops.
        let (s1, _rx1) = register_test_worker(&state, "w-1", 4, 4, 5.0, false);
        let (s2, _rx2) = register_test_worker(&state, "w-2", 4, 4, 5.0, false);
        state.unregister_worker_session("w-1", s1);
        let (evs, _) = state.admin_events.list(None, None, 100);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].category, AdminEventCategory::WorkerDisconnect);
        assert_eq!(evs[0].severity, AdminEventSeverity::Error);
        assert_eq!(evs[0].worker_id.as_deref(), Some("w-1"));

        state.unregister_worker_session("w-2", s2);
        let (evs, latest_after_b) = state.admin_events.list(None, None, 100);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[1].category, AdminEventCategory::WorkerDisconnect);
        assert_eq!(evs[1].severity, AdminEventSeverity::Critical);
        assert_eq!(evs[1].worker_id.as_deref(), Some("w-2"));

        // (c) expire_stale_workers records WorkerDisconnect.
        let (_s3, _rx3) = register_test_worker(&state, "w-stale", 4, 4, 5.0, false);
        let future = Instant::now() + Duration::from_secs(state.config.lease_ttl_secs.max(1) + 5);
        let evicted = state.expire_stale_workers(future);
        assert_eq!(evicted, vec!["w-stale".to_string()]);
        let (evs_c, latest_after_c) = state.admin_events.list(Some(latest_after_b), None, 100);
        assert_eq!(evs_c.len(), 1);
        assert_eq!(evs_c[0].category, AdminEventCategory::WorkerDisconnect);
        assert_eq!(evs_c[0].severity, AdminEventSeverity::Critical);
        assert_eq!(evs_c[0].worker_id.as_deref(), Some("w-stale"));

        // (d) register_worker_for_principal replacing a worker with an active job records WorkerDisconnect.
        let (_s4, _rx4) = register_test_worker(&state, "w-repl", 4, 4, 5.0, false);
        let mut req = sharding_request();
        req.estimated_duration_ms = 100;
        let _assigned = match state.try_assign_job(&req, None) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        let (_s4_new, _rx4_new) = register_test_worker(&state, "w-repl", 4, 4, 5.0, false);
        let (evs_d, latest_after_d) = state.admin_events.list(Some(latest_after_c), None, 100);
        assert_eq!(evs_d.len(), 1);
        assert_eq!(evs_d[0].category, AdminEventCategory::WorkerDisconnect);
        assert_eq!(evs_d[0].severity, AdminEventSeverity::Error);
        assert_eq!(evs_d[0].worker_id.as_deref(), Some("w-repl"));

        // (e) shutdown_all_workers records 0 events.
        state.shutdown_all_workers();
        let (evs_e, _) = state.admin_events.list(Some(latest_after_d), None, 100);
        assert!(evs_e.is_empty());
    }

    #[test]
    fn finish_job_returns_none_after_cancel_job_sync() {
        let (_dir, state) = test_state();
        let (sid, _rx) = register_test_worker(&state, "w-cancel", 4, 4, 5.0, false);
        let mut req = sharding_request();
        req.estimated_duration_ms = 100;
        let job = match state.try_assign_job(&req, None) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };

        state.cancel_job_sync(&job.job_id, "client disconnected");
        let meta = state.finish_job(
            sid,
            &job.job_id,
            JobEvent::Failed("worker job cancelled".to_string()),
        );
        assert!(meta.is_none());
    }

    #[tokio::test]
    async fn worker_matching_waiters_auto_install_and_anonymized_status_preserve_clippy_supported() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                parallel_frontend_threads: 4,
                cgu_shard_min_duration_ms: 0,
                tenant_auto_install_max_per_day: 5,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            worker_id_prefix: None,
        };

        let make_tc = |target: &str, clippy_supported: bool| ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "deadbeefcafebabe".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec![target.to_string()],
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: true,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: true,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };

        let register_w =
            |st: &CoordinatorState, worker_id: &str, speed: f64, auto_install: bool, tc: ToolchainInfo| {
                let sid = st.alloc_session_id();
                let (tx, rx) = mpsc::channel(16);
                let (sd_tx, _sd_rx) = oneshot::channel();
                st.register_worker_for_principal(
                    &worker_tok,
                    sid,
                    WorkerRegister {
                        worker_id: worker_id.to_string(),
                        cpu_cores: 8,
                        max_concurrent_jobs: 1,
                        toolchains: vec![tc],
                        glibc_version: None,
                        auto_install_toolchains: auto_install,
                        speed_score: speed,
                        rtt_ms: 0.0,
                        supports_tree_bundles: true,
                        supports_native_linking: false,
                        cas_advertise_url: String::new(),
                        supports_conditional_overlapped_upload: false,
                        tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
                (sid, rx)
            };

        let mut rustc_req = sharding_request();
        rustc_req.rustc_release = "1.99.0-nightly".to_string();
        rustc_req.rustc_commit_hash = "deadbeefcafebabe".to_string();
        rustc_req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        rustc_req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        rustc_req.llvm_version = "21.1".to_string();
        rustc_req.parallel_frontend_threads = 4;

        let mut clippy_req = rustc_req.clone();
        clippy_req.driver_kind = crate::proto::DriverKind::Clippy as i32;

        // 1. Register an auto-installable worker with clippy_supported = false and missing target
        //    first to test auto_install_history separation between Rustc and Clippy.
        let (sid_no_clippy, _rx_no_clippy) = register_w(
            &state,
            "w-no-clippy",
            50.0,
            true,
            make_tc("aarch64-unknown-linux-gnu", false),
        );

        let mut rustc_x86 = rustc_req.clone();
        rustc_x86.target_triple = "x86_64-unknown-linux-gnu".to_string();
        // Rustc triggers auto-install for (w-no-clippy, commit, x86_64, false, false).
        match state.try_assign_job(&rustc_x86, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert_eq!(auto_install_targets.len(), 1),
            other => panic!("expected NoEligibleWorker for rustc, got {other:?}"),
        }
        // Second Rustc request hits cooldown.
        match state.try_assign_job(&rustc_x86, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert!(auto_install_targets.is_empty()),
            other => panic!("expected cooldown empty auto_install_targets, got {other:?}"),
        }
        // Clippy request on the SAME (worker, commit, target, require_cranelift=false)
        // must NOT be blocked by the Rustc cooldown!
        match state.try_assign_job(&clippy_req, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert_eq!(
                auto_install_targets.len(),
                1,
                "Clippy auto-install must use separate cooldown key from Rustc"
            ),
            other => panic!("expected NoEligibleWorker for clippy, got {other:?}"),
        }

        // Update w-no-clippy to have x86_64 target WITHOUT clippy_supported.
        state.update_toolchains(
            "w-no-clippy",
            sid_no_clippy,
            vec![make_tc("x86_64-unknown-linux-gnu", false)],
        );

        // Register slower clippy-capable worker w-clippy (auto_install = false).
        let (sid_clippy, _rx_clippy) = register_w(
            &state,
            "w-clippy",
            5.0,
            false,
            make_tc("x86_64-unknown-linux-gnu", true),
        );

        // 2. Sharding & -Z threads suppression for DriverKind::Clippy.
        assert!(state.try_assign_sharded_job(&clippy_req, None).is_none());
        assert!(
            state
                .try_assign_client_shards(&clippy_req, None, 2, None)
                .is_none()
        );
        assert!(state.try_assign_bitcode_shard0(&clippy_req).is_none());
        assert_eq!(
            effective_requested_parallel_frontend_threads(&cfg.coordinator, &clippy_req),
            0
        );
        assert!(!should_try_bitcode_sharding(&cfg.coordinator, &clippy_req));

        // 3. Clippy request skips faster w-no-clippy and matches w-clippy with 0 -Z threads and 1 slot.
        let clippy_job = match state.try_assign_job(&clippy_req, None) {
            AssignDecision::Assigned(job) => job,
            other => panic!("expected Assigned for clippy_req, got {other:?}"),
        };
        assert_eq!(clippy_job.worker_id, "w-clippy");
        assert_eq!(clippy_job.parallel_frontend_threads, 0);
        assert_eq!(clippy_job.cpu_slots, 1);

        // 4. RustWaiterSpec wakes ONLY on clippy_supported worker.
        let waiter = state.register_queue_waiter(&clippy_req, None);
        let mut notified = Box::pin(waiter.notified_owned());
        notified.as_mut().enable();

        // Busy and free a non-clippy worker: must NOT wake clippy waiter.
        let rustc_job = match state.try_assign_job(&rustc_req, None) {
            AssignDecision::Assigned(job) => job,
            other => panic!("expected Assigned for rustc_req on w-no-clippy, got {other:?}"),
        };
        assert_eq!(rustc_job.worker_id, "w-no-clippy");
        state.finish_job(
            sid_no_clippy,
            &rustc_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut notified)
                .await
                .is_err(),
            "freeing non-clippy worker must not wake Clippy waiter"
        );

        // Freeing w-clippy MUST wake Clippy waiter.
        state.finish_job(
            sid_clippy,
            &clippy_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing clippy-capable worker must wake Clippy waiter");
        drop(waiter);

        // 5. CanonicalToolchainKey preserves clippy_supported, and ClusterStatus.supports_auto_install
        //    reflects accessible auto_install workers & tenant allow_auto_install without leaking per-worker flags.
        let tenant = AuthPrincipal::Tenant {
            token_id: "tok_t1".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            quotas: Default::default(),
            suspended: false,
        };
        let status_auto = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert!(status_auto.supports_auto_install);
        assert_eq!(status_auto.workers.len(), 2);
        assert!(status_auto.workers.iter().all(|w| !w.auto_install_toolchains));
        let clippy_flags: Vec<bool> = status_auto
            .workers
            .iter()
            .flat_map(|w| w.toolchains.iter().map(|tc| tc.clippy_supported))
            .collect();
        assert!(clippy_flags.contains(&true));
        assert!(clippy_flags.contains(&false));

        let legacy_status = state.cluster_status(None).unwrap();
        assert!(legacy_status.supports_auto_install);

        // When tenant_auto_install_max_per_day == 0, tenant sees supports_auto_install == false
        // even when a non-draining accessible worker has auto_install_toolchains == true.
        let dir2 = TempDir::new().unwrap();
        let cfg_no_auto = Config {
            data_dir: Some(dir2.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                tenant_auto_install_max_per_day: 0,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state_no_auto = CoordinatorState::open(&cfg_no_auto).unwrap();
        let _r_no_auto = register_w(
            &state_no_auto,
            "w-auto",
            10.0,
            true,
            make_tc("x86_64-unknown-linux-gnu", true),
        );
        let status_tenant_no_auto = state_no_auto
            .cluster_status_for_principal(&tenant, None)
            .unwrap();
        assert!(!status_tenant_no_auto.supports_auto_install);
        assert!(state_no_auto.cluster_status(None).unwrap().supports_auto_install);
    }

    #[tokio::test]
    async fn worker_matching_waiters_auto_install_and_anonymized_status_preserve_rustdoc_supported() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                parallel_frontend_threads: 4,
                cgu_shard_min_duration_ms: 0,
                tenant_auto_install_max_per_day: 5,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            worker_id_prefix: None,
        };

        let make_tc = |target: &str, rustdoc_supported: bool| ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "deadbeefcafebabe".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec![target.to_string()],
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: true,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: true,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };

        let register_w = |st: &CoordinatorState,
                          worker_id: &str,
                          speed: f64,
                          auto_install: bool,
                          native_linking: bool,
                          tc: ToolchainInfo| {
            let sid = st.alloc_session_id();
            let (tx, rx) = mpsc::channel(16);
            let (sd_tx, _sd_rx) = oneshot::channel();
            st.register_worker_for_principal(
                &worker_tok,
                sid,
                WorkerRegister {
                    worker_id: worker_id.to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 1,
                    toolchains: vec![tc],
                    glibc_version: Some(GlibcVersion { major: 2, minor: 31 }),
                    auto_install_toolchains: auto_install,
                    speed_score: speed,
                    rtt_ms: 0.0,
                    supports_tree_bundles: true,
                    supports_native_linking: native_linking,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                    ..Default::default()
                },
                tx,
                sd_tx,
            )
            .unwrap();
            (sid, rx)
        };

        let mut rustc_req = sharding_request();
        rustc_req.rustc_release = "1.99.0-nightly".to_string();
        rustc_req.rustc_commit_hash = "deadbeefcafebabe".to_string();
        rustc_req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        rustc_req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        rustc_req.llvm_version = "21.1".to_string();
        rustc_req.parallel_frontend_threads = 4;

        let mut rustdoc_sysroot_req = rustc_req.clone();
        rustdoc_sysroot_req.driver_kind = crate::proto::DriverKind::RustdocTest as i32;
        rustdoc_sysroot_req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;

        let mut rustdoc_native_req = rustdoc_sysroot_req.clone();
        rustdoc_native_req.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;

        // 1. Pre-M14b-2 auto-installable worker (non-empty toolchains, all rustdoc_supported = false)
        //    must be skipped for DriverKind::RustdocTest under BOTH ClientVirtualSysroot and WorkerNativeLibc.
        let (sid_no_rustdoc, _rx_no_rustdoc) = register_w(
            &state,
            "w-no-rustdoc",
            50.0,
            true,
            true,
            make_tc("aarch64-unknown-linux-gnu", false),
        );

        match state.try_assign_job(&rustdoc_sysroot_req, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert!(
                auto_install_targets.is_empty(),
                "pre-M14b-2 non-rustdoc worker must be skipped under ClientVirtualSysroot"
            ),
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }
        match state.try_assign_job(&rustdoc_native_req, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => assert!(
                auto_install_targets.is_empty(),
                "pre-M14b-2 non-rustdoc worker must be skipped under WorkerNativeLibc"
            ),
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }

        // Update w-no-rustdoc to have x86_64 target WITHOUT rustdoc_supported.
        state.update_toolchains(
            "w-no-rustdoc",
            sid_no_rustdoc,
            vec![make_tc("x86_64-unknown-linux-gnu", false)],
        );

        // Register slower rustdoc-capable worker w-rustdoc (initially only aarch64 target, auto_install = true)
        // and verify it IS selected for auto-install, then update it to have x86_64 target.
        let (sid_rustdoc, _rx_rustdoc) = register_w(
            &state,
            "w-rustdoc",
            5.0,
            true,
            true,
            make_tc("aarch64-unknown-linux-gnu", true),
        );
        match state.try_assign_job(&rustdoc_sysroot_req, None) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert_eq!(auto_install_targets.len(), 1);
            }
            other => panic!("expected w-rustdoc auto-install target, got {other:?}"),
        }
        state.update_toolchains(
            "w-rustdoc",
            sid_rustdoc,
            vec![make_tc("x86_64-unknown-linux-gnu", true)],
        );

        // 2. Sharding & -Z threads suppression for DriverKind::RustdocTest.
        assert!(state.try_assign_sharded_job(&rustdoc_sysroot_req, None).is_none());
        assert!(
            state
                .try_assign_client_shards(&rustdoc_sysroot_req, None, 2, None)
                .is_none()
        );
        assert!(state.try_assign_bitcode_shard0(&rustdoc_sysroot_req).is_none());
        assert_eq!(
            effective_requested_parallel_frontend_threads(&cfg.coordinator, &rustdoc_sysroot_req),
            0
        );
        assert!(!should_try_bitcode_sharding(
            &cfg.coordinator,
            &rustdoc_sysroot_req
        ));

        // 3. RustdocTest skips faster w-no-rustdoc and matches w-rustdoc.
        let rustdoc_job = match state.try_assign_job(&rustdoc_sysroot_req, None) {
            AssignDecision::Assigned(job) => job,
            other => panic!("expected Assigned for rustdoc_sysroot_req, got {other:?}"),
        };
        assert_eq!(rustdoc_job.worker_id, "w-rustdoc");
        assert_eq!(rustdoc_job.parallel_frontend_threads, 0);
        assert_eq!(rustdoc_job.cpu_slots, 1);

        // 4. RustWaiterSpec wakes ONLY on rustdoc_supported worker.
        let waiter = state.register_queue_waiter(&rustdoc_sysroot_req, None);
        let mut notified = Box::pin(waiter.notified_owned());
        notified.as_mut().enable();

        let rustc_job = match state.try_assign_job(&rustc_req, None) {
            AssignDecision::Assigned(job) => job,
            other => panic!("expected Assigned for rustc_req on w-no-rustdoc, got {other:?}"),
        };
        assert_eq!(rustc_job.worker_id, "w-no-rustdoc");
        state.finish_job(
            sid_no_rustdoc,
            &rustc_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut notified)
                .await
                .is_err(),
            "freeing non-rustdoc worker must not wake RustdocTest waiter"
        );

        state.finish_job(
            sid_rustdoc,
            &rustdoc_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing rustdoc-capable worker must wake RustdocTest waiter");
        drop(waiter);

        // 5. CanonicalToolchainKey preserves rustdoc_supported in anonymized ClusterStatus.
        let tenant = AuthPrincipal::Tenant {
            token_id: "tok_t1".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            quotas: Default::default(),
            suspended: false,
        };
        let status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(status.workers.len(), 2);
        let rustdoc_flags: Vec<bool> = status
            .workers
            .iter()
            .flat_map(|w| w.toolchains.iter().map(|tc| tc.rustdoc_supported))
            .collect();
        assert!(rustdoc_flags.contains(&true));
        assert!(rustdoc_flags.contains(&false));
    }

    #[test]
    fn compute_cluster_isolation_mode_covers_workers_and_scaled_to_zero_policies() {
        use crate::config::{
            SANDBOX_MODE_KVM_MICROVM, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE,
        };

        assert_eq!(
            compute_cluster_isolation_mode(
                [SANDBOX_MODE_KVM_MICROVM, SANDBOX_MODE_KVM_MICROVM].into_iter(),
                false,
                false,
            ),
            "kvm-microvm"
        );
        assert_eq!(
            compute_cluster_isolation_mode([SANDBOX_MODE_LINUX_NS].into_iter(), false, false),
            "linux-ns"
        );
        assert_eq!(
            compute_cluster_isolation_mode([SANDBOX_MODE_NONE].into_iter(), false, false),
            "none"
        );
        assert_eq!(
            compute_cluster_isolation_mode([""].into_iter(), false, false),
            "none"
        );
        assert_eq!(
            compute_cluster_isolation_mode(
                [SANDBOX_MODE_KVM_MICROVM, SANDBOX_MODE_LINUX_NS].into_iter(),
                false,
                false,
            ),
            "mixed"
        );
        assert_eq!(
            compute_cluster_isolation_mode(
                [SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE].into_iter(),
                false,
                false,
            ),
            "mixed"
        );
        assert_eq!(
            compute_cluster_isolation_mode(std::iter::empty(), true, true),
            "kvm-microvm"
        );
        assert_eq!(
            compute_cluster_isolation_mode(std::iter::empty(), true, false),
            "kvm-microvm"
        );
        assert_eq!(
            compute_cluster_isolation_mode(std::iter::empty(), false, true),
            "sandboxed"
        );
        assert_eq!(
            compute_cluster_isolation_mode(std::iter::empty(), false, false),
            ""
        );
    }

    #[test]
    fn cluster_status_exposes_isolation_mode_and_hides_cas_max_bytes_from_tenants() {
        use crate::config::{SANDBOX_MODE_KVM_MICROVM, SANDBOX_MODE_LINUX_NS};

        let tc = ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "c-main".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };
        let worker_principal = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            token_id: "tok_t1".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            quotas: Default::default(),
            suspended: false,
        };
        let admin = AuthPrincipal::Admin {
            token_id: "tok_admin".to_string(),
        };

        // 1. Multi-tenant with kvm-microvm + linux-ns workers (require_microvm=false -> mixed).
        let dir1 = TempDir::new().unwrap();
        let cfg1 = Config {
            data_dir: Some(dir1.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_microvm_workers: false,
                cas_max_bytes: 8 * 1024 * 1024,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state1 = CoordinatorState::open(&cfg1).unwrap();
        let register = |state: &CoordinatorState, principal: &AuthPrincipal, id: &str, mode: &str| {
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    principal,
                    state.alloc_session_id(),
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc.clone()],
                        tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                        sandbox_mode: mode.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            rx
        };

        let _rx1 = register(&state1, &worker_principal, "w-kvm", SANDBOX_MODE_KVM_MICROVM);
        let tenant_kvm = state1.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(tenant_kvm.isolation_mode, "kvm-microvm");
        assert_eq!(tenant_kvm.cas_max_bytes, None);
        assert_eq!(tenant_kvm.workers[0].sandbox_mode, "");

        let _rx2 = register(&state1, &worker_principal, "w-ns", SANDBOX_MODE_LINUX_NS);
        let tenant_mixed = state1.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(tenant_mixed.isolation_mode, "mixed");
        assert_eq!(tenant_mixed.cas_max_bytes, None);
        assert_eq!(tenant_mixed.workers.len(), 1);
        assert_eq!(tenant_mixed.workers[0].sandbox_mode, "");

        let admin_status = state1.cluster_status_for_principal(&admin, None).unwrap();
        assert_eq!(admin_status.isolation_mode, "mixed");
        assert_eq!(admin_status.cas_max_bytes, Some(8 * 1024 * 1024));

        // 2. Legacy/S3-only mode with cas_max_bytes = 0 omits cas_max_bytes (None) and uses scaled-to-zero policy floor.
        let dir2 = TempDir::new().unwrap();
        let cfg2 = Config {
            data_dir: Some(dir2.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: false,
                require_microvm_workers: true,
                cas_max_bytes: 0,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state2 = CoordinatorState::open(&cfg2).unwrap();
        let legacy_status = state2
            .cluster_status_for_principal(&AuthPrincipal::Legacy, None)
            .unwrap();
        assert_eq!(legacy_status.isolation_mode, "kvm-microvm");
        assert_eq!(legacy_status.cas_max_bytes, None);
    }

    #[test]
    fn burst_worker_receives_proactive_auto_install_on_busy_and_registration_without_extra_quota() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig::default(),
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let tc = ToolchainInfo {
            rustc_release: "1.101.0-nightly".to_string(),
            commit_hash: "deadbeef101".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            ..Default::default()
        };

        // Base worker has the toolchain and 1 slot.
        let sid_base = state.alloc_session_id();
        let (tx_base, _rx_base) = mpsc::channel(16);
        let (sd_base, _sd_rx_base) = oneshot::channel();
        let _ = state.register_worker(
            sid_base,
            WorkerRegister {
                worker_id: "w-base".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 1,
                toolchains: vec![tc.clone()],
                glibc_version: Some(GlibcVersion { major: 2, minor: 39 }),
                auto_install_toolchains: true,
                supports_tree_bundles: true,
                ..Default::default()
            },
            tx_base,
            sd_base,
        );

        let mut req = sharding_request();
        req.rustc_release = "1.101.0-nightly".to_string();
        req.rustc_commit_hash = "deadbeef101".to_string();
        req.rustc_commit_date = "2026-11-02".to_string();
        req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        req.llvm_version = "21.1".to_string();

        let access = DispatchAccess {
            allowed_pools: None,
            require_sandboxed: false,
            require_microvm: false,
            allow_auto_install: true,
            auto_install_daily_limit: Some(1),
            namespace: "tenant-burst".to_string(),
            fair_share_weight: 100,
            max_concurrent_jobs: None,
        };

        // Occupy w-base's single slot.
        let _active = match state.try_assign_job_for_waiter_with_access(&req, None, None, false, &access) {
            AssignDecision::Assigned(job) => job,
            other => panic!("expected Assigned on w-base, got {other:?}"),
        };

        // Second request is Busy -> register a queue waiter.
        assert!(matches!(
            state.try_assign_job_for_waiter_with_access(&req, None, None, false, &access),
            AssignDecision::Busy
        ));
        let _waiter = state
            .try_register_queue_waiter_with_access(&req, None, access.clone())
            .expect("waiter registered");

        // Case 1: Burst worker 1 joins while waiter is already queued -> proactive InstallToolchain!
        let sid_burst1 = state.alloc_session_id();
        let (tx_b1, _rx_b1) = mpsc::channel(16);
        let (sd_b1, _sd_rx_b1) = oneshot::channel();
        let _ = state.register_worker(
            sid_burst1,
            WorkerRegister {
                worker_id: "w-burst-1".to_string(),
                cpu_cores: 48,
                max_concurrent_jobs: 48,
                toolchains: vec![],
                glibc_version: Some(GlibcVersion { major: 2, minor: 39 }),
                auto_install_toolchains: true,
                supports_tree_bundles: true,
                ..Default::default()
            },
            tx_b1,
            sd_b1,
        );

        let proactive = state.collect_auto_install_for_new_worker("w-burst-1", sid_burst1);
        assert_eq!(proactive.len(), 1);
        assert_eq!(proactive[0].commit_hash, "deadbeef101");
        assert_eq!(proactive[0].rustc_release, "1.101.0-nightly");
        // Dedup: calling again returns empty.
        assert!(
            state
                .collect_auto_install_for_new_worker("w-burst-1", sid_burst1)
                .is_empty()
        );

        // Case 2: Burst worker 2 joins and a new request hits Busy ->
        // collect_auto_install_targets_for_busy_request targets w-burst-2 even though
        // auto_install_daily_limit == Some(1) (same toolchain tuple does not burn a 2nd slot).
        let sid_burst2 = state.alloc_session_id();
        let (tx_b2, _rx_b2) = mpsc::channel(16);
        let (sd_b2, _sd_rx_b2) = oneshot::channel();
        let _ = state.register_worker(
            sid_burst2,
            WorkerRegister {
                worker_id: "w-burst-2".to_string(),
                cpu_cores: 48,
                max_concurrent_jobs: 48,
                toolchains: vec![],
                glibc_version: Some(GlibcVersion { major: 2, minor: 39 }),
                auto_install_toolchains: true,
                supports_tree_bundles: true,
                ..Default::default()
            },
            tx_b2,
            sd_b2,
        );

        let busy_targets = state.collect_auto_install_targets_for_busy_request(&req, &access);
        assert_eq!(busy_targets.len(), 1);
        assert_eq!(busy_targets[0].0, "w-burst-2");
        assert!(state.has_matching_in_flight_auto_install(&req, &access));
        // Dedup: calling again returns empty (neither w-base nor w-burst-1 nor w-burst-2).
        assert!(
            state
                .collect_auto_install_targets_for_busy_request(&req, &access)
                .is_empty()
        );

        // Rollback failed send clears in_flight_auto_installs (preventing phantom waits) while
        // keeping auto_install_history cooldown intact so a saturated/closed worker doesn't spin.
        state.rollback_failed_auto_install_send(
            "w-burst-2",
            &req.rustc_commit_hash,
            &req.target_triple,
            false,
            false,
        );
        assert!(
            state
                .collect_auto_install_targets_for_busy_request(&req, &access)
                .is_empty()
        );
        // w-burst-1 is still in-flight until drained.
        assert!(state.has_matching_in_flight_auto_install(&req, &access));

        // Admin/autoscaler drain_worker clears in_flight_auto_installs for drained workers.
        assert!(state.drain_worker("w-burst-1").draining);
        assert!(!state.has_matching_in_flight_auto_install(&req, &access));
    }

    #[test]
    fn cluster_status_for_principal_virtualizes_elastic_tenant_pool() {
        use crate::config::SANDBOX_MODE_LINUX_NS;
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let make_state = |sub: &str| {
            let mut cfg = Config {
                data_dir: Some(dir.path().join(sub)),
                ..Config::default()
            };
            cfg.coordinator.advertised_burst_cores = 512;
            cfg.coordinator.multi_tenant = true;
            cfg.coordinator.require_sandboxed_workers = Some(false);
            CoordinatorState::open(&cfg).unwrap()
        };

        let tc_x86 = ToolchainInfo {
            rustc_release: "1.99.0".to_string(),
            commit_hash: "abcdef1234567890".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            ..Default::default()
        };
        let worker_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let admin = AuthPrincipal::Admin {
            token_id: "tok_admin".to_string(),
        };
        let prewarmer = AuthPrincipal::Prewarmer {
            token_id: "tok_pw".to_string(),
            allowed_pools: vec!["default".to_string()],
        };
        let make_tenant = |id: &str, quotas: TenantQuotas| AuthPrincipal::Tenant {
            token_id: format!("tok_{id}"),
            tenant_id: id.to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas,
            suspended: false,
        };
        let starter = make_tenant("starter", TenantQuotas::starter());
        let pro = make_tenant("pro", TenantQuotas::pro());
        let scale = make_tenant("scale", TenantQuotas::scale());

        // 1. Single 4-core linux-ns worker with advertised_burst_cores = 512.
        let state = make_state("single");
        let (tx, _rx) = mpsc::channel(8);
        let (sd_tx, _sd_rx) = oneshot::channel();
        state
            .register_worker_for_principal(
                &worker_tok,
                state.alloc_session_id(),
                WorkerRegister {
                    worker_id: "w-warm".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![tc_x86.clone()],
                    tenant_pool: "default".to_string(),
                    sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                    ..Default::default()
                },
                tx,
                sd_tx,
            )
            .unwrap();

        for (principal, expected_cores) in [(&starter, 32u32), (&pro, 128u32), (&scale, 512u32)] {
            let st = state
                .cluster_status_for_principal(principal, Some("x86_64-unknown-linux-gnu"))
                .unwrap();
            assert_eq!(st.cluster_cores, expected_cores);
            assert_eq!(st.advertised_burst_cores, expected_cores);
            assert_eq!(st.workers.len(), 1);
            assert_eq!(st.workers[0].cpu_cores, expected_cores);
            assert_eq!(st.workers[0].max_concurrent_jobs, expected_cores);
            assert_eq!(st.isolation_mode, "");

            // Mismatched host_triple returns 0 cluster_cores/advertised_burst_cores,
            // clamps non-matching worker entries to 1, and redacts isolation_mode.
            let mismatched = state
                .cluster_status_for_principal(principal, Some("aarch64-unknown-linux-gnu"))
                .unwrap();
            assert_eq!(mismatched.cluster_cores, 0);
            assert_eq!(mismatched.advertised_burst_cores, 0);
            assert_eq!(mismatched.workers.len(), 1);
            assert_eq!(mismatched.workers[0].cpu_cores, 1);
            assert_eq!(mismatched.workers[0].max_concurrent_jobs, 1);
            assert_eq!(mismatched.isolation_mode, "");
        }

        // Admin / Prewarmer / Legacy are unchanged.
        for principal in [&admin, &prewarmer, &AuthPrincipal::Legacy] {
            let st = state
                .cluster_status_for_principal(principal, Some("x86_64-unknown-linux-gnu"))
                .unwrap();
            assert_eq!(st.cluster_cores, 4);
            assert_eq!(st.workers[0].cpu_cores, 4);
            assert_eq!(st.isolation_mode, SANDBOX_MODE_LINUX_NS);
        }

        // Draining sole worker yields 0 cluster_cores, 0 advertised_burst_cores, redacted isolation_mode.
        assert!(state.drain_worker("w-warm").draining);
        let drained_st = state
            .cluster_status_for_principal(&pro, Some("x86_64-unknown-linux-gnu"))
            .unwrap();
        assert_eq!(drained_st.cluster_cores, 0);
        assert_eq!(drained_st.advertised_burst_cores, 0);
        assert!(drained_st.workers.is_empty());
        assert_eq!(drained_st.isolation_mode, "");

        // 2. Two heterogeneous capability groups (4 cores + 48 cores) with Pro (slot_cap = 128).
        let state_het = make_state("het");
        let mut tc_x86_alt = tc_x86.clone();
        tc_x86_alt.cgu_sharding_supported = true;
        for (id, cores, tc) in [("w-small", 4, tc_x86.clone()), ("w-big", 48, tc_x86_alt)] {
            let (tx_h, _rx_h) = mpsc::channel(8);
            let (sd_h, _sdr_h) = oneshot::channel();
            state_het
                .register_worker_for_principal(
                    &worker_tok,
                    state_het.alloc_session_id(),
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: cores,
                        max_concurrent_jobs: cores,
                        toolchains: vec![tc],
                        tenant_pool: "default".to_string(),
                        sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                        ..Default::default()
                    },
                    tx_h,
                    sd_h,
                )
                .unwrap();
        }
        let het_st = state_het
            .cluster_status_for_principal(&pro, Some("x86_64-unknown-linux-gnu"))
            .unwrap();
        assert_eq!(het_st.workers.len(), 2);
        assert_eq!(het_st.cluster_cores, 128);
        assert_eq!(het_st.advertised_burst_cores, 128);
        assert_eq!(
            het_st.workers.iter().map(|w| w.cpu_cores).sum::<u32>(),
            128
        );
        assert_eq!(
            het_st
                .workers
                .iter()
                .map(|w| w.max_concurrent_jobs)
                .sum::<u32>(),
            128
        );
        assert_eq!(het_st.isolation_mode, "");

        // 3. matching_indices.len() > advertised_burst_cores (3 groups with slot_cap = 2):
        //    no underflow/panic, each group gets 1, cluster_cores == 2.
        let state_tiny = make_state("tiny");
        for (idx, (cgu, clippy)) in [(false, false), (true, false), (false, true)]
            .into_iter()
            .enumerate()
        {
            let mut tc_g = tc_x86.clone();
            tc_g.cgu_sharding_supported = cgu;
            tc_g.clippy_supported = clippy;
            let (tx_t, _rx_t) = mpsc::channel(8);
            let (sd_t, _sdr_t) = oneshot::channel();
            state_tiny
                .register_worker_for_principal(
                    &worker_tok,
                    state_tiny.alloc_session_id(),
                    WorkerRegister {
                        worker_id: format!("w-tiny-{idx}"),
                        cpu_cores: 8,
                        max_concurrent_jobs: 8,
                        toolchains: vec![tc_g],
                        tenant_pool: "default".to_string(),
                        sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                        ..Default::default()
                    },
                    tx_t,
                    sd_t,
                )
                .unwrap();
        }
        let tiny_tenant = make_tenant(
            "tiny",
            TenantQuotas {
                max_concurrent_jobs: 2,
                ..TenantQuotas::starter()
            },
        );
        let tiny_st = state_tiny
            .cluster_status_for_principal(&tiny_tenant, Some("x86_64-unknown-linux-gnu"))
            .unwrap();
        assert_eq!(tiny_st.workers.len(), 3);
        assert_eq!(tiny_st.cluster_cores, 2);
        assert_eq!(tiny_st.advertised_burst_cores, 2);
        assert!(tiny_st.workers.iter().all(|w| w.cpu_cores == 1));
        assert!(tiny_st.workers.iter().all(|w| w.max_concurrent_jobs == 1));
        assert_eq!(tiny_st.isolation_mode, "");
    }

    #[test]
    fn purge_tenant_cache_clears_ac_and_unpinned_private_cas_while_preserving_shared_and_pinned() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                cas_max_bytes: 64 * 1024 * 1024,
                session_lease_ttl_secs: 60,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let vis = state.cas_visibility.as_ref().unwrap();

        // Protected namespaces must be rejected with InvalidArgument.
        for bad in ["", "   ", PUBLIC_NAMESPACE, LEGACY_NAMESPACE] {
            let err = state.purge_tenant_cache(bad).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }

        // Seed Rust + C ActionCache entries for acme, globex, and public.
        let ac_res = ActionResult {
            exit_code: 0,
            stdout: b"ok".to_vec(),
            ..Default::default()
        };
        let c_res = crate::proto::CObjectResult {
            exit_code: 0,
            stdout: b"c-ok".to_vec(),
            ..Default::default()
        };
        state.action_cache.put_in("acme", "rk1", &ac_res).unwrap();
        state.action_cache.put_in("acme", "rk2", &ac_res).unwrap();
        state
            .action_cache
            .put_in("globex", "rk_other", &ac_res)
            .unwrap();
        state
            .action_cache
            .put_in(PUBLIC_NAMESPACE, "rk_pub", &ac_res)
            .unwrap();
        state
            .action_cache
            .put_c_object_in("acme", "ck1", &c_res)
            .unwrap();
        state
            .action_cache
            .put_c_object_in("globex", "ck_other", &c_res)
            .unwrap();

        // Seed CAS blobs:
        // 1. acme-private unpinned (plus hot_cache entry) -> deleted locally & hot_cache evicted
        let priv_bytes = b"acme-private-blob-content".to_vec();
        let priv_digest = state
            .cas
            .put_bytes(None, false, &priv_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob("acme", &priv_digest, priv_bytes.len() as u64)
            .unwrap();
        state.hot_cache.insert(
            priv_digest.clone(),
            Arc::new(vec![BlobChunk {
                digest: priv_digest.clone(),
                total_size: priv_bytes.len() as u64,
                offset: 0,
                zstd_data: vec![1, 2, 3],
                raw_len: priv_bytes.len() as u32,
                session_id: String::new(),
            }]),
        );

        // 2. shared between acme and globex -> unlinked from acme, kept in globex & local CAS
        let shared_bytes = b"shared-blob-content".to_vec();
        let shared_digest = state
            .cas
            .put_bytes(None, false, &shared_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob("acme", &shared_digest, shared_bytes.len() as u64)
            .unwrap();
        vis.record_blob("globex", &shared_digest, shared_bytes.len() as u64)
            .unwrap();

        // 3. acme CAS-pinned blob -> skipped & preserved in visibility + CAS
        let pinned_bytes = b"acme-pinned-blob-content".to_vec();
        let (pinned_digest, _pin_guard) = state
            .cas
            .put_bytes_and_pin(None, false, &pinned_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob("acme", &pinned_digest, pinned_bytes.len() as u64)
            .unwrap();

        // 4. public blob -> untouched
        let pub_bytes = b"public-blob-content".to_vec();
        let pub_digest = state
            .cas
            .put_bytes(None, false, &pub_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob(PUBLIC_NAMESPACE, &pub_digest, pub_bytes.len() as u64)
            .unwrap();

        let outcome = state.purge_tenant_cache(" acme ").unwrap();
        assert_eq!(outcome.tenant_id, "acme");
        assert_eq!(outcome.rust_action_entries_deleted, 2);
        assert_eq!(outcome.c_action_entries_deleted, 1);
        assert_eq!(outcome.cas_visibility_entries_removed, 2);
        assert_eq!(
            outcome.cas_bytes_reclaimed,
            (priv_bytes.len() + shared_bytes.len()) as u64
        );
        assert_eq!(outcome.local_cas_blobs_deleted, 1);
        assert_eq!(outcome.skipped_pinned_blobs, 1);
        assert!(outcome.s3_digests_to_delete.is_empty());

        // Action cache assertions.
        assert!(state.action_cache.get_in("acme", "rk1").unwrap().is_none());
        assert!(state.action_cache.get_in("acme", "rk2").unwrap().is_none());
        assert!(
            state
                .action_cache
                .get_c_object_in("acme", "ck1")
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .action_cache
                .get_in("globex", "rk_other")
                .unwrap()
                .is_some()
        );
        assert!(
            state
                .action_cache
                .get_in(PUBLIC_NAMESPACE, "rk_pub")
                .unwrap()
                .is_some()
        );
        assert!(
            state
                .action_cache
                .get_c_object_in("globex", "ck_other")
                .unwrap()
                .is_some()
        );

        // Private unpinned blob deleted from visibility, local CAS, and hot_cache.
        assert!(!vis.is_visible("acme", &priv_digest));
        assert!(!vis.is_referenced(&priv_digest));
        assert!(!state.cas.touch_if_present(&CasBlobKey::new(&priv_digest, false)));
        assert!(state.hot_cache.get(&priv_digest).is_none());

        // Shared blob unlinked from acme but still visible & present for globex.
        assert!(!vis.is_visible("acme", &shared_digest));
        assert!(vis.is_visible("globex", &shared_digest));
        assert!(vis.is_referenced(&shared_digest));
        assert!(state.cas.touch_if_present(&CasBlobKey::new(&shared_digest, false)));

        // Pinned blob preserved.
        assert!(vis.is_visible("acme", &pinned_digest));
        assert!(state.cas.is_pinned(&pinned_digest));
        assert!(state.cas.touch_if_present(&CasBlobKey::new(&pinned_digest, false)));

        // Public blob preserved.
        assert!(vis.is_visible(PUBLIC_NAMESPACE, &pub_digest));
        assert!(state.cas.touch_if_present(&CasBlobKey::new(&pub_digest, false)));

        // AdminEvent recorded.
        let (events, _) = state.admin_events.list(None, None, 10);
        assert!(
            events.iter().any(|e| {
                e.tenant_id.as_deref() == Some("acme")
                    && e.category == AdminEventCategory::System
                    && e.severity == AdminEventSeverity::Warn
                    && e.message.contains("purged tenant cache")
            }),
            "expected AdminEvent for purge_tenant_cache, got {events:?}"
        );
    }

    #[test]
    fn reclaim_evicted_binary_blobs_frees_unreferenced_and_preserves_retained_and_non_binary() {
        // 1. Single-tenant mode (cas_visibility: None) returns (0, []) cleanly.
        let single_dir = TempDir::new().unwrap();
        let single_cfg = Config {
            data_dir: Some(single_dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: false,
                cas_max_bytes: 64 * 1024 * 1024,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let single_state = CoordinatorState::open(&single_cfg).unwrap();
        assert!(single_state.cas_visibility.is_none());
        let dummy_res = ActionResult {
            outputs: vec![OutputFile {
                rel_path: "app".to_string(),
                digest: "deadbeef".to_string(),
                size_bytes: 128,
                is_executable: true,
            }],
            ..Default::default()
        };
        let (reclaimed_single, guards_single) = single_state.reclaim_evicted_binary_blobs(
            LEGACY_NAMESPACE,
            std::slice::from_ref(&dummy_res),
            &HashSet::new(),
        );
        assert_eq!(reclaimed_single, 0);
        assert!(guards_single.is_empty());

        // 2. Multi-tenant mode: test reclamation & binary-first quota eviction.
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                cas_max_bytes: 64 * 1024 * 1024,
                session_lease_ttl_secs: 60,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let vis = state.cas_visibility.as_ref().unwrap();
        let ns = "ten-reclaim";

        // (a) Unreferenced binary-only blob -> removed from vis, CasStore, hot_cache; stats reduced.
        let bin_only_bytes = b"binary-only-evicted-blob-payload".to_vec();
        let bin_only_digest = state
            .cas
            .put_bytes(None, false, &bin_only_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob_with_kind(ns, &bin_only_digest, bin_only_bytes.len() as u64, true)
            .unwrap();
        state.hot_cache.insert(
            bin_only_digest.clone(),
            Arc::new(vec![BlobChunk {
                digest: bin_only_digest.clone(),
                total_size: bin_only_bytes.len() as u64,
                offset: 0,
                zstd_data: vec![1, 2, 3],
                raw_len: bin_only_bytes.len() as u32,
                session_id: String::new(),
            }]),
        );

        // (b) Retained blob (still referenced by a kept binary) -> preserved.
        let retained_bytes = b"retained-binary-blob-payload".to_vec();
        let retained_digest = state
            .cas
            .put_bytes(None, false, &retained_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob_with_kind(ns, &retained_digest, retained_bytes.len() as u64, true)
            .unwrap();

        // (c) Pinned binary-only blob -> preserved.
        let pinned_bytes = b"pinned-binary-blob-payload".to_vec();
        let (pinned_digest, _pin_guard) = state
            .cas
            .put_bytes_and_pin(None, false, &pinned_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob_with_kind(ns, &pinned_digest, pinned_bytes.len() as u64, true)
            .unwrap();

        // (d) Non-binary blob (is_linked_binary == 0) -> preserved.
        let non_bin_bytes = b"shared-rlib-or-dep-blob-payload".to_vec();
        let non_bin_digest = state
            .cas
            .put_bytes(None, false, &non_bin_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob_with_kind(ns, &non_bin_digest, non_bin_bytes.len() as u64, false)
            .unwrap();

        let stats_before = vis.namespace_stats(ns);
        let expected_total_before = (bin_only_bytes.len()
            + retained_bytes.len()
            + pinned_bytes.len()
            + non_bin_bytes.len()) as u64;
        assert_eq!(stats_before, (4, expected_total_before));

        let evicted = vec![ActionResult {
            outputs: vec![
                OutputFile {
                    rel_path: "bin".to_string(),
                    digest: bin_only_digest.clone(),
                    size_bytes: bin_only_bytes.len() as u64,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "bin.d".to_string(),
                    digest: retained_digest.clone(),
                    size_bytes: retained_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "pinned".to_string(),
                    digest: pinned_digest.clone(),
                    size_bytes: pinned_bytes.len() as u64,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "dep.rlib".to_string(),
                    digest: non_bin_digest.clone(),
                    size_bytes: non_bin_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            ..Default::default()
        }];
        let mut retained_set = HashSet::new();
        retained_set.insert(retained_digest.clone());

        let (reclaimed, guards) =
            state.reclaim_evicted_binary_blobs(ns, &evicted, &retained_set);
        assert_eq!(reclaimed, bin_only_bytes.len() as u64);
        assert!(guards.is_empty());

        // Only bin_only_digest was removed.
        assert!(!vis.is_visible(ns, &bin_only_digest));
        assert!(!state.cas.touch_if_present(&CasBlobKey::new(&bin_only_digest, false)));
        assert!(state.hot_cache.get(&bin_only_digest).is_none());

        assert!(vis.is_visible(ns, &retained_digest));
        assert!(state.cas.touch_if_present(&CasBlobKey::new(&retained_digest, false)));
        assert!(vis.is_visible(ns, &pinned_digest));
        assert!(state.cas.touch_if_present(&CasBlobKey::new(&pinned_digest, false)));
        assert!(vis.is_visible(ns, &non_bin_digest));
        assert!(state.cas.touch_if_present(&CasBlobKey::new(&non_bin_digest, false)));

        let stats_after = vis.namespace_stats(ns);
        assert_eq!(
            stats_after,
            (3, expected_total_before - bin_only_bytes.len() as u64)
        );

        // 3. End-to-end binary-first quota eviction via enforce_tenant_private_cas_quota.
        drop(_pin_guard);
        let q_ns = "ten-quota-order";
        let old_rlib_bytes = b"older-rlib-blob-data-0123456789".to_vec();
        let old_rlib_digest = state
            .cas
            .put_bytes(None, false, &old_rlib_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob_with_kind(q_ns, &old_rlib_digest, old_rlib_bytes.len() as u64, false)
            .unwrap();

        let new_bin_bytes = b"newer-linked-binary-blob-data-0123456789".to_vec();
        let new_bin_digest = state
            .cas
            .put_bytes(None, false, &new_bin_bytes, Duration::from_secs(60))
            .unwrap();
        vis.record_blob_with_kind(q_ns, &new_bin_digest, new_bin_bytes.len() as u64, true)
            .unwrap();

        // Cap at old_rlib_bytes.len(): enforcing quota must evict the newer linked binary first,
        // leaving the older rlib intact.
        let evicted_count = state.enforce_tenant_private_cas_quota(
            q_ns,
            old_rlib_bytes.len() as u64,
            &[],
        );
        assert_eq!(evicted_count, 1);
        assert!(!vis.is_visible(q_ns, &new_bin_digest));
        assert!(!state.cas.touch_if_present(&CasBlobKey::new(&new_bin_digest, false)));
        assert!(vis.is_visible(q_ns, &old_rlib_digest));
        assert!(state.cas.touch_if_present(&CasBlobKey::new(&old_rlib_digest, false)));
    }

    #[test]
    fn cluster_status_advertises_coordinator_inline_input_caps() {
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let admin = AuthPrincipal::Admin {
            token_id: "tok_admin".to_string(),
        };
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 8,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let prewarmer = AuthPrincipal::Prewarmer {
            token_id: "tok_prewarm".to_string(),
            allowed_pools: vec!["default".to_string()],
        };

        for principal in [&AuthPrincipal::Legacy, &admin, &tenant, &prewarmer] {
            let status = state.cluster_status_for_principal(principal, None).unwrap();
            assert_eq!(status.max_inline_input_file_bytes, 512 * 1024);
            assert_eq!(status.max_inline_input_total_bytes, 2 * 1024 * 1024);
        }
    }

    #[test]
    fn renew_session_lease_reports_lease_created_accurately() {
        let (_dir, state) = test_state();
        let ttl = state.config.session_lease_ttl_secs.max(1);
        let t0 = Instant::now();

        assert_eq!(
            state.renew_session_lease_in_with_status("acme", "sess-1", t0),
            Ok((ttl, true))
        );
        assert_eq!(
            state.renew_session_lease_in_with_status(
                "acme",
                "sess-1",
                t0 + Duration::from_secs(10),
            ),
            Ok((ttl, false))
        );
        assert_eq!(
            state.renew_session_lease_in_with_status("acme", "sess-2", t0),
            Ok((ttl, true))
        );

        // After TTL expires (sess-1 was renewed at t0 + 10s, so expires at t0 + 10s + ttl),
        // renewing creates a fresh lease again (lease_created = true) and reaps sess-2.
        let t_expired = t0 + Duration::from_secs(ttl + 11);
        assert_eq!(
            state.renew_session_lease_in_with_status("acme", "sess-1", t_expired),
            Ok((ttl, true))
        );

        // After release_all_session_leases_in, renewing returns lease_created = true.
        assert_eq!(state.release_all_session_leases_in("acme"), 1);
        assert_eq!(
            state.renew_session_lease_in_with_status(
                "acme",
                "sess-1",
                t_expired + Duration::from_secs(1),
            ),
            Ok((ttl, true))
        );
    }

    #[test]
    fn unified_s3_session_pin_accounting_enforces_ns_cap_and_releases_cleanly() {
        let dir = TempDir::new().unwrap();
        let cas = CasStore::open(dir.path().join("cas"), CasKeyMode::DigestOnly, 200).unwrap();
        let ac = Arc::new(ActionCache::open(&dir.path().join("ac.db"), 100, 1024 * 1024).unwrap());
        let vis = CasVisibilityStore::open(&dir.path().join("vis.db")).unwrap();
        let s3 = S3CasStore::open(
            &dir.path().join("s3_cas_index.db"),
            test_s3_config(Some("http://127.0.0.1:9".to_string()), 128 * 1024),
        )
        .unwrap();

        let state = CoordinatorState::with_auth_visibility_usage_builds_prewarm_and_s3_cas(
            Arc::clone(&cas),
            Arc::clone(&ac),
            CoordinatorConfig {
                multi_tenant: true,
                cas_max_bytes: 200,
                session_lease_max_fraction: 0.5, // max_pin_bytes = 100
                session_lease_ttl_secs: 60,
                ..CoordinatorConfig::default()
            },
            None,
            None,
            Some(Arc::clone(&vis)),
            UsageStore::in_memory(),
            BuildStore::in_memory(),
            PrewarmQueueStore::in_memory(16, 2),
            Some(Arc::clone(&s3)),
        );

        let s3_a = blake3::hash(b"unified-s3-a").to_hex().to_string();
        let s3_b = blake3::hash(b"unified-s3-b").to_hex().to_string();
        s3.record_uploaded(&s3_a, 60, 40).unwrap();
        s3.record_uploaded(&s3_b, 60, 40).unwrap();
        vis.record_blob("acme", &s3_a, 60).unwrap();
        vis.record_blob("acme", &s3_b, 60).unwrap();

        // Local + S3 blob larger than global max_pin_bytes (100) to test tiered fallback.
        let tiered_payload = vec![0xCDu8; 150];
        let tiered_c = cas
            .put_bytes(None, false, &tiered_payload, Duration::from_secs(60))
            .unwrap();
        s3.record_uploaded(&tiered_c, 150, 90).unwrap();
        vis.record_blob("acme", &tiered_c, 150).unwrap();

        let t0 = Instant::now();
        assert_eq!(state.renew_session_lease_in("acme", "s1", t0), Ok(60));
        assert_eq!(state.renew_session_lease_in("acme", "s2", t0), Ok(60));

        // 1. S3-only pins increment ns_pinned_bytes, enforce max_ns_pin_bytes, and keep local pinned bytes 0.
        state.pin_digests_for_session_in("acme", "s1", Some(100), [s3_a.as_str(), s3_b.as_str()]);
        assert_eq!(state.session_lease_pinned_bytes(), 0);
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 60);
        assert!(state.is_session_s3_pinned(&s3_a));
        assert!(!state.is_session_s3_pinned(&s3_b));

        // 2. Second session in same namespace shares s3_a without double-counting ns_pinned_bytes.
        state.pin_digests_for_session_in("acme", "s2", Some(100), [s3_a.as_str()]);
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 60);
        {
            let leases = state.session_leases.lock().unwrap();
            assert_eq!(leases.s3_pinned_digests.get(&s3_a).copied(), Some(2));
        }

        // 3. Tiered fallback must NOT fall back to S3 when !ns_ok (60 + 150 > 100).
        state.pin_digests_for_session_in("acme", "s1", Some(100), [tiered_c.as_str()]);
        assert!(!state.is_session_s3_pinned(&tiered_c));
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 60);

        // 4. Tiered fallback DOES fall back to S3 when !global_ok (150 > 100) && ns_ok (60 + 150 <= 250).
        state.pin_digests_for_session_in("acme", "s1", Some(250), [tiered_c.as_str()]);
        assert_eq!(state.session_lease_pinned_bytes(), 0);
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 210);
        assert!(state.is_session_s3_pinned(&tiered_c));

        // 5. Releasing s1 drops tiered_c cleanly and leaves s3_a pinned for s2.
        assert!(state.release_session_lease_in("acme", "s1"));
        assert!(!state.is_session_s3_pinned(&tiered_c));
        assert!(state.is_session_s3_pinned(&s3_a));
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 60);

        // 6. Expiring s2 drops remaining S3 pin accounting cleanly to 0 without underflow.
        assert_eq!(
            state.expire_stale_session_leases(t0 + Duration::from_secs(61)),
            1
        );
        assert!(!state.is_session_s3_pinned(&s3_a));
        assert_eq!(state.session_lease_pinned_bytes(), 0);
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 0);
        let leases = state.session_leases.lock().unwrap();
        assert!(leases.ns_pinned_blobs.is_empty());
        assert!(leases.ns_pinned_bytes.is_empty());
        assert!(leases.s3_pinned_digests.is_empty());
    }

    #[test]
    fn verify_and_pin_outputs_visibility_oracle_warm_zero_cost_speculative_caps_and_rollback() {
        let dir = TempDir::new().unwrap();
        let cas = CasStore::open(dir.path().join("cas"), CasKeyMode::DigestOnly, 1000).unwrap();
        let ac = Arc::new(ActionCache::open(&dir.path().join("ac.db"), 100, 1024 * 1024).unwrap());
        let vis = CasVisibilityStore::open(&dir.path().join("vis.db")).unwrap();
        let s3 = S3CasStore::open(
            &dir.path().join("s3_cas_index.db"),
            test_s3_config(Some("http://127.0.0.1:9".to_string()), 128 * 1024),
        )
        .unwrap();

        let state = CoordinatorState::with_auth_visibility_usage_builds_prewarm_and_s3_cas(
            Arc::clone(&cas),
            Arc::clone(&ac),
            CoordinatorConfig {
                multi_tenant: true,
                cas_max_bytes: 1000,
                session_lease_max_fraction: 0.2, // max_pin_bytes = 200 => speculative_local_cap = 100
                session_lease_ttl_secs: 60,
                ..CoordinatorConfig::default()
            },
            None,
            None,
            Some(Arc::clone(&vis)),
            UsageStore::in_memory(),
            BuildStore::in_memory(),
            PrewarmQueueStore::in_memory(16, 2),
            Some(Arc::clone(&s3)),
        );

        let d_warm = cas
            .put_bytes(None, false, &vec![0x11u8; 40], Duration::from_secs(60))
            .unwrap();
        vis.record_blob("acme", &d_warm, 40).unwrap();

        let d_warm_s3 = blake3::hash(b"warm-s3-blob").to_hex().to_string();
        s3.record_uploaded(&d_warm_s3, 40, 20).unwrap();
        vis.record_blob("acme", &d_warm_s3, 40).unwrap();

        // Invisible to acme (belongs only to beta), larger than any budget.
        let d_other_tenant = cas
            .put_bytes(None, false, &vec![0x22u8; 500], Duration::from_secs(60))
            .unwrap();
        vis.record_blob("beta", &d_other_tenant, 500).unwrap();

        let d_absent = blake3::hash(b"nonexistent-blob").to_hex().to_string();

        let d_local_fits = cas
            .put_bytes(None, false, &vec![0x33u8; 30], Duration::from_secs(60))
            .unwrap();
        vis.record_blob("acme", &d_local_fits, 30).unwrap();

        let d_over_ns_cap = cas
            .put_bytes(None, false, &vec![0x44u8; 30], Duration::from_secs(60))
            .unwrap();
        vis.record_blob("acme", &d_over_ns_cap, 30).unwrap();

        let d_tiered_s3 = cas
            .put_bytes(None, false, &vec![0x55u8; 60], Duration::from_secs(60))
            .unwrap();
        s3.record_uploaded(&d_tiered_s3, 60, 30).unwrap();
        vis.record_blob("acme", &d_tiered_s3, 60).unwrap();

        let t0 = Instant::now();
        assert_eq!(
            state.renew_session_lease_in_with_status("acme", "s1", t0),
            Ok((60, true))
        );
        // Pre-pin d_warm (40B local) and d_warm_s3 (40B S3) -> ns_pinned_bytes = 80, total_pinned_bytes = 40.
        state.pin_digests_for_session_in(
            "acme",
            "s1",
            Some(400),
            [d_warm.as_str(), d_warm_s3.as_str()],
        );
        assert_eq!(state.session_lease_pinned_bytes(), 40);
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 80);

        // 1. Visibility oracle + warm 0-cost + speculative ns cap + deduplication:
        //    max_ns_pin_bytes = 240 => speculative_ns_cap = 120.
        //    Already used = 80 (warm); d_local_fits (30) brings ns to 110 <= 120; d_over_ns_cap (30) -> 140 > 120 => unpinned.
        //    d_other_tenant is invisible => missing_digests (NOT unpinned_digests).
        let outcome = state.verify_and_pin_outputs_in(
            "acme",
            "s1",
            Some(240),
            &[
                d_other_tenant.clone(),
                d_warm.clone(),
                d_warm.clone(), // duplicate should be deduplicated
                d_warm_s3.clone(),
                d_local_fits.clone(),
                d_over_ns_cap.clone(),
                d_absent.clone(),
            ],
        );
        assert_eq!(outcome.pinned_count, 3);
        assert_eq!(outcome.missing_digests, vec![d_other_tenant.clone(), d_absent.clone()]);
        assert_eq!(outcome.unpinned_digests, vec![d_over_ns_cap.clone()]);
        assert_eq!(outcome.newly_pinned_local, vec![d_local_fits.clone()]);
        assert!(outcome.newly_pinned_s3.is_empty());
        assert_eq!(state.session_lease_pinned_bytes(), 70);
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 110);

        // 2. Tiered fallback in verify_and_pin_outputs_in:
        //    total_pinned_bytes = 70, speculative_local_cap = 100 => d_tiered_s3 (60B) fails local (70+60=130 > 100),
        //    but max_ns_pin_bytes = 400 (speculative_ns_cap = 200) allows 110 + 60 = 170 <= 200 => falls back to S3!
        let tiered_outcome = state.verify_and_pin_outputs_in(
            "acme",
            "s1",
            Some(400),
            std::slice::from_ref(&d_tiered_s3),
        );
        assert_eq!(tiered_outcome.pinned_count, 1);
        assert!(tiered_outcome.missing_digests.is_empty());
        assert!(tiered_outcome.unpinned_digests.is_empty());
        assert!(tiered_outcome.newly_pinned_local.is_empty());
        assert_eq!(tiered_outcome.newly_pinned_s3, vec![d_tiered_s3.clone()]);
        assert_eq!(state.session_lease_pinned_bytes(), 70);
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 170);

        // 3. Rollback unpins ONLY newly_pinned_* while preserving pre-existing d_warm & d_warm_s3, and is idempotent.
        state.unpin_session_digests_in(
            "acme",
            "s1",
            &outcome.newly_pinned_local,
            &tiered_outcome.newly_pinned_s3,
        );
        state.unpin_session_digests_in(
            "acme",
            "s1",
            &outcome.newly_pinned_local,
            &tiered_outcome.newly_pinned_s3,
        );
        assert_eq!(state.session_lease_pinned_bytes(), 40);
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 80);
        assert!(state.is_session_s3_pinned(&d_warm_s3));
        assert!(!state.is_session_s3_pinned(&d_tiered_s3));

        // 4. Warm digest already pinned stays counted even when speculative caps are 0.
        let zero_cap_outcome = state.verify_and_pin_outputs_in(
            "acme",
            "s1",
            Some(0),
            &[d_warm.clone(), d_warm_s3.clone(), d_local_fits.clone()],
        );
        assert_eq!(zero_cap_outcome.pinned_count, 2);
        assert_eq!(zero_cap_outcome.unpinned_digests, vec![d_local_fits.clone()]);
        assert!(zero_cap_outcome.missing_digests.is_empty());

        // 5. Stale S3 digest removed from S3 index cleans up lease.s3_digests and falls through to missing_digests.
        s3.remove_digest(&d_warm_s3).unwrap();
        let stale_s3_outcome = state.verify_and_pin_outputs_in(
            "acme",
            "s1",
            Some(400),
            std::slice::from_ref(&d_warm_s3),
        );
        assert_eq!(stale_s3_outcome.pinned_count, 0);
        assert_eq!(stale_s3_outcome.missing_digests, vec![d_warm_s3.clone()]);
        assert!(!state.is_session_s3_pinned(&d_warm_s3));
        assert_eq!(state.session_lease_pinned_bytes_in("acme"), 40);

        // 6. Missing session lease preserves partition invariant (present -> unpinned, absent -> missing).
        let no_lease_outcome = state.verify_and_pin_outputs_in(
            "acme",
            "missing-session",
            None,
            &[d_local_fits.clone(), d_absent.clone()],
        );
        assert_eq!(no_lease_outcome.pinned_count, 0);
        assert_eq!(no_lease_outcome.unpinned_digests, vec![d_local_fits]);
        assert_eq!(no_lease_outcome.missing_digests, vec![d_absent]);
    }

    #[test]
    fn pin_evict_gate_prevents_visibility_loss_under_concurrent_quota_eviction() {
        let dir = TempDir::new().unwrap();
        let cas = CasStore::open(dir.path().join("cas"), CasKeyMode::DigestOnly, 1024 * 1024)
            .unwrap();
        let ac = Arc::new(ActionCache::open(&dir.path().join("ac.db"), 100, 1024 * 1024).unwrap());
        let vis = CasVisibilityStore::open(&dir.path().join("vis.db")).unwrap();
        let state = CoordinatorState::with_auth_visibility_usage_builds_prewarm_and_s3_cas(
            Arc::clone(&cas),
            ac,
            CoordinatorConfig {
                multi_tenant: true,
                cas_max_bytes: 1024 * 1024,
                session_lease_max_fraction: 1.0,
                session_lease_ttl_secs: 60,
                ..CoordinatorConfig::default()
            },
            None,
            None,
            Some(Arc::clone(&vis)),
            UsageStore::in_memory(),
            BuildStore::in_memory(),
            PrewarmQueueStore::in_memory(16, 2),
            None,
        );

        let mut digests = Vec::new();
        for i in 0..48u8 {
            let payload = vec![i; 64];
            let digest = cas
                .put_bytes(None, false, &payload, Duration::from_secs(60))
                .unwrap();
            vis.record_blob("acme", &digest, payload.len() as u64).unwrap();
            digests.push(digest);
        }

        assert_eq!(
            state.renew_session_lease_in_with_status("acme", "s-race", Instant::now()),
            Ok((60, true))
        );

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_evict = Arc::clone(&stop);
        let state_evict = Arc::clone(&state);
        let evict_handle = std::thread::spawn(move || {
            while !stop_evict.load(std::sync::atomic::Ordering::Relaxed) {
                state_evict.enforce_tenant_private_cas_quota("acme", 1, &[]);
            }
        });

        let mut total_pinned = 0usize;
        let mut total_missing = 0usize;
        for d in &digests {
            let outcome = state.verify_and_pin_outputs_in(
                "acme",
                "s-race",
                None,
                std::slice::from_ref(d),
            );
            assert_eq!(
                outcome.pinned_count as usize
                    + outcome.missing_digests.len()
                    + outcome.unpinned_digests.len(),
                1
            );
            if outcome.pinned_count == 1 {
                total_pinned += 1;
                assert!(
                    vis.is_visible("acme", d),
                    "digest {d} reported pinned must remain visible"
                );
                assert!(
                    cas.is_pinned(d) && cas.touch_if_present(&CasBlobKey::new(d, false)),
                    "digest {d} reported pinned must remain pinned and present in CAS"
                );
            } else {
                total_missing += outcome.missing_digests.len();
            }
        }

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        evict_handle.join().unwrap();
        assert_eq!(total_pinned + total_missing, digests.len());
    }

    #[tokio::test]
    async fn register_and_schedule_respect_supports_ws_manifest_clamping_grouping_and_waiters() {
        use crate::coordinator::auth::TenantQuotas;
        use crate::proto::{EnvVar, InputFile, InputKind};

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);

        let reg_worker = |id: &str,
                          supports_workspace_layout: bool,
                          supports_ws_manifest: bool,
                          speed: f64| {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 1,
                        toolchains: vec![sharding_toolchain(false)],
                        auto_install_toolchains: true,
                        speed_score: speed,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                        supports_workspace_layout,
                        supports_ws_manifest,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            sid
        };

        // 1. Registering supports_ws_manifest=true with supports_workspace_layout=false must clamp to false.
        let _sid_clamped = reg_worker("w-clamped", false, true, 200.0);
        // 2. Registering supports_workspace_layout=true with supports_ws_manifest=false stays false.
        let sid_ws_no_manifest = reg_worker("w-ws-only", true, false, 100.0);

        let admin_status_1 = state.cluster_status(None).unwrap();
        let clamped_summary = admin_status_1
            .workers
            .iter()
            .find(|w| w.worker_id == "w-clamped")
            .unwrap();
        assert!(
            !clamped_summary.supports_ws_manifest,
            "supports_ws_manifest must be clamped to false when supports_workspace_layout is false"
        );

        let mut ws_manifest_req = sharding_request();
        ws_manifest_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws/crates/sub".to_string(),
        }];
        ws_manifest_req.input_manifest = vec![InputFile {
            canonical_path: crate::action_key::WS_MANIFEST_CANONICAL_PATH.to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        }];

        // Missing toolchain request requiring ws_manifest skips workers without supports_ws_manifest for auto_install.
        let mut missing_tc_req = ws_manifest_req.clone();
        missing_tc_req.rustc_commit_hash = "deadbeefdeadbeef".to_string();
        match state.try_assign_job_for_waiter_with_access(
            &missing_tc_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert!(
                    auto_install_targets.is_empty(),
                    "auto_install_targets must skip workers without supports_ws_manifest"
                );
            }
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }

        // 3. Register a worker with both supports_workspace_layout=true and supports_ws_manifest=true.
        let sid_ws_manifest = reg_worker("w-ws-manifest", true, true, 1.0);
        let admin_status_2 = state.cluster_status(None).unwrap();
        let yes_summary = admin_status_2
            .workers
            .iter()
            .find(|w| w.worker_id == "w-ws-manifest")
            .unwrap();
        assert!(yes_summary.supports_ws_manifest);

        // Plain workspace-layout request (no ws_manifest/Cargo.toml) still routes to faster w-ws-only.
        let mut plain_ws_req = sharding_request();
        plain_ws_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws/crates/sub".to_string(),
        }];
        let plain_job = match state.try_assign_job_for_waiter_with_access(
            &plain_ws_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected plain ws job Assigned, got {other:?}"),
        };
        assert_eq!(plain_job.worker_id, "w-ws-only");

        // Request with ws_manifest/Cargo.toml routes ONLY to w-ws-manifest.
        let manifest_job = match state.try_assign_job_for_waiter_with_access(
            &ws_manifest_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected ws_manifest job Assigned, got {other:?}"),
        };
        assert_eq!(manifest_job.worker_id, "w-ws-manifest");

        // 4. Waiter for ws_manifest_req wakes ONLY when w-ws-manifest frees, not w-ws-only.
        let waiter = state.register_queue_waiter_with_access(&ws_manifest_req, None, access.clone());
        let notified = waiter.notified_owned();
        tokio::pin!(notified);

        state.finish_job(
            sid_ws_no_manifest,
            &plain_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut notified)
                .await
                .is_err(),
            "freeing worker without supports_ws_manifest must not wake ws_manifest waiter"
        );

        state.finish_job(
            sid_ws_manifest,
            &manifest_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing supports_ws_manifest worker must wake ws_manifest waiter");
        drop(waiter);

        // 5. Tenant grouped status keeps w-ws-only and w-ws-manifest distinct (plus w-clamped).
        let tenant_status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(
            tenant_status.workers.len(),
            3,
            "workers differing by supports_ws_manifest must stay distinct in grouped status"
        );
        assert_eq!(
            tenant_status
                .workers
                .iter()
                .filter(|w| w.supports_ws_manifest)
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn register_and_schedule_respect_supports_real_ws_manifest_clamping_grouping_and_waiters() {
        use crate::coordinator::auth::TenantQuotas;
        use crate::proto::{EnvVar, InputFile, InputKind};

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);

        let reg_worker = |id: &str,
                          sandbox_mode: &str,
                          supports_manifest_dir_mount: bool,
                          supports_ws_manifest: bool,
                          supports_real_ws_manifest: bool,
                          speed: f64| {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 1,
                        toolchains: vec![sharding_toolchain(false)],
                        auto_install_toolchains: true,
                        speed_score: speed,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: sandbox_mode.to_string(),
                        supports_manifest_dir_mount,
                        supports_ws_manifest,
                        supports_real_ws_manifest,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            sid
        };

        // 1. Registering supports_real_ws_manifest=true without supports_manifest_dir_mount (or non-sandboxed) clamps to false.
        let _sid_clamped_no_mdir = reg_worker(
            "w-clamped-no-mdir",
            crate::config::SANDBOX_MODE_LINUX_NS,
            false,
            false,
            true,
            300.0,
        );
        let _sid_clamped_non_ns = reg_worker(
            "w-clamped-non-ns",
            crate::config::SANDBOX_MODE_NONE,
            true,
            false,
            true,
            250.0,
        );
        // 2. Registering supports_manifest_dir_mount=true with supports_real_ws_manifest=false stays false.
        let sid_mdir_only = reg_worker(
            "w-mdir-only",
            crate::config::SANDBOX_MODE_LINUX_NS,
            true,
            true,
            false,
            100.0,
        );

        let admin_status_1 = state.cluster_status(None).unwrap();
        for clamped_id in ["w-clamped-no-mdir", "w-clamped-non-ns"] {
            let s = admin_status_1
                .workers
                .iter()
                .find(|w| w.worker_id == clamped_id)
                .unwrap();
            assert!(
                !s.supports_real_ws_manifest,
                "{clamped_id} must clamp supports_real_ws_manifest to false"
            );
        }

        let mut real_ws_req = sharding_request();
        real_ws_req.real_ws_manifest_root = "/home/dev/ws".to_string();
        real_ws_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/home/dev/ws/crates/core".to_string(),
        }];
        real_ws_req.input_manifest = vec![InputFile {
            canonical_path: crate::action_key::WS_MANIFEST_CANONICAL_PATH.to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        }];

        // Missing toolchain request requiring real_ws_manifest skips workers without supports_real_ws_manifest for auto_install.
        let mut missing_tc_req = real_ws_req.clone();
        missing_tc_req.rustc_commit_hash = "deadbeefdeadbeef".to_string();
        match state.try_assign_job_for_waiter_with_access(
            &missing_tc_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert!(
                    auto_install_targets.is_empty(),
                    "auto_install_targets must skip workers without supports_real_ws_manifest"
                );
            }
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }

        // 3. Register a worker with supports_manifest_dir_mount=true, supports_real_ws_manifest=true, and supports_ws_manifest=false.
        // Verify scoped requires_ws_manifest = request_has_ws_manifest && !requires_real_ws_manifest allows it!
        let sid_real_ws = reg_worker(
            "w-real-ws",
            crate::config::SANDBOX_MODE_LINUX_NS,
            true,
            false,
            true,
            1.0,
        );
        let admin_status_2 = state.cluster_status(None).unwrap();
        let yes_summary = admin_status_2
            .workers
            .iter()
            .find(|w| w.worker_id == "w-real-ws")
            .unwrap();
        assert!(yes_summary.supports_real_ws_manifest);

        // Plain real_manifest_dir_mount request (no ws_manifest / real_ws_manifest_root) routes to faster w-mdir-only.
        let mut plain_mdir_req = sharding_request();
        plain_mdir_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/home/dev/ws/crates/core".to_string(),
        }];
        let plain_job = match state.try_assign_job_for_waiter_with_access(
            &plain_mdir_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected plain real_manifest_dir_mount job Assigned, got {other:?}"),
        };
        assert_eq!(plain_job.worker_id, "w-mdir-only");

        // Request with real_ws_manifest_root routes ONLY to w-real-ws (even though supports_ws_manifest=false).
        let real_ws_job = match state.try_assign_job_for_waiter_with_access(
            &real_ws_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected real_ws_manifest job Assigned, got {other:?}"),
        };
        assert_eq!(real_ws_job.worker_id, "w-real-ws");

        // 4. Waiter for real_ws_req wakes ONLY when w-real-ws frees, not w-mdir-only.
        let waiter = state.register_queue_waiter_with_access(&real_ws_req, None, access.clone());
        let notified = waiter.notified_owned();
        tokio::pin!(notified);

        state.finish_job(
            sid_mdir_only,
            &plain_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut notified)
                .await
                .is_err(),
            "freeing worker without supports_real_ws_manifest must not wake real_ws_manifest waiter"
        );

        state.finish_job(
            sid_real_ws,
            &real_ws_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing supports_real_ws_manifest worker must wake real_ws_manifest waiter");
        drop(waiter);

        // 5. Tenant grouped status keeps w-mdir-only and w-real-ws distinct (plus clamped group).
        let tenant_status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(
            tenant_status.workers.len(),
            3,
            "workers differing by supports_real_ws_manifest / supports_manifest_dir_mount must stay distinct in grouped status"
        );
        assert_eq!(
            tenant_status
                .workers
                .iter()
                .filter(|w| w.supports_real_ws_manifest)
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn register_and_schedule_respect_supports_ws_extra_files_clamping_grouping_and_waiters() {
        use crate::coordinator::auth::TenantQuotas;
        use crate::proto::{EnvVar, InputFile, InputKind};

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);

        let reg_worker = |id: &str,
                          supports_workspace_layout: bool,
                          supports_ws_extra_files: bool,
                          speed: f64| {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 1,
                        toolchains: vec![sharding_toolchain(false)],
                        auto_install_toolchains: true,
                        speed_score: speed,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                        supports_workspace_layout,
                        supports_ws_extra_files,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            sid
        };

        // 1. Registering supports_ws_extra_files=true with supports_workspace_layout=false must clamp to false.
        let _sid_clamped = reg_worker("w-clamped", false, true, 200.0);
        // 2. Registering supports_workspace_layout=true with supports_ws_extra_files=false stays false.
        let sid_ws_no_extra = reg_worker("w-ws-only", true, false, 100.0);

        let admin_status_1 = state.cluster_status(None).unwrap();
        let clamped_summary = admin_status_1
            .workers
            .iter()
            .find(|w| w.worker_id == "w-clamped")
            .unwrap();
        assert!(
            !clamped_summary.supports_ws_extra_files,
            "supports_ws_extra_files must be clamped to false when supports_workspace_layout is false"
        );

        let mut ws_extra_req = sharding_request();
        ws_extra_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws/crates/sub".to_string(),
        }];
        ws_extra_req.input_manifest = vec![InputFile {
            canonical_path: "ws_extra/README.md".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        }];

        // Missing toolchain request requiring ws_extra skips workers without supports_ws_extra_files for auto_install.
        let mut missing_tc_req = ws_extra_req.clone();
        missing_tc_req.rustc_commit_hash = "deadbeefdeadbeef".to_string();
        match state.try_assign_job_for_waiter_with_access(
            &missing_tc_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert!(
                    auto_install_targets.is_empty(),
                    "auto_install_targets must skip workers without supports_ws_extra_files"
                );
            }
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }

        // 3. Register a worker with both supports_workspace_layout=true and supports_ws_extra_files=true.
        let sid_ws_extra = reg_worker("w-ws-extra", true, true, 1.0);
        let admin_status_2 = state.cluster_status(None).unwrap();
        let yes_summary = admin_status_2
            .workers
            .iter()
            .find(|w| w.worker_id == "w-ws-extra")
            .unwrap();
        assert!(yes_summary.supports_ws_extra_files);

        // Plain workspace-layout request (no ws_extra/) still routes to faster w-ws-only.
        let mut plain_ws_req = sharding_request();
        plain_ws_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws/crates/sub".to_string(),
        }];
        let plain_job = match state.try_assign_job_for_waiter_with_access(
            &plain_ws_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected plain ws job Assigned, got {other:?}"),
        };
        assert_eq!(plain_job.worker_id, "w-ws-only");

        // Request with ws_extra/README.md routes ONLY to w-ws-extra.
        let extra_job = match state.try_assign_job_for_waiter_with_access(
            &ws_extra_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected ws_extra job Assigned, got {other:?}"),
        };
        assert_eq!(extra_job.worker_id, "w-ws-extra");

        // 4. Waiter for ws_extra_req wakes ONLY when w-ws-extra frees, not w-ws-only.
        let waiter = state.register_queue_waiter_with_access(&ws_extra_req, None, access.clone());
        let notified = waiter.notified_owned();
        tokio::pin!(notified);

        state.finish_job(
            sid_ws_no_extra,
            &plain_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut notified)
                .await
                .is_err(),
            "freeing worker without supports_ws_extra_files must not wake ws_extra waiter"
        );

        state.finish_job(
            sid_ws_extra,
            &extra_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing supports_ws_extra_files worker must wake ws_extra waiter");
        drop(waiter);

        // 5. Tenant grouped status keeps w-ws-only and w-ws-extra distinct (plus w-clamped).
        let tenant_status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(
            tenant_status.workers.len(),
            3,
            "workers differing by supports_ws_extra_files must stay distinct in grouped status"
        );
        assert_eq!(
            tenant_status
                .workers
                .iter()
                .filter(|w| w.supports_ws_extra_files)
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn try_assign_job_with_memory_floor_filters_and_prefers_largest_memory_worker() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let access = state.legacy_dispatch_access();

        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        let reg_worker = |id: &str, max_job_memory_bytes: u64, speed_score: f64| {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state.register_worker(
                sid,
                WorkerRegister {
                    worker_id: id.to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 1,
                    toolchains: vec![sharding_toolchain(false)],
                    auto_install_toolchains: true,
                    speed_score,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                    max_job_memory_bytes,
                    ..Default::default()
                },
                tx,
                sd_tx,
            );
            sid
        };

        let _sid_legacy = reg_worker("w-legacy", 0, 100.0);
        let sid_small = reg_worker("w-small", 3584 * MIB, 80.0);
        let sid_med = reg_worker("w-med", 6963 * MIB, 50.0);
        let sid_large = reg_worker("w-large", 16 * GIB, 10.0);

        let req = sharding_request();

        // 1. With floor=0, normal ranking picks the fastest worker (w-legacy).
        let j0 = match state.try_assign_job_for_waiter_with_memory_floor(
            &req, None, 0, None, false, &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned on floor=0, got {other:?}"),
        };
        assert_eq!(j0.worker_id, "w-legacy");
        assert_eq!(j0.max_job_memory_bytes, 0);
        state.finish_job(1, &j0.job_id, JobEvent::Failed("done".to_string()));

        // 2. With floor = 3584 MiB + 1, legacy(0) and small(3584 MiB) are excluded,
        // and larger-memory w-large(16 GiB) wins over faster w-med(~6.8 GiB).
        let floor_after_3584 = 3584 * MIB + 1;
        let j_large = match state.try_assign_job_for_waiter_with_memory_floor(
            &req,
            None,
            floor_after_3584,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned on floor_after_3584, got {other:?}"),
        };
        assert_eq!(j_large.worker_id, "w-large");
        assert_eq!(j_large.max_job_memory_bytes, 16 * GIB);

        // 3. With w-large busy and floor = 8 GiB, w-med(~6.8 GiB) is too small, so decision is Busy.
        // Also occupy w-med and w-small so we can prove freeing them does not wake the 8 GiB waiter.
        let j_med = match state.try_assign_job_for_waiter_with_memory_floor(
            &req,
            Some("w-legacy"),
            3584 * MIB + 1,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected w-med assigned, got {other:?}"),
        };
        assert_eq!(j_med.worker_id, "w-med");

        let j_small = match state.try_assign_job_for_waiter_with_memory_floor(
            &req,
            Some("w-legacy"),
            3584 * MIB,
            None,
            false,
            &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected w-small assigned, got {other:?}"),
        };
        assert_eq!(j_small.worker_id, "w-small");

        match state.try_assign_job_for_waiter_with_memory_floor(
            &req,
            None,
            8 * GIB,
            None,
            false,
            &access,
        ) {
            AssignDecision::Busy => {}
            other => panic!("expected Busy when only w-large satisfies 8 GiB and is busy, got {other:?}"),
        }

        let waiter = state
            .try_register_queue_waiter_with_memory_floor(&req, None, 8 * GIB, access.clone())
            .expect("waiter registered");
        let notified = waiter.notified_owned();
        tokio::pin!(notified);

        // Freeing small and medium workers must not wake the 8 GiB OOM retry waiter.
        state.finish_job(sid_small, &j_small.job_id, JobEvent::Failed("done".to_string()));
        state.finish_job(sid_med, &j_med.job_id, JobEvent::Failed("done".to_string()));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut notified)
                .await
                .is_err(),
            "freeing small/medium workers must not wake 8 GiB OOM waiter"
        );

        // Freeing w-large must wake the 8 GiB OOM waiter.
        state.finish_job(sid_large, &j_large.job_id, JobEvent::Failed("done".to_string()));
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing w-large must wake 8 GiB OOM waiter");
        drop(waiter);

        // 4. With floor = 32 GiB (above every worker), returns NoEligibleWorker with no auto-install targets.
        match state.try_assign_job_for_waiter_with_memory_floor(
            &req,
            None,
            32 * GIB,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert!(auto_install_targets.is_empty());
            }
            other => panic!("expected NoEligibleWorker for 32 GiB floor, got {other:?}"),
        }

        // 5. With min_job_memory_bytes > 0 and a missing toolchain on a large auto-install worker,
        // returns NoEligibleWorker without triggering or recording an auto-install reservation.
        let mut missing_tc_req = req.clone();
        missing_tc_req.rustc_commit_hash = "deadbeefcafebabe".to_string();
        match state.try_assign_job_for_waiter_with_memory_floor(
            &missing_tc_req,
            None,
            8 * GIB,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert!(
                    auto_install_targets.is_empty(),
                    "OOM memory-floor retries must not trigger auto-install"
                );
            }
            other => panic!("expected NoEligibleWorker for missing toolchain on memory-floor retry, got {other:?}"),
        }
        assert!(
            !state.has_matching_in_flight_auto_install(&missing_tc_req, &access),
            "OOM memory-floor retries must not insert into in_flight_auto_installs"
        );
    }

    #[tokio::test]
    async fn try_assign_job_with_prefer_high_memory_soft_prefers_large_without_excluding_small() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let access = state.legacy_dispatch_access();

        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        let reg_worker = |id: &str, max_job_memory_bytes: u64, speed_score: f64| {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state.register_worker(
                sid,
                WorkerRegister {
                    worker_id: id.to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 1,
                    toolchains: vec![sharding_toolchain(false)],
                    auto_install_toolchains: true,
                    speed_score,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                    max_job_memory_bytes,
                    ..Default::default()
                },
                tx,
                sd_tx,
            );
            sid
        };

        let _sid_legacy = reg_worker("w-legacy", 0, 100.0);
        let sid_small = reg_worker("w-small", 6 * GIB, 80.0);
        let _sid_large = reg_worker("w-large", 16 * GIB, 10.0);
        let req = sharding_request();

        // 1. With prefer_high_memory = true and floor = 0, w-large wins despite lower speed_score.
        let j_large = match state.try_assign_job_for_waiter_with_memory_policy(
            &req, None, 0, true, None, false, &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected w-large on prefer_high_memory=true, got {other:?}"),
        };
        assert_eq!(j_large.worker_id, "w-large");
        assert_eq!(j_large.max_job_memory_bytes, 16 * GIB);

        // 2. When w-large is busy, prefer_high_memory=true does NOT exclude smaller workers:
        // faster w-small (6 GiB) is still assigned instead of Busy or NoEligibleWorker.
        let j_small = match state.try_assign_job_for_waiter_with_memory_policy(
            &req, None, 0, true, None, false, &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected w-small fallback when w-large is busy, got {other:?}"),
        };
        assert_eq!(j_small.worker_id, "w-small");
        assert_eq!(j_small.max_job_memory_bytes, 6 * GIB);

        // 3. Occupy w-legacy too, register a queued waiter with prefer_high_memory=true, and
        // verify freeing w-small wakes it (soft preference does not block small workers).
        let j_legacy = match state.try_assign_job_for_waiter_with_memory_policy(
            &req, None, 0, true, None, false, &access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected w-legacy when small and large are busy, got {other:?}"),
        };
        assert_eq!(j_legacy.worker_id, "w-legacy");

        let waiter = state
            .try_register_queue_waiter_with_memory_policy(&req, None, 0, true, access.clone())
            .expect("waiter registered");
        let notified = waiter.notified_owned();
        tokio::pin!(notified);
        state.finish_job(sid_small, &j_small.job_id, JobEvent::Failed("done".to_string()));
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing w-small must wake prefer_high_memory waiter");
        drop(waiter);

        // 4. Missing toolchain with prefer_high_memory=true and min_job_memory_bytes=0
        // MUST still trigger auto_install_targets.
        let mut missing_tc_req = req.clone();
        missing_tc_req.rustc_commit_hash = "deadbeefcafebabe".to_string();
        match state.try_assign_job_for_waiter_with_memory_policy(
            &missing_tc_req,
            None,
            0,
            true,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert_eq!(
                    auto_install_targets.len(),
                    3,
                    "prefer_high_memory=true on Attempt 0 must not suppress auto_install_targets"
                );
            }
            other => panic!("expected NoEligibleWorker with auto_install_targets, got {other:?}"),
        }
        assert!(state.has_matching_in_flight_auto_install(&missing_tc_req, &access));
    }

    #[test]
    fn try_assign_bitcode_shard0_with_memory_policy_prefers_high_memory_and_keeps_small_peer() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let (_dir, state) = test_state();
        let access = state.legacy_dispatch_access();

        let commit = "abcdef1234567890".to_string();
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
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };

        let mut req = sharding_request();
        req.rustc_release = "1.99.0".to_string();
        req.rustc_commit_hash = commit;
        req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        req.llvm_version = llvm_ver;
        req.client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });

        let reg_worker = |id: &str, speed_score: f64, max_job_memory_bytes: u64| {
            let sid = state.alloc_session_id();
            let (tx, _rx) = mpsc::channel(32);
            let (sd_tx, _sd_rx) = oneshot::channel();
            state.register_worker(
                sid,
                WorkerRegister {
                    worker_id: id.to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![x86_tc.clone()],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 39,
                    }),
                    auto_install_toolchains: false,
                    speed_score,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    max_job_memory_bytes,
                    ..Default::default()
                },
                tx,
                sd_tx,
            );
            sid
        };

        let _sid_4g = reg_worker("w-4g", 30.0, 4 * GIB);
        let sid_16g = reg_worker("w-16g", 10.0, 16 * GIB);

        // Attempt 0 prefers the 16 GiB worker despite lower speed_score (10 vs 30).
        let j0 = state
            .try_assign_bitcode_shard0_with_access(&req, &access)
            .expect("Attempt 0 should assign shard0");
        assert_eq!(j0.worker_id, "w-16g");
        assert_eq!(j0.max_job_memory_bytes, 16 * GIB);
        state.finish_job(sid_16g, &j0.job_id, JobEvent::Failed("reset".to_string()));

        // With min_job_memory_bytes = 8 GiB + 1, w-16g still qualifies and keeps w-4g as CGU peer.
        let j1 = state
            .try_assign_bitcode_shard0_with_memory_policy(&req, &access, None, 8 * GIB + 1)
            .expect("w-16g should still match with w-4g as CGU peer");
        assert_eq!(j1.worker_id, "w-16g");
        state.finish_job(sid_16g, &j1.job_id, JobEvent::Failed("reset".to_string()));

        // Excluding w-16g with min_job_memory_bytes = 8 GiB + 1 leaves only w-4g, so None.
        assert!(
            state
                .try_assign_bitcode_shard0_with_memory_policy(
                    &req,
                    &access,
                    Some("w-16g"),
                    8 * GIB + 1,
                )
                .is_none()
        );
    }

    #[tokio::test]
    async fn register_and_schedule_respect_supports_self_contained_linking() {
        use crate::coordinator::auth::TenantQuotas;

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 16,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };
        let access = state.dispatch_access_for_principal(&tenant);

        let mut wasm_tc = sharding_toolchain(false);
        wasm_tc
            .target_triples
            .push("wasm32-unknown-unknown".to_string());

        let reg_worker = |id: &str, supports_self_contained_linking: bool, speed: f64| {
            let (tx, _rx) = mpsc::channel(8);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let sid = state.alloc_session_id();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 1,
                        toolchains: vec![wasm_tc.clone()],
                        auto_install_toolchains: true,
                        speed_score: speed,
                        tenant_pool: "default".to_string(),
                        sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                        supports_self_contained_linking,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            sid
        };

        let _sid_no = reg_worker("w-no-self-contained", false, 300.0);

        let mut wasm_req = sharding_request();
        wasm_req.target_triple = "wasm32-unknown-unknown".to_string();
        wasm_req.link_mode = crate::proto::LinkMode::SelfContained as i32;

        // With only w-no-self-contained, both scheduling and auto_install skip it.
        let mut missing_tc_req = wasm_req.clone();
        missing_tc_req.rustc_commit_hash = "deadbeefdeadbeef".to_string();
        match state.try_assign_job_for_waiter_with_access(
            &missing_tc_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert!(
                    auto_install_targets.is_empty(),
                    "auto_install_targets must skip workers without supports_self_contained_linking"
                );
            }
            other => panic!("expected NoEligibleWorker, got {other:?}"),
        }

        let _sid_yes = reg_worker("w-yes-self-contained", true, 50.0);
        let admin_status = state.cluster_status(None).unwrap();
        assert!(
            admin_status
                .workers
                .iter()
                .find(|w| w.worker_id == "w-yes-self-contained")
                .unwrap()
                .supports_self_contained_linking
        );
        assert!(
            !admin_status
                .workers
                .iter()
                .find(|w| w.worker_id == "w-no-self-contained")
                .unwrap()
                .supports_self_contained_linking
        );

        // Tenant grouped status keeps w-no-self-contained and w-yes-self-contained in distinct GroupKeys.
        let tenant_status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(tenant_status.workers.len(), 2);
        assert_eq!(
            tenant_status
                .workers
                .iter()
                .filter(|w| w.supports_self_contained_linking)
                .count(),
            1
        );

        // SelfContained wasm request routes only to w-yes-self-contained.
        match state.try_assign_job_for_waiter_with_access(&wasm_req, None, None, false, &access) {
            AssignDecision::Assigned(j) => assert_eq!(j.worker_id, "w-yes-self-contained"),
            other => panic!("expected Assigned to w-yes-self-contained, got {other:?}"),
        }

        // Auto-install eligible worker check targets only w-yes-self-contained.
        match state.try_assign_job_for_waiter_with_access(
            &missing_tc_req,
            None,
            None,
            false,
            &access,
        ) {
            AssignDecision::NoEligibleWorker {
                auto_install_targets,
            } => {
                assert_eq!(auto_install_targets.len(), 1);
                assert_eq!(auto_install_targets[0].0, "w-yes-self-contained");
            }
            other => panic!("expected NoEligibleWorker with 1 auto-install target, got {other:?}"),
        }
    }

    #[test]
    fn windows_msvc_rlib_bitcode_shard0_requires_llvm_ar_capability() {
        let msvc_tc = ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: "abcdef1234567890".to_string(),
            commit_date: "2026-01-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1.0".to_string(),
            target_triples: vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "x86_64-pc-windows-msvc".to_string(),
            ],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };
        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            worker_id_prefix: None,
        };
        let tenant = AuthPrincipal::Tenant {
            token_id: "tok_acme".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            quotas: Default::default(),
            suspended: false,
        };
        let win_rlib_req = ExecuteRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            rustc_release: "1.99.1".to_string(),
            rustc_commit_hash: "abcdef1234567890".to_string(),
            host_triple: "x86_64-pc-windows-msvc".to_string(),
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            llvm_version: "21.1.0".to_string(),
            link_mode: crate::proto::LinkMode::None as i32,
            ..Default::default()
        };

        let make_state = || {
            let dir = TempDir::new().unwrap();
            let cfg = Config {
                data_dir: Some(dir.path().to_path_buf()),
                coordinator: CoordinatorConfig {
                    multi_tenant: true,
                    require_sandboxed_workers: Some(false),
                    ..CoordinatorConfig::default()
                },
                ..Config::default()
            };
            let state = CoordinatorState::open(&cfg).unwrap();
            (dir, state)
        };

        let register = |state: &CoordinatorState, id: &str, llvm_ar: bool, speed_score: f64| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 8,
                        max_concurrent_jobs: 8,
                        toolchains: vec![msvc_tc.clone()],
                        glibc_version: None,
                        auto_install_toolchains: false,
                        speed_score,
                        rtt_ms: 0.0,
                        supports_tree_bundles: true,
                        supports_native_linking: false,
                        cas_advertise_url: String::new(),
                        supports_conditional_overlapped_upload: false,
                        tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                        sandbox_mode: crate::config::SANDBOX_MODE_NONE.to_string(),
                        supports_manifest_dir_mount: false,
                        supports_workspace_layout: false,
                        clang: None,
                        supports_darwin_dsymutil: false,
                        supports_darwin_llvm_ar: llvm_ar,
                        supports_out_dir_mount: false,
                        supports_ws_manifest: false,
                        max_job_memory_bytes: 0,
                        supports_real_ws_manifest: false,
                        supports_self_contained_linking: false,
                        supports_ws_extra_files: false,
                        dtlto_clang_backends: Vec::new(),
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (sid, rx, sd_rx)
        };

        // 1. Faster plain worker (supports_darwin_llvm_ar: false) + slower llvm_ar worker
        //    (supports_darwin_llvm_ar: true): Windows MSVC .rlib Shard 0 routes exclusively
        //    to the llvm_ar worker.
        let (_dir1, state1) = make_state();
        let (_sid_plain, _rx_plain, _sd_plain) = register(&state1, "w-win-plain", false, 10.0);
        let (sid_ar, _rx_ar, _sd_ar) = register(&state1, "w-win-llvm-ar", true, 4.0);
        let access1 = state1.dispatch_access_for_principal(&tenant);

        let shard0 = state1
            .try_assign_bitcode_shard0_with_access(&win_rlib_req, &access1)
            .expect("windows-msvc rlib shard0 should assign to llvm-ar worker");
        assert_eq!(shard0.worker_id, "w-win-llvm-ar");
        assert_eq!(shard0.session_id, sid_ar);
        state1.cancel_job_sync(&shard0.job_id, "test cleanup");

        // 2. Two workers both lacking supports_darwin_llvm_ar: returns None.
        let (_dir2, state2) = make_state();
        let (_sid_a, _rx_a, _sd_a) = register(&state2, "w-win-no-ar-1", false, 10.0);
        let (_sid_b, _rx_b, _sd_b) = register(&state2, "w-win-no-ar-2", false, 8.0);
        let access2 = state2.dispatch_access_for_principal(&tenant);

        assert!(
            state2
                .try_assign_bitcode_shard0_with_access(&win_rlib_req, &access2)
                .is_none(),
            "windows-msvc rlib shard0 must return None when no worker supports llvm-ar"
        );
    }

    #[test]
    fn windows_msvc_virtual_sysroot_worker_routing_requires_msvc_lld() {
        let gnu_only_tc = ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "abcdef1234567890".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1".to_string(),
            target_triples: vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "x86_64-pc-windows-msvc".to_string(),
            ],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: true,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };
        let msvc_capable_tc = ToolchainInfo {
            supports_msvc_lld_linking: true,
            ..gnu_only_tc.clone()
        };

        // 1. ClientVirtualSysroot targeting Windows MSVC requires supports_msvc_lld_linking.
        assert!(!toolchain_matches_spec(
            &gnu_only_tc,
            "1.99.0-nightly",
            "abcdef1234567890",
            "x86_64-pc-windows-msvc",
            "21.1",
            "x86_64-pc-windows-msvc",
            crate::proto::LinkMode::ClientVirtualSysroot,
            false,
            false,
            false,
            None,
            false,
            false,
            false,
        ));
        assert!(toolchain_matches_spec(
            &msvc_capable_tc,
            "1.99.0-nightly",
            "abcdef1234567890",
            "x86_64-pc-windows-msvc",
            "21.1",
            "x86_64-pc-windows-msvc",
            crate::proto::LinkMode::ClientVirtualSysroot,
            false,
            false,
            false,
            None,
            false,
            false,
            false,
        ));

        // LinkMode::None does not require supports_msvc_lld_linking.
        assert!(toolchain_matches_spec(
            &gnu_only_tc,
            "1.99.0-nightly",
            "abcdef1234567890",
            "x86_64-pc-windows-msvc",
            "21.1",
            "x86_64-pc-windows-msvc",
            crate::proto::LinkMode::None,
            false,
            false,
            false,
            None,
            false,
            false,
            false,
        ));

        // 2. CanonicalToolchainKey preserves supports_msvc_lld_linking in multi-tenant GetClusterStatus
        //    and worker_eligible_for_auto_install checks supports_msvc_lld_linking for Windows MSVC.
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let worker_token = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            worker_id_prefix: None,
        };

        let register = |id: &str, tc: ToolchainInfo| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &worker_token,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc],
                        glibc_version: None,
                        auto_install_toolchains: true,
                        speed_score: 1.0,
                        rtt_ms: 0.0,
                        supports_tree_bundles: true,
                        supports_native_linking: false,
                        cas_advertise_url: String::new(),
                        supports_conditional_overlapped_upload: false,
                        tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (rx, sd_rx)
        };
        let _r1 = register("w-gnu-only", gnu_only_tc);
        let _r2 = register("w-msvc-lld", msvc_capable_tc);

        let tenant = AuthPrincipal::Tenant {
            token_id: "tok_t1".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            quotas: Default::default(),
            suspended: false,
        };
        let status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(status.workers.len(), 2);
        let msvc_flags: Vec<bool> = status
            .workers
            .iter()
            .flat_map(|w| w.toolchains.iter().map(|tc| tc.supports_msvc_lld_linking))
            .collect();
        assert!(msvc_flags.contains(&true));
        assert!(msvc_flags.contains(&false));

        // 3. worker_eligible_for_auto_install and worker_eligible_for_auto_install_spec require
        //    supports_msvc_lld_linking for LinkMode::ClientVirtualSysroot targeting x86_64-pc-windows-msvc.
        let access = DispatchAccess {
            allowed_pools: None,
            require_sandboxed: false,
            require_microvm: false,
            allow_auto_install: true,
            auto_install_daily_limit: None,
            namespace: "acme".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: None,
        };
        let req = crate::proto::ExecuteRequest {
            rustc_release: "1.99.0-nightly".to_string(),
            rustc_commit_hash: "abcdef1234567890".to_string(),
            rustc_commit_date: "2026-10-01".to_string(),
            host_triple: "x86_64-pc-windows-msvc".to_string(),
            llvm_version: "21.1".to_string(),
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            link_mode: crate::proto::LinkMode::ClientVirtualSysroot as i32,
            ..Default::default()
        };
        let spec = RustWaiterSpec {
            rustc_release: req.rustc_release.clone(),
            rustc_commit_hash: req.rustc_commit_hash.clone(),
            rustc_commit_date: req.rustc_commit_date.clone(),
            rustup_toolchain_hint: None,
            host_triple: req.host_triple.clone(),
            llvm_version: req.llvm_version.clone(),
            target_triple: req.target_triple.clone(),
            min_worker_glibc: None,
            max_worker_glibc: None,
            link_mode: req.link_mode,
            needs_glibc: false,
            requires_host_abi: false,
            requires_tree_bundles: true,
            requires_manifest_dir_mount: false,
            requires_out_dir_mount: false,
            requires_workspace_layout: false,
            requires_ws_manifest: false,
            requires_real_ws_manifest: false,
            requires_ws_extra_files: false,
            require_cranelift: false,
            require_darwin_dsymutil: false,
            require_clippy: false,
            require_rustdoc: false,
            require_bundled_rust_lld: false,
            min_job_memory_bytes: 0,
            prefer_high_memory: false,
        };
        let inner = state.inner.lock().unwrap();
        let w_gnu = inner.workers.get("w-gnu-only").unwrap();
        let w_msvc = inner.workers.get("w-msvc-lld").unwrap();
        assert!(!worker_eligible_for_auto_install(w_gnu, &req, &access));
        assert!(worker_eligible_for_auto_install(w_msvc, &req, &access));
        assert!(!worker_eligible_for_auto_install_spec(w_gnu, &spec, &access));
        assert!(worker_eligible_for_auto_install_spec(w_msvc, &spec, &access));
    }

    #[test]
    fn cluster_status_exposes_cas_epoch_and_increments_cas_eviction_seq_on_eviction() {
        use crate::coordinator::auth::TenantQuotas;

        let tenant = AuthPrincipal::Tenant {
            tenant_id: "acme".to_string(),
            token_id: "tok_acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            quotas: TenantQuotas {
                fair_share_weight: 1,
                max_concurrent_jobs: 8,
                max_private_cas_bytes: 1024,
                max_session_pin_bytes: 512,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            },
            suspended: false,
        };

        // Case 1: without cas_visibility (single-tenant / legacy CoordinatorState::open)
        let dir1 = TempDir::new().unwrap();
        let cfg1 = Config {
            data_dir: Some(dir1.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                cas_max_bytes: 100,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state1 = CoordinatorState::open(&cfg1).unwrap();
        let s_initial = state1.cluster_status(None).unwrap();
        assert!(!s_initial.cas_epoch.is_empty());
        assert_eq!(s_initial.cas_eviction_seq, 0);
        let p_initial = state1.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(p_initial.cas_epoch, s_initial.cas_epoch);
        assert_eq!(p_initial.cas_eviction_seq, 0);

        state1
            .cas
            .put_bytes(None, false, &[1u8; 60], Duration::ZERO)
            .unwrap();
        assert_eq!(state1.cas_eviction_seq(), 0);
        state1
            .cas
            .put_bytes(None, false, &[2u8; 60], Duration::ZERO)
            .unwrap();
        let s_after = state1.cluster_status(None).unwrap();
        assert_eq!(s_after.cas_epoch, s_initial.cas_epoch);
        assert!(s_after.cas_eviction_seq >= 1);
        let p_after = state1.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(p_after.cas_epoch, s_initial.cas_epoch);
        assert_eq!(p_after.cas_eviction_seq, s_after.cas_eviction_seq);

        // Case 2: with cas_visibility (multi-tenant CoordinatorState::open)
        let dir2 = TempDir::new().unwrap();
        let cfg2 = Config {
            data_dir: Some(dir2.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                cas_max_bytes: 100,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state2 = CoordinatorState::open(&cfg2).unwrap();
        assert!(!state2.cas_epoch().is_empty());
        assert_eq!(state2.cas_eviction_seq(), 0);
        let d1 = state2
            .cas
            .put_bytes(None, false, &[3u8; 60], Duration::ZERO)
            .unwrap();
        state2
            .cas_visibility
            .as_ref()
            .unwrap()
            .record_blob("acme", &d1, 60)
            .unwrap();
        state2
            .cas
            .put_bytes(None, false, &[4u8; 60], Duration::ZERO)
            .unwrap();
        assert!(state2.cluster_status(None).unwrap().cas_eviction_seq >= 1);
        assert!(
            state2
                .cluster_status_for_principal(&tenant, None)
                .unwrap()
                .cas_eviction_seq
                >= 1
        );
    }

    #[test]
    fn distinct_coordinator_states_have_distinct_cas_epochs() {
        let (_dir1, s1) = test_state();
        let (_dir2, s2) = test_state();
        assert!(!s1.cas_epoch().is_empty());
        assert!(!s2.cas_epoch().is_empty());
        assert_ne!(s1.cas_epoch(), s2.cas_epoch());
    }

    #[test]
    fn clamp_toolchains_for_sandbox_clamps_dtlto_leader_and_bundled_lld() {
        let (_dir, state) = test_state();

        let make_tc = |sysroot_lld: bool, bundled_lld: bool, dtlto_leader: bool| ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "0123456789abcdef".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "22.1.0".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: sysroot_lld,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: bundled_lld,
            supports_dtlto_leader: dtlto_leader,
        };

        let reg_worker = |id: &str, sandbox_mode: &str, tc: ToolchainInfo| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &AuthPrincipal::Legacy,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc],
                        sandbox_mode: sandbox_mode.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (sid, rx, sd_rx)
        };

        // 1. In "none" and "kvm-microvm", supports_dtlto_leader is clamped to false,
        //    while supports_bundled_rust_lld is preserved when supports_sysroot_lld_linking = true.
        let (sid_none, _r1, _s1) =
            reg_worker("w-none", "none", make_tc(true, true, true));
        let (sid_kvm, _r2, _s2) =
            reg_worker("w-kvm", "kvm-microvm", make_tc(true, true, true));
        // 2. When supports_sysroot_lld_linking = false, supports_bundled_rust_lld AND
        //    supports_dtlto_leader are clamped to false even in "linux-ns".
        let (sid_no_lld, _r3, _s3) =
            reg_worker("w-ns-no-lld", "linux-ns", make_tc(false, true, true));
        // 3. In "linux-ns" with sysroot_lld = true and bundled = true, both remain true.
        let (sid_ns_ok, _r4, _s4) =
            reg_worker("w-ns-ok", "linux-ns", make_tc(true, true, true));

        {
            let inner = state.inner.lock().unwrap();
            let tc_none = &inner.workers["w-none"].toolchains[0];
            assert!(tc_none.supports_bundled_rust_lld);
            assert!(!tc_none.supports_dtlto_leader);

            let tc_kvm = &inner.workers["w-kvm"].toolchains[0];
            assert!(tc_kvm.supports_bundled_rust_lld);
            assert!(!tc_kvm.supports_dtlto_leader);

            let tc_no_lld = &inner.workers["w-ns-no-lld"].toolchains[0];
            assert!(!tc_no_lld.supports_bundled_rust_lld);
            assert!(!tc_no_lld.supports_dtlto_leader);

            let tc_ns_ok = &inner.workers["w-ns-ok"].toolchains[0];
            assert!(tc_ns_ok.supports_bundled_rust_lld);
            assert!(tc_ns_ok.supports_dtlto_leader);
        }

        // 4. update_toolchains also enforces clamping on all three workers.
        state.update_toolchains("w-none", sid_none, vec![make_tc(true, true, true)]);
        state.update_toolchains("w-kvm", sid_kvm, vec![make_tc(true, true, true)]);
        state.update_toolchains("w-ns-no-lld", sid_no_lld, vec![make_tc(false, true, true)]);
        state.update_toolchains("w-ns-ok", sid_ns_ok, vec![make_tc(true, true, true)]);

        {
            let inner = state.inner.lock().unwrap();
            assert!(inner.workers["w-none"].toolchains[0].supports_bundled_rust_lld);
            assert!(!inner.workers["w-none"].toolchains[0].supports_dtlto_leader);
            assert!(inner.workers["w-kvm"].toolchains[0].supports_bundled_rust_lld);
            assert!(!inner.workers["w-kvm"].toolchains[0].supports_dtlto_leader);
            assert!(!inner.workers["w-ns-no-lld"].toolchains[0].supports_bundled_rust_lld);
            assert!(!inner.workers["w-ns-no-lld"].toolchains[0].supports_dtlto_leader);
            assert!(inner.workers["w-ns-ok"].toolchains[0].supports_bundled_rust_lld);
            assert!(inner.workers["w-ns-ok"].toolchains[0].supports_dtlto_leader);
        }
    }

    #[test]
    fn cluster_status_for_principal_preserves_and_groups_dtlto_capabilities() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let worker_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            worker_id_prefix: None,
        };

        let make_tc = |bundled: bool, leader: bool| ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "0123456789abcdef".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "22.1.0".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: true,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: bundled,
            supports_dtlto_leader: leader,
        };

        let reg = |id: &str,
                   tc: ToolchainInfo,
                   backends: Vec<crate::proto::DtltoClangBackend>| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &worker_tok,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        toolchains: vec![tc],
                        sandbox_mode: "linux-ns".to_string(),
                        tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                        dtlto_clang_backends: backends,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (rx, sd_rx)
        };

        // w-a1 and w-a2 have identical canonical DTLTO capabilities (after sanitization/merging) -> should group!
        let _r1 = reg(
            "w-a1",
            make_tc(true, true),
            vec![
                crate::proto::DtltoClangBackend {
                    llvm_major: 23,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                },
                crate::proto::DtltoClangBackend {
                    llvm_major: 22,
                    supported_targets: vec![
                        "x86_64-unknown-linux-gnu".to_string(),
                        "../evil".to_string(),
                    ],
                },
                crate::proto::DtltoClangBackend {
                    llvm_major: 22,
                    supported_targets: vec![
                        "aarch64-unknown-linux-gnu".to_string(),
                        "x86_64-unknown-linux-gnu".to_string(),
                    ],
                },
                // Invalid majors and empty-valid-target backend must be dropped.
                crate::proto::DtltoClangBackend {
                    llvm_major: 21,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                },
                crate::proto::DtltoClangBackend {
                    llvm_major: 1001,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                },
                crate::proto::DtltoClangBackend {
                    llvm_major: 24,
                    supported_targets: vec!["-bad-target".to_string()],
                },
            ],
        );
        let _r2 = reg(
            "w-a2",
            make_tc(true, true),
            vec![
                crate::proto::DtltoClangBackend {
                    llvm_major: 22,
                    supported_targets: vec![
                        "aarch64-unknown-linux-gnu".to_string(),
                        "x86_64-unknown-linux-gnu".to_string(),
                    ],
                },
                crate::proto::DtltoClangBackend {
                    llvm_major: 23,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                },
            ],
        );
        // w-no-leader differs only in supports_dtlto_leader = false -> distinct group.
        let _r3 = reg(
            "w-no-leader",
            make_tc(true, false),
            vec![
                crate::proto::DtltoClangBackend {
                    llvm_major: 22,
                    supported_targets: vec![
                        "aarch64-unknown-linux-gnu".to_string(),
                        "x86_64-unknown-linux-gnu".to_string(),
                    ],
                },
                crate::proto::DtltoClangBackend {
                    llvm_major: 23,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                },
            ],
        );
        // w-diff-clang differs only in dtlto_clang_backends -> distinct group.
        let _r4 = reg(
            "w-diff-clang",
            make_tc(true, true),
            vec![crate::proto::DtltoClangBackend {
                llvm_major: 22,
                supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            }],
        );

        let expected_a_backends = vec![
            crate::proto::DtltoClangBackend {
                llvm_major: 22,
                supported_targets: vec![
                    "aarch64-unknown-linux-gnu".to_string(),
                    "x86_64-unknown-linux-gnu".to_string(),
                ],
            },
            crate::proto::DtltoClangBackend {
                llvm_major: 23,
                supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            },
        ];

        // Admin status sees sanitized backends on individual workers.
        let admin = AuthPrincipal::Admin {
            token_id: "tok_admin".to_string(),
        };
        let admin_status = state.cluster_status_for_principal(&admin, None).unwrap();
        assert_eq!(admin_status.workers.len(), 4);
        assert_eq!(
            admin_status
                .workers
                .iter()
                .find(|w| w.worker_id == "w-a1")
                .unwrap()
                .dtlto_clang_backends,
            expected_a_backends
        );

        // Tenant anonymized status groups w-a1 + w-a2 together, and keeps w-no-leader and w-diff-clang separate.
        let tenant = AuthPrincipal::Tenant {
            token_id: "tok_t1".to_string(),
            tenant_id: "acme".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            quotas: Default::default(),
            suspended: false,
        };
        let status = state.cluster_status_for_principal(&tenant, None).unwrap();
        assert_eq!(status.workers.len(), 3);

        let group_a = status
            .workers
            .iter()
            .find(|w| w.max_concurrent_jobs == 8)
            .expect("w-a1 and w-a2 must merge into an 8-slot group");
        assert!(group_a.toolchains[0].supports_bundled_rust_lld);
        assert!(group_a.toolchains[0].supports_dtlto_leader);
        assert_eq!(group_a.dtlto_clang_backends, expected_a_backends);

        let group_no_leader = status
            .workers
            .iter()
            .find(|w| !w.toolchains[0].supports_dtlto_leader)
            .expect("w-no-leader must remain a distinct group");
        assert!(group_no_leader.toolchains[0].supports_bundled_rust_lld);
        assert_eq!(group_no_leader.max_concurrent_jobs, 4);
        assert_eq!(group_no_leader.dtlto_clang_backends, expected_a_backends);

        let group_diff_clang = status
            .workers
            .iter()
            .find(|w| {
                w.toolchains[0].supports_dtlto_leader && w.dtlto_clang_backends != expected_a_backends
            })
            .expect("w-diff-clang must remain a distinct group");
        assert_eq!(group_diff_clang.max_concurrent_jobs, 4);
        assert_eq!(
            group_diff_clang.dtlto_clang_backends,
            vec![crate::proto::DtltoClangBackend {
                llvm_major: 22,
                supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            }]
        );
    }

    #[tokio::test]
    async fn linker_plugin_lto_routing_and_waiter_and_auto_install_require_bundled_rust_lld() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                require_sandboxed_workers: Some(false),
                tenant_auto_install_max_per_day: 5,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let worker_tok = AuthPrincipal::Worker {
            token_id: "tok_w".to_string(),
            allowed_pools: vec![crate::config::DEFAULT_TENANT_POOL.to_string()],
            worker_id_prefix: None,
        };

        let make_tc = |bundled: bool| ToolchainInfo {
            rustc_release: "1.99.0-nightly".to_string(),
            commit_hash: "0123456789abcdef".to_string(),
            commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "22.1.0".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: true,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: bundled,
            supports_dtlto_leader: false,
        };

        let reg = |id: &str, speed: f64, toolchains: Vec<ToolchainInfo>| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(8);
            let (sd_tx, sd_rx) = oneshot::channel();
            state
                .register_worker_for_principal(
                    &worker_tok,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 1,
                        toolchains,
                        speed_score: speed,
                        auto_install_toolchains: true,
                        supports_tree_bundles: true,
                        sandbox_mode: "none".to_string(),
                        tenant_pool: crate::config::DEFAULT_TENANT_POOL.to_string(),
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (sid, rx, sd_rx)
        };

        // Faster worker has only host lld (supports_sysroot_lld_linking=true, supports_bundled_rust_lld=false).
        let (sid_host_only, _r1, _s1) = reg("w-host-lld-only", 10.0, vec![make_tc(false)]);
        // Slower worker has bundled rust-lld.
        let (sid_bundled, _r2, _s2) = reg("w-bundled-lld", 5.0, vec![make_tc(true)]);

        let lto_link_req = ExecuteRequest {
            protocol_version: 1,
            rustc_release: "1.99.0-nightly".to_string(),
            rustc_commit_hash: "0123456789abcdef".to_string(),
            rustc_commit_date: "2026-11-03".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "22.1.0".to_string(),
            link_mode: crate::proto::LinkMode::ClientVirtualSysroot as i32,
            normalized_args: vec![
                "--crate-name".to_string(),
                "app".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
                "-C".to_string(),
                "linker-plugin-lto".to_string(),
                "/__shardc__/src/main.rs".to_string(),
            ],
            ..Default::default()
        };
        let plain_link_req = ExecuteRequest {
            normalized_args: vec![
                "--crate-name".to_string(),
                "plain".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
                "/__shardc__/src/main.rs".to_string(),
            ],
            ..lto_link_req.clone()
        };

        // 1. Routing skips faster w-host-lld-only and selects w-bundled-lld.
        let lto_job = match state.try_assign_job(&lto_link_req, None) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned to w-bundled-lld, got {other:?}"),
        };
        assert_eq!(lto_job.worker_id, "w-bundled-lld");

        // 2. Waiter for linker-plugin-lto does NOT wake when w-host-lld-only frees,
        //    and DOES wake when w-bundled-lld frees.
        let waiter = state.register_queue_waiter(&lto_link_req, None);
        let mut notified = Box::pin(waiter.notified_owned());
        notified.as_mut().enable();

        let plain_job = match state.try_assign_job(&plain_link_req, None) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned to w-host-lld-only, got {other:?}"),
        };
        assert_eq!(plain_job.worker_id, "w-host-lld-only");

        state.finish_job(
            sid_host_only,
            &plain_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut notified)
                .await
                .is_err(),
            "freeing host-lld-only worker must not wake linker-plugin-lto waiter"
        );

        state.finish_job(
            sid_bundled,
            &lto_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("freeing bundled-rust-lld worker must wake linker-plugin-lto waiter");
        drop(waiter);

        // 3. Auto-install eligibility for missing toolchain requires supports_bundled_rust_lld,
        //    and 0-toolchain workers are rejected for Darwin/MSVC linker-plugin-lto requests.
        let (_sid_empty, _r3, _s3) = reg("w-zero-tc", 1.0, Vec::new());
        let access = DispatchAccess {
            allowed_pools: None,
            require_sandboxed: false,
            require_microvm: false,
            allow_auto_install: true,
            auto_install_daily_limit: None,
            namespace: "acme".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: None,
        };
        let missing_linux_lto = ExecuteRequest {
            rustc_commit_hash: "missingcommit1234".to_string(),
            ..lto_link_req.clone()
        };
        let missing_darwin_lto = ExecuteRequest {
            target_triple: "aarch64-apple-darwin".to_string(),
            ..missing_linux_lto.clone()
        };
        let missing_msvc_lto = ExecuteRequest {
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            ..missing_linux_lto.clone()
        };

        let make_spec = |req: &ExecuteRequest| RustWaiterSpec {
            rustc_release: req.rustc_release.clone(),
            rustc_commit_hash: req.rustc_commit_hash.clone(),
            rustc_commit_date: req.rustc_commit_date.clone(),
            rustup_toolchain_hint: None,
            host_triple: req.host_triple.clone(),
            llvm_version: req.llvm_version.clone(),
            target_triple: req.target_triple.clone(),
            min_worker_glibc: None,
            max_worker_glibc: None,
            link_mode: req.link_mode,
            needs_glibc: false,
            requires_host_abi: false,
            requires_tree_bundles: true,
            requires_manifest_dir_mount: false,
            requires_out_dir_mount: false,
            requires_workspace_layout: false,
            requires_ws_manifest: false,
            requires_real_ws_manifest: false,
            requires_ws_extra_files: false,
            require_cranelift: false,
            require_darwin_dsymutil: false,
            require_clippy: false,
            require_rustdoc: false,
            require_bundled_rust_lld: crate::action_key::request_requires_bundled_rust_lld(req),
            min_job_memory_bytes: 0,
            prefer_high_memory: false,
        };

        let inner = state.inner.lock().unwrap();
        let w_host = &inner.workers["w-host-lld-only"];
        let w_bundled = &inner.workers["w-bundled-lld"];
        let w_zero = &inner.workers["w-zero-tc"];

        assert!(!worker_eligible_for_auto_install(w_host, &missing_linux_lto, &access));
        assert!(worker_eligible_for_auto_install(w_bundled, &missing_linux_lto, &access));
        assert!(worker_eligible_for_auto_install(w_zero, &missing_linux_lto, &access));
        assert!(!worker_eligible_for_auto_install(w_zero, &missing_darwin_lto, &access));
        assert!(!worker_eligible_for_auto_install(w_zero, &missing_msvc_lto, &access));

        let spec_linux = make_spec(&missing_linux_lto);
        let spec_darwin = make_spec(&missing_darwin_lto);
        let spec_msvc = make_spec(&missing_msvc_lto);
        assert!(!worker_eligible_for_auto_install_spec(w_host, &spec_linux, &access));
        assert!(worker_eligible_for_auto_install_spec(w_bundled, &spec_linux, &access));
        assert!(worker_eligible_for_auto_install_spec(w_zero, &spec_linux, &access));
        assert!(!worker_eligible_for_auto_install_spec(w_zero, &spec_darwin, &access));
        assert!(!worker_eligible_for_auto_install_spec(w_zero, &spec_msvc, &access));
    }

    #[tokio::test]
    async fn dtlto_zero_slot_parking_prevents_deadlock_priority_resume_and_draining_resume() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                dtlto_max_parked_leaders_per_worker: 2,
                max_cpu_slots_per_job: 4,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        let (s1, mut rx1) = register_test_worker(&state, "w-park-1", 4, 1, 10.0, false);
        let (s2, _rx2) = register_test_worker(&state, "w-park-2", 4, 4, 5.0, false);

        let acme_access = DispatchAccess {
            allowed_pools: None,
            require_sandboxed: false,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "acme".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: None,
        };
        let mut req = sharding_request();
        req.allow_cgu_sharding = false;
        req.estimated_duration_ms = 100;

        // 1. Assign leader job on w-park-1 (max_concurrent_jobs = 1).
        let leader = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-park-2"),
            None,
            false,
            &acme_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned leader on w-park-1, got {other:?}"),
        };
        assert_eq!(leader.worker_id, "w-park-1");

        // Let active_compile_ms accrue slightly before parking.
        tokio::time::sleep(Duration::from_millis(15)).await;

        // 2. Park leader: worker_active_load drops to 0, active_jobs stays 1 (not idle),
        //    active_compile_ms is credited on >0 -> 0 transition, grant_extra_job_slots is blocked.
        state
            .park_dtlto_leader_job("w-park-1", s1, &leader.job_id)
            .expect("park leader should succeed");
        {
            let inner = state.inner.lock().unwrap();
            let w1 = &inner.workers["w-park-1"];
            assert_eq!(worker_active_load(w1), 0);
            assert_eq!(w1.active_jobs.len(), 1);
            assert!(w1.idle_since_unix_secs.is_none());
            assert_eq!(inner.in_flight_jobs[&leader.job_id].reserved_slots, 0);
        }
        assert_eq!(state.live_in_flight_active_compile_ms("acme"), 0);
        let (usage_totals, _) = state.usage.query_usage("acme", None, None, 24).unwrap();
        assert!(
            usage_totals.active_compile_ms >= 1,
            "expected active_compile_ms to be credited on >0 -> 0 park transition"
        );
        let (parked_extra, _) = state.grant_extra_job_slots(s1, &leader.job_id, 2);
        assert_eq!(parked_extra, 0);

        // 3. With leader parked at 0 slots, another job can be assigned to the same 1-slot worker
        //    (preventing deadlock at max_concurrent_jobs = 1).
        let other = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-park-2"),
            None,
            false,
            &acme_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned other job on w-park-1, got {other:?}"),
        };
        assert_eq!(other.worker_id, "w-park-1");

        // 4. Request resume while w-park-1 is busy -> Queued; repeat request deduplicates.
        assert_eq!(
            state.resume_dtlto_leader_job("w-park-1", s1, &leader.job_id, 2),
            ResumeDtltoResult::Queued
        );
        assert_eq!(
            state.resume_dtlto_leader_job("w-park-1", s1, &leader.job_id, 3),
            ResumeDtltoResult::Queued
        );
        {
            let inner = state.inner.lock().unwrap();
            assert_eq!(inner.dtlto_resume_waiters.len(), 1);
            assert_eq!(inner.dtlto_resume_waiters[0].desired_extra_slots, 3);
        }

        // Verify grant_extra_job_slots on another worker is also blocked while dtlto_resume_waiters is non-empty.
        let w2_job = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-park-1"),
            None,
            false,
            &acme_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned on w-park-2, got {other:?}"),
        };
        let (extra_while_resume_pending, _) = state.grant_extra_job_slots(s2, &w2_job.job_id, 2);
        assert_eq!(extra_while_resume_pending, 0);
        state.finish_job(s2, &w2_job.job_id, JobEvent::Failed("done".to_string()));

        // 5. Enqueue a normal wait_queue job targeting w-park-1 (excluding w-park-2).
        let waiter =
            state.register_queue_waiter_with_access(&req, Some("w-park-2"), acme_access.clone());
        let mut notified = Box::pin(waiter.notified_owned());
        notified.as_mut().enable();

        // Finish `other`: parked leader MUST resume ahead of wait_queue waiter!
        state.finish_job(s1, &other.job_id, JobEvent::Failed("done".to_string()));
        let grant_msg = tokio::time::timeout(Duration::from_secs(1), rx1.recv())
            .await
            .expect("resume grant should arrive")
            .expect("channel open")
            .expect("ok message");
        match grant_msg.msg {
            Some(coordinator_to_worker::Msg::DtltoLeaderResumeGrant(g)) => {
                assert_eq!(g.job_id, leader.job_id);
                assert_eq!(g.granted_slots, 1);
            }
            other_msg => panic!("expected DtltoLeaderResumeGrant, got {other_msg:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut notified)
                .await
                .is_err(),
            "wait_queue waiter must not steal slot from resuming parked leader"
        );
        {
            let inner = state.inner.lock().unwrap();
            assert!(inner.dtlto_resume_waiters.is_empty());
            assert!(inner.workers["w-park-1"].parked_dtlto_leaders.is_empty());
            assert_eq!(inner.in_flight_jobs[&leader.job_id].reserved_slots, 1);
        }

        // Finishing leader now frees w-park-1 and wakes wait_queue waiter.
        state.finish_job(s1, &leader.job_id, JobEvent::Failed("done".to_string()));
        tokio::time::timeout(Duration::from_secs(1), &mut notified)
            .await
            .expect("wait_queue waiter should wake after leader finishes");
        drop(waiter);

        // 6. Verify max_cpu_slots_per_job == 0 does not underflow and draining == true worker resumes cleanly.
        let dir2 = TempDir::new().unwrap();
        let cfg_zero_cap = Config {
            data_dir: Some(dir2.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                dtlto_max_parked_leaders_per_worker: 2,
                max_cpu_slots_per_job: 0,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state_zero = CoordinatorState::open(&cfg_zero_cap).unwrap();
        let (s_drain, mut rx_drain) =
            register_test_worker(&state_zero, "w-drain", 4, 2, 10.0, false);

        let j_leader = match state_zero.try_assign_job_for_waiter_with_access(
            &req,
            None,
            None,
            false,
            &acme_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned j_leader, got {other:?}"),
        };
        let j_blocker = match state_zero.try_assign_job_for_waiter_with_access(
            &req,
            None,
            None,
            false,
            &acme_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned j_blocker, got {other:?}"),
        };
        state_zero
            .park_dtlto_leader_job("w-drain", s_drain, &j_leader.job_id)
            .unwrap();
        let j_fill = match state_zero.try_assign_job_for_waiter_with_access(
            &req,
            None,
            None,
            false,
            &acme_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned j_fill, got {other:?}"),
        };

        let drain_out = state_zero.drain_worker("w-drain");
        assert!(drain_out.draining);

        // Immediate resume while full -> Queued; finishing j_fill resumes j_leader even while draining!
        assert_eq!(
            state_zero.resume_dtlto_leader_job("w-drain", s_drain, &j_leader.job_id, 4),
            ResumeDtltoResult::Queued
        );
        state_zero.finish_job(s_drain, &j_fill.job_id, JobEvent::Failed("done".to_string()));
        let drain_grant = tokio::time::timeout(Duration::from_secs(1), rx_drain.recv())
            .await
            .expect("draining worker resume grant should arrive")
            .expect("channel open")
            .expect("ok message");
        match drain_grant.msg {
            Some(coordinator_to_worker::Msg::DtltoLeaderResumeGrant(g)) => {
                assert_eq!(g.job_id, j_leader.job_id);
                assert_eq!(g.granted_slots, 1);
            }
            other_msg => panic!("expected DtltoLeaderResumeGrant, got {other_msg:?}"),
        }

        // Also verify immediate resume on draining worker with max_cpu_slots_per_job == 0 grants 1 slot without underflow.
        state_zero
            .park_dtlto_leader_job("w-drain", s_drain, &j_leader.job_id)
            .unwrap();
        state_zero.finish_job(
            s_drain,
            &j_blocker.job_id,
            JobEvent::Failed("done".to_string()),
        );
        assert_eq!(
            state_zero.resume_dtlto_leader_job("w-drain", s_drain, &j_leader.job_id, 4),
            ResumeDtltoResult::Granted(1)
        );
    }

    #[tokio::test]
    async fn dtlto_queued_scheduler_fair_share_pools_oom_retry_zero_peer_and_leader_pin_lifetime()
    {
        use crate::coordinator::auth::AuthRole;
        use crate::proto::{
            DtltoClangBackend, ThinLtoBackendDone, ThinLtoBatchSubmit, ThinLtoJobSpec,
        };

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                dtlto_transient_cas_max_bytes: 16 * 1024 * 1024,
                dtlto_max_parked_leaders_per_worker: 2,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let store = state.auth_store.as_ref().unwrap();

        let issue_worker_token = |pool: &str, label: &str| {
            store
                .create_token(crate::coordinator::auth::CreateTokenParams {
                    role: AuthRole::Worker,
                    tenant_id: None,
                    allowed_pools: vec![pool.to_string()],
                    worker_id_prefix: None,
                    quotas: None,
                    expires_at_unix_secs: None,
                    label: label.to_string(),
                })
                .unwrap()
                .record
                .token_id
        };
        let tok_leader = issue_worker_token("pool-a", "leader");
        let tok_peer_a1 = issue_worker_token("pool-a", "p1");
        let tok_peer_a2 = issue_worker_token("pool-a", "p2");
        let tok_peer_b = issue_worker_token("pool-b", "pb");

        let reg_ns_worker = |id: &str,
                             pool: &str,
                             tok: &str,
                             slots: u32,
                             mem_bytes: u64,
                             has_clang: bool| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(64);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let principal = AuthPrincipal::Worker {
                token_id: tok.to_string(),
                allowed_pools: vec![pool.to_string()],
                worker_id_prefix: None,
            };
            let backends = if has_clang {
                vec![DtltoClangBackend {
                    llvm_major: 22,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                }]
            } else {
                Vec::new()
            };
            let mut tc = sharding_toolchain(true);
            tc.supports_bundled_rust_lld = true;
            tc.supports_sysroot_lld_linking = true;
            tc.supports_dtlto_leader = true;
            state
                .register_worker_for_principal(
                    &principal,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        tenant_pool: pool.to_string(),
                        sandbox_mode: crate::config::SANDBOX_MODE_LINUX_NS.to_string(),
                        cpu_cores: slots,
                        max_concurrent_jobs: slots,
                        max_job_memory_bytes: mem_bytes,
                        toolchains: vec![tc],
                        dtlto_clang_backends: backends,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (sid, rx)
        };

        let four_gib = 4 * 1024 * 1024 * 1024u64;
        let eight_gib = 8 * 1024 * 1024 * 1024u64;
        let (sid_leader, mut rx_leader) =
            reg_ns_worker("w-leader", "pool-a", &tok_leader, 1, four_gib, false);
        let (sid_p1, mut rx_p1) =
            reg_ns_worker("w-peer-a1", "pool-a", &tok_peer_a1, 1, four_gib, true);
        let (sid_p2, mut rx_p2) =
            reg_ns_worker("w-peer-a2", "pool-a", &tok_peer_a2, 1, eight_gib, true);
        let (_sid_pb, mut rx_pb) =
            reg_ns_worker("w-peer-b", "pool-b", &tok_peer_b, 4, eight_gib, true);

        let pool_a_access = DispatchAccess {
            allowed_pools: Some(vec!["pool-a".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "acme".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: None,
        };
        let mut req = sharding_request();
        req.allow_cgu_sharding = false;

        let first_job = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-peer-a2"),
            None,
            false,
            &pool_a_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        let second_job = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-peer-a2"),
            None,
            false,
            &pool_a_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned, got {other:?}"),
        };
        let (leader_job, blocker_job, blocker_sid) = if first_job.worker_id == "w-leader" {
            (first_job, second_job, sid_p1)
        } else {
            (second_job, first_job, sid_p1)
        };
        assert_eq!(leader_job.worker_id, "w-leader");
        assert_eq!(blocker_job.worker_id, "w-peer-a1");
        state
            .park_dtlto_leader_job("w-leader", sid_leader, &leader_job.job_id)
            .unwrap();

        let stage_transient = |batch_id: &str, payload: &[u8], tok: &str, ns: &str| -> String {
            let d = blake3::hash(payload).to_hex().to_string();
            let guard = state
                .dtlto_transient
                .reserve_upload_bytes(payload.len() as u64)
                .unwrap();
            let mut writer = state.dtlto_transient.begin_write(&d).unwrap();
            writer.write_chunk(payload).unwrap();
            let pin = state
                .dtlto_transient
                .commit_and_pin(writer, guard, &d, ns, tok)
                .unwrap();
            state
                .record_dtlto_transient_blob_pinned(batch_id, &d, pin)
                .unwrap();
            d
        };

        // 1. Submit a 10-job batch for pool-a.
        let bc_payload = b"primary-bc-payload";
        let idx_payload = b"index-bc-payload";
        let bc_digest = blake3::hash(bc_payload).to_hex().to_string();
        let idx_digest = blake3::hash(idx_payload).to_hex().to_string();
        let jobs10: Vec<ThinLtoJobSpec> = (0..10u32)
            .map(|i| ThinLtoJobSpec {
                job_index: i,
                primary_bc_name: format!("{bc_digest}.{i}.bc"),
                primary_bc_digest: bc_digest.clone(),
                index_bc_name: format!("{idx_digest}.{i}.thinlto.bc"),
                index_bc_digest: idx_digest.clone(),
                imports: Vec::new(),
            })
            .collect();
        let req_blobs = state.submit_dtlto_batch(
            "w-leader",
            sid_leader,
            Some(&tok_leader),
            ThinLtoBatchSubmit {
                batch_id: "batch-10".to_string(),
                parent_job_id: leader_job.job_id.clone(),
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: vec!["-O2".to_string()],
                jobs: jobs10,
            },
        );
        assert!(req_blobs.rejected_reason.is_empty());
        assert_eq!(req_blobs.missing_digests.len(), 2);

        stage_transient("batch-10", bc_payload, &tok_leader, "acme");
        stage_transient("batch-10", idx_payload, &tok_leader, "acme");
        assert!(state.dtlto_transient.live_bytes() > 0);
        assert_eq!(state.cas.stats().blob_count, 0);

        state
            .mark_dtlto_batch_inputs_ready("w-leader", sid_leader, "batch-10", &leader_job.job_id)
            .unwrap();

        // Only w-peer-a2 is free (1 slot); w-peer-b (pool-b) MUST NOT receive anything!
        let msg_p2 = rx_p2.try_recv().expect("w-peer-a2 should get 1st task");
        let task0 = match msg_p2.unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        assert!(rx_p2.try_recv().is_err());
        assert!(rx_p1.try_recv().is_err());
        assert!(rx_pb.try_recv().is_err(), "pool-b peer must be isolated");
        assert!(state.can_worker_download_digest(&tok_peer_a2, &bc_digest));
        assert!(!state.can_worker_download_digest(&tok_peer_b, &bc_digest));

        // Finishing the regular job on w-peer-a1 wakes the queued DTLTO task!
        state.finish_job(
            blocker_sid,
            &blocker_job.job_id,
            JobEvent::Failed("done".to_string()),
        );
        let msg_p1 = rx_p1.try_recv().expect("w-peer-a1 should wake on finish_job");
        let task1 = match msg_p1.unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };

        // 2. OOM retry on w-peer-a1 (4 GiB) -> routes ONLY to higher-RAM w-peer-a2 (8 GiB)!
        state.complete_dtlto_backend_task(
            "w-peer-a1",
            sid_p1,
            Some(&tok_peer_a1),
            ThinLtoBackendDone {
                task_id: task1.task_id.clone(),
                batch_id: task1.batch_id.clone(),
                parent_job_id: task1.parent_job_id.clone(),
                job_index: task1.job_index,
                ok: false,
                oom_killed: true,
                oom_limit_bytes: four_gib,
                error: "oom".to_string(),
                ..Default::default()
            },
        );
        let msg_p1_next = rx_p1.try_recv().expect("w-peer-a1 gets next queued task");
        let task2 = match msg_p1_next.unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        assert_ne!(task2.job_index, task1.job_index);

        let obj_bytes = b"\x7fELF-fake-rel-object";
        let (obj_digest, obj_pin) = state
            .cas
            .put_bytes_and_pin(None, false, obj_bytes, Duration::ZERO)
            .unwrap();
        drop(obj_pin);
        state.record_worker_uploaded_digest(&tok_peer_a2, &obj_digest);

        // Complete task0 on w-peer-a2 -> task1 (OOM-escalated) dispatches to w-peer-a2 with 8 GiB!
        state.complete_dtlto_backend_task(
            "w-peer-a2",
            sid_p2,
            Some(&tok_peer_a2),
            ThinLtoBackendDone {
                task_id: task0.task_id.clone(),
                batch_id: task0.batch_id.clone(),
                parent_job_id: task0.parent_job_id.clone(),
                job_index: task0.job_index,
                ok: true,
                obj_digest: obj_digest.clone(),
                obj_raw_size: obj_bytes.len() as u64,
                ..Default::default()
            },
        );
        let msg_p2_oom_retry = rx_p2.try_recv().expect("w-peer-a2 gets OOM retry");
        let task1_retry = match msg_p2_oom_retry.unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        assert_eq!(task1_retry.job_index, task1.job_index);
        assert_eq!(task1_retry.min_memory_bytes, eight_gib);

        // 3. Buggy/malicious `ok: true, oom_killed: true` with invalid digest on w-peer-a1:
        //    must NOT trigger OOM escalation, must add w-peer-a1 to excluded_workers instead!
        state.complete_dtlto_backend_task(
            "w-peer-a1",
            sid_p1,
            Some(&tok_peer_a1),
            ThinLtoBackendDone {
                task_id: task2.task_id.clone(),
                batch_id: task2.batch_id.clone(),
                parent_job_id: task2.parent_job_id.clone(),
                job_index: task2.job_index,
                ok: true,
                oom_killed: true,
                oom_limit_bytes: four_gib,
                obj_digest: "not-a-valid-digest".to_string(),
                obj_raw_size: 10,
                ..Default::default()
            },
        );
        let msg_p1_after_buggy = rx_p1.try_recv().expect("w-peer-a1 gets task3");
        let task3 = match msg_p1_after_buggy.unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        assert_ne!(task3.job_index, task2.job_index);

        // Complete task1_retry with duplicate identical `.o` digest -> increments leader auth twice.
        state.complete_dtlto_backend_task(
            "w-peer-a2",
            sid_p2,
            Some(&tok_peer_a2),
            ThinLtoBackendDone {
                task_id: task1_retry.task_id.clone(),
                batch_id: task1_retry.batch_id.clone(),
                parent_job_id: task1_retry.parent_job_id.clone(),
                job_index: task1_retry.job_index,
                ok: true,
                obj_digest: obj_digest.clone(),
                obj_raw_size: obj_bytes.len() as u64,
                ..Default::default()
            },
        );
        let msg_p2_excl = rx_p2.try_recv().expect("w-peer-a2 gets task2");
        let task2_retry = match msg_p2_excl.unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        assert_eq!(task2_retry.job_index, task2.job_index);
        assert_eq!(task2_retry.min_memory_bytes, 0);

        // 4. Test excluded_workers fallback on disconnect + zero-compatible-peer fast-fail.
        state.complete_dtlto_backend_task(
            "w-peer-a1",
            sid_p1,
            Some(&tok_peer_a1),
            ThinLtoBackendDone {
                task_id: task3.task_id.clone(),
                batch_id: task3.batch_id.clone(),
                parent_job_id: task3.parent_job_id.clone(),
                job_index: task3.job_index,
                ok: false,
                error: "err".to_string(),
                ..Default::default()
            },
        );
        state.unregister_worker_session("w-peer-a2", sid_p2);
        let msg_p1_fallback = rx_p1
            .try_recv()
            .expect("w-peer-a1 should receive task when w-peer-a2 disconnects");
        let current_task = match msg_p1_fallback.unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        state.record_worker_uploaded_digest(&tok_peer_a1, &obj_digest);
        state.complete_dtlto_backend_task(
            "w-peer-a1",
            sid_p1,
            Some(&tok_peer_a1),
            ThinLtoBackendDone {
                task_id: current_task.task_id.clone(),
                batch_id: current_task.batch_id.clone(),
                parent_job_id: current_task.parent_job_id.clone(),
                job_index: current_task.job_index,
                ok: true,
                obj_digest: obj_digest.clone(),
                obj_raw_size: obj_bytes.len() as u64,
                ..Default::default()
            },
        );
        let _next_p1_task = match rx_p1.try_recv().unwrap().unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        // Unregister w-peer-a1 -> zero compatible peers remain for pool-a -> all remaining tasks fast-fail
        // with compile_locally=true AND batch-10 finalizes (transient live_bytes == 0)!
        state.unregister_worker_session("w-peer-a1", sid_p1);

        let mut ok_count = 0usize;
        let mut local_count = 0usize;
        while let Ok(item) = rx_leader.try_recv() {
            if let Some(coordinator_to_worker::Msg::ThinLtoJobResult(res)) = item.unwrap().msg {
                if res.compile_locally {
                    local_count += 1;
                    assert!(!res.error.is_empty());
                } else {
                    ok_count += 1;
                    assert_eq!(res.obj_digest, obj_digest);
                }
            }
        }
        assert_eq!(ok_count, 3);
        assert_eq!(local_count, 7);
        assert_eq!(
            state.dtlto_transient.live_bytes(),
            0,
            "transient blobs must be deleted immediately when batch finalizes"
        );
        assert!(!state.can_worker_download_digest(&tok_peer_a2, &bc_digest));
        assert!(state.can_worker_download_digest(&tok_leader, &obj_digest));
        assert!(state.cas.is_pinned(&obj_digest));

        // 5. Verify duplicate identical `.o` digests decrement worker_cas_auth cleanly to 0 on finish_job,
        //    and pin is released.
        state.finish_job(
            sid_leader,
            &leader_job.job_id,
            JobEvent::Failed("link done".to_string()),
        );
        assert!(!state.can_worker_download_digest(&tok_leader, &obj_digest));
        assert!(!state.cas.is_pinned(&obj_digest));

        // 6. Verify tenant fair-share scheduling + DTLTO_MAX_PEER_ATTEMPTS exhaustion + leader disconnect cleanup.
        let (sid_p3, mut rx_p3) =
            reg_ns_worker("w-peer-a3", "pool-a", &tok_peer_a1, 2, eight_gib, true);
        let beta_access = DispatchAccess {
            allowed_pools: Some(vec!["pool-a".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "beta".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: None,
        };
        let gamma_access = DispatchAccess {
            namespace: "gamma".to_string(),
            ..beta_access.clone()
        };
        // Assign leader2 (acme) on w-leader and park it, then assign leader_beta (beta) on w-leader and park it.
        let leader2 = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-peer-a3"),
            None,
            false,
            &pool_a_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned leader2, got {other:?}"),
        };
        assert_eq!(leader2.worker_id, "w-leader");
        state
            .park_dtlto_leader_job("w-leader", sid_leader, &leader2.job_id)
            .unwrap();
        let leader_beta = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-peer-a3"),
            None,
            false,
            &beta_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned leader_beta, got {other:?}"),
        };
        assert_eq!(leader_beta.worker_id, "w-leader");
        state
            .park_dtlto_leader_job("w-leader", sid_leader, &leader_beta.job_id)
            .unwrap();

        // Fill both slots of w-peer-a3: 1 acme job + 1 gamma job -> acme active=1, beta active=0.
        let mut single_req = req.clone();
        single_req.estimated_duration_ms = 100;
        let _blocker_acme = match state.try_assign_job_for_waiter_with_access(
            &single_req,
            Some("w-leader"),
            None,
            false,
            &pool_a_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned blocker_acme, got {other:?}"),
        };
        let blocker_gamma = match state.try_assign_job_for_waiter_with_access(
            &single_req,
            Some("w-leader"),
            None,
            false,
            &gamma_access,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned blocker_gamma, got {other:?}"),
        };

        let b2_payload = b"leader-disconnect-bc";
        let b2_digest = blake3::hash(b2_payload).to_hex().to_string();
        let req2 = state.submit_dtlto_batch(
            "w-leader",
            sid_leader,
            Some(&tok_leader),
            ThinLtoBatchSubmit {
                batch_id: "batch-retries".to_string(),
                parent_job_id: leader2.job_id.clone(),
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: vec!["-O2".to_string()],
                jobs: vec![
                    ThinLtoJobSpec {
                        job_index: 0,
                        primary_bc_name: format!("{b2_digest}.0.bc"),
                        primary_bc_digest: b2_digest.clone(),
                        index_bc_name: format!("{idx_digest}.0.thinlto.bc"),
                        index_bc_digest: idx_digest.clone(),
                        imports: Vec::new(),
                    },
                    ThinLtoJobSpec {
                        job_index: 1,
                        primary_bc_name: format!("{b2_digest}.1.bc"),
                        primary_bc_digest: b2_digest.clone(),
                        index_bc_name: format!("{idx_digest}.1.thinlto.bc"),
                        index_bc_digest: idx_digest.clone(),
                        imports: Vec::new(),
                    },
                ],
            },
        );
        assert!(req2.rejected_reason.is_empty());
        stage_transient("batch-retries", b2_payload, &tok_leader, "acme");
        stage_transient("batch-retries", idx_payload, &tok_leader, "acme");
        state
            .mark_dtlto_batch_inputs_ready(
                "w-leader",
                sid_leader,
                "batch-retries",
                &leader2.job_id,
            )
            .unwrap();

        let req_beta = state.submit_dtlto_batch(
            "w-leader",
            sid_leader,
            Some(&tok_leader),
            ThinLtoBatchSubmit {
                batch_id: "batch-beta".to_string(),
                parent_job_id: leader_beta.job_id.clone(),
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: vec!["-O2".to_string()],
                jobs: vec![ThinLtoJobSpec {
                    job_index: 0,
                    primary_bc_name: format!("{b2_digest}.0.bc"),
                    primary_bc_digest: b2_digest.clone(),
                    index_bc_name: format!("{idx_digest}.0.thinlto.bc"),
                    index_bc_digest: idx_digest.clone(),
                    imports: Vec::new(),
                }],
            },
        );
        assert!(req_beta.rejected_reason.is_empty());
        stage_transient("batch-beta", b2_payload, &tok_leader, "beta");
        stage_transient("batch-beta", idx_payload, &tok_leader, "beta");
        state
            .mark_dtlto_batch_inputs_ready(
                "w-leader",
                sid_leader,
                "batch-beta",
                &leader_beta.job_id,
            )
            .unwrap();

        // Free 1 slot (blocker_gamma) -> acme active=1, beta active=0 -> beta MUST dispatch first!
        state.finish_job(
            sid_p3,
            &blocker_gamma.job_id,
            JobEvent::Failed("done".to_string()),
        );
        let fair_first = match rx_p3.try_recv().unwrap().unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        assert_eq!(fair_first.batch_id, "batch-beta");
        assert_eq!(fair_first.tenant_id, "beta");

        // Complete beta task and finish blocker_acme -> w-peer-a3 now has 2 free slots for batch-retries!
        // Drain blocker_acme first so w-peer-a3 has 1 slot free after fair_first completes (keep 1 slot
        // occupied by another dummy or just use 1 slot? Let's finish blocker_acme AND fair_first, wait:
        // with 2 free slots, batch-retries dispatches both job 0 & job 1 concurrently; that's fine too!).
        // Even cleaner: cancel batch-beta or complete fair_first with failure? No, let's finish blocker_acme
        // while keeping beta? Actually finishing fair_first with failure? No, let's cancel batch-beta and
        // test batch-retries with 1 slot by lowering or just failing both job 0 & job 1 3 times!
        // Wait: if we finish blocker_acme first, acme job 0 dispatches; then fail fair_first -> beta retries.
        // Instead, complete fair_first with ok: true (using obj_digest, recording provenance for beta?
        // wait: provenance was recorded for tok_peer_a2, let's record for tok_peer_a1 too).
        state.record_worker_uploaded_digest(&tok_peer_a1, &obj_digest);
        state.complete_dtlto_backend_task(
            "w-peer-a3",
            sid_p3,
            Some(&tok_peer_a1),
            ThinLtoBackendDone {
                task_id: fair_first.task_id,
                batch_id: fair_first.batch_id,
                parent_job_id: fair_first.parent_job_id,
                job_index: fair_first.job_index,
                ok: true,
                obj_digest: obj_digest.clone(),
                obj_raw_size: obj_bytes.len() as u64,
                ..Default::default()
            },
        );
        // acme job 0 dispatches into the freed slot while blocker_acme occupies the 2nd slot (1 slot free)!
        let t_a1 = match rx_p3.try_recv().unwrap().unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        assert_eq!(t_a1.batch_id, "batch-retries");
        assert_eq!(t_a1.job_index, 0);
        // Drain beta's ThinLtoJobResult from rx_leader.
        let _beta_res = rx_leader.try_recv().unwrap();

        // Fail job 0 (attempt 1) -> since w-peer-a3 is the only compatible peer, job 0 (lower seq) retries immediately!
        state.complete_dtlto_backend_task(
            "w-peer-a3",
            sid_p3,
            Some(&tok_peer_a1),
            ThinLtoBackendDone {
                task_id: t_a1.task_id,
                batch_id: t_a1.batch_id,
                parent_job_id: t_a1.parent_job_id,
                job_index: t_a1.job_index,
                ok: false,
                error: "fail-1".to_string(),
                ..Default::default()
            },
        );
        let t_a2 = match rx_p3.try_recv().unwrap().unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        assert_eq!(t_a2.job_index, 0);
        // Fail job 0 (attempt 2) -> dispatches job 0 (attempt 3).
        state.complete_dtlto_backend_task(
            "w-peer-a3",
            sid_p3,
            Some(&tok_peer_a1),
            ThinLtoBackendDone {
                task_id: t_a2.task_id,
                batch_id: t_a2.batch_id,
                parent_job_id: t_a2.parent_job_id,
                job_index: t_a2.job_index,
                ok: false,
                error: "fail-2".to_string(),
                ..Default::default()
            },
        );
        let t_a3 = match rx_p3.try_recv().unwrap().unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        assert_eq!(t_a3.job_index, 0);
        // Fail job 0 (attempt 3 == DTLTO_MAX_PEER_ATTEMPTS) -> emits compile_locally = true, error = "fail-3"!
        state.complete_dtlto_backend_task(
            "w-peer-a3",
            sid_p3,
            Some(&tok_peer_a1),
            ThinLtoBackendDone {
                task_id: t_a3.task_id,
                batch_id: t_a3.batch_id,
                parent_job_id: t_a3.parent_job_id,
                job_index: t_a3.job_index,
                ok: false,
                error: "fail-3".to_string(),
                ..Default::default()
            },
        );
        let exhausted_res = match rx_leader.try_recv().unwrap().unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoJobResult(r) => r,
            other => panic!("expected ThinLtoJobResult, got {other:?}"),
        };
        assert_eq!(exhausted_res.job_index, 0);
        assert!(exhausted_res.compile_locally);
        assert_eq!(exhausted_res.error, "fail-3");

        // Job 1 (attempt 1) is now in flight on w-peer-a3; disconnect leader -> cancels peer task & deletes transient blobs!
        let t_b1_id = match rx_p3.try_recv().unwrap().unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t.task_id,
            other => panic!("expected ThinLtoBackendTask, got {other:?}"),
        };
        state.unregister_worker_session("w-leader", sid_leader);
        let cancel_msg = rx_p3.try_recv().expect("peer must receive CancelJob");
        match cancel_msg.unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::CancelJob(c) => {
                assert_eq!(c.job_id, t_b1_id);
            }
            other => panic!("expected CancelJob, got {other:?}"),
        }
        assert_eq!(state.dtlto_transient.live_bytes(), 0);
        let _ = sid_p3;
    }

    #[tokio::test]
    async fn dtlto_pump_does_not_steal_slot_from_woken_waiter_and_pumps_on_guard_drop() {
        use crate::coordinator::auth::AuthRole;
        use crate::proto::{
            DtltoClangBackend, ThinLtoBackendDone, ThinLtoBatchSubmit, ThinLtoJobSpec,
        };

        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            coordinator: CoordinatorConfig {
                multi_tenant: true,
                dtlto_transient_cas_max_bytes: 16 * 1024 * 1024,
                dtlto_max_parked_leaders_per_worker: 2,
                ..CoordinatorConfig::default()
            },
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();
        let store = state.auth_store.as_ref().unwrap();

        let issue_worker_token = |label: &str| {
            store
                .create_token(crate::coordinator::auth::CreateTokenParams {
                    role: AuthRole::Worker,
                    tenant_id: None,
                    allowed_pools: vec!["pool-a".to_string()],
                    worker_id_prefix: None,
                    quotas: None,
                    expires_at_unix_secs: None,
                    label: label.to_string(),
                })
                .unwrap()
                .record
                .token_id
        };
        let tok_leader = issue_worker_token("leader");
        let tok_peer = issue_worker_token("peer");

        let reg_ns_worker = |id: &str, tok: &str, has_clang: bool| {
            let sid = state.alloc_session_id();
            let (tx, rx) = mpsc::channel(64);
            let (sd_tx, _sd_rx) = oneshot::channel();
            let principal = AuthPrincipal::Worker {
                token_id: tok.to_string(),
                allowed_pools: vec!["pool-a".to_string()],
                worker_id_prefix: None,
            };
            let backends = if has_clang {
                vec![DtltoClangBackend {
                    llvm_major: 22,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                }]
            } else {
                Vec::new()
            };
            let mut tc = sharding_toolchain(true);
            tc.supports_bundled_rust_lld = true;
            tc.supports_sysroot_lld_linking = true;
            tc.supports_dtlto_leader = true;
            state
                .register_worker_for_principal(
                    &principal,
                    sid,
                    WorkerRegister {
                        worker_id: id.to_string(),
                        tenant_pool: "pool-a".to_string(),
                        sandbox_mode: crate::config::SANDBOX_MODE_LINUX_NS.to_string(),
                        cpu_cores: 1,
                        max_concurrent_jobs: 1,
                        toolchains: vec![tc],
                        dtlto_clang_backends: backends,
                        ..Default::default()
                    },
                    tx,
                    sd_tx,
                )
                .unwrap();
            (sid, rx)
        };

        let (sid_leader, mut rx_leader) = reg_ns_worker("w-leader", &tok_leader, false);
        let (sid_peer, mut rx_peer) = reg_ns_worker("w-peer", &tok_peer, true);

        let tenant_a = DispatchAccess {
            allowed_pools: Some(vec!["pool-a".to_string()]),
            require_sandboxed: true,
            require_microvm: false,
            allow_auto_install: false,
            auto_install_daily_limit: None,
            namespace: "tenant-a".to_string(),
            fair_share_weight: 1,
            max_concurrent_jobs: None,
        };
        let tenant_b = DispatchAccess {
            namespace: "tenant-b".to_string(),
            ..tenant_a.clone()
        };

        let mut req = sharding_request();
        req.allow_cgu_sharding = false;

        let leader_job = match state.try_assign_job_for_waiter_with_access(
            &req,
            Some("w-peer"),
            None,
            false,
            &tenant_a,
        ) {
            AssignDecision::Assigned(j) => j,
            other => panic!("expected Assigned leader_job, got {other:?}"),
        };
        assert_eq!(leader_job.worker_id, "w-leader");
        state
            .park_dtlto_leader_job("w-leader", sid_leader, &leader_job.job_id)
            .unwrap();

        let bc_bytes = b"m1-bc";
        let idx_bytes = b"m1-idx";
        let bc_digest = blake3::hash(bc_bytes).to_hex().to_string();
        let idx_digest = blake3::hash(idx_bytes).to_hex().to_string();

        let sub = state.submit_dtlto_batch(
            "w-leader",
            sid_leader,
            Some(&tok_leader),
            ThinLtoBatchSubmit {
                batch_id: "batch-m1".to_string(),
                parent_job_id: leader_job.job_id.clone(),
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: vec!["-O2".to_string()],
                jobs: vec![
                    ThinLtoJobSpec {
                        job_index: 0,
                        primary_bc_name: format!("{bc_digest}.0.bc"),
                        primary_bc_digest: bc_digest.clone(),
                        index_bc_name: format!("{idx_digest}.0.thinlto.bc"),
                        index_bc_digest: idx_digest.clone(),
                        imports: Vec::new(),
                    },
                    ThinLtoJobSpec {
                        job_index: 1,
                        primary_bc_name: format!("{bc_digest}.1.bc"),
                        primary_bc_digest: bc_digest.clone(),
                        index_bc_name: format!("{idx_digest}.1.thinlto.bc"),
                        index_bc_digest: idx_digest.clone(),
                        imports: Vec::new(),
                    },
                ],
            },
        );
        assert!(sub.rejected_reason.is_empty());

        for (digest, payload) in [(&bc_digest, bc_bytes.as_slice()), (&idx_digest, idx_bytes.as_slice())] {
            let reserve = state
                .dtlto_transient
                .reserve_upload_bytes(payload.len() as u64)
                .unwrap();
            let mut writer = state.dtlto_transient.begin_write(digest).unwrap();
            writer.write_chunk(payload).unwrap();
            let pin = state
                .dtlto_transient
                .commit_and_pin(writer, reserve, digest, "tenant-a", &tok_leader)
                .unwrap();
            state
                .record_dtlto_transient_blob_pinned("batch-m1", digest, pin)
                .unwrap();
        }
        state
            .mark_dtlto_batch_inputs_ready("w-leader", sid_leader, "batch-m1", &leader_job.job_id)
            .unwrap();

        let task0 = match rx_peer.try_recv().unwrap().unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask for job 0, got {other:?}"),
        };
        assert_eq!(task0.job_index, 0);
        assert!(rx_peer.try_recv().is_err(), "job 1 must remain queued");

        // Tenant B hits Busy on w-peer and registers a wait_queue waiter.
        assert!(matches!(
            state.try_assign_job_for_waiter_with_access(
                &req,
                Some("w-leader"),
                None,
                false,
                &tenant_b,
            ),
            AssignDecision::Busy
        ));
        let waiter_b = state
            .try_register_queue_waiter_with_memory_policy(
                &req,
                Some("w-leader"),
                0,
                false,
                tenant_b.clone(),
            )
            .expect("waiter_b registered");

        // Complete task0 -> wake_eligible_waiters_locked wakes waiter_b;
        // pump_dtlto_scheduler must NOT steal w-peer's freed slot for job 1!
        let obj_bytes = b"\x7fELF-m1-obj".to_vec();
        let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
        let obj_inline = zstd::bulk::compress(&obj_bytes, crate::cas::ZSTD_LEVEL_DEFAULT).unwrap();
        state.complete_dtlto_backend_task(
            "w-peer",
            sid_peer,
            Some(&tok_peer),
            ThinLtoBackendDone {
                task_id: task0.task_id,
                batch_id: task0.batch_id,
                parent_job_id: task0.parent_job_id,
                job_index: 0,
                ok: true,
                obj_digest,
                obj_raw_size: obj_bytes.len() as u64,
                obj_zstd_inline: obj_inline,
                ..Default::default()
            },
        );
        assert!(
            rx_peer.try_recv().is_err(),
            "pump_dtlto_scheduler must not steal freed slot from woken waiter_b"
        );
        tokio::time::timeout(Duration::from_millis(200), waiter_b.notified_owned())
            .await
            .expect("waiter_b must have been woken");

        // Dropping woken waiter_b without consuming its slot must immediately pump job 1!
        drop(waiter_b);
        let task1 = match rx_peer.try_recv().expect("job 1 must dispatch on guard drop").unwrap().msg.unwrap() {
            coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
            other => panic!("expected ThinLtoBackendTask for job 1, got {other:?}"),
        };
        assert_eq!(task1.job_index, 1);
        let _ = rx_leader.try_recv();
    }
}
