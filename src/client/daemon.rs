use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufWriter, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};
use uuid::Uuid;

use crate::action_key::{compute_action_key, request_has_tree_bundles};
use crate::cas::{
    ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES, CasError, CasStore, decode_inline_blob,
    decompress_chunk, encode_blob_chunks, encode_inline_blob, hash_file_streaming,
    spawn_stream_encode_file_chunks,
};
use crate::client::cache::{
    CRATE_TIME_MIN_SAMPLE_MS, CachedToolchainProbe, CrateTimeStore, DepFileInfo, FileHashCache,
    LearnedEnvStore, ProbeCache, prune_expired_dag_files,
};
use crate::client::classify::lexical_normalize;
use crate::client::collect::TreeBundleSpec;
use crate::client::trace::RemoteTraceStats;
use crate::config::{Config, MAX_C_OBJECT_STDIO_BYTES};
use crate::direct_fetch::{current_unix_secs, validate_direct_cas_url};
use crate::jobserver::{EpochJobserver, JobserverLease};
use crate::proto::build_telemetry_service_client::BuildTelemetryServiceClient;
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::execution_service_client::ExecutionServiceClient;
use crate::proto::{
    ActionResult, BatchDownloadBlobsRequest, BlobChunk, BuildSourceProto, BuildStatusProto,
    CHUNK_SIZE_BYTES, CObjectResult, ClusterStatus, CrateOutcomeProto, CrateSpanProto,
    CratesIoHint, DirectBlobHint, DownloadBlobRequest, ExecuteRequest, ExecuteShardsRequest,
    FindMissingBlobsRequest, GetActionResultRequest, GetCObjectResultRequest,
    GetClusterStatusRequest, GlibcVersion, HTTP2_CONN_WINDOW_BYTES, HTTP2_STREAM_WINDOW_BYTES,
    InlineBlob, InputKind, MAX_CONCURRENT_CAS_TRANSFERS, MAX_GRPC_MESSAGE_BYTES,
    MAX_INLINE_INPUT_FILE_BYTES, MAX_INLINE_INPUT_TOTAL_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES,
    MAX_INLINE_OUTPUT_TOTAL_BYTES, OutputFile, PrepareActionRequest, PutCObjectResultRequest,
    ReleaseSessionLeaseRequest, RemapOverride, RenewSessionLeaseRequest, ReportBuildRequest,
    ShardObjectsEvent, batch_download_blob_event, execute_event, execute_shards_event,
};
use crate::stub::{StubMetadata, hydrate_stub_from_file, is_stub_eligible_output};
use crate::transport::{CoordinatorChannel, CoordinatorClientTransport};
use crate::tree_bundle::{TreePackExclusions, fingerprint_directory, pack_directory};

const MAX_UDS_FRAME_BYTES: usize = MAX_GRPC_MESSAGE_BYTES;
const MAX_BLOB_DIGEST_BYTES: usize = 1024;
const MAX_BINARY_BLOB_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const FILE_HASH_CACHE_MAX_ENTRIES: usize = 50_000;
const PROBE_CACHE_TTL: Duration = Duration::from_secs(3);
const DAG_PRUNE_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);
const CHANNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const HTTPS_CHANNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn coordinator_connect_timeout(coordinator_url: &str) -> Duration {
    if crate::transport::is_https_url(coordinator_url) {
        HTTPS_CHANNEL_CONNECT_TIMEOUT
    } else {
        CHANNEL_CONNECT_TIMEOUT
    }
}
const SPAWN_POLL_INTERVAL: Duration = Duration::from_millis(25);
const SPAWN_POLL_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_KNOWN_REMOTE_DIGESTS_PER_COORDINATOR: usize = 65_536;
const TREE_BUNDLE_META_CACHE_MAX_ENTRIES: usize = 4_096;
const STAGING_FILE_PREFIX: &str = ".mr-stage-";
const MAX_TRACKED_SWEPT_STAGING_DIRS: usize = 1024;
const TREE_BUNDLE_BYTE_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const SHADOW_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(600);
const SHADOW_NEGATIVE_CACHE_MAX_ENTRIES: usize = 4096;
const TREE_BUNDLE_BYTE_CACHE_MAX_ENTRY_BYTES: usize = 16 * 1024 * 1024;
const MAX_BATCH_UPLOAD_BLOBS: usize = 64;
const MAX_BATCH_UPLOAD_BYTES: u64 = 32 * 1024 * 1024;
const MAX_IN_MEMORY_BLOB_CACHE_BYTES: usize = 128 * 1024 * 1024;
const MAX_IN_MEMORY_BLOB_CACHE_ENTRIES: usize = 512;
const MAX_CLIENT_C_OBJECT_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CONCURRENT_BG_C_PUTS: usize = 2;
const MAX_QUEUED_BG_C_PUTS: usize = 128;
const BG_C_PUT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const BUILD_TELEMETRY_RPC_TIMEOUT: Duration = Duration::from_secs(2);
const BUILD_TELEMETRY_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const IMPLICIT_BUILD_IDLE_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
const EXPLICIT_BUILD_STALE_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_BUILD_STDERR_BYTES: usize = 64 * 1024;
const MAX_IN_MEMORY_SPANS_PER_BUILD: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadPriority {
    Foreground,
    Prewarm,
    BackgroundCacheWrite,
}

struct UploadScheduler {
    upload_sem: Arc<Semaphore>,
    bg_c_put_sem: Arc<Semaphore>,
    foreground_active: AtomicUsize,
    prewarm_active: AtomicUsize,
    notify: Notify,
}

struct ActiveTierGuard {
    scheduler: Arc<UploadScheduler>,
    tier: UploadPriority,
}

impl Drop for ActiveTierGuard {
    fn drop(&mut self) {
        let prev = match self.tier {
            UploadPriority::Foreground => {
                self.scheduler.foreground_active.fetch_sub(1, Ordering::AcqRel)
            }
            UploadPriority::Prewarm => {
                self.scheduler.prewarm_active.fetch_sub(1, Ordering::AcqRel)
            }
            UploadPriority::BackgroundCacheWrite => return,
        };
        if prev == 1 {
            self.scheduler.notify.notify_waiters();
        }
    }
}

struct UploadPermit {
    _upload: OwnedSemaphorePermit,
    _bg: Option<OwnedSemaphorePermit>,
    _tier_guard: Option<ActiveTierGuard>,
}

impl UploadScheduler {
    fn new(max_concurrent_uploads: usize, max_concurrent_bg_c_puts: usize) -> Arc<Self> {
        Arc::new(Self {
            upload_sem: Arc::new(Semaphore::new(max_concurrent_uploads)),
            bg_c_put_sem: Arc::new(Semaphore::new(max_concurrent_bg_c_puts)),
            foreground_active: AtomicUsize::new(0),
            prewarm_active: AtomicUsize::new(0),
            notify: Notify::new(),
        })
    }

    async fn acquire(self: &Arc<Self>, priority: UploadPriority) -> Option<UploadPermit> {
        match priority {
            UploadPriority::Foreground => {
                self.foreground_active.fetch_add(1, Ordering::AcqRel);
                let tier_guard = ActiveTierGuard {
                    scheduler: Arc::clone(self),
                    tier: UploadPriority::Foreground,
                };
                let upload = self.upload_sem.clone().acquire_owned().await.ok()?;
                Some(UploadPermit {
                    _upload: upload,
                    _bg: None,
                    _tier_guard: Some(tier_guard),
                })
            }
            UploadPriority::Prewarm => {
                // Register `prewarm_active` BEFORE waiting on `foreground_active` so Tier 2
                // (`BackgroundCacheWrite`) cannot jump ahead of a waiting Tier 1 (`Prewarm`)
                // when `foreground_active` drops to 0.
                self.prewarm_active.fetch_add(1, Ordering::AcqRel);
                let tier_guard = ActiveTierGuard {
                    scheduler: Arc::clone(self),
                    tier: UploadPriority::Prewarm,
                };
                loop {
                    let notified = self.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self.foreground_active.load(Ordering::Acquire) == 0 {
                        let upload = self.upload_sem.clone().acquire_owned().await.ok()?;
                        if self.foreground_active.load(Ordering::Acquire) == 0 {
                            return Some(UploadPermit {
                                _upload: upload,
                                _bg: None,
                                _tier_guard: Some(tier_guard),
                            });
                        }
                        drop(upload);
                        continue;
                    }
                    notified.await;
                }
            }
            UploadPriority::BackgroundCacheWrite => {
                let bg = self.bg_c_put_sem.clone().acquire_owned().await.ok()?;
                loop {
                    let notified = self.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self.foreground_active.load(Ordering::Acquire) == 0
                        && self.prewarm_active.load(Ordering::Acquire) == 0
                    {
                        let upload = self.upload_sem.clone().acquire_owned().await.ok()?;
                        if self.foreground_active.load(Ordering::Acquire) == 0
                            && self.prewarm_active.load(Ordering::Acquire) == 0
                        {
                            return Some(UploadPermit {
                                _upload: upload,
                                _bg: Some(bg),
                                _tier_guard: None,
                            });
                        }
                        drop(upload);
                        continue;
                    }
                    notified.await;
                }
            }
        }
    }
}

struct UnlinkOnDrop(PathBuf);

impl Drop for UnlinkOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn snapshot_c_object_for_background(
    object_path: &Path,
    staging_dir: &Path,
) -> anyhow::Result<UnlinkOnDrop> {
    let meta = std::fs::symlink_metadata(object_path)?;
    anyhow::ensure!(meta.is_file(), "C object path is not a regular file");
    anyhow::ensure!(
        meta.len() <= MAX_CLIENT_C_OBJECT_UPLOAD_BYTES,
        "C object size {} exceeds upload cap {}",
        meta.len(),
        MAX_CLIENT_C_OBJECT_UPLOAD_BYTES
    );
    std::fs::create_dir_all(staging_dir)?;
    let snapshot_path = staging_dir.join(format!(
        "{STAGING_FILE_PREFIX}{}-bg-c-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    if let Err(err) = std::fs::copy(object_path, &snapshot_path) {
        let _ = std::fs::remove_file(&snapshot_path);
        return Err(err.into());
    }
    Ok(UnlinkOnDrop(snapshot_path))
}

struct BgCPutInFlightGuard {
    state: Arc<DaemonState>,
    _queue_permit: OwnedSemaphorePermit,
}

impl Drop for BgCPutInFlightGuard {
    fn drop(&mut self) {
        // Update `last_activity` BEFORE decrementing `bg_c_puts_in_flight` so `idle_tick`
        // never observes `bg_c_puts_in_flight == 0` with a stale `last_activity`.
        *self
            .state
            .last_activity
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Instant::now();
        let prev = self.state.bg_c_puts_in_flight.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.state.bg_c_puts_notify.notify_waiters();
        }
    }
}

#[derive(Debug, Default)]
struct InMemoryBlobCache {
    entries: HashMap<String, Arc<Vec<u8>>>,
    order: VecDeque<String>,
    total_bytes: usize,
}

impl InMemoryBlobCache {
    fn get(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        self.entries.get(digest).cloned()
    }

    fn insert(&mut self, digest: String, bytes: Arc<Vec<u8>>) {
        if self.entries.contains_key(&digest) {
            return;
        }
        let byte_len = bytes.len();
        while self.entries.len() >= MAX_IN_MEMORY_BLOB_CACHE_ENTRIES
            || self.total_bytes.saturating_add(byte_len) > MAX_IN_MEMORY_BLOB_CACHE_BYTES
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(byte_len);
        self.order.push_back(digest.clone());
        self.entries.insert(digest, bytes);
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PackedTreeMeta {
    pub digest: String,
    pub byte_len: u64,
    pub total_file_bytes: u64,
    pub entry_count: u32,
    pub saw_tracked_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedBaseSysrootMeta {
    /// Primary TreeBundle digest (`"sysroot"` on Linux, `"sysroot/sdk"` on Darwin).
    pub digest: String,
    pub byte_len: u64,
    pub metadata: crate::client::sysroot::SysrootMetadata,
    /// Darwin-only: `"sysroot/metadata.json"` regular-file digest.
    #[serde(default)]
    pub metadata_digest: Option<String>,
    /// Darwin-only: optional `"sysroot/ext"` TreeBundle digest.
    #[serde(default)]
    pub ext_digest: Option<String>,
    /// Darwin-only: optional `"sysroot/ext"` TreeBundle byte length.
    #[serde(default)]
    pub ext_byte_len: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum InTargetNativeStubMeta {
    Stub { filename: String, digest: String },
    Symlink { filename: String, target: String },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HydrateTarget {
    pub path: PathBuf,
    pub stub: StubMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HydrateOutcome {
    Ok {
        hydrated_count: usize,
        hydrated_bytes: u64,
    },
    MissingBlobs {
        missing_digests: Vec<String>,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum DaemonRequest {
    AcquireLocalPermit,
    AcquireSpeculativePermit,
    ReleaseLocalPermit {
        signal_killed: bool,
    },
    ProbeDriver {
        rustc_path: PathBuf,
        cwd: PathBuf,
        client_env: HashMap<String, String>,
    },
    HashFiles {
        paths: Vec<PathBuf>,
    },
    InspectDepFiles {
        paths: Vec<PathBuf>,
    },
    ExecuteRemote {
        coordinator_url: String,
        request: SerializedExecuteRequest,
        input_blob_paths: HashMap<String, PathBuf>,
        #[serde(default)]
        tree_bundle_specs: HashMap<String, TreeBundleSpec>,
        #[serde(default)]
        stub_input_paths: HashMap<String, PathBuf>,
        colocated_worker: bool,
        #[serde(default)]
        crate_time_key: Option<String>,
        #[serde(default)]
        output_staging_dir: Option<PathBuf>,
    },
    ExecuteShards {
        coordinator_url: String,
        request: SerializedExecuteRequest,
        input_blob_paths: HashMap<String, PathBuf>,
        #[serde(default)]
        tree_bundle_specs: HashMap<String, TreeBundleSpec>,
        #[serde(default)]
        stub_input_paths: HashMap<String, PathBuf>,
        crate_time_key: Option<String>,
        exclude_worker_id: Option<String>,
        max_remote_shards: u32,
        explicit_codegen_units: Option<u32>,
        inject_lto_off: bool,
        remap_overrides: Vec<WireRemapOverride>,
    },
    HydrateStubs {
        coordinator_url: String,
        targets: Vec<HydrateTarget>,
    },
    RecordCrateTime {
        key: String,
        duration_ms: u64,
    },
    GetLearnedEnv {
        key: String,
    },
    RecordLearnedEnv {
        key: String,
        keys: Vec<String>,
    },
    GetClusterStatus {
        coordinator_url: String,
        host_triple: Option<String>,
        timeout_ms: u64,
    },
    HasMatchingHostWorker {
        coordinator_url: String,
        host_triple: String,
    },
    ResolveShadowHost {
        coordinator_url: String,
        rustc_release: String,
        commit_hash: String,
        llvm_version: String,
        target_triple: String,
        #[serde(default)]
        require_darwin_lld: bool,
    },
    CheckShadowNegative {
        coordinator_url: String,
        macos_digest: String,
        worker_host_triple: String,
    },
    RecordShadowNegative {
        coordinator_url: String,
        macos_digest: String,
        worker_host_triple: String,
        reason: String,
    },
    HasTreeBundleWorker {
        coordinator_url: String,
    },
    InvalidateClusterStatus {
        coordinator_url: String,
    },
    PackTreeBundle {
        root: PathBuf,
        exclusions: TreePackExclusions,
        track_rel_path: Option<String>,
        max_bytes: u64,
    },
    GetBaseSysroot {
        target_triple: String,
        #[serde(default)]
        min_macos_version: Option<String>,
    },
    BuildAugmentedSysroot {
        target_triple: String,
        external_search_dirs: Vec<PathBuf>,
        #[serde(default)]
        external_framework_search_dirs: Vec<PathBuf>,
        in_target_native_dirs: Vec<PathBuf>,
        libs: Vec<crate::client::sysroot::ExternalLibRequest>,
        allow_external_dylibs: bool,
        max_external_static_bytes: u64,
        #[serde(default)]
        min_macos_version: Option<String>,
    },
    CollectInTargetNativeStubs {
        dir: PathBuf,
    },
    PrewarmSysroot {
        coordinator_url: String,
        target_triple: String,
    },
    GetCObject {
        coordinator_url: String,
        cache_key: String,
        staging_dir: PathBuf,
    },
    PutCObject {
        coordinator_url: String,
        cache_key: String,
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        object_path: PathBuf,
        rel_path: String,
        #[serde(default)]
        async_mode: bool,
    },
    StartBuild {
        build_id: String,
        coordinator_url: String,
        workspace_dir: PathBuf,
        repo: String,
        branch: String,
        commit_sha: String,
        command: String,
        source: i32,
        started_at_unix_ms: u64,
        local_cores: u32,
    },
    RecordCrateSpan {
        build_id: Option<String>,
        coordinator_url: String,
        workspace_dir: PathBuf,
        source: i32,
        span: CrateSpanWire,
    },
    FinishBuild {
        build_id: String,
        exit_code: i32,
        wall_ms: u64,
    },
    Shutdown,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CrateSpanWire {
    pub crate_name: String,
    pub kind: i32,
    pub outcome: i32,
    pub start_unix_ms: u64,
    pub duration_ms: u64,
    pub orig_compile_ms: u64,
    pub orig_worker_speed_score: f64,
    pub bwob_bytes_avoided: u64,
    pub fallback_reason: String,
    pub stderr_snippet: String,
    pub local_cores: u32,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SerializedExecuteRequest {
    pub prost_bytes: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SerializedActionResult {
    pub prost_bytes: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WireRemapOverride {
    pub from_canonical: String,
    pub to: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SerializedShardObjectsEvent {
    pub prost_bytes: Vec<u8>,
}

#[derive(Debug)]
pub enum ClientShardsEvent {
    Accepted {
        shard_total: u32,
    },
    ShardObjects {
        event: ShardObjectsEvent,
        blobs: HashMap<String, Vec<u8>>,
    },
    CompileError {
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    Unavailable {
        reason: String,
        retry_without_tree_bundles: bool,
    },
    MissingStubs {
        missing_stubs: Vec<(String, PathBuf)>,
    },
    Done {
        stats: RemoteTraceStats,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum RemoteDaemonOutcomeWire {
    Completed {
        result: SerializedActionResult,
        output_blob_count: u32,
        #[serde(default)]
        staged_output_files: HashMap<String, PathBuf>,
        from_action_cache: bool,
        #[serde(default)]
        was_sharded: bool,
        #[serde(default)]
        stats: RemoteTraceStats,
    },
    Fallback {
        reason: String,
        #[serde(default)]
        retry_without_tree_bundles: bool,
        #[serde(default)]
        missing_native_libs: Vec<String>,
        #[serde(default)]
        stats: RemoteTraceStats,
    },
    MissingStubs {
        missing_stubs: Vec<(String, PathBuf)>,
        #[serde(default)]
        stats: RemoteTraceStats,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum DaemonResponse {
    LocalPermitGranted { fifo_path: PathBuf },
    LocalPermitReleased,
    ProbeResult {
        toolchain: Option<CachedToolchainProbe>,
        glibc: Option<(u32, u32)>,
    },
    HashedFiles { digests: Vec<Option<String>> },
    InspectedDepFiles { entries: Vec<Option<DepFileInfo>> },
    ExecuteRemotePipelinedMetadata {
        rel_path: String,
        digest: String,
        size_bytes: u64,
        json_artifact_line: Vec<u8>,
        #[serde(default)]
        is_stub: bool,
    },
    ExecuteRemoteSpillover,
    ExecuteRemoteEstimate {
        estimated_duration_ms: u64,
        #[serde(default)]
        min_worker_rtt_ms: u64,
    },
    ExecuteRemoteShardedAccepted,
    ExecuteRemoteResult { outcome: RemoteDaemonOutcomeWire },
    ExecuteShardsAccepted { shard_total: u32 },
    ExecuteShardsObjects {
        event: SerializedShardObjectsEvent,
        blob_count: u32,
    },
    ExecuteShardsCompileError {
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    ExecuteShardsUnavailable {
        reason: String,
        #[serde(default)]
        retry_without_tree_bundles: bool,
    },
    ExecuteShardsMissingStubs {
        missing_stubs: Vec<(String, PathBuf)>,
    },
    ExecuteShardsDone {
        #[serde(default)]
        stats: RemoteTraceStats,
    },
    HydrateStubsResult {
        outcome: HydrateOutcome,
    },
    CrateTimeRecorded,
    LearnedEnv {
        keys: Vec<String>,
    },
    LearnedEnvRecorded,
    ClusterStatusResult { prost_bytes: Option<Vec<u8>> },
    MatchingHostWorker {
        has_worker: bool,
        #[serde(default)]
        probe_unavailable: bool,
    },
    ShadowHost {
        worker_host_triple: Option<String>,
        min_native_linking_glibc: Option<(u32, u32)>,
        #[serde(default)]
        probe_unavailable: bool,
    },
    ShadowNegative {
        is_negative: bool,
        reason: Option<String>,
    },
    TreeBundleWorker {
        supported: bool,
        #[serde(default)]
        supports_crates_io_fetch: bool,
        #[serde(default)]
        has_native_linking_worker: bool,
        #[serde(default)]
        has_sysroot_lld_worker: bool,
        #[serde(default)]
        has_darwin_lld_worker: bool,
        #[serde(default)]
        min_native_linking_glibc: Option<(u32, u32)>,
        #[serde(default)]
        has_manifest_dir_mount_worker: bool,
        #[serde(default)]
        has_workspace_layout_worker: bool,
        #[serde(default)]
        probe_unavailable: bool,
    },
    ClusterStatusInvalidated,
    PackedTreeBundle { result: Option<PackedTreeMeta> },
    BaseSysroot { result: Option<CachedBaseSysrootMeta> },
    AugmentedSysroot {
        result: Result<CachedBaseSysrootMeta, String>,
    },
    InTargetNativeStubs {
        result: Result<Vec<InTargetNativeStubMeta>, String>,
    },
    PrewarmSysrootAck,
    CObjectHit {
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        staged_path: PathBuf,
        digest: String,
        size_bytes: u64,
    },
    CObjectMiss,
    CObjectStored {
        stored: bool,
    },
    Ack,
    ShutdownAck,
    Error { message: String },
}

#[derive(Debug)]
pub struct CObjectHitOutcome {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub staged_path: PathBuf,
    pub digest: String,
    pub size_bytes: u64,
    pub uds_claim_guard: UdsClaimGuard,
}

#[derive(Debug, Clone)]
pub struct PipelinedMetadataDelivery {
    pub rel_path: String,
    pub digest: String,
    pub size_bytes: u64,
    pub is_stub: bool,
    pub data: Vec<u8>,
    pub json_artifact_line: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum ExecuteRemoteStreamEvent {
    PipelinedMetadata(PipelinedMetadataDelivery),
    SlowSpillover,
    EstimatedDuration {
        estimated_duration_ms: u64,
        min_worker_rtt_ms: u64,
    },
    ShardedAccepted,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum RemoteDaemonOutcome {
    Completed {
        result: ActionResult,
        output_blobs: HashMap<String, Vec<u8>>,
        staged_output_files: HashMap<String, PathBuf>,
        uds_claim_guard: Option<UdsClaimGuard>,
        from_action_cache: bool,
        was_sharded: bool,
        stats: RemoteTraceStats,
    },
    Fallback {
        reason: String,
        retry_without_tree_bundles: bool,
        missing_native_libs: Vec<String>,
        stats: RemoteTraceStats,
    },
    MissingStubs {
        missing_stubs: Vec<(String, PathBuf)>,
        stats: RemoteTraceStats,
    },
}

async fn write_json_frame<W, T>(writer: &mut W, msg: &T) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
    T: serde::Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_UDS_FRAME_BYTES {
        anyhow::bail!(
            "UDS frame size {} exceeds maximum {}",
            payload.len(),
            MAX_UDS_FRAME_BYTES
        );
    }
    let len = u32::try_from(payload.len()).context("UDS frame length exceeds u32::MAX")?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_json_frame_opt<R, T>(reader: &mut R) -> anyhow::Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        let n = reader.read(&mut len_buf[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated UDS frame length",
            )
            .into());
        }
        read_so_far += n;
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_UDS_FRAME_BYTES {
        anyhow::bail!(
            "UDS frame length {len} exceeds maximum {MAX_UDS_FRAME_BYTES}"
        );
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let parsed = serde_json::from_slice::<T>(&payload)?;
    Ok(Some(parsed))
}

async fn read_json_frame<R, T>(reader: &mut R) -> anyhow::Result<T>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    read_json_frame_opt(reader)
        .await?
        .ok_or_else(|| anyhow::anyhow!("unexpected EOF reading UDS frame"))
}

async fn write_binary_blobs<W>(
    writer: &mut W,
    blobs: &HashMap<String, Vec<u8>>,
) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
{
    for (digest, data) in blobs {
        let digest_bytes = digest.as_bytes();
        let digest_len = u32::try_from(digest_bytes.len())
            .context("output blob digest length exceeds u32::MAX")?;
        let data_len =
            u64::try_from(data.len()).context("output blob length exceeds u64::MAX")?;
        writer.write_all(&digest_len.to_be_bytes()).await?;
        writer.write_all(digest_bytes).await?;
        writer.write_all(&data_len.to_be_bytes()).await?;
        writer.write_all(data).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn read_binary_blobs<R>(
    reader: &mut R,
    count: u32,
) -> anyhow::Result<HashMap<String, Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let mut blobs = HashMap::with_capacity((count as usize).min(1024));
    for _ in 0..count {
        let mut digest_len_buf = [0u8; 4];
        reader.read_exact(&mut digest_len_buf).await?;
        let digest_len = u32::from_be_bytes(digest_len_buf) as usize;
        if digest_len > MAX_BLOB_DIGEST_BYTES {
            anyhow::bail!(
                "binary blob digest length {digest_len} exceeds maximum {MAX_BLOB_DIGEST_BYTES}"
            );
        }
        let mut digest_bytes = vec![0u8; digest_len];
        reader.read_exact(&mut digest_bytes).await?;
        let digest =
            String::from_utf8(digest_bytes).context("invalid UTF-8 in binary blob digest")?;

        let mut data_len_buf = [0u8; 8];
        reader.read_exact(&mut data_len_buf).await?;
        let data_len_u64 = u64::from_be_bytes(data_len_buf);
        if data_len_u64 > MAX_BINARY_BLOB_BYTES {
            anyhow::bail!(
                "binary blob size {data_len_u64} exceeds maximum {MAX_BINARY_BLOB_BYTES}"
            );
        }
        let data_len = usize::try_from(data_len_u64)
            .context("binary blob size exceeds platform usize")?;
        let mut data = vec![0u8; data_len];
        reader.read_exact(&mut data).await?;
        blobs.insert(digest, data);
    }
    Ok(blobs)
}

async fn wait_for_uds_eof(read_half: &mut OwnedReadHalf) {
    let mut buf = [0u8; 64];
    loop {
        match read_half.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(_) => continue,
        }
    }
}

fn normalize_socket_parent(socket_path: &Path) -> PathBuf {
    socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

struct SocketFileGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketFileGuard {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

struct LocalSlotClaim {
    counter: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl Drop for LocalSlotClaim {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }
}

struct NormalWaiterGuard {
    counter: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl NormalWaiterGuard {
    fn new(counter: Arc<AtomicUsize>, notify: Arc<Notify>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter, notify }
    }
}

impl Drop for NormalWaiterGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }
}

struct SpeculativeNotifyOnDrop {
    notify: Arc<Notify>,
    armed: bool,
}

impl SpeculativeNotifyOnDrop {
    fn new(notify: Arc<Notify>) -> Self {
        Self {
            notify,
            armed: false,
        }
    }

    fn arm(&mut self) {
        self.armed = true;
    }
}

impl Drop for SpeculativeNotifyOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.notify.notify_waiters();
        }
    }
}

const CLUSTER_HOSTS_CACHE_TTL: Duration = Duration::from_secs(15);
const CLUSTER_HOSTS_STALE_GRACE: Duration = Duration::from_secs(60);
const CLUSTER_HOSTS_PROBE_RETRY_COOLDOWN: Duration = Duration::from_secs(2);
const CLUSTER_HOSTS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClusterCapabilities {
    pub has_tree_bundle_worker: bool,
    pub supports_crates_io_fetch: bool,
    pub has_native_linking_worker: bool,
    pub has_sysroot_lld_worker: bool,
    pub has_darwin_lld_worker: bool,
    pub min_native_linking_glibc: Option<(u32, u32)>,
    pub has_manifest_dir_mount_worker: bool,
    pub has_workspace_layout_worker: bool,
}

impl ClusterCapabilities {
    pub fn from_status(status: &ClusterStatus) -> Self {
        let has_tree_bundle_worker = status.workers.iter().any(|w| w.supports_tree_bundles);
        let has_native_linking_worker = status.workers.iter().any(|w| w.supports_native_linking);
        let has_sysroot_lld_worker = status.workers.iter().any(|w| {
            w.supports_tree_bundles
                && w.toolchains
                    .iter()
                    .any(|tc| tc.supports_sysroot_lld_linking)
        });
        let has_darwin_lld_worker = status.workers.iter().any(|w| {
            w.supports_tree_bundles
                && w.toolchains
                    .iter()
                    .any(|tc| tc.supports_darwin_lld_linking)
        });
        let min_native_linking_glibc = status
            .workers
            .iter()
            .filter(|w| w.supports_native_linking)
            .filter_map(|w| w.glibc_version.map(|g| (g.major, g.minor)))
            .min();
        let has_manifest_dir_mount_worker = status
            .workers
            .iter()
            .any(|w| w.supports_manifest_dir_mount);
        let has_workspace_layout_worker = status
            .workers
            .iter()
            .any(|w| w.supports_workspace_layout);
        Self {
            has_tree_bundle_worker,
            supports_crates_io_fetch: status.supports_crates_io_fetch,
            has_native_linking_worker,
            has_sysroot_lld_worker,
            has_darwin_lld_worker,
            min_native_linking_glibc,
            has_manifest_dir_mount_worker,
            has_workspace_layout_worker,
        }
    }
}

fn glibc_at_least(
    worker: Option<&crate::proto::GlibcVersion>,
    min_required: Option<&crate::proto::GlibcVersion>,
) -> bool {
    match (worker, min_required) {
        (Some(w), Some(m)) => (w.major, w.minor) >= (m.major, m.minor),
        _ => false,
    }
}

fn glibc_at_most(
    worker: Option<&crate::proto::GlibcVersion>,
    max_allowed: Option<&crate::proto::GlibcVersion>,
) -> bool {
    match (worker, max_allowed) {
        (Some(w), Some(m)) => (w.major, w.minor) <= (m.major, m.minor),
        _ => false,
    }
}

#[derive(Debug, Clone)]
struct ClusterHostSnapshot {
    fetched_at: Instant,
    retry_after: Option<Instant>,
    host_triples: HashSet<String>,
    has_unprobed_auto_install: bool,
    min_worker_rtt_ms: u64,
    capabilities: ClusterCapabilities,
    workers: Vec<crate::proto::WorkerSummary>,
}

impl ClusterHostSnapshot {
    fn from_status(status: &ClusterStatus) -> Self {
        let mut host_triples = HashSet::new();
        let mut has_unprobed_auto_install = false;
        let mut min_rtt: Option<f64> = None;
        for w in &status.workers {
            if w.toolchains.is_empty() && w.auto_install_toolchains {
                has_unprobed_auto_install = true;
            }
            for tc in &w.toolchains {
                if !tc.host_triple.is_empty() {
                    host_triples.insert(tc.host_triple.clone());
                }
            }
            if w.rtt_ms.is_finite() && w.rtt_ms > 0.0 {
                min_rtt = Some(min_rtt.map_or(w.rtt_ms, |prev| prev.min(w.rtt_ms)));
            }
        }
        Self {
            fetched_at: Instant::now(),
            retry_after: None,
            host_triples,
            has_unprobed_auto_install,
            min_worker_rtt_ms: min_rtt.map_or(0, |v| v.round() as u64),
            capabilities: ClusterCapabilities::from_status(status),
            workers: status.workers.clone(),
        }
    }

    fn matches(&self, host_triple: &str) -> bool {
        self.has_unprobed_auto_install || self.host_triples.contains(host_triple)
    }

    fn best_eligible_worker_speed(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        require_cgu_sharding: bool,
    ) -> Option<f64> {
        if req.rustc_commit_hash == "unknown" || req.rustc_commit_hash.is_empty() {
            return None;
        }
        let parsed_link_mode = crate::proto::LinkMode::try_from(req.link_mode).ok()?;
        if parsed_link_mode == crate::proto::LinkMode::WorkerNativeLibc
            && req.target_triple != req.host_triple
        {
            return None;
        }
        let needs_glibc = crate::action_key::request_needs_glibc(req);
        let requires_host_abi = crate::action_key::request_requires_host_abi(req);
        let requires_tree_bundles = crate::action_key::request_has_tree_bundles(req);
        let requires_manifest_dir_mount =
            crate::action_key::requested_manifest_dir_mount(req).is_some();
        let requires_workspace_layout =
            crate::action_key::canonical_ws_rel_dir(req).is_some();
        let require_cranelift = crate::action_key::request_requires_cranelift(req);
        let effective_min_glibc = req.min_worker_glibc.as_ref().or(req.client_glibc.as_ref());

        self.workers
            .iter()
            .filter(|w| {
                if w.max_concurrent_jobs == 0 {
                    return false;
                }
                if exclude_worker_id.is_some_and(|ex| w.worker_id == ex) {
                    return false;
                }
                if require_cgu_sharding && w.cpu_cores == 0 {
                    return false;
                }
                if requires_tree_bundles && !w.supports_tree_bundles {
                    return false;
                }
                if requires_manifest_dir_mount && !w.supports_manifest_dir_mount {
                    return false;
                }
                if requires_workspace_layout && !w.supports_workspace_layout {
                    return false;
                }
                if needs_glibc && !glibc_at_least(w.glibc_version.as_ref(), effective_min_glibc) {
                    return false;
                }
                match parsed_link_mode {
                    crate::proto::LinkMode::None => {}
                    crate::proto::LinkMode::WorkerNativeLibc => {
                        if !w.supports_native_linking
                            || !glibc_at_most(
                                w.glibc_version.as_ref(),
                                req.max_worker_glibc.as_ref(),
                            )
                        {
                            return false;
                        }
                    }
                    crate::proto::LinkMode::ClientVirtualSysroot => {
                        if !w.supports_tree_bundles {
                            return false;
                        }
                    }
                }
                let require_darwin_lld =
                    crate::worker::toolchain::is_darwin_target(&req.target_triple);
                w.toolchains.iter().any(|tc| {
                    tc.commit_hash != "unknown"
                        && tc.rustc_release == req.rustc_release
                        && tc.commit_hash == req.rustc_commit_hash
                        && (!requires_host_abi || tc.host_triple == req.host_triple)
                        && (parsed_link_mode != crate::proto::LinkMode::WorkerNativeLibc
                            || tc.host_triple == req.target_triple)
                        && (parsed_link_mode != crate::proto::LinkMode::ClientVirtualSysroot
                            || if require_darwin_lld {
                                tc.supports_darwin_lld_linking
                            } else {
                                tc.supports_sysroot_lld_linking
                            })
                        && tc.llvm_version == req.llvm_version
                        && tc.target_triples.iter().any(|t| t == &req.target_triple)
                        && (!require_cgu_sharding || tc.cgu_sharding_supported)
                        && (!require_cranelift || tc.cranelift_supported)
                })
            })
            .map(|w| {
                if w.speed_score.is_finite() && w.speed_score > 0.0 {
                    w.speed_score
                } else {
                    1.0
                }
            })
            .reduce(f64::max)
    }
}

#[derive(Clone)]
struct CachedTreeMeta {
    fingerprint: String,
    digest: String,
    byte_len: u64,
    total_file_bytes: u64,
    entry_count: u32,
}

struct MetaLru {
    map: HashMap<(PathBuf, [u8; 32]), (CachedTreeMeta, u64)>,
    order: BTreeMap<u64, (PathBuf, [u8; 32])>,
    next_seq: u64,
    max_entries: usize,
}

impl MetaLru {
    fn new(max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
            max_entries,
        }
    }

    fn get(&mut self, key: &(PathBuf, [u8; 32])) -> Option<CachedTreeMeta> {
        let (meta, seq) = self.map.get_mut(key)?;
        self.order.remove(seq);
        self.next_seq = self.next_seq.wrapping_add(1);
        *seq = self.next_seq;
        self.order.insert(self.next_seq, key.clone());
        Some(meta.clone())
    }

    fn insert(&mut self, key: (PathBuf, [u8; 32]), val: CachedTreeMeta) {
        if self.max_entries == 0 {
            return;
        }
        if let Some((old_val, old_seq)) = self.map.get_mut(&key) {
            self.order.remove(old_seq);
            self.next_seq = self.next_seq.wrapping_add(1);
            *old_val = val;
            *old_seq = self.next_seq;
            self.order.insert(self.next_seq, key);
            return;
        }
        while self.map.len() >= self.max_entries {
            let Some((&oldest_seq, _)) = self.order.iter().next() else {
                break;
            };
            if let Some(oldest_key) = self.order.remove(&oldest_seq) {
                self.map.remove(&oldest_key);
            }
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        self.order.insert(self.next_seq, key.clone());
        self.map.insert(key, (val, self.next_seq));
    }
}

struct ByteLru {
    map: HashMap<String, (Arc<Vec<u8>>, u64)>,
    order: BTreeMap<u64, String>,
    next_seq: u64,
    current_bytes: usize,
    max_bytes: usize,
}

impl ByteLru {
    fn new(max_bytes: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
            current_bytes: 0,
            max_bytes,
        }
    }

    fn get(&mut self, digest: &str) -> Option<Arc<Vec<u8>>> {
        let (bytes, seq) = self.map.get_mut(digest)?;
        self.order.remove(seq);
        self.next_seq = self.next_seq.wrapping_add(1);
        *seq = self.next_seq;
        self.order.insert(self.next_seq, digest.to_string());
        Some(Arc::clone(bytes))
    }

    fn insert(&mut self, digest: String, bytes: Arc<Vec<u8>>) {
        let entry_len = bytes.len();
        if entry_len > self.max_bytes {
            return;
        }
        if let Some((old_bytes, old_seq)) = self.map.get_mut(&digest) {
            self.current_bytes = self
                .current_bytes
                .saturating_sub(old_bytes.len())
                .saturating_add(entry_len);
            self.order.remove(old_seq);
            self.next_seq = self.next_seq.wrapping_add(1);
            *old_bytes = bytes;
            *old_seq = self.next_seq;
            self.order.insert(self.next_seq, digest);
            return;
        }
        while self.current_bytes.saturating_add(entry_len) > self.max_bytes {
            let Some((&oldest_seq, _)) = self.order.iter().next() else {
                break;
            };
            if let Some(oldest_digest) = self.order.remove(&oldest_seq)
                && let Some((evicted, _)) = self.map.remove(&oldest_digest)
            {
                self.current_bytes = self.current_bytes.saturating_sub(evicted.len());
            }
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        self.current_bytes = self.current_bytes.saturating_add(entry_len);
        self.order.insert(self.next_seq, digest.clone());
        self.map.insert(digest, (bytes, self.next_seq));
    }
}

struct TreeBundleCache {
    meta_cache: std::sync::Mutex<MetaLru>,
    byte_cache: std::sync::Mutex<ByteLru>,
    #[cfg(test)]
    meta_hits: AtomicU64,
    #[cfg(test)]
    pack_calls: AtomicU64,
}

impl TreeBundleCache {
    fn new(max_meta_entries: usize, max_bytes: usize) -> Self {
        Self {
            meta_cache: std::sync::Mutex::new(MetaLru::new(max_meta_entries)),
            byte_cache: std::sync::Mutex::new(ByteLru::new(max_bytes)),
            #[cfg(test)]
            meta_hits: AtomicU64::new(0),
            #[cfg(test)]
            pack_calls: AtomicU64::new(0),
        }
    }

    fn exclusions_hash(exclusions: &TreePackExclusions) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&[
            u8::from(exclusions.skip_standard_dirs),
            u8::from(exclusions.skip_cargo_markers),
            u8::from(exclusions.out_dir_hygiene),
        ]);
        h.update(&(exclusions.excluded_abs_dirs.len() as u64).to_le_bytes());
        for dir in &exclusions.excluded_abs_dirs {
            let raw = dir.as_os_str().as_encoded_bytes();
            h.update(&(raw.len() as u64).to_le_bytes());
            h.update(raw);
        }
        let mut dedup_dirs: Vec<&str> = exclusions
            .dedup_archive_rel_dirs
            .iter()
            .map(String::as_str)
            .collect();
        dedup_dirs.sort_unstable();
        dedup_dirs.dedup();
        h.update(&(dedup_dirs.len() as u64).to_le_bytes());
        for dir in dedup_dirs {
            h.update(&(dir.len() as u64).to_le_bytes());
            h.update(dir.as_bytes());
        }
        let mut keep_paths: Vec<&str> = exclusions
            .keep_rel_paths
            .iter()
            .map(String::as_str)
            .collect();
        keep_paths.sort_unstable();
        keep_paths.dedup();
        h.update(&(keep_paths.len() as u64).to_le_bytes());
        for path in keep_paths {
            h.update(&(path.len() as u64).to_le_bytes());
            h.update(path.as_bytes());
        }
        *h.finalize().as_bytes()
    }

    fn get_meta(&self, key: &(PathBuf, [u8; 32])) -> Option<CachedTreeMeta> {
        self.meta_cache
            .lock()
            .expect("tree bundle meta_cache mutex poisoned")
            .get(key)
    }

    fn insert_meta(&self, key: (PathBuf, [u8; 32]), meta: CachedTreeMeta) {
        self.meta_cache
            .lock()
            .expect("tree bundle meta_cache mutex poisoned")
            .insert(key, meta);
    }

    fn get_bytes(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        self.byte_cache
            .lock()
            .expect("tree bundle byte_cache mutex poisoned")
            .get(digest)
    }

    fn insert_bytes(&self, digest: String, bytes: Arc<Vec<u8>>) {
        self.byte_cache
            .lock()
            .expect("tree bundle byte_cache mutex poisoned")
            .insert(digest, bytes);
    }
}

fn pack_tree_bundle_with_cache(
    tree_cache: &TreeBundleCache,
    root: &Path,
    exclusions: &TreePackExclusions,
    track_rel_path: Option<&str>,
    max_bytes: u64,
) -> anyhow::Result<Option<PackedTreeMeta>> {
    let root_norm = lexical_normalize(root);
    let Some(pre_fp) =
        fingerprint_directory(&root_norm, exclusions, track_rel_path, max_bytes)?
    else {
        return Ok(None);
    };

    let meta_key = (root_norm.clone(), TreeBundleCache::exclusions_hash(exclusions));
    if !pre_fp.is_racy
        && let Some(cached) = tree_cache.get_meta(&meta_key)
        && cached.fingerprint == pre_fp.fingerprint
    {
        #[cfg(test)]
        tree_cache.meta_hits.fetch_add(1, Ordering::Relaxed);
        return Ok(Some(PackedTreeMeta {
            digest: cached.digest,
            byte_len: cached.byte_len,
            total_file_bytes: cached.total_file_bytes,
            entry_count: cached.entry_count,
            saw_tracked_path: pre_fp.saw_tracked_path,
        }));
    }

    #[cfg(test)]
    tree_cache.pack_calls.fetch_add(1, Ordering::Relaxed);
    let Some(packed) = pack_directory(&root_norm, exclusions, track_rel_path, max_bytes)? else {
        return Ok(None);
    };

    let byte_len = packed.bytes.len() as u64;
    if let Some(post_fp) = fingerprint_directory(&root_norm, exclusions, None, max_bytes)?
        && post_fp.fingerprint == pre_fp.fingerprint
        && !post_fp.is_racy
    {
        tree_cache.insert_meta(
            meta_key,
            CachedTreeMeta {
                fingerprint: pre_fp.fingerprint,
                digest: packed.digest.clone(),
                byte_len,
                total_file_bytes: packed.total_file_bytes,
                entry_count: packed.entry_count,
            },
        );
    }

    if byte_len <= TREE_BUNDLE_BYTE_CACHE_MAX_ENTRY_BYTES as u64 {
        tree_cache.insert_bytes(packed.digest.clone(), Arc::new(packed.bytes));
    }

    Ok(Some(PackedTreeMeta {
        digest: packed.digest,
        byte_len,
        total_file_bytes: packed.total_file_bytes,
        entry_count: packed.entry_count,
        saw_tracked_path: packed.saw_tracked_path,
    }))
}

#[derive(Clone)]
enum UploadOutcome {
    Transport(String),
    Other(String),
}

type UploadOutcomeRx = watch::Receiver<Option<Result<(), UploadOutcome>>>;

type InFlightUploadMap = Arc<std::sync::Mutex<HashMap<(String, String), UploadOutcomeRx>>>;

#[derive(Debug, Clone)]
struct CoordinatorSessionLease {
    session_id: String,
    channel_gen: u64,
    ttl_secs: u64,
    last_renewed: Instant,
}

struct CasChannelPool {
    channel_gen: u64,
    channels: Vec<CoordinatorChannel>,
    next_idx: AtomicUsize,
}

impl CasChannelPool {
    fn from_single_channel(channel_gen: u64, channel: CoordinatorChannel) -> Self {
        Self {
            channel_gen,
            channels: vec![channel],
            next_idx: AtomicUsize::new(0),
        }
    }

    fn next_client(&self) -> CasServiceClient<CoordinatorChannel> {
        let idx = self.next_idx.fetch_add(1, Ordering::Relaxed) % self.channels.len();
        CasServiceClient::new(self.channels[idx].clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

const MAX_DIRECT_CAS_CACHED_CHANNELS: usize = 64;

#[derive(Clone)]
struct DirectCasPool {
    enabled: bool,
    connect_timeout: Duration,
    ca_cert_pem: Option<Arc<Vec<u8>>>,
    channels: Arc<Mutex<HashMap<String, CasServiceClient<Channel>>>>,
}

impl DirectCasPool {
    fn new(
        enabled: bool,
        connect_timeout_ms: u64,
        ca_cert_pem: Option<Arc<Vec<u8>>>,
    ) -> Self {
        Self {
            enabled,
            connect_timeout: Duration::from_millis(connect_timeout_ms.clamp(10, 5000)),
            ca_cert_pem,
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[cfg(test)]
    fn disabled() -> Self {
        Self::new(
            false,
            crate::direct_fetch::DEFAULT_DIRECT_FETCH_CONNECT_TIMEOUT_MS,
            None,
        )
    }

    async fn get_or_connect(
        &self,
        canonical_url: &str,
    ) -> anyhow::Result<CasServiceClient<Channel>> {
        anyhow::ensure!(self.enabled, "direct worker CAS fetch is disabled");
        {
            let guard = self.channels.lock().await;
            if let Some(client) = guard.get(canonical_url) {
                return Ok(client.clone());
            }
        }

        let mut endpoint = Endpoint::from_shared(canonical_url.to_string())?
            .connect_timeout(self.connect_timeout)
            .tcp_nodelay(true)
            .tcp_keepalive(Some(crate::transport::GRPC_TCP_KEEPALIVE))
            .http2_keep_alive_interval(crate::transport::GRPC_HTTP2_KEEPALIVE_INTERVAL)
            .keep_alive_timeout(crate::transport::GRPC_HTTP2_KEEPALIVE_TIMEOUT)
            .keep_alive_while_idle(true)
            .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
            .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES);
        if crate::transport::is_https_url(canonical_url) {
            let mut tls = ClientTlsConfig::new()
                .with_webpki_roots()
                .timeout(self.connect_timeout);
            if let Some(ref pem) = self.ca_cert_pem {
                tls = tls.ca_certificate(Certificate::from_pem((**pem).clone()));
            }
            endpoint = endpoint
                .tls_config(tls)
                .context("failed to configure direct worker CAS TLS")?;
        }
        let channel = tokio::time::timeout(self.connect_timeout, endpoint.connect())
            .await
            .with_context(|| format!("direct worker CAS connect timed out for {canonical_url}"))?
            .with_context(|| {
                format!("failed to connect to direct worker CAS at {canonical_url}")
            })?;
        let client = CasServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let mut guard = self.channels.lock().await;
        if let Some(existing) = guard.get(canonical_url) {
            return Ok(existing.clone());
        }
        if guard.len() >= MAX_DIRECT_CAS_CACHED_CHANNELS {
            guard.clear();
        }
        guard.insert(canonical_url.to_string(), client.clone());
        Ok(client)
    }

    async fn evict(&self, canonical_url: &str) {
        let mut guard = self.channels.lock().await;
        guard.remove(canonical_url);
    }
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Removes orphaned `.mr-stage-<pid>-*` files whose owning daemon process is confirmed dead (`ESRCH`).
pub fn sweep_stale_staging_files(dir: &Path) -> usize {
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return 0,
    };
    let my_pid = std::process::id();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix(STAGING_FILE_PREFIX) else {
            continue;
        };
        let Some((pid_str, _)) = rest.split_once('-') else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<i32>() else {
            continue;
        };
        if pid <= 0 || (pid as u32) == my_pid {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let alive_res = unsafe { libc::kill(pid, 0) };
        if alive_res == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            && std::fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

fn maybe_sweep_staging_dir(state: &DaemonState, dir: &Path) {
    let newly_inserted = {
        let mut set = state
            .swept_staging_dirs
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if set.contains(dir) {
            false
        } else {
            if set.len() >= MAX_TRACKED_SWEPT_STAGING_DIRS {
                set.clear();
            }
            set.insert(dir.to_path_buf())
        }
    };
    if newly_inserted {
        let d = dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let _ = sweep_stale_staging_files(&d);
        });
    }
}

#[derive(Default)]
struct SharedStagedInner {
    closed: bool,
    paths: Vec<PathBuf>,
}

#[derive(Clone, Default)]
struct SharedStagedTracker(Arc<std::sync::Mutex<SharedStagedInner>>);

impl SharedStagedTracker {
    fn new() -> Self {
        Self(Arc::new(std::sync::Mutex::new(SharedStagedInner {
            closed: false,
            paths: Vec::new(),
        })))
    }

    /// Records a finalized staged path. Returns `false` if `StagedFilesGuard` has already
    /// dropped (e.g. UDS disconnected while a blocking writer was finishing), signaling the
    /// writer to keep its local unlink guard armed and delete the file immediately.
    fn record(&self, path: PathBuf) -> bool {
        let mut guard = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if guard.closed {
            return false;
        }
        guard.paths.push(path);
        true
    }
}

struct StagedFilesGuard {
    tracker: SharedStagedTracker,
}

impl Drop for StagedFilesGuard {
    fn drop(&mut self) {
        let paths = {
            let mut guard = self.tracker.0.lock().unwrap_or_else(|p| p.into_inner());
            guard.closed = true;
            std::mem::take(&mut guard.paths)
        };
        for path in paths {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[derive(Debug)]
struct ActiveExplicitBuild {
    coordinator_url: String,
    repo: String,
    branch: String,
    commit_sha: String,
    command: String,
    source: i32,
    started_at_unix_ms: u64,
    last_span_at: Instant,
    local_cores: u32,
    spans: Vec<CrateSpanWire>,
}

#[derive(Debug)]
struct ActiveImplicitBuild {
    coordinator_url: String,
    workspace_dir: PathBuf,
    source: i32,
    last_span_at: Instant,
    spans: Vec<CrateSpanWire>,
}

#[derive(Debug, Default)]
struct BuildTelemetryAggregator {
    explicit_builds: HashMap<String, ActiveExplicitBuild>,
    implicit_builds: HashMap<PathBuf, ActiveImplicitBuild>,
}

fn default_local_cores() -> u32 {
    u32::try_from(
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
    )
    .unwrap_or(u32::MAX)
}

fn push_bounded_span(spans: &mut Vec<CrateSpanWire>, span: CrateSpanWire) {
    if spans.len() < MAX_IN_MEMORY_SPANS_PER_BUILD {
        spans.push(span);
    } else if span.outcome == CrateOutcomeProto::CrateOutcomeCompileError as i32
        && let Some(pos) = spans
            .iter()
            .position(|s| s.outcome != CrateOutcomeProto::CrateOutcomeCompileError as i32)
    {
        spans.remove(pos);
        spans.push(span);
    }
}

fn retain_bounded_spans(spans: &[CrateSpanWire]) -> Vec<&CrateSpanWire> {
    crate::telemetry::select_priority_span_indices(
        spans,
        crate::telemetry::MAX_BUILD_SPANS,
        |s| s.outcome == CrateOutcomeProto::CrateOutcomeCompileError as i32,
        |s| {
            matches!(
                s.kind,
                k if k == crate::proto::CrateKindProto::CrateKindBin as i32
                    || k == crate::proto::CrateKindProto::CrateKindTest as i32
            )
        },
        |s| s.duration_ms,
        |s| s.start_unix_ms,
    )
    .into_iter()
    .map(|idx| &spans[idx])
    .collect()
}

fn compute_peak_cores_for_spans(
    spans: &[CrateSpanWire],
    started_at_unix_ms: u64,
    wall_ms: u64,
) -> u32 {
    let mut events: Vec<(u64, i32)> = Vec::with_capacity(spans.len() * 2);
    for span in spans {
        if matches!(
            CrateOutcomeProto::try_from(span.outcome),
            Ok(CrateOutcomeProto::CrateOutcomeRemoteHit
                | CrateOutcomeProto::CrateOutcomeRemoteMiss
                | CrateOutcomeProto::CrateOutcomeSharded)
        ) {
            let start = span
                .start_unix_ms
                .saturating_sub(started_at_unix_ms)
                .min(wall_ms);
            let end = start.saturating_add(span.duration_ms.max(1));
            events.push((start, 1));
            events.push((end, -1));
        }
    }
    events.sort_unstable();
    let mut running = 0i32;
    let mut peak = 0i32;
    for (_, delta) in events {
        running += delta;
        if running > peak {
            peak = running;
        }
    }
    u32::try_from(peak.max(0)).unwrap_or(u32::MAX)
}

struct BuildReportHeader {
    repo: String,
    branch: String,
    commit_sha: String,
    command: String,
    source: i32,
    status: i32,
    started_at_unix_ms: u64,
    wall_ms: u64,
    local_cores: u32,
}

fn build_report_request_from_spans(
    header: BuildReportHeader,
    spans: Vec<CrateSpanWire>,
    local_speed_score: f64,
) -> ReportBuildRequest {
    let wall_ms = header.wall_ms.max(1);
    let total_crates = u32::try_from(spans.len()).unwrap_or(u32::MAX);
    let mut cache_hits = 0u32;
    let mut bwob_bytes_skipped = 0u64;
    let mut crate_estimates = Vec::with_capacity(spans.len());

    for span in &spans {
        if span.outcome == CrateOutcomeProto::CrateOutcomeRemoteHit as i32 {
            cache_hits = cache_hits.saturating_add(1);
        }
        bwob_bytes_skipped = bwob_bytes_skipped.saturating_add(span.bwob_bytes_avoided);
        crate_estimates.push(crate::telemetry::compute_crate_estimated_local_ms(
            span.orig_compile_ms,
            span.orig_worker_speed_score,
            local_speed_score,
            span.duration_ms,
        ));
    }

    let estimated_local_ms = crate::telemetry::compute_build_estimated_local_ms(
        &crate_estimates,
        header.local_cores,
        wall_ms,
    );
    let peak_cores = compute_peak_cores_for_spans(&spans, header.started_at_unix_ms, wall_ms);

    let retained = retain_bounded_spans(&spans);
    let mut remaining_stderr_bytes = MAX_BUILD_STDERR_BYTES;
    let mut proto_spans = Vec::with_capacity(retained.len());

    for span in retained {
        let span_est_local_ms = crate::telemetry::compute_crate_estimated_local_ms(
            span.orig_compile_ms,
            span.orig_worker_speed_score,
            local_speed_score,
            span.duration_ms,
        );
        let stderr_snippet = if remaining_stderr_bytes == 0 || span.stderr_snippet.is_empty() {
            String::new()
        } else {
            let max_allowed = crate::telemetry::MAX_STDERR_SNIPPET_BYTES.min(remaining_stderr_bytes);
            let bounded = crate::telemetry::scrub_secrets_and_paths(
                &span.stderr_snippet,
                &[],
                max_allowed,
            );
            remaining_stderr_bytes = remaining_stderr_bytes.saturating_sub(bounded.len());
            bounded
        };

        proto_spans.push(CrateSpanProto {
            crate_name: crate::telemetry::scrub_secrets_and_paths(
                &span.crate_name,
                &[],
                crate::telemetry::MAX_METADATA_STR_BYTES,
            ),
            kind: span.kind,
            outcome: span.outcome,
            start_ms: span
                .start_unix_ms
                .saturating_sub(header.started_at_unix_ms)
                .min(wall_ms),
            duration_ms: span.duration_ms,
            estimated_local_ms: span_est_local_ms,
            fallback_reason: crate::telemetry::scrub_secrets_and_paths(
                &span.fallback_reason,
                &[],
                crate::telemetry::MAX_REASON_STR_BYTES,
            ),
            stderr_snippet,
            fix_hint: String::new(),
        });
    }

    ReportBuildRequest {
        repo: crate::telemetry::scrub_secrets_and_paths(
            &header.repo,
            &[],
            crate::telemetry::MAX_METADATA_STR_BYTES,
        ),
        branch: crate::telemetry::scrub_secrets_and_paths(
            &header.branch,
            &[],
            crate::telemetry::MAX_METADATA_STR_BYTES,
        ),
        commit_sha: crate::telemetry::scrub_secrets_and_paths(
            &header.commit_sha,
            &[],
            crate::telemetry::MAX_METADATA_STR_BYTES,
        ),
        command: crate::telemetry::scrub_secrets_and_paths(
            &header.command,
            &[],
            crate::telemetry::MAX_COMMAND_STR_BYTES,
        ),
        source: header.source,
        status: header.status,
        started_at_unix_ms: header.started_at_unix_ms,
        wall_ms,
        estimated_local_ms,
        cache_hits,
        total_crates,
        bwob_bytes_skipped,
        peak_cores,
        spans: proto_spans,
    }
}

fn finalize_explicit_build(
    build: ActiveExplicitBuild,
    exit_code: i32,
    wall_ms: u64,
    local_speed_score: f64,
) -> (String, ReportBuildRequest) {
    let status = if exit_code == 0 {
        BuildStatusProto::BuildStatusPassed as i32
    } else {
        BuildStatusProto::BuildStatusFailed as i32
    };
    let req = build_report_request_from_spans(
        BuildReportHeader {
            repo: build.repo,
            branch: build.branch,
            commit_sha: build.commit_sha,
            command: build.command,
            source: build.source,
            status,
            started_at_unix_ms: build.started_at_unix_ms,
            wall_ms,
            local_cores: build.local_cores,
        },
        build.spans,
        local_speed_score,
    );
    (build.coordinator_url, req)
}

fn finalize_unfinished_explicit_build(
    build: ActiveExplicitBuild,
    local_speed_score: f64,
) -> (String, ReportBuildRequest) {
    let end_unix_ms = build
        .spans
        .iter()
        .map(|s| s.start_unix_ms.saturating_add(s.duration_ms))
        .max()
        .unwrap_or(build.started_at_unix_ms);
    let wall_ms = end_unix_ms.saturating_sub(build.started_at_unix_ms).max(1);
    finalize_explicit_build(build, 1, wall_ms, local_speed_score)
}

fn finalize_implicit_build(
    build: ActiveImplicitBuild,
    repo: String,
    branch: String,
    commit_sha: String,
    local_speed_score: f64,
) -> (String, ReportBuildRequest) {
    let started_at_unix_ms = build
        .spans
        .iter()
        .map(|s| s.start_unix_ms)
        .min()
        .unwrap_or(0);
    let end_unix_ms = build
        .spans
        .iter()
        .map(|s| s.start_unix_ms.saturating_add(s.duration_ms))
        .max()
        .unwrap_or(started_at_unix_ms);
    let wall_ms = end_unix_ms.saturating_sub(started_at_unix_ms).max(1);
    let has_compile_error = build
        .spans
        .iter()
        .any(|s| s.outcome == CrateOutcomeProto::CrateOutcomeCompileError as i32);
    let status = if has_compile_error {
        BuildStatusProto::BuildStatusFailed as i32
    } else {
        BuildStatusProto::BuildStatusPassed as i32
    };
    let local_cores = build
        .spans
        .iter()
        .filter_map(|s| (s.local_cores > 0).then_some(s.local_cores))
        .max()
        .unwrap_or_else(default_local_cores);
    let req = build_report_request_from_spans(
        BuildReportHeader {
            repo,
            branch,
            commit_sha,
            command: "cargo (RUSTC_WRAPPER)".to_string(),
            source: build.source,
            status,
            started_at_unix_ms,
            wall_ms,
            local_cores,
        },
        build.spans,
        local_speed_score,
    );
    (build.coordinator_url, req)
}

impl BuildTelemetryAggregator {
    #[allow(clippy::too_many_arguments)]
    fn start_build(
        &mut self,
        build_id: String,
        coordinator_url: String,
        _workspace_dir: PathBuf,
        repo: String,
        branch: String,
        commit_sha: String,
        command: String,
        source: i32,
        started_at_unix_ms: u64,
        local_cores: u32,
    ) {
        let now = Instant::now();
        self.explicit_builds.insert(
            build_id,
            ActiveExplicitBuild {
                coordinator_url,
                repo,
                branch,
                commit_sha,
                command,
                source,
                started_at_unix_ms,
                last_span_at: now,
                local_cores,
                spans: Vec::new(),
            },
        );
    }

    fn record_crate_span(
        &mut self,
        build_id: Option<String>,
        coordinator_url: String,
        workspace_dir: PathBuf,
        source: i32,
        span: CrateSpanWire,
    ) {
        if let Some(id) = build_id
            && let Some(build) = self.explicit_builds.get_mut(&id)
        {
            build.last_span_at = Instant::now();
            push_bounded_span(&mut build.spans, span);
            return;
        }
        let now = Instant::now();
        let entry = self
            .implicit_builds
            .entry(workspace_dir.clone())
            .or_insert_with(|| ActiveImplicitBuild {
                coordinator_url: coordinator_url.clone(),
                workspace_dir,
                source,
                last_span_at: now,
                spans: Vec::new(),
            });
        entry.last_span_at = now;
        if entry.coordinator_url.is_empty() && !coordinator_url.is_empty() {
            entry.coordinator_url = coordinator_url;
        }
        if source == BuildSourceProto::BuildSourceGithubActions as i32 {
            entry.source = source;
        }
        push_bounded_span(&mut entry.spans, span);
    }

    fn finish_build(
        &mut self,
        build_id: &str,
        exit_code: i32,
        wall_ms: u64,
        local_speed_score: f64,
    ) -> Option<(String, ReportBuildRequest)> {
        let build = self.explicit_builds.remove(build_id)?;
        Some(finalize_explicit_build(
            build,
            exit_code,
            wall_ms,
            local_speed_score,
        ))
    }

    fn drain_idle_implicit_builds(&mut self, idle_window: Duration) -> Vec<ActiveImplicitBuild> {
        let keys: Vec<PathBuf> = self
            .implicit_builds
            .iter()
            .filter_map(|(k, b)| (b.last_span_at.elapsed() >= idle_window).then_some(k.clone()))
            .collect();
        keys.into_iter()
            .filter_map(|k| self.implicit_builds.remove(&k))
            .collect()
    }

    fn reap_stale_explicit_builds(&mut self, stale_after: Duration) {
        self.explicit_builds
            .retain(|_, b| b.last_span_at.elapsed() < stale_after);
    }

    fn drain_all_pending(&mut self) -> (Vec<ActiveExplicitBuild>, Vec<ActiveImplicitBuild>) {
        let explicit = self
            .explicit_builds
            .drain()
            .map(|(_, b)| b)
            .collect();
        let implicit = self
            .implicit_builds
            .drain()
            .map(|(_, b)| b)
            .collect();
        (explicit, implicit)
    }
}

async fn probe_git_rev_parse(workspace_dir: &Path, args: &[&str]) -> String {
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(args)
        .current_dir(workspace_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    match cmd.output().await {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        _ => String::new(),
    }
}

async fn lookup_git_metadata_for_workspace(workspace_dir: PathBuf) -> (String, String, String) {
    let fallback_repo = workspace_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let (toplevel, branch, commit_sha) = tokio::time::timeout(Duration::from_millis(500), async {
        tokio::join!(
            probe_git_rev_parse(&workspace_dir, &["rev-parse", "--show-toplevel"]),
            probe_git_rev_parse(&workspace_dir, &["rev-parse", "--abbrev-ref", "HEAD"]),
            probe_git_rev_parse(&workspace_dir, &["rev-parse", "HEAD"]),
        )
    })
    .await
    .unwrap_or_default();
    let repo = Path::new(toplevel.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or(fallback_repo);
    (repo, branch, commit_sha)
}

struct BgTelemetryInFlightGuard {
    state: Arc<DaemonState>,
}

impl Drop for BgTelemetryInFlightGuard {
    fn drop(&mut self) {
        let prev = self
            .state
            .bg_telemetry_in_flight
            .fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.state.bg_telemetry_notify.notify_waiters();
        }
    }
}

async fn upload_build_report(state: &DaemonState, coordinator_url: &str, req: ReportBuildRequest) {
    if !state.transport.has_auth_token()
        || req.total_crates == 0
        || coordinator_url.trim().is_empty()
    {
        return;
    }
    let outcome = tokio::time::timeout(BUILD_TELEMETRY_RPC_TIMEOUT, async {
        let Ok((channel_gen, channel)) =
            state.get_or_connect_control_channel(coordinator_url).await
        else {
            return;
        };
        if state.is_build_telemetry_unsupported(coordinator_url, channel_gen) {
            return;
        }
        let mut client = BuildTelemetryServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        match client.report_build(req).await {
            Ok(_) => {}
            Err(status) => {
                if status.code() == Code::Unimplemented {
                    state.mark_build_telemetry_unsupported(coordinator_url, channel_gen);
                } else if is_transport_status(&status) {
                    state
                        .evict_control_channel(coordinator_url, channel_gen)
                        .await;
                }
                tracing::debug!(%coordinator_url, code = ?status.code(), "ReportBuild RPC failed");
            }
        }
    })
    .await;
    if outcome.is_err() {
        tracing::debug!(%coordinator_url, "ReportBuild RPC timed out");
    }
}

async fn flush_implicit_build(state: &DaemonState, build: ActiveImplicitBuild) {
    if !state.transport.has_auth_token()
        || build.spans.is_empty()
        || build.coordinator_url.trim().is_empty()
    {
        return;
    }
    let (repo, branch, commit_sha) =
        lookup_git_metadata_for_workspace(build.workspace_dir.clone()).await;
    let (coordinator_url, req) =
        finalize_implicit_build(build, repo, branch, commit_sha, state.local_speed_score);
    upload_build_report(state, &coordinator_url, req).await;
}

async fn flush_all_pending_telemetry_and_drain(state: &Arc<DaemonState>, timeout: Duration) {
    let _ = tokio::time::timeout(timeout, async {
        let (explicit, implicit) = {
            let mut guard = state.build_telemetry.lock().await;
            guard.drain_all_pending()
        };
        let mut join_set = JoinSet::new();
        for build in explicit {
            let (coordinator_url, req) =
                finalize_unfinished_explicit_build(build, state.local_speed_score);
            let st = Arc::clone(state);
            join_set.spawn(async move {
                upload_build_report(&st, &coordinator_url, req).await;
            });
        }
        for build in implicit {
            let st = Arc::clone(state);
            join_set.spawn(async move {
                flush_implicit_build(&st, build).await;
            });
        }
        while join_set.join_next().await.is_some() {}
        state.drain_background_telemetry(timeout).await;
    })
    .await;
}

#[derive(Debug)]
pub struct UdsClaimGuard {
    _stream: UnixStream,
}

struct DaemonState {
    jobserver: EpochJobserver,
    hash_cache: Arc<FileHashCache>,
    probe_cache: ProbeCache,
    transport: CoordinatorClientTransport,
    channels: Mutex<HashMap<(String, String), (u64, CoordinatorChannel)>>,
    cas_channels: Mutex<HashMap<(String, String), Arc<CasChannelPool>>>,
    cas_pool_size: usize,
    direct_cas_pool: DirectCasPool,
    control_channels: Mutex<HashMap<(String, String), (u64, CoordinatorChannel)>>,
    next_channel_gen: AtomicU64,
    active_conns: AtomicUsize,
    last_activity: std::sync::Mutex<Instant>,
    rpc_shutdown_tx: watch::Sender<bool>,
    local_speed_score: f64,
    pending_local_claims: Arc<AtomicUsize>,
    handoff_claims: Arc<std::sync::Mutex<VecDeque<(Instant, LocalSlotClaim)>>>,
    normal_permit_waiters: Arc<AtomicUsize>,
    speculative_notify: Arc<Notify>,
    known_remote_digests: std::sync::Mutex<HashMap<String, HashSet<String>>>,
    cluster_host_snapshots: std::sync::Mutex<HashMap<String, ClusterHostSnapshot>>,
    cluster_status_in_flight: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
    crate_times: Arc<CrateTimeStore>,
    learned_env: Arc<LearnedEnvStore>,
    in_flight_uploads: InFlightUploadMap,
    upload_scheduler: Arc<UploadScheduler>,
    bg_c_put_queue_sem: Arc<Semaphore>,
    bg_c_puts_in_flight: AtomicUsize,
    bg_c_puts_notify: Notify,
    tree_cache: Arc<TreeBundleCache>,
    batch_cas_unsupported: Arc<std::sync::Mutex<HashMap<String, u64>>>,
    session_leases: Arc<Mutex<HashMap<String, CoordinatorSessionLease>>>,
    session_lease_unsupported: Arc<std::sync::Mutex<HashMap<String, u64>>>,
    session_lease_in_flight: Arc<std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    next_session_seq: AtomicU64,
    base_sysroots: Mutex<HashMap<String, Option<Arc<crate::client::sysroot::BaseSysrootCacheData>>>>,
    base_sysroot_bytes: std::sync::RwLock<HashMap<String, Arc<Vec<u8>>>>,
    elf_stub_cache: Arc<std::sync::Mutex<crate::client::sysroot::ElfStubCache>>,
    in_memory_blobs: std::sync::RwLock<InMemoryBlobCache>,
    staging_dir: PathBuf,
    swept_staging_dirs: std::sync::Mutex<HashSet<PathBuf>>,
    prepare_action_unsupported: std::sync::Mutex<HashMap<String, u64>>,
    c_object_cache_unsupported: std::sync::Mutex<HashMap<String, u64>>,
    build_telemetry: Mutex<BuildTelemetryAggregator>,
    build_telemetry_unsupported: std::sync::Mutex<HashMap<String, u64>>,
    bg_telemetry_in_flight: AtomicUsize,
    bg_telemetry_notify: Notify,
    coordinator_rtt_ms: std::sync::Mutex<HashMap<String, f64>>,
    sysroot_prewarm_started: std::sync::Mutex<HashSet<(String, String)>>,
    wan_rtt_threshold_ms: u64,
    wan_zstd_level: u32,
    shadow_negative_cache: ShadowNegativeCache,
}

type ShadowNegativeCache = std::sync::Mutex<HashMap<(String, String, String), (String, Instant)>>;

impl DaemonState {
    fn channel_cache_key(&self, coordinator_url: &str) -> (String, String) {
        (
            coordinator_url.to_string(),
            self.transport.fingerprint().to_string(),
        )
    }

    async fn drain_background_c_puts(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, async {
            loop {
                let notified = self.bg_c_puts_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.bg_c_puts_in_flight.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await;
    }

    async fn drain_background_telemetry(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, async {
            loop {
                let notified = self.bg_telemetry_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.bg_telemetry_in_flight.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await;
    }

    fn expire_stale_handoff_claims(&self) {
        let now = Instant::now();
        let mut expired = Vec::new();
        if let Ok(mut queue) = self.handoff_claims.lock() {
            while let Some((deadline, _)) = queue.front() {
                if *deadline <= now {
                    if let Some((_, claim)) = queue.pop_front() {
                        expired.push(claim);
                    }
                } else {
                    break;
                }
            }
        }
        drop(expired);
    }

    fn park_handoff_claim(&self, claim: LocalSlotClaim) {
        const HANDOFF_TTL: Duration = Duration::from_millis(100);
        let deadline = Instant::now() + HANDOFF_TTL;
        if let Ok(mut queue) = self.handoff_claims.lock() {
            queue.push_back((deadline, claim));
        }
        let queue_ref = Arc::clone(&self.handoff_claims);
        tokio::spawn(async move {
            tokio::time::sleep(HANDOFF_TTL).await;
            let now = Instant::now();
            let mut expired = Vec::new();
            if let Ok(mut queue) = queue_ref.lock() {
                while let Some((dl, _)) = queue.front() {
                    if *dl <= now {
                        if let Some((_, c)) = queue.pop_front() {
                            expired.push(c);
                        }
                    } else {
                        break;
                    }
                }
            }
            drop(expired);
        });
    }

    fn consume_handoff_claim(&self) {
        let popped = self
            .handoff_claims
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front());
        drop(popped);
    }

    fn try_claim_local_slot(&self) -> Option<(LocalSlotClaim, u32)> {
        self.expire_stale_handoff_claims();
        let free = self.jobserver.free_slots_estimate() as usize;
        let prev = self
            .pending_local_claims
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < free).then_some(current + 1)
            })
            .ok()?;
        Some((
            LocalSlotClaim {
                counter: Arc::clone(&self.pending_local_claims),
                notify: Arc::clone(&self.speculative_notify),
            },
            (free - prev) as u32,
        ))
    }

    async fn get_or_connect_channel(
        &self,
        coordinator_url: &str,
    ) -> anyhow::Result<(u64, CoordinatorChannel)> {
        let key = self.channel_cache_key(coordinator_url);
        {
            let guard = self.channels.lock().await;
            if let Some((channel_gen, ch)) = guard.get(&key) {
                return Ok((*channel_gen, ch.clone()));
            }
        }

        let channel = self
            .transport
            .connect_channel(
                coordinator_url,
                coordinator_connect_timeout(coordinator_url),
                Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)),
            )
            .await?;

        let mut guard = self.channels.lock().await;
        let (channel_gen, ch) = guard.entry(key).or_insert_with(|| {
            let channel_gen = self.next_channel_gen.fetch_add(1, Ordering::Relaxed);
            (channel_gen, channel.clone())
        });
        Ok((*channel_gen, ch.clone()))
    }

    async fn get_or_connect_cas_pool(
        &self,
        coordinator_url: &str,
    ) -> anyhow::Result<Arc<CasChannelPool>> {
        let key = self.channel_cache_key(coordinator_url);
        {
            let guard = self.cas_channels.lock().await;
            if let Some(pool) = guard.get(&key) {
                return Ok(Arc::clone(pool));
            }
        }

        let pool_size = self.cas_pool_size.max(1);
        let (endpoint, interceptor) = self.transport.build_endpoint(
            coordinator_url,
            coordinator_connect_timeout(coordinator_url),
            Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)),
        )?;
        let mut channels = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            let channel = endpoint
                .connect()
                .await
                .with_context(|| format!("failed to connect to coordinator at {coordinator_url}"))?;
            channels.push(tonic::service::interceptor::InterceptedService::new(
                channel,
                interceptor.clone(),
            ));
        }

        let mut guard = self.cas_channels.lock().await;
        let pool = guard.entry(key).or_insert_with(|| {
            let channel_gen = self.next_channel_gen.fetch_add(1, Ordering::Relaxed);
            Arc::new(CasChannelPool {
                channel_gen,
                channels,
                next_idx: AtomicUsize::new(0),
            })
        });
        Ok(Arc::clone(pool))
    }

    async fn evict_cas_pool(&self, coordinator_url: &str, expected_gen: u64) {
        let key = self.channel_cache_key(coordinator_url);
        let evicted = {
            let mut guard = self.cas_channels.lock().await;
            if guard
                .get(&key)
                .is_some_and(|pool| pool.channel_gen == expected_gen)
            {
                guard.remove(&key);
                true
            } else {
                false
            }
        };
        if evicted {
            self.clear_remote_digests(coordinator_url);
            if let Ok(mut guard) = self.batch_cas_unsupported.lock()
                && guard.get(coordinator_url).copied() == Some(expected_gen)
            {
                guard.remove(coordinator_url);
            }
            if let Ok(mut guard) = self.sysroot_prewarm_started.lock() {
                guard.retain(|(url, _)| url != coordinator_url);
            }
        }
    }

    /// Dedicated lightweight HTTP/2 channel for tiny control-plane RPCs (such as
    /// `GetClusterStatus`) so bulk CAS uploads/downloads on `channels` cannot
    /// head-of-line block cluster capability probes over slow/congested links.
    /// Returns `(channel_gen, channel, was_cached)` where `was_cached` is `true`
    /// when satisfied from the fast-path cache without opening a new connection.
    async fn get_or_connect_control_channel_with_cached_flag(
        &self,
        coordinator_url: &str,
    ) -> anyhow::Result<(u64, CoordinatorChannel, bool)> {
        let key = self.channel_cache_key(coordinator_url);
        {
            let guard = self.control_channels.lock().await;
            if let Some((channel_gen, ch)) = guard.get(&key) {
                return Ok((*channel_gen, ch.clone(), true));
            }
        }

        let channel = self
            .transport
            .connect_channel(
                coordinator_url,
                coordinator_connect_timeout(coordinator_url),
                None,
            )
            .await?;

        let mut guard = self.control_channels.lock().await;
        let (channel_gen, ch) = guard.entry(key).or_insert_with(|| {
            let channel_gen = self.next_channel_gen.fetch_add(1, Ordering::Relaxed);
            (channel_gen, channel.clone())
        });
        Ok((*channel_gen, ch.clone(), false))
    }

    async fn get_or_connect_control_channel(
        &self,
        coordinator_url: &str,
    ) -> anyhow::Result<(u64, CoordinatorChannel)> {
        let (channel_gen, channel, _) = self
            .get_or_connect_control_channel_with_cached_flag(coordinator_url)
            .await?;
        Ok((channel_gen, channel))
    }

    async fn evict_control_channel(&self, coordinator_url: &str, expected_gen: u64) {
        let key = self.channel_cache_key(coordinator_url);
        let evicted = {
            let mut guard = self.control_channels.lock().await;
            if let Some((channel_gen, _)) = guard.get(&key)
                && *channel_gen == expected_gen
            {
                guard.remove(&key);
                true
            } else {
                false
            }
        };
        if evicted {
            if let Ok(mut guard) = self.coordinator_rtt_ms.lock() {
                guard.remove(coordinator_url);
            }
            if let Ok(mut guard) = self.build_telemetry_unsupported.lock()
                && guard.get(coordinator_url).copied() == Some(expected_gen)
            {
                guard.remove(coordinator_url);
            }
        }
    }

    async fn evict_channel(&self, coordinator_url: &str, expected_gen: u64) {
        let key = self.channel_cache_key(coordinator_url);
        let evicted = {
            let mut guard = self.channels.lock().await;
            if let Some((channel_gen, _)) = guard.get(&key)
                && *channel_gen == expected_gen
            {
                guard.remove(&key);
                true
            } else {
                false
            }
        };
        if evicted {
            self.clear_remote_digests(coordinator_url);
            if let Ok(mut guard) = self.batch_cas_unsupported.lock() {
                guard.remove(coordinator_url);
            }
            if let Ok(mut guard) = self.prepare_action_unsupported.lock()
                && guard.get(coordinator_url).copied() == Some(expected_gen)
            {
                guard.remove(coordinator_url);
            }
            if let Ok(mut guard) = self.c_object_cache_unsupported.lock()
                && guard.get(coordinator_url).copied() == Some(expected_gen)
            {
                guard.remove(coordinator_url);
            }
            if let Ok(mut guard) = self.sysroot_prewarm_started.lock() {
                guard.retain(|(url, _)| url != coordinator_url);
            }
            if let Ok(mut guard) = self.coordinator_rtt_ms.lock() {
                guard.remove(coordinator_url);
            }
            {
                let mut guard = self.session_leases.lock().await;
                if guard
                    .get(coordinator_url)
                    .is_some_and(|entry| entry.channel_gen == expected_gen)
                {
                    guard.remove(coordinator_url);
                }
            }
            if let Ok(mut guard) = self.session_lease_unsupported.lock()
                && guard.get(coordinator_url).copied() == Some(expected_gen)
            {
                guard.remove(coordinator_url);
            }
            self.cas_channels.lock().await.remove(&key);
        }
    }

    async fn ensure_session_lease(
        &self,
        coordinator_url: &str,
        channel_gen: u64,
        cas_client: &CasServiceClient<CoordinatorChannel>,
    ) -> String {
        // Fast path (no RPC, no per-coordinator singleflight lock).
        {
            let unsupported = self
                .session_lease_unsupported
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if unsupported.get(coordinator_url).copied() == Some(channel_gen) {
                return String::new();
            }
        }
        {
            let leases = self.session_leases.lock().await;
            if let Some(entry) = leases.get(coordinator_url)
                && entry.channel_gen == channel_gen
                && entry.last_renewed.elapsed() < Duration::from_secs((entry.ttl_secs / 3).max(1))
            {
                return entry.session_id.clone();
            }
        }

        // Slow path: serialized per coordinator_url.
        let coord_lock = {
            let mut map = self
                .session_lease_in_flight
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            Arc::clone(
                map.entry(coordinator_url.to_string())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _singleflight = coord_lock.lock().await;

        let key = self.channel_cache_key(coordinator_url);
        let channel_still_current = {
            let guard = self.channels.lock().await;
            guard.get(&key).is_some_and(|(g, _)| *g == channel_gen)
        };
        if !channel_still_current {
            return String::new();
        }

        {
            let unsupported = self
                .session_lease_unsupported
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if unsupported.get(coordinator_url).copied() == Some(channel_gen) {
                return String::new();
            }
        }

        let sid = {
            let leases = self.session_leases.lock().await;
            if let Some(entry) = leases.get(coordinator_url)
                && entry.channel_gen == channel_gen
            {
                if entry.last_renewed.elapsed()
                    < Duration::from_secs((entry.ttl_secs / 3).max(1))
                {
                    return entry.session_id.clone();
                }
                entry.session_id.clone()
            } else {
                let now_nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                format!(
                    "mr-{}-{}-{}",
                    std::process::id(),
                    now_nanos,
                    self.next_session_seq.fetch_add(1, Ordering::Relaxed)
                )
            }
        };

        let mut rpc_client = cas_client.clone();
        let rtt_started = Instant::now();
        match tokio::time::timeout(
            Duration::from_secs(2),
            rpc_client.renew_session_lease(RenewSessionLeaseRequest {
                session_id: sid.clone(),
            }),
        )
        .await
        {
            Ok(Ok(resp)) => {
                self.record_coordinator_rtt(
                    coordinator_url,
                    rtt_started.elapsed().as_secs_f64() * 1000.0,
                );
                // Strict lock-ordering: inspect channels first, drop before locking session_leases.
                let channel_still_current = {
                    let guard = self.channels.lock().await;
                    guard.get(&key).is_some_and(|(g, _)| *g == channel_gen)
                };
                if !channel_still_current {
                    return String::new();
                }
                let ttl_secs = resp.into_inner().ttl_secs.max(1);
                {
                    let mut leases = self.session_leases.lock().await;
                    leases.insert(
                        coordinator_url.to_string(),
                        CoordinatorSessionLease {
                            session_id: sid.clone(),
                            channel_gen,
                            ttl_secs,
                            last_renewed: Instant::now(),
                        },
                    );
                }
                sid
            }
            Ok(Err(status)) if status.code() == Code::Unimplemented => {
                {
                    let mut unsupported = self
                        .session_lease_unsupported
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    unsupported.insert(coordinator_url.to_string(), channel_gen);
                }
                {
                    let mut leases = self.session_leases.lock().await;
                    leases.remove(coordinator_url);
                }
                String::new()
            }
            Ok(Err(status)) => {
                tracing::debug!(
                    %coordinator_url,
                    %status,
                    "RenewSessionLease failed; proceeding without session lease"
                );
                String::new()
            }
            Err(_) => {
                tracing::debug!(
                    %coordinator_url,
                    "RenewSessionLease timed out; proceeding without session lease"
                );
                String::new()
            }
        }
    }

    async fn renew_due_session_leases(&self) {
        let due: Vec<(String, u64)> = {
            let leases = self.session_leases.lock().await;
            leases
                .iter()
                .filter(|(_, entry)| {
                    entry.last_renewed.elapsed()
                        >= Duration::from_secs((entry.ttl_secs / 3).max(1))
                })
                .map(|(url, entry)| (url.clone(), entry.channel_gen))
                .collect()
        };

        for (url, channel_gen) in due {
            let key = self.channel_cache_key(&url);
            let channel = {
                let guard = self.channels.lock().await;
                guard
                    .get(&key)
                    .filter(|(g, _)| *g == channel_gen)
                    .map(|(_, ch)| ch.clone())
            };
            let Some(channel) = channel else {
                continue;
            };
            let cas_client = CasServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
            let _ = self.ensure_session_lease(&url, channel_gen, &cas_client).await;
        }
    }

    async fn release_all_session_leases(&self) {
        let entries: Vec<(String, u64, String)> = {
            let mut leases = self.session_leases.lock().await;
            leases
                .drain()
                .map(|(url, lease)| (url, lease.channel_gen, lease.session_id))
                .collect()
        };

        for (url, channel_gen, session_id) in entries {
            let key = self.channel_cache_key(&url);
            if session_id.is_empty() {
                continue;
            }
            let channel = {
                let guard = self.channels.lock().await;
                guard
                    .get(&key)
                    .filter(|(g, _)| *g == channel_gen)
                    .map(|(_, ch)| ch.clone())
            };
            let Some(channel) = channel else {
                continue;
            };
            let mut cas_client = CasServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                cas_client.release_session_lease(ReleaseSessionLeaseRequest { session_id }),
            )
            .await;
        }
    }

    fn record_cluster_status(
        &self,
        coordinator_url: &str,
        status: &ClusterStatus,
    ) -> ClusterHostSnapshot {
        let snap = ClusterHostSnapshot::from_status(status);
        if let Ok(mut guard) = self.cluster_host_snapshots.lock() {
            guard.insert(coordinator_url.to_string(), snap.clone());
        }
        snap
    }

    fn cached_usable_cluster_snapshot(&self, coordinator_url: &str) -> Option<ClusterHostSnapshot> {
        let now = Instant::now();
        self.cluster_host_snapshots.lock().ok().and_then(|guard| {
            guard
                .get(coordinator_url)
                .filter(|snap| {
                    let age = snap.fetched_at.elapsed();
                    age < CLUSTER_HOSTS_CACHE_TTL
                        || (age < CLUSTER_HOSTS_STALE_GRACE
                            && snap.retry_after.is_some_and(|until| now < until))
                })
                .cloned()
        })
    }

    async fn resolve_cluster_host_snapshot(
        &self,
        coordinator_url: &str,
    ) -> Option<ClusterHostSnapshot> {
        self.resolve_cluster_host_snapshot_with_timeout(
            coordinator_url,
            CLUSTER_HOSTS_PROBE_TIMEOUT,
        )
        .await
    }

    fn serve_stale_within_grace(&self, coordinator_url: &str) -> Option<ClusterHostSnapshot> {
        self.cluster_host_snapshots
            .lock()
            .ok()
            .and_then(|mut guard| {
                let snap = guard.get_mut(coordinator_url)?;
                if snap.fetched_at.elapsed() < CLUSTER_HOSTS_STALE_GRACE {
                    snap.retry_after =
                        Some(Instant::now() + CLUSTER_HOSTS_PROBE_RETRY_COOLDOWN);
                    Some(snap.clone())
                } else {
                    None
                }
            })
    }

    async fn resolve_cluster_host_snapshot_with_timeout(
        &self,
        coordinator_url: &str,
        probe_timeout: Duration,
    ) -> Option<ClusterHostSnapshot> {
        if let Some(snap) = self.cached_usable_cluster_snapshot(coordinator_url) {
            return Some(snap);
        }

        let coord_lock = {
            let mut map = self
                .cluster_status_in_flight
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            Arc::clone(
                map.entry(coordinator_url.to_string())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _singleflight = coord_lock.lock().await;

        if let Some(snap) = self.cached_usable_cluster_snapshot(coordinator_url) {
            return Some(snap);
        }

        match fetch_cluster_status_for_probe(self, coordinator_url, probe_timeout).await {
            ClusterStatusProbeOutcome::Ok(status) => {
                Some(self.record_cluster_status(coordinator_url, &status))
            }
            ClusterStatusProbeOutcome::TimedOut => {
                let stale = self.serve_stale_within_grace(coordinator_url);
                tracing::debug!(
                    %coordinator_url,
                    timeout_ms = probe_timeout.as_millis() as u64,
                    serving_stale = stale.is_some(),
                    "cluster status probe timed out"
                );
                stale
            }
            ClusterStatusProbeOutcome::TransportError(err) => {
                let stale = self.serve_stale_within_grace(coordinator_url);
                tracing::debug!(
                    %coordinator_url,
                    error = %err,
                    serving_stale = stale.is_some(),
                    "cluster status probe transport failed"
                );
                stale
            }
            ClusterStatusProbeOutcome::NonTransportError(err) => {
                tracing::debug!(
                    %coordinator_url,
                    error = %err,
                    "cluster status probe RPC failed"
                );
                None
            }
        }
    }

    fn pin_base_sysroot_bytes(&self, bundle: &crate::client::sysroot::BaseSysrootBundle) {
        let mut bytes_guard = self
            .base_sysroot_bytes
            .write()
            .unwrap_or_else(|p| p.into_inner());
        bytes_guard.insert(bundle.digest.clone(), Arc::new(bundle.bytes.clone()));
        if let (Some(meta_digest), Some(meta_bytes)) =
            (bundle.metadata_digest.as_ref(), bundle.metadata_bytes.as_ref())
        {
            bytes_guard.insert(meta_digest.clone(), Arc::new(meta_bytes.clone()));
        }
    }

    fn cache_augmented_blob_if_unpinned(&self, digest: String, bytes: Vec<u8>) {
        if self.get_base_sysroot_bytes(&digest).is_none() {
            self.in_memory_blobs
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(digest, Arc::new(bytes));
        }
    }

    async fn get_or_build_base_sysroot_data(
        &self,
        target_triple: &str,
    ) -> Option<Arc<crate::client::sysroot::BaseSysrootCacheData>> {
        let mut guard = self.base_sysroots.lock().await;
        if let Some(cached) = guard.get(target_triple) {
            return cached.clone();
        }
        let target = target_triple.to_string();
        let built = tokio::task::spawn_blocking(move || {
            crate::client::sysroot::build_client_base_sysroot_with_data(&target)
        })
        .await;
        let cached = match built {
            Ok(Ok(data)) => {
                self.pin_base_sysroot_bytes(&data.bundle);
                Some(Arc::new(data))
            }
            Ok(Err(err)) => {
                tracing::debug!(
                    target_triple,
                    error = %err,
                    "failed to build client base sysroot"
                );
                None
            }
            Err(err) => {
                tracing::debug!(
                    target_triple,
                    error = %err,
                    "base sysroot build task failed"
                );
                None
            }
        };
        guard.insert(target_triple.to_string(), cached.clone());
        cached
    }

    async fn get_or_build_base_sysroot(
        &self,
        target_triple: &str,
        min_macos_version: Option<&str>,
    ) -> Option<CachedBaseSysrootMeta> {
        let base_data = self.get_or_build_base_sysroot_data(target_triple).await?;
        if base_data.bundle.metadata.flavor == crate::client::sysroot::SysrootFlavor::Darwin
            && min_macos_version.is_some()
        {
            let (metadata, meta_digest, meta_bytes) =
                crate::client::sysroot::darwin::build_darwin_metadata_override(
                    &base_data,
                    min_macos_version,
                )
                .ok()?;
            self.cache_augmented_blob_if_unpinned(meta_digest.clone(), meta_bytes);
            return Some(CachedBaseSysrootMeta {
                digest: base_data.bundle.digest.clone(),
                byte_len: base_data.bundle.byte_len,
                metadata,
                metadata_digest: Some(meta_digest),
                ext_digest: None,
                ext_byte_len: None,
            });
        }
        Some(CachedBaseSysrootMeta {
            digest: base_data.bundle.digest.clone(),
            byte_len: base_data.bundle.byte_len,
            metadata: base_data.bundle.metadata.clone(),
            metadata_digest: base_data.bundle.metadata_digest.clone(),
            ext_digest: None,
            ext_byte_len: None,
        })
    }

    fn get_base_sysroot_bytes(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        self.base_sysroot_bytes
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(digest)
            .cloned()
    }

    fn get_in_memory_blob_bytes(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        if let Some(bytes) = self.get_base_sysroot_bytes(digest) {
            return Some(bytes);
        }
        self.in_memory_blobs
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(digest)
    }

    fn invalidate_cluster_status(&self, coordinator_url: &str) {
        if let Ok(mut guard) = self.cluster_host_snapshots.lock() {
            guard.remove(coordinator_url);
        }
    }

    fn check_shadow_negative(
        &self,
        coordinator_url: &str,
        macos_digest: &str,
        worker_host_triple: &str,
    ) -> Option<String> {
        let key = (
            coordinator_url.to_string(),
            macos_digest.to_string(),
            worker_host_triple.to_string(),
        );
        let mut guard = self
            .shadow_negative_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some((reason, inserted_at)) = guard.get(&key) {
            if inserted_at.elapsed() < SHADOW_NEGATIVE_CACHE_TTL {
                return Some(reason.clone());
            }
            guard.remove(&key);
        }
        None
    }

    fn record_shadow_negative(
        &self,
        coordinator_url: &str,
        macos_digest: &str,
        worker_host_triple: &str,
        reason: &str,
    ) {
        let key = (
            coordinator_url.to_string(),
            macos_digest.to_string(),
            worker_host_triple.to_string(),
        );
        let mut guard = self
            .shadow_negative_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !guard.contains_key(&key) && guard.len() >= SHADOW_NEGATIVE_CACHE_MAX_ENTRIES {
            guard.retain(|_, (_, ts)| ts.elapsed() < SHADOW_NEGATIVE_CACHE_TTL);
            while guard.len() >= SHADOW_NEGATIVE_CACHE_MAX_ENTRIES {
                let oldest_key = guard
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone());
                let Some(oldest_key) = oldest_key else {
                    break;
                };
                guard.remove(&oldest_key);
            }
        }
        guard.insert(key, (reason.to_string(), Instant::now()));
    }

    fn cached_min_worker_rtt_ms(&self, coordinator_url: &str) -> u64 {
        self.cluster_host_snapshots
            .lock()
            .ok()
            .and_then(|guard| guard.get(coordinator_url).map(|snap| snap.min_worker_rtt_ms))
            .unwrap_or(0)
    }

    fn cached_best_eligible_worker_speed(
        &self,
        coordinator_url: &str,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        require_cgu_sharding: bool,
    ) -> f64 {
        self.cached_usable_cluster_snapshot(coordinator_url)
            .and_then(|snap| {
                snap.best_eligible_worker_speed(req, exclude_worker_id, require_cgu_sharding)
            })
            .unwrap_or(1.0)
    }

    fn is_remote_digest_known(&self, coordinator_url: &str, digest: &str) -> bool {
        if digest.is_empty() {
            return false;
        }
        self.known_remote_digests
            .lock()
            .map(|guard| {
                guard
                    .get(coordinator_url)
                    .is_some_and(|set| set.contains(digest))
            })
            .unwrap_or(false)
    }

    fn mark_remote_digests_known<I: IntoIterator<Item = String>>(
        &self,
        coordinator_url: &str,
        digests: I,
    ) {
        let mut iter = digests.into_iter().filter(|d| !d.is_empty()).peekable();
        if iter.peek().is_none() {
            return;
        }
        if let Ok(mut guard) = self.known_remote_digests.lock() {
            let set = guard.entry(coordinator_url.to_string()).or_default();
            if set.len() >= MAX_KNOWN_REMOTE_DIGESTS_PER_COORDINATOR {
                set.clear();
            }
            for digest in iter {
                if set.len() >= MAX_KNOWN_REMOTE_DIGESTS_PER_COORDINATOR {
                    set.clear();
                }
                set.insert(digest);
            }
        }
    }

    fn forget_remote_digests(&self, coordinator_url: &str, digests: &[String]) {
        if digests.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.known_remote_digests.lock()
            && let Some(set) = guard.get_mut(coordinator_url)
        {
            for digest in digests {
                set.remove(digest);
            }
        }
    }

    fn clear_remote_digests(&self, coordinator_url: &str) {
        if let Ok(mut guard) = self.known_remote_digests.lock() {
            guard.remove(coordinator_url);
        }
    }

    fn is_prepare_action_unsupported(&self, coordinator_url: &str, channel_gen: u64) -> bool {
        self.prepare_action_unsupported
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(coordinator_url)
            .copied()
            == Some(channel_gen)
    }

    fn mark_prepare_action_unsupported(&self, coordinator_url: &str, channel_gen: u64) {
        self.prepare_action_unsupported
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(coordinator_url.to_string(), channel_gen);
    }

    fn is_c_object_cache_unsupported(&self, coordinator_url: &str, channel_gen: u64) -> bool {
        self.c_object_cache_unsupported
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(coordinator_url)
            .copied()
            == Some(channel_gen)
    }

    fn mark_c_object_cache_unsupported(&self, coordinator_url: &str, channel_gen: u64) {
        self.c_object_cache_unsupported
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(coordinator_url.to_string(), channel_gen);
    }

    fn is_build_telemetry_unsupported(&self, coordinator_url: &str, channel_gen: u64) -> bool {
        self.build_telemetry_unsupported
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(coordinator_url)
            .copied()
            == Some(channel_gen)
    }

    fn mark_build_telemetry_unsupported(&self, coordinator_url: &str, channel_gen: u64) {
        self.build_telemetry_unsupported
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(coordinator_url.to_string(), channel_gen);
    }

    fn record_coordinator_rtt(&self, coordinator_url: &str, sample_ms: f64) {
        if !sample_ms.is_finite() || sample_ms < 0.0 || coordinator_url.is_empty() {
            return;
        }
        let sample = sample_ms.clamp(0.0, 60_000.0);
        if let Ok(mut guard) = self.coordinator_rtt_ms.lock() {
            let next = match guard.get(coordinator_url).copied() {
                Some(prev) => 0.75 * prev + 0.25 * sample,
                None => sample,
            };
            guard.insert(coordinator_url.to_string(), next);
        }
    }

    fn preferred_download_zstd_level(&self, coordinator_url: &str) -> u32 {
        if self.wan_zstd_level == 0 {
            return 0;
        }
        if self.wan_rtt_threshold_ms == 0 {
            return self.wan_zstd_level;
        }
        let rtt_ok = self
            .coordinator_rtt_ms
            .lock()
            .ok()
            .and_then(|m| m.get(coordinator_url).copied())
            .is_some_and(|rtt| rtt >= self.wan_rtt_threshold_ms as f64);
        if rtt_ok { self.wan_zstd_level } else { 0 }
    }

    fn clear_sysroot_prewarm_started(&self, coordinator_url: &str, target_triple: &str) {
        let mut guard = self
            .sysroot_prewarm_started
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.remove(&(coordinator_url.to_string(), target_triple.to_string()));
    }

    /// Spawns a single-flight background task that synthesizes and session-pinned
    /// pre-uploads the client's base `ClientVirtualSysroot` bundle when the target
    /// cluster advertises `has_sysroot_lld_worker` (Linux) or `has_darwin_lld_worker` (macOS).
    fn spawn_sysroot_prewarm(
        state: Arc<Self>,
        coordinator_url: String,
        target_triple: String,
    ) {
        if coordinator_url.is_empty()
            || !should_prewarm_sysroot_for_host(std::env::consts::OS, &target_triple)
        {
            return;
        }
        {
            let mut guard = state
                .sysroot_prewarm_started
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if !guard.insert((coordinator_url.clone(), target_triple.clone())) {
                return;
            }
        }
        tokio::spawn(async move {
            let is_darwin = crate::worker::toolchain::is_darwin_target(&target_triple);
            let has_sysroot_lld = state
                .resolve_cluster_host_snapshot(&coordinator_url)
                .await
                .is_some_and(|s| {
                    if is_darwin {
                        s.capabilities.has_darwin_lld_worker
                    } else {
                        s.capabilities.has_sysroot_lld_worker
                    }
                });
            if !has_sysroot_lld {
                state.clear_sysroot_prewarm_started(&coordinator_url, &target_triple);
                return;
            }

            let Some(base_data) = state.get_or_build_base_sysroot_data(&target_triple).await else {
                state.clear_sysroot_prewarm_started(&coordinator_url, &target_triple);
                return;
            };
            let mut candidate_digests = vec![base_data.bundle.digest.clone()];
            if let Some(ref meta_digest) = base_data.bundle.metadata_digest {
                candidate_digests.push(meta_digest.clone());
            }
            let unchecked: Vec<String> = candidate_digests
                .into_iter()
                .filter(|d| !state.is_remote_digest_known(&coordinator_url, d))
                .collect();
            if unchecked.is_empty() {
                return;
            }

            let (channel_gen, channel) = match state.get_or_connect_channel(&coordinator_url).await {
                Ok(ch) => ch,
                Err(err) => {
                    tracing::debug!(
                        %coordinator_url,
                        %target_triple,
                        error = %err,
                        "sysroot prewarm failed to connect coordinator channel"
                    );
                    state.clear_sysroot_prewarm_started(&coordinator_url, &target_triple);
                    return;
                }
            };
            let cas_pool = match state.get_or_connect_cas_pool(&coordinator_url).await {
                Ok(pool) => pool,
                Err(err) => {
                    tracing::debug!(
                        %coordinator_url,
                        %target_triple,
                        error = %err,
                        "sysroot prewarm failed to connect CAS pool"
                    );
                    state.clear_sysroot_prewarm_started(&coordinator_url, &target_triple);
                    return;
                }
            };

            let mut cas_client = CasServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
            let session_id = state
                .ensure_session_lease(&coordinator_url, channel_gen, &cas_client)
                .await;

            let find_started = Instant::now();
            let missing = match cas_client
                .find_missing_blobs(FindMissingBlobsRequest {
                    digests: unchecked.clone(),
                    crates_io_hints: Vec::new(),
                    session_id: session_id.clone(),
                })
                .await
            {
                Ok(resp) => {
                    state.record_coordinator_rtt(
                        &coordinator_url,
                        find_started.elapsed().as_secs_f64() * 1000.0,
                    );
                    resp.into_inner().missing_digests
                }
                Err(status) => {
                    if is_transport_status(&status) {
                        state.evict_channel(&coordinator_url, channel_gen).await;
                    }
                    tracing::debug!(
                        %coordinator_url,
                        %target_triple,
                        %status,
                        "sysroot prewarm FindMissingBlobs failed"
                    );
                    state.clear_sysroot_prewarm_started(&coordinator_url, &target_triple);
                    return;
                }
            };

            if missing.is_empty() {
                state.mark_remote_digests_known(&coordinator_url, unchecked);
                return;
            }

            let empty_paths = HashMap::new();
            let empty_specs = HashMap::new();
            match upload_missing_blobs_from_paths(
                &state,
                &coordinator_url,
                &cas_pool,
                &empty_paths,
                &empty_specs,
                &missing,
                &session_id,
                UploadPriority::Prewarm,
            )
            .await
            {
                Ok(_) => {
                    state.mark_remote_digests_known(&coordinator_url, unchecked);
                }
                Err(UploadError::Transport(status)) => {
                    state
                        .evict_cas_pool(&coordinator_url, cas_pool.channel_gen)
                        .await;
                    tracing::debug!(
                        %coordinator_url,
                        %target_triple,
                        %status,
                        "sysroot prewarm upload failed with transport error"
                    );
                    state.clear_sysroot_prewarm_started(&coordinator_url, &target_triple);
                }
                Err(UploadError::Other(reason)) => {
                    tracing::debug!(
                        %coordinator_url,
                        %target_triple,
                        %reason,
                        "sysroot prewarm upload failed"
                    );
                    state.clear_sysroot_prewarm_started(&coordinator_url, &target_triple);
                }
            }
        });
    }

    fn maybe_auto_prewarm_sysroot(
        state: &Arc<Self>,
        coordinator_url: &str,
        exec_req: &ExecuteRequest,
    ) {
        if !exec_req.omit_output_blobs {
            return;
        }
        let Some(snap) = state.cached_usable_cluster_snapshot(coordinator_url) else {
            return;
        };
        let linux_ok = exec_req.target_triple == exec_req.host_triple
            && exec_req.client_glibc.is_some()
            && snap.capabilities.has_sysroot_lld_worker;
        let darwin_ok = cfg!(target_os = "macos")
            && exec_req.target_triple == "aarch64-apple-darwin"
            && snap.capabilities.has_darwin_lld_worker;
        if linux_ok || darwin_ok {
            DaemonState::spawn_sysroot_prewarm(
                Arc::clone(state),
                coordinator_url.to_string(),
                exec_req.target_triple.clone(),
            );
        }
    }
}

fn should_prewarm_sysroot_for_host(host_os: &str, target_triple: &str) -> bool {
    (host_os == "linux" && target_triple.contains("-linux-gnu"))
        || (host_os == "macos" && target_triple == "aarch64-apple-darwin")
}

struct ConnGuard {
    state: Arc<DaemonState>,
}

impl ConnGuard {
    fn new(state: Arc<DaemonState>) -> Self {
        state.active_conns.fetch_add(1, Ordering::SeqCst);
        *state
            .last_activity
            .lock()
            .expect("daemon last_activity mutex poisoned") = Instant::now();
        Self { state }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        *self
            .state
            .last_activity
            .lock()
            .expect("daemon last_activity mutex poisoned") = Instant::now();
        self.state.active_conns.fetch_sub(1, Ordering::SeqCst);
    }
}

pub async fn run_daemon(
    config: &Config,
    socket_override: Option<&Path>,
    idle_timeout_override: Option<u64>,
) -> anyhow::Result<()> {
    let socket_path = match socket_override {
        Some(p) => p.to_path_buf(),
        None => config.resolved_daemon_socket()?,
    };
    let idle_secs = idle_timeout_override.unwrap_or(config.client.daemon_idle_timeout_secs);
    let idle_timeout = Duration::from_secs(idle_secs);

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = ctrl_c => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
        let _ = shutdown_tx.send(());
    });

    run_daemon_with_shutdown(config, socket_path, idle_timeout, shutdown_rx).await
}

pub async fn run_daemon_with_shutdown(
    config: &Config,
    socket_path: PathBuf,
    idle_timeout: Duration,
    mut shutdown: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let transport = CoordinatorClientTransport::from_client_config(&config.client)?;
    let socket_parent = normalize_socket_parent(&socket_path);
    std::fs::create_dir_all(&socket_parent).with_context(|| {
        format!(
            "failed to create daemon socket parent directory {}",
            socket_parent.display()
        )
    })?;

    if std::fs::symlink_metadata(&socket_path).is_ok() {
        if UnixStream::connect(&socket_path).await.is_ok() {
            anyhow::bail!("daemon already running at {}", socket_path.display());
        }
        match std::fs::remove_file(&socket_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to remove stale daemon socket {}",
                        socket_path.display()
                    )
                });
            }
        }
    }

    let budget = config
        .client
        .max_local_jobs
        .map(|n| n as usize)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        });
    let jobserver = EpochJobserver::new(socket_parent, budget)?;

    let listener = UnixListener::bind(&socket_path).with_context(|| {
        format!(
            "failed to bind daemon Unix socket at {}",
            socket_path.display()
        )
    })?;
    let socket_meta = std::fs::symlink_metadata(&socket_path).with_context(|| {
        format!(
            "failed to inspect daemon Unix socket at {}",
            socket_path.display()
        )
    })?;
    let _socket_guard = SocketFileGuard {
        path: socket_path.clone(),
        dev: socket_meta.dev(),
        ino: socket_meta.ino(),
    };
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).with_context(
        || {
            format!(
                "failed to set permissions on daemon Unix socket {}",
                socket_path.display()
            )
        },
    )?;

    let dag_dir = config.client_dag_dir();
    tokio::task::spawn_blocking(move || {
        let deleted = prune_expired_dag_files(&dag_dir, DAG_PRUNE_MAX_AGE);
        if deleted > 0 {
            tracing::debug!(deleted, "pruned expired client DAG files");
        }
    });

    let staging_dir = config.client_staging_dir();
    let staging_dir_bg = staging_dir.clone();
    tokio::task::spawn_blocking(move || {
        let _ = std::fs::create_dir_all(&staging_dir_bg);
        let _ = sweep_stale_staging_files(&staging_dir_bg);
    });

    let local_speed_score =
        tokio::task::spawn_blocking(crate::worker::runner::measure_cpu_speed_score)
            .await
            .unwrap_or(1.0);

    let (rpc_shutdown_tx, mut rpc_shutdown_rx) = watch::channel(false);
    let direct_cas_ca_pem = transport.ca_cert_pem().map(|b| Arc::new(b.to_vec()));
    let state = Arc::new(DaemonState {
        jobserver,
        hash_cache: Arc::new(FileHashCache::new(FILE_HASH_CACHE_MAX_ENTRIES)),
        probe_cache: ProbeCache::new(PROBE_CACHE_TTL),
        transport,
        channels: Mutex::new(HashMap::new()),
        cas_channels: Mutex::new(HashMap::new()),
        cas_pool_size: config.client.cas_pool_size,
        direct_cas_pool: DirectCasPool::new(
            config.client.direct_fetch,
            config.client.direct_fetch_connect_timeout_ms,
            direct_cas_ca_pem,
        ),
        control_channels: Mutex::new(HashMap::new()),
        next_channel_gen: AtomicU64::new(1),
        active_conns: AtomicUsize::new(0),
        last_activity: std::sync::Mutex::new(Instant::now()),
        rpc_shutdown_tx,
        local_speed_score,
        pending_local_claims: Arc::new(AtomicUsize::new(0)),
        handoff_claims: Arc::new(std::sync::Mutex::new(VecDeque::new())),
        normal_permit_waiters: Arc::new(AtomicUsize::new(0)),
        speculative_notify: Arc::new(Notify::new()),
        known_remote_digests: std::sync::Mutex::new(HashMap::new()),
        cluster_host_snapshots: std::sync::Mutex::new(HashMap::new()),
        cluster_status_in_flight: std::sync::Mutex::new(HashMap::new()),
        crate_times: CrateTimeStore::open(config.client_crate_times_path()),
        learned_env: LearnedEnvStore::open(config.client_learned_env_path()),
        in_flight_uploads: Arc::new(std::sync::Mutex::new(HashMap::new())),
        upload_scheduler: UploadScheduler::new(
            MAX_CONCURRENT_CAS_TRANSFERS,
            MAX_CONCURRENT_BG_C_PUTS,
        ),
        bg_c_put_queue_sem: Arc::new(Semaphore::new(MAX_QUEUED_BG_C_PUTS)),
        bg_c_puts_in_flight: AtomicUsize::new(0),
        bg_c_puts_notify: Notify::new(),
        tree_cache: Arc::new(TreeBundleCache::new(
            TREE_BUNDLE_META_CACHE_MAX_ENTRIES,
            TREE_BUNDLE_BYTE_CACHE_MAX_BYTES,
        )),
        batch_cas_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
        session_leases: Arc::new(Mutex::new(HashMap::new())),
        session_lease_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
        session_lease_in_flight: Arc::new(std::sync::Mutex::new(HashMap::new())),
        next_session_seq: AtomicU64::new(1),
        base_sysroots: Mutex::new(HashMap::new()),
        base_sysroot_bytes: std::sync::RwLock::new(HashMap::new()),
        elf_stub_cache: Arc::new(std::sync::Mutex::new(
            crate::client::sysroot::ElfStubCache::new(),
        )),
        in_memory_blobs: std::sync::RwLock::new(InMemoryBlobCache::default()),
        staging_dir: staging_dir.clone(),
        swept_staging_dirs: std::sync::Mutex::new(HashSet::from([staging_dir])),
        prepare_action_unsupported: std::sync::Mutex::new(HashMap::new()),
        c_object_cache_unsupported: std::sync::Mutex::new(HashMap::new()),
        build_telemetry: Mutex::new(BuildTelemetryAggregator::default()),
        build_telemetry_unsupported: std::sync::Mutex::new(HashMap::new()),
        bg_telemetry_in_flight: AtomicUsize::new(0),
        bg_telemetry_notify: Notify::new(),
        coordinator_rtt_ms: std::sync::Mutex::new(HashMap::new()),
        sysroot_prewarm_started: std::sync::Mutex::new(HashSet::new()),
        wan_rtt_threshold_ms: config.client.wan_rtt_threshold_ms,
        wan_zstd_level: config.client.wan_zstd_level,
        shadow_negative_cache: std::sync::Mutex::new(HashMap::new()),
    });

    let tick_interval = idle_timeout
        .min(Duration::from_secs(1))
        .max(Duration::from_millis(25));
    let mut idle_tick = tokio::time::interval(tick_interval);
    idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut flush_tick = tokio::time::interval(Duration::from_secs(5));
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    flush_tick.tick().await;

    let mut lease_tick = tokio::time::interval(Duration::from_secs(15));
    lease_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    lease_tick.tick().await;
    let lease_renew_in_flight = Arc::new(AtomicBool::new(false));

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let conn_guard = ConnGuard::new(state.clone());
                        let conn_state = state.clone();
                        tokio::spawn(async move {
                            let _guard = conn_guard;
                            if let Err(err) = handle_connection(conn_state, stream).await {
                                tracing::debug!(error = %err, "daemon UDS connection closed");
                            }
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "daemon UDS accept error");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
            _ = &mut shutdown => {
                tracing::info!("daemon received OS shutdown signal");
                break;
            }
            res = rpc_shutdown_rx.changed() => {
                if res.is_err() || *rpc_shutdown_rx.borrow() {
                    tracing::info!("daemon received Shutdown RPC");
                    break;
                }
            }
            _ = idle_tick.tick() => {
                if state.active_conns.load(Ordering::SeqCst) == 0 {
                    let due_implicit = {
                        let mut guard = state.build_telemetry.lock().await;
                        guard.reap_stale_explicit_builds(EXPLICIT_BUILD_STALE_TIMEOUT);
                        guard.drain_idle_implicit_builds(IMPLICIT_BUILD_IDLE_FLUSH_TIMEOUT)
                    };
                    for build in due_implicit {
                        state.bg_telemetry_in_flight.fetch_add(1, Ordering::AcqRel);
                        let bg_state = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _guard = BgTelemetryInFlightGuard {
                                state: Arc::clone(&bg_state),
                            };
                            flush_implicit_build(&bg_state, build).await;
                        });
                    }
                    if state.bg_c_puts_in_flight.load(Ordering::Acquire) == 0
                        && state.bg_telemetry_in_flight.load(Ordering::Acquire) == 0
                    {
                        let elapsed = state
                            .last_activity
                            .lock()
                            .expect("daemon last_activity mutex poisoned")
                            .elapsed();
                        if elapsed >= idle_timeout {
                            tracing::info!(?idle_timeout, "daemon idle timeout reached; shutting down");
                            break;
                        }
                    }
                }
            }
            _ = flush_tick.tick() => {
                let ct = Arc::clone(&state.crate_times);
                let le = Arc::clone(&state.learned_env);
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = ct.flush_if_dirty();
                    let _ = le.flush_if_dirty();
                })
                .await;
            }
            _ = lease_tick.tick() => {
                let last_elapsed = state
                    .last_activity
                    .lock()
                    .expect("daemon last_activity mutex poisoned")
                    .elapsed();
                if (state.active_conns.load(Ordering::SeqCst) > 0
                    || state.bg_c_puts_in_flight.load(Ordering::Acquire) > 0
                    || last_elapsed < Duration::from_secs(60))
                    && lease_renew_in_flight
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    struct LeaseRenewResetGuard(Arc<AtomicBool>);
                    impl Drop for LeaseRenewResetGuard {
                        fn drop(&mut self) {
                            self.0.store(false, Ordering::Release);
                        }
                    }
                    let renew_state = Arc::clone(&state);
                    let flag_guard = LeaseRenewResetGuard(Arc::clone(&lease_renew_in_flight));
                    tokio::spawn(async move {
                        let _guard = flag_guard;
                        renew_state.renew_due_session_leases().await;
                    });
                }
            }
        }
    }

    state
        .drain_background_c_puts(BG_C_PUT_SHUTDOWN_DRAIN_TIMEOUT)
        .await;

    flush_all_pending_telemetry_and_drain(&state, BUILD_TELEMETRY_SHUTDOWN_DRAIN_TIMEOUT).await;

    state.release_all_session_leases().await;

    let ct = Arc::clone(&state.crate_times);
    let le = Arc::clone(&state.learned_env);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = ct.flush_if_dirty();
        let _ = le.flush_if_dirty();
    })
    .await;

    Ok(())
}

async fn serve_granted_local_permit(
    lease: JobserverLease,
    read_half: &mut OwnedReadHalf,
    write_half: &mut OwnedWriteHalf,
) -> anyhow::Result<()> {
    let fifo_path = lease.fifo_path().to_path_buf();
    if write_json_frame(write_half, &DaemonResponse::LocalPermitGranted { fifo_path })
        .await
        .is_err()
    {
        // Dropping `lease` calls `release_abnormal` if UDS write fails.
        return Ok(());
    }

    match read_json_frame_opt::<_, DaemonRequest>(read_half).await {
        Ok(Some(DaemonRequest::ReleaseLocalPermit { signal_killed })) => {
            if signal_killed {
                lease.release_abnormal();
            } else {
                lease.release_normal();
            }
            let _ = write_json_frame(write_half, &DaemonResponse::LocalPermitReleased).await;
        }
        Ok(Some(other)) => {
            lease.release_abnormal();
            let _ = write_json_frame(
                write_half,
                &DaemonResponse::Error {
                    message: format!("unexpected request while holding local permit: {other:?}"),
                },
            )
            .await;
        }
        Ok(None) | Err(_) => {
            lease.release_abnormal();
        }
    }
    Ok(())
}

async fn handle_connection(state: Arc<DaemonState>, stream: UnixStream) -> anyhow::Result<()> {
    let (mut read_half, mut write_half) = stream.into_split();
    let Some(req) = read_json_frame_opt::<_, DaemonRequest>(&mut read_half).await? else {
        return Ok(());
    };

    match req {
        DaemonRequest::AcquireLocalPermit => {
            let mut notify_on_release =
                SpeculativeNotifyOnDrop::new(Arc::clone(&state.speculative_notify));
            let lease = {
                let _waiter_guard = NormalWaiterGuard::new(
                    Arc::clone(&state.normal_permit_waiters),
                    Arc::clone(&state.speculative_notify),
                );
                tokio::select! {
                    biased;
                    () = wait_for_uds_eof(&mut read_half) => {
                        return Ok(());
                    }
                    res = state.jobserver.acquire() => {
                        match res {
                            Ok(lease) => {
                                state.consume_handoff_claim();
                                lease
                            }
                            Err(err) => {
                                let _ = write_json_frame(
                                    &mut write_half,
                                    &DaemonResponse::Error {
                                        message: format!("failed to acquire local jobserver permit: {err:#}"),
                                    },
                                )
                                .await;
                                return Ok(());
                            }
                        }
                    }
                }
            };
            notify_on_release.arm();
            serve_granted_local_permit(lease, &mut read_half, &mut write_half).await?;
        }

        DaemonRequest::AcquireSpeculativePermit => {
            let mut notify_on_release =
                SpeculativeNotifyOnDrop::new(Arc::clone(&state.speculative_notify));
            let lease = loop {
                let notified = state.speculative_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                state.expire_stale_handoff_claims();

                if state.normal_permit_waiters.load(Ordering::Acquire) == 0 {
                    let reserve = state.pending_local_claims.load(Ordering::Acquire);
                    match state.jobserver.try_acquire(reserve) {
                        Ok(Some(lease)) => break lease,
                        Ok(None) => {}
                        Err(err) => {
                            let _ = write_json_frame(
                                &mut write_half,
                                &DaemonResponse::Error {
                                    message: format!(
                                        "failed to acquire speculative jobserver permit: {err:#}"
                                    ),
                                },
                            )
                            .await;
                            return Ok(());
                        }
                    }
                }

                tokio::select! {
                    biased;
                    () = wait_for_uds_eof(&mut read_half) => return Ok(()),
                    () = &mut notified => continue,
                    () = tokio::time::sleep(Duration::from_millis(50)) => continue,
                }
            };
            notify_on_release.arm();
            serve_granted_local_permit(lease, &mut read_half, &mut write_half).await?;
        }

        DaemonRequest::ReleaseLocalPermit { .. } => {
            write_json_frame(
                &mut write_half,
                &DaemonResponse::Error {
                    message: "ReleaseLocalPermit sent without AcquireLocalPermit".to_string(),
                },
            )
            .await?;
        }

        DaemonRequest::ProbeDriver {
            rustc_path,
            cwd,
            client_env,
        } => {
            let toolchain = state
                .probe_cache
                .probe_driver(&rustc_path, &cwd, &client_env)
                .await;
            let glibc_state = state.clone();
            let glibc = tokio::task::spawn_blocking(move || {
                glibc_state
                    .probe_cache
                    .cached_glibc()
                    .map(|g| (g.major, g.minor))
            })
            .await
            .ok()
            .flatten();
            write_json_frame(
                &mut write_half,
                &DaemonResponse::ProbeResult { toolchain, glibc },
            )
            .await?;
        }

        DaemonRequest::HashFiles { paths } => {
            let hash_cache = state.hash_cache.clone();
            let digests = tokio::task::spawn_blocking(move || {
                paths
                    .into_iter()
                    .map(|path| hash_cache.hash_file(&path).ok())
                    .collect::<Vec<Option<String>>>()
            })
            .await
            .context("HashFiles blocking task failed")?;
            write_json_frame(&mut write_half, &DaemonResponse::HashedFiles { digests }).await?;
        }

        DaemonRequest::InspectDepFiles { paths } => {
            let hash_cache = state.hash_cache.clone();
            let entries = tokio::task::spawn_blocking(move || {
                paths
                    .into_iter()
                    .map(|path| hash_cache.inspect_dep_file(&path).ok())
                    .collect::<Vec<Option<DepFileInfo>>>()
            })
            .await
            .context("InspectDepFiles blocking task failed")?;
            write_json_frame(
                &mut write_half,
                &DaemonResponse::InspectedDepFiles { entries },
            )
            .await?;
        }

        DaemonRequest::ExecuteRemote {
            coordinator_url,
            request,
            input_blob_paths,
            tree_bundle_specs,
            stub_input_paths,
            colocated_worker,
            crate_time_key,
            output_staging_dir,
        } => {
            let mut exec_req = match ExecuteRequest::decode(request.prost_bytes.as_slice()) {
                Ok(r) => r,
                Err(err) => {
                    write_json_frame(
                        &mut write_half,
                        &DaemonResponse::Error {
                            message: format!("invalid ExecuteRequest protobuf: {err}"),
                        },
                    )
                    .await?;
                    return Ok(());
                }
            };
            DaemonState::maybe_auto_prewarm_sysroot(&state, &coordinator_url, &exec_req);
            let best_speed =
                state.cached_best_eligible_worker_speed(&coordinator_url, &exec_req, None, false);
            let estimated_duration_ms = crate_time_key
                .as_deref()
                .and_then(|k| state.crate_times.estimate_wall_ms(k, best_speed))
                .unwrap_or(0);
            let min_worker_rtt_ms = state.cached_min_worker_rtt_ms(&coordinator_url);
            exec_req.estimated_duration_ms = estimated_duration_ms;
            if (estimated_duration_ms > 0 || min_worker_rtt_ms > 0)
                && write_json_frame(
                    &mut write_half,
                    &DaemonResponse::ExecuteRemoteEstimate {
                        estimated_duration_ms,
                        min_worker_rtt_ms,
                    },
                )
                .await
                .is_err()
            {
                return Ok(());
            }
            let local_claim = if colocated_worker {
                exec_req.local_idle_slots = 0;
                exec_req.local_speed_score = 0.0;
                None
            } else if exec_req.prefer_remote_queue {
                exec_req.local_idle_slots = 0;
                exec_req.local_speed_score = state.local_speed_score;
                None
            } else if let Some((claim, slots)) = state.try_claim_local_slot() {
                exec_req.local_idle_slots = slots;
                exec_req.local_speed_score = state.local_speed_score;
                Some(claim)
            } else {
                exec_req.local_idle_slots = 0;
                exec_req.local_speed_score = state.local_speed_score;
                None
            };
            let action_key = compute_action_key(&exec_req);

            enum SelectOutcome {
                Cancelled,
                Finished(Box<RemotePipelineOutcome>),
            }

            let (event_tx, mut event_rx) = mpsc::channel::<ExecuteRemoteStreamEvent>(8);
            let mut event_closed = false;
            let effective_staging_dir = output_staging_dir.map(|req_dir| {
                let dir = if req_dir.is_absolute() && std::fs::create_dir_all(&req_dir).is_ok() {
                    req_dir
                } else {
                    state.staging_dir.clone()
                };
                maybe_sweep_staging_dir(&state, &dir);
                dir
            });
            let staged_tracker = SharedStagedTracker::new();
            let _staged_guard = StagedFilesGuard {
                tracker: staged_tracker.clone(),
            };
            let staging_target = effective_staging_dir
                .as_deref()
                .map(|dir| (dir, &staged_tracker));
            let pipeline_fut = execute_remote_pipeline(
                &state,
                &coordinator_url,
                exec_req,
                &action_key,
                &input_blob_paths,
                &tree_bundle_specs,
                &stub_input_paths,
                local_claim,
                Some(event_tx),
                staging_target,
            );
            tokio::pin!(pipeline_fut);

            let selected = loop {
                tokio::select! {
                    biased;
                    () = wait_for_uds_eof(&mut read_half) => break SelectOutcome::Cancelled,
                    res = &mut pipeline_fut => break SelectOutcome::Finished(Box::new(res)),
                    msg = event_rx.recv(), if !event_closed => match msg {
                        Some(ExecuteRemoteStreamEvent::PipelinedMetadata(pm)) => {
                            let resp = DaemonResponse::ExecuteRemotePipelinedMetadata {
                                rel_path: pm.rel_path,
                                digest: pm.digest.clone(),
                                size_bytes: pm.size_bytes,
                                json_artifact_line: pm.json_artifact_line,
                                is_stub: pm.is_stub,
                            };
                            if write_json_frame(&mut write_half, &resp).await.is_err() {
                                return Ok(());
                            }
                            if !pm.is_stub {
                                let mut single_blob = HashMap::with_capacity(1);
                                single_blob.insert(pm.digest, pm.data);
                                if write_binary_blobs(&mut write_half, &single_blob).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                        Some(ExecuteRemoteStreamEvent::SlowSpillover) => {
                            if write_json_frame(&mut write_half, &DaemonResponse::ExecuteRemoteSpillover)
                                .await
                                .is_err()
                            {
                                return Ok(());
                            }
                        }
                        Some(ExecuteRemoteStreamEvent::EstimatedDuration {
                            estimated_duration_ms,
                            min_worker_rtt_ms,
                        }) => {
                            if write_json_frame(
                                &mut write_half,
                                &DaemonResponse::ExecuteRemoteEstimate {
                                    estimated_duration_ms,
                                    min_worker_rtt_ms,
                                },
                            )
                            .await
                            .is_err()
                            {
                                return Ok(());
                            }
                        }
                        Some(ExecuteRemoteStreamEvent::ShardedAccepted) => {
                            if write_json_frame(
                                &mut write_half,
                                &DaemonResponse::ExecuteRemoteShardedAccepted,
                            )
                            .await
                            .is_err()
                            {
                                return Ok(());
                            }
                        }
                        None => {
                            event_closed = true;
                        }
                    }
                }
            };

            let outcome = match selected {
                SelectOutcome::Cancelled => {
                    tracing::debug!(%action_key, "UDS disconnected during ExecuteRemote; gRPC stream cancelled");
                    return Ok(());
                }
                SelectOutcome::Finished(outcome) => *outcome,
            };
            match outcome {
                RemotePipelineOutcome::Completed {
                    result,
                    output_blobs,
                    staged_output_files,
                    from_action_cache,
                    remote_duration_ms,
                    was_sharded,
                    executed_speed_score,
                    stats,
                } => {
                    if !from_action_cache
                        && !was_sharded
                        && result.exit_code == 0
                        && remote_duration_ms >= CRATE_TIME_MIN_SAMPLE_MS
                        && let Some(ref key) = crate_time_key
                    {
                        state.crate_times.record_normalized(
                            key,
                            remote_duration_ms,
                            executed_speed_score,
                        );
                    }
                    let has_staged_files = !staged_output_files.is_empty();
                    let output_blob_count = u32::try_from(output_blobs.len())
                        .context("output blob count exceeds u32::MAX")?;
                    let resp = DaemonResponse::ExecuteRemoteResult {
                        outcome: RemoteDaemonOutcomeWire::Completed {
                            result: SerializedActionResult {
                                prost_bytes: result.encode_to_vec(),
                            },
                            output_blob_count,
                            staged_output_files,
                            from_action_cache,
                            was_sharded,
                            stats,
                        },
                    };
                    write_json_frame(&mut write_half, &resp).await?;
                    if output_blob_count > 0 {
                        write_binary_blobs(&mut write_half, &output_blobs).await?;
                    }
                    if has_staged_files {
                        wait_for_uds_eof(&mut read_half).await;
                    }
                }
                RemotePipelineOutcome::Fallback {
                    reason,
                    retry_without_tree_bundles,
                    missing_native_libs,
                    stats,
                } => {
                    let resp = DaemonResponse::ExecuteRemoteResult {
                        outcome: RemoteDaemonOutcomeWire::Fallback {
                            reason,
                            retry_without_tree_bundles,
                            missing_native_libs,
                            stats,
                        },
                    };
                    write_json_frame(&mut write_half, &resp).await?;
                }
                RemotePipelineOutcome::MissingStubs {
                    missing_stubs,
                    stats,
                } => {
                    let resp = DaemonResponse::ExecuteRemoteResult {
                        outcome: RemoteDaemonOutcomeWire::MissingStubs {
                            missing_stubs,
                            stats,
                        },
                    };
                    write_json_frame(&mut write_half, &resp).await?;
                }
            }
        }

        DaemonRequest::ExecuteShards {
            coordinator_url,
            request,
            input_blob_paths,
            tree_bundle_specs,
            stub_input_paths,
            crate_time_key,
            exclude_worker_id,
            max_remote_shards,
            explicit_codegen_units,
            inject_lto_off,
            remap_overrides,
        } => {
            let mut exec_req = match ExecuteRequest::decode(request.prost_bytes.as_slice()) {
                Ok(r) => r,
                Err(err) => {
                    write_json_frame(
                        &mut write_half,
                        &DaemonResponse::Error {
                            message: format!("invalid ExecuteRequest protobuf: {err}"),
                        },
                    )
                    .await?;
                    return Ok(());
                }
            };
            DaemonState::maybe_auto_prewarm_sysroot(&state, &coordinator_url, &exec_req);
            let best_speed = state.cached_best_eligible_worker_speed(
                &coordinator_url,
                &exec_req,
                exclude_worker_id.as_deref(),
                true,
            );
            let estimated_duration_ms = crate_time_key
                .as_deref()
                .and_then(|k| state.crate_times.estimate_wall_ms(k, best_speed))
                .unwrap_or(0);
            exec_req.estimated_duration_ms = estimated_duration_ms;
            exec_req.local_speed_score = state.local_speed_score;

            tokio::select! {
                biased;
                () = wait_for_uds_eof(&mut read_half) => {
                    tracing::debug!("UDS disconnected during ExecuteShards; gRPC stream cancelled");
                    return Ok(());
                }
                res = run_execute_shards_uds(
                    &state,
                    &coordinator_url,
                    exec_req,
                    &input_blob_paths,
                    &tree_bundle_specs,
                    &stub_input_paths,
                    exclude_worker_id,
                    max_remote_shards,
                    explicit_codegen_units,
                    inject_lto_off,
                    remap_overrides,
                    &mut write_half,
                ) => {
                    res?;
                }
            }
        }

        DaemonRequest::HydrateStubs {
            coordinator_url,
            targets,
        } => {
            if targets.is_empty() {
                write_json_frame(
                    &mut write_half,
                    &DaemonResponse::HydrateStubsResult {
                        outcome: HydrateOutcome::Ok {
                            hydrated_count: 0,
                            hydrated_bytes: 0,
                        },
                    },
                )
                .await?;
                return Ok(());
            }

            let staged_tracker = SharedStagedTracker::new();
            let _staged_guard = StagedFilesGuard {
                tracker: staged_tracker.clone(),
            };
            let hydrate_fut = async {
                let cas_pool = state.get_or_connect_cas_pool(&coordinator_url).await?;
                let batch_unsupported = {
                    let map = state
                        .batch_cas_unsupported
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    map.get(&coordinator_url).copied() == Some(cas_pool.channel_gen)
                };
                match hydrate_targets_via_cas(
                    &cas_pool,
                    batch_unsupported,
                    &state.staging_dir,
                    Some(&staged_tracker),
                    &targets,
                    state.preferred_download_zstd_level(&coordinator_url),
                )
                .await
                {
                    Ok((outcome, newly_unsupported)) => {
                        if newly_unsupported {
                            let mut map = state
                                .batch_cas_unsupported
                                .lock()
                                .unwrap_or_else(|p| p.into_inner());
                            map.insert(coordinator_url.clone(), cas_pool.channel_gen);
                        }
                        if let HydrateOutcome::MissingBlobs { ref missing_digests } = outcome {
                            state.forget_remote_digests(&coordinator_url, missing_digests);
                        }
                        Ok(outcome)
                    }
                    Err(OutputDownloadError::Transport(status)) => {
                        state
                            .evict_cas_pool(&coordinator_url, cas_pool.channel_gen)
                            .await;
                        Err(anyhow::Error::from(status))
                    }
                    Err(OutputDownloadError::NotFound(digest)) => {
                        state.forget_remote_digests(
                            &coordinator_url,
                            std::slice::from_ref(&digest),
                        );
                        Ok(HydrateOutcome::MissingBlobs {
                            missing_digests: vec![digest],
                        })
                    }
                    Err(OutputDownloadError::Other(err)) => Err(err),
                }
            };

            tokio::select! {
                biased;
                () = wait_for_uds_eof(&mut read_half) => {
                    tracing::debug!("UDS disconnected during HydrateStubs; hydration cancelled");
                    return Ok(());
                }
                res = hydrate_fut => {
                    match res {
                        Ok(outcome) => {
                            write_json_frame(
                                &mut write_half,
                                &DaemonResponse::HydrateStubsResult { outcome },
                            )
                            .await?;
                        }
                        Err(err) => {
                            write_json_frame(
                                &mut write_half,
                                &DaemonResponse::Error {
                                    message: format!("HydrateStubs failed: {err:#}"),
                                },
                            )
                            .await?;
                        }
                    }
                }
            }
        }

        DaemonRequest::RecordCrateTime { key, duration_ms } => {
            state
                .crate_times
                .record_normalized(&key, duration_ms, state.local_speed_score);
            write_json_frame(&mut write_half, &DaemonResponse::CrateTimeRecorded).await?;
        }

        DaemonRequest::GetLearnedEnv { key } => {
            let keys = state.learned_env.get_keys(&key);
            write_json_frame(&mut write_half, &DaemonResponse::LearnedEnv { keys }).await?;
        }

        DaemonRequest::RecordLearnedEnv { key, keys } => {
            state.learned_env.record_keys(&key, &keys);
            write_json_frame(&mut write_half, &DaemonResponse::LearnedEnvRecorded).await?;
        }

        DaemonRequest::GetClusterStatus {
            coordinator_url,
            host_triple,
            timeout_ms,
        } => {
            let prost_bytes = match fetch_cluster_status_once_or_retry(
                &state,
                &coordinator_url,
                host_triple,
                Duration::from_millis(timeout_ms),
            )
            .await
            {
                ClusterStatusProbeOutcome::Ok(status) => {
                    let _ = state.record_cluster_status(&coordinator_url, &status);
                    Some(status.encode_to_vec())
                }
                ClusterStatusProbeOutcome::TimedOut => {
                    tracing::debug!(
                        %coordinator_url,
                        timeout_ms,
                        "GetClusterStatus timed out"
                    );
                    None
                }
                ClusterStatusProbeOutcome::TransportError(err)
                | ClusterStatusProbeOutcome::NonTransportError(err) => {
                    tracing::debug!(
                        %coordinator_url,
                        error = %err,
                        "GetClusterStatus RPC failed"
                    );
                    None
                }
            };

            write_json_frame(
                &mut write_half,
                &DaemonResponse::ClusterStatusResult { prost_bytes },
            )
            .await?;
        }

        DaemonRequest::HasMatchingHostWorker {
            coordinator_url,
            host_triple,
        } => {
            let (has_worker, probe_unavailable) = match state
                .resolve_cluster_host_snapshot(&coordinator_url)
                .await
            {
                Some(snap) => (snap.matches(&host_triple), false),
                None => (false, true),
            };
            write_json_frame(
                &mut write_half,
                &DaemonResponse::MatchingHostWorker {
                    has_worker,
                    probe_unavailable,
                },
            )
            .await?;
        }

        DaemonRequest::ResolveShadowHost {
            coordinator_url,
            rustc_release,
            commit_hash,
            llvm_version,
            target_triple,
            require_darwin_lld,
        } => {
            let (worker_host_triple, min_native_linking_glibc, probe_unavailable) = match state
                .resolve_cluster_host_snapshot(&coordinator_url)
                .await
            {
                Some(snap) => match crate::client::shadow::select_shadow_worker_host_for_link(
                    &snap.workers,
                    &rustc_release,
                    &commit_hash,
                    &llvm_version,
                    &target_triple,
                    require_darwin_lld,
                ) {
                    Some(sel) => (
                        Some(sel.worker_host_triple),
                        Some(sel.min_native_linking_glibc),
                        false,
                    ),
                    None => (None, None, false),
                },
                None => (None, None, true),
            };
            write_json_frame(
                &mut write_half,
                &DaemonResponse::ShadowHost {
                    worker_host_triple,
                    min_native_linking_glibc,
                    probe_unavailable,
                },
            )
            .await?;
        }

        DaemonRequest::CheckShadowNegative {
            coordinator_url,
            macos_digest,
            worker_host_triple,
        } => {
            let reason = state.check_shadow_negative(
                &coordinator_url,
                &macos_digest,
                &worker_host_triple,
            );
            write_json_frame(
                &mut write_half,
                &DaemonResponse::ShadowNegative {
                    is_negative: reason.is_some(),
                    reason,
                },
            )
            .await?;
        }

        DaemonRequest::RecordShadowNegative {
            coordinator_url,
            macos_digest,
            worker_host_triple,
            reason,
        } => {
            state.record_shadow_negative(
                &coordinator_url,
                &macos_digest,
                &worker_host_triple,
                &reason,
            );
            write_json_frame(&mut write_half, &DaemonResponse::Ack).await?;
        }

        DaemonRequest::HasTreeBundleWorker { coordinator_url } => {
            let (caps, probe_unavailable) = match state
                .resolve_cluster_host_snapshot(&coordinator_url)
                .await
            {
                Some(snap) => (snap.capabilities, false),
                None => (ClusterCapabilities::default(), true),
            };
            write_json_frame(
                &mut write_half,
                &DaemonResponse::TreeBundleWorker {
                    supported: caps.has_tree_bundle_worker,
                    supports_crates_io_fetch: caps.supports_crates_io_fetch,
                    has_native_linking_worker: caps.has_native_linking_worker,
                    has_sysroot_lld_worker: caps.has_sysroot_lld_worker,
                    has_darwin_lld_worker: caps.has_darwin_lld_worker,
                    min_native_linking_glibc: caps.min_native_linking_glibc,
                    has_manifest_dir_mount_worker: caps.has_manifest_dir_mount_worker,
                    has_workspace_layout_worker: caps.has_workspace_layout_worker,
                    probe_unavailable,
                },
            )
            .await?;
        }

        DaemonRequest::InvalidateClusterStatus { coordinator_url } => {
            state.invalidate_cluster_status(&coordinator_url);
            write_json_frame(&mut write_half, &DaemonResponse::ClusterStatusInvalidated).await?;
        }

        DaemonRequest::PackTreeBundle {
            root,
            exclusions,
            track_rel_path,
            max_bytes,
        } => {
            let tree_cache = Arc::clone(&state.tree_cache);
            let packed_res = tokio::task::spawn_blocking(move || {
                pack_tree_bundle_with_cache(
                    &tree_cache,
                    &root,
                    &exclusions,
                    track_rel_path.as_deref(),
                    max_bytes,
                )
            })
            .await
            .context("PackTreeBundle blocking task failed")?;
            match packed_res {
                Ok(result) => {
                    write_json_frame(
                        &mut write_half,
                        &DaemonResponse::PackedTreeBundle { result },
                    )
                    .await?;
                }
                Err(err) => {
                    write_json_frame(
                        &mut write_half,
                        &DaemonResponse::Error {
                            message: format!("PackTreeBundle failed: {err:#}"),
                        },
                    )
                    .await?;
                }
            }
        }

        DaemonRequest::GetBaseSysroot {
            target_triple,
            min_macos_version,
        } => {
            let result = state
                .get_or_build_base_sysroot(&target_triple, min_macos_version.as_deref())
                .await;
            write_json_frame(&mut write_half, &DaemonResponse::BaseSysroot { result }).await?;
        }

        DaemonRequest::BuildAugmentedSysroot {
            target_triple,
            external_search_dirs,
            external_framework_search_dirs,
            in_target_native_dirs,
            libs,
            allow_external_dylibs,
            max_external_static_bytes,
            min_macos_version,
        } => {
            let result = match state.get_or_build_base_sysroot_data(&target_triple).await {
                None => Err("client base sysroot unavailable".to_string()),
                Some(base_data) => {
                    let stub_cache = Arc::clone(&state.elf_stub_cache);
                    match tokio::task::spawn_blocking(move || {
                        let req = crate::client::sysroot::AugmentedSysrootRequest {
                            external_search_dirs: &external_search_dirs,
                            external_framework_search_dirs: &external_framework_search_dirs,
                            in_target_native_dirs: &in_target_native_dirs,
                            libs: &libs,
                            allow_external_dylibs,
                            max_external_static_bytes,
                            min_macos_version: min_macos_version.as_deref(),
                        };
                        let mut guard = stub_cache.lock().unwrap_or_else(|p| p.into_inner());
                        crate::client::sysroot::build_augmented_sysroot(
                            &base_data,
                            &req,
                            &mut guard,
                        )
                        .map_err(|e| e.to_string())
                    })
                    .await
                    {
                        Ok(Ok(bundle)) => {
                            state.cache_augmented_blob_if_unpinned(
                                bundle.digest.clone(),
                                bundle.bytes,
                            );
                            if let (Some(md), Some(mb)) =
                                (bundle.metadata_digest.as_ref(), bundle.metadata_bytes)
                            {
                                state.cache_augmented_blob_if_unpinned(md.clone(), mb);
                            }
                            if let (Some(ed), Some(eb)) =
                                (bundle.ext_digest.as_ref(), bundle.ext_bytes)
                            {
                                state.cache_augmented_blob_if_unpinned(ed.clone(), eb);
                            }
                            Ok(CachedBaseSysrootMeta {
                                digest: bundle.digest,
                                byte_len: bundle.byte_len,
                                metadata: bundle.metadata,
                                metadata_digest: bundle.metadata_digest,
                                ext_digest: bundle.ext_digest,
                                ext_byte_len: bundle.ext_byte_len,
                            })
                        }
                        Ok(Err(msg)) => Err(msg),
                        Err(err) => Err(format!("augmented sysroot build task failed: {err}")),
                    }
                }
            };
            write_json_frame(&mut write_half, &DaemonResponse::AugmentedSysroot { result }).await?;
        }

        DaemonRequest::CollectInTargetNativeStubs { dir } => {
            let stub_cache = Arc::clone(&state.elf_stub_cache);
            let result = match tokio::task::spawn_blocking(move || {
                let mut guard = stub_cache.lock().unwrap_or_else(|p| p.into_inner());
                crate::client::sysroot::collect_in_target_native_so_entries(&dir, &mut guard)
                    .map_err(|e| format!("{e:#}"))
            })
            .await
            {
                Ok(Ok(entries)) => {
                    let mut metas = Vec::with_capacity(entries.len());
                    let mut blobs = state
                        .in_memory_blobs
                        .write()
                        .unwrap_or_else(|p| p.into_inner());
                    for entry in entries {
                        match entry {
                            crate::client::sysroot::InTargetNativeEntry::StubBytes {
                                filename,
                                digest,
                                bytes,
                            } => {
                                blobs.insert(digest.clone(), Arc::new(bytes));
                                metas.push(InTargetNativeStubMeta::Stub { filename, digest });
                            }
                            crate::client::sysroot::InTargetNativeEntry::Symlink {
                                filename,
                                target,
                            } => {
                                metas.push(InTargetNativeStubMeta::Symlink { filename, target });
                            }
                        }
                    }
                    Ok(metas)
                }
                Ok(Err(msg)) => Err(msg),
                Err(err) => Err(format!("collect in-target native stubs task failed: {err}")),
            };
            write_json_frame(
                &mut write_half,
                &DaemonResponse::InTargetNativeStubs { result },
            )
            .await?;
        }

        DaemonRequest::PrewarmSysroot {
            coordinator_url,
            target_triple,
        } => {
            DaemonState::spawn_sysroot_prewarm(Arc::clone(&state), coordinator_url, target_triple);
            write_json_frame(&mut write_half, &DaemonResponse::PrewarmSysrootAck).await?;
        }

        DaemonRequest::GetCObject {
            coordinator_url,
            cache_key,
            staging_dir,
        } => {
            let effective_staging_dir =
                if staging_dir.is_absolute() && std::fs::create_dir_all(&staging_dir).is_ok() {
                    staging_dir
                } else {
                    state.staging_dir.clone()
                };
            maybe_sweep_staging_dir(&state, &effective_staging_dir);
            let staged_tracker = SharedStagedTracker::new();
            let _staged_guard = StagedFilesGuard {
                tracker: staged_tracker.clone(),
            };

            let resp = tokio::select! {
                biased;
                () = wait_for_uds_eof(&mut read_half) => {
                    tracing::debug!("UDS disconnected during GetCObject; request cancelled");
                    return Ok(());
                }
                resp = handle_get_c_object(
                    &state,
                    &coordinator_url,
                    &cache_key,
                    &effective_staging_dir,
                    &staged_tracker,
                ) => resp,
            };

            let is_hit = matches!(resp, DaemonResponse::CObjectHit { .. });
            write_json_frame(&mut write_half, &resp).await?;
            if is_hit {
                wait_for_uds_eof(&mut read_half).await;
            }
        }

        DaemonRequest::PutCObject {
            coordinator_url,
            cache_key,
            exit_code,
            stdout,
            stderr,
            object_path,
            rel_path,
            async_mode,
        } => {
            let resp = if async_mode {
                enqueue_async_put_c_object(
                    &state,
                    coordinator_url,
                    cache_key,
                    exit_code,
                    stdout,
                    stderr,
                    object_path,
                    rel_path,
                )
                .await
            } else {
                handle_put_c_object(
                    &state,
                    &coordinator_url,
                    cache_key,
                    exit_code,
                    stdout,
                    stderr,
                    object_path,
                    rel_path,
                )
                .await
            };
            write_json_frame(&mut write_half, &resp).await?;
        }

        DaemonRequest::StartBuild {
            build_id,
            coordinator_url,
            workspace_dir,
            repo,
            branch,
            commit_sha,
            command,
            source,
            started_at_unix_ms,
            local_cores,
        } => {
            {
                let mut guard = state.build_telemetry.lock().await;
                guard.start_build(
                    build_id,
                    coordinator_url,
                    workspace_dir,
                    repo,
                    branch,
                    commit_sha,
                    command,
                    source,
                    started_at_unix_ms,
                    local_cores,
                );
            }
            write_json_frame(&mut write_half, &DaemonResponse::Ack).await?;
        }

        DaemonRequest::RecordCrateSpan {
            build_id,
            coordinator_url,
            workspace_dir,
            source,
            span,
        } => {
            {
                let mut guard = state.build_telemetry.lock().await;
                guard.record_crate_span(build_id, coordinator_url, workspace_dir, source, span);
            }
            write_json_frame(&mut write_half, &DaemonResponse::Ack).await?;
        }

        DaemonRequest::FinishBuild {
            build_id,
            exit_code,
            wall_ms,
        } => {
            let finalized = {
                let mut guard = state.build_telemetry.lock().await;
                guard.finish_build(&build_id, exit_code, wall_ms, state.local_speed_score)
            };
            if let Some((coordinator_url, req)) = finalized {
                upload_build_report(&state, &coordinator_url, req).await;
            }
            write_json_frame(&mut write_half, &DaemonResponse::Ack).await?;
        }

        DaemonRequest::Shutdown => {
            state
                .drain_background_c_puts(BG_C_PUT_SHUTDOWN_DRAIN_TIMEOUT)
                .await;
            flush_all_pending_telemetry_and_drain(
                &state,
                BUILD_TELEMETRY_SHUTDOWN_DRAIN_TIMEOUT,
            )
            .await;
            let ct = Arc::clone(&state.crate_times);
            let le = Arc::clone(&state.learned_env);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = ct.flush_if_dirty();
                let _ = le.flush_if_dirty();
            })
            .await;
            let _ = write_json_frame(&mut write_half, &DaemonResponse::ShutdownAck).await;
            let _ = state.rpc_shutdown_tx.send(true);
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn enqueue_async_put_c_object(
    state: &Arc<DaemonState>,
    coordinator_url: String,
    cache_key: String,
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    object_path: PathBuf,
    rel_path: String,
) -> DaemonResponse {
    if exit_code != 0
        || stdout.len() > MAX_C_OBJECT_STDIO_BYTES
        || stderr.len() > MAX_C_OBJECT_STDIO_BYTES
    {
        return DaemonResponse::CObjectStored { stored: false };
    }

    let key = state.channel_cache_key(&coordinator_url);
    let c_cache_unsupported = {
        let channels = state.channels.lock().await;
        channels
            .get(&key)
            .is_some_and(|(channel_gen, _)| {
                state.is_c_object_cache_unsupported(&coordinator_url, *channel_gen)
            })
    };
    if c_cache_unsupported {
        return DaemonResponse::CObjectStored { stored: false };
    }

    let Ok(queue_permit) = state.bg_c_put_queue_sem.clone().try_acquire_owned() else {
        tracing::debug!("async PutCObject queue saturated; dropping cache write");
        return DaemonResponse::CObjectStored { stored: false };
    };

    let staging_dir = state.staging_dir.clone();
    let snapshot = match tokio::task::spawn_blocking(move || {
        snapshot_c_object_for_background(&object_path, &staging_dir)
    })
    .await
    {
        Ok(Ok(snapshot)) => snapshot,
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "async PutCObject snapshot failed");
            return DaemonResponse::CObjectStored { stored: false };
        }
        Err(err) => {
            tracing::debug!(error = %err, "async PutCObject snapshot task panicked");
            return DaemonResponse::CObjectStored { stored: false };
        }
    };

    state.bg_c_puts_in_flight.fetch_add(1, Ordering::AcqRel);
    let in_flight_guard = BgCPutInFlightGuard {
        state: Arc::clone(state),
        _queue_permit: queue_permit,
    };
    let bg_state = Arc::clone(state);
    tokio::spawn(async move {
        let _in_flight_guard = in_flight_guard;
        let _snapshot = snapshot;
        let snapshot_path = _snapshot.0.clone();
        let _ = handle_put_c_object(
            &bg_state,
            &coordinator_url,
            cache_key,
            exit_code,
            stdout,
            stderr,
            snapshot_path,
            rel_path,
        )
        .await;
    });

    DaemonResponse::CObjectStored { stored: true }
}

async fn handle_get_c_object(
    state: &DaemonState,
    coordinator_url: &str,
    cache_key: &str,
    effective_staging_dir: &Path,
    staged_tracker: &SharedStagedTracker,
) -> DaemonResponse {
    let (channel_gen, channel) = match state.get_or_connect_channel(coordinator_url).await {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!(%coordinator_url, error = %err, "GetCObject channel connect failed");
            return DaemonResponse::CObjectMiss;
        }
    };
    if state.is_c_object_cache_unsupported(coordinator_url, channel_gen) {
        return DaemonResponse::CObjectMiss;
    }

    let lease_cas_client = CasServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut exec_client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let session_id = state
        .ensure_session_lease(coordinator_url, channel_gen, &lease_cas_client)
        .await;

    let resp = match exec_client
        .get_c_object_result(GetCObjectResultRequest {
            cache_key: cache_key.to_string(),
            session_id,
        })
        .await
    {
        Ok(r) => r.into_inner(),
        Err(status) if status.code() == Code::Unimplemented => {
            state.mark_c_object_cache_unsupported(coordinator_url, channel_gen);
            return DaemonResponse::CObjectMiss;
        }
        Err(status) => {
            tracing::debug!(%coordinator_url, %status, "GetCObjectResult RPC failed");
            if is_transport_status(&status) {
                state.evict_channel(coordinator_url, channel_gen).await;
            }
            return DaemonResponse::CObjectMiss;
        }
    };

    if !resp.hit {
        return DaemonResponse::CObjectMiss;
    }
    let Some(result) = resp.result else {
        return DaemonResponse::CObjectMiss;
    };
    if result.exit_code != 0 {
        return DaemonResponse::CObjectMiss;
    }
    let Some(obj) = result.object_file else {
        return DaemonResponse::CObjectMiss;
    };
    if CasStore::validate_digest(&obj.digest).is_err() || obj.is_executable {
        return DaemonResponse::CObjectMiss;
    }

    let staged_path = if let Some(inline) = resp.inline_object {
        if inline.digest != obj.digest {
            return DaemonResponse::CObjectMiss;
        }
        let staging_dir_clone = effective_staging_dir.to_path_buf();
        let expected_size = obj.size_bytes;
        let tracker_clone = staged_tracker.clone();
        match tokio::task::spawn_blocking(move || -> anyhow::Result<PathBuf> {
            struct UnlinkOnDrop {
                path: Option<PathBuf>,
            }
            impl Drop for UnlinkOnDrop {
                fn drop(&mut self) {
                    if let Some(p) = self.path.take() {
                        let _ = std::fs::remove_file(p);
                    }
                }
            }

            let (_digest, bytes) = decode_inline_blob(inline, MAX_INLINE_OUTPUT_FILE_BYTES)?;
            if bytes.len() as u64 != expected_size {
                anyhow::bail!(
                    "inline C object size mismatch: expected {expected_size}, got {}",
                    bytes.len()
                );
            }
            std::fs::create_dir_all(&staging_dir_clone).with_context(|| {
                format!(
                    "failed to create client staging directory {}",
                    staging_dir_clone.display()
                )
            })?;
            let staged_path = staging_dir_clone.join(format!(
                "{STAGING_FILE_PREFIX}{}-{}",
                std::process::id(),
                Uuid::new_v4()
            ));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staged_path)
                .with_context(|| {
                    format!("failed to create staging file {}", staged_path.display())
                })?;
            let mut unlink_guard = UnlinkOnDrop {
                path: Some(staged_path.clone()),
            };
            file.write_all(&bytes)?;
            file.flush()?;
            drop(file);
            #[cfg(unix)]
            std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o644))?;
            if !tracker_clone.record(staged_path.clone()) {
                anyhow::bail!("staging guard already closed");
            }
            unlink_guard.path = None;
            Ok(staged_path)
        })
        .await
        {
            Ok(Ok(path)) => path,
            Ok(Err(err)) => {
                tracing::debug!(error = %err, "GetCObject inline staging failed");
                return DaemonResponse::CObjectMiss;
            }
            Err(err) => {
                tracing::debug!(error = %err, "GetCObject inline staging task panicked");
                return DaemonResponse::CObjectMiss;
            }
        }
    } else {
        let cas_pool = match state.get_or_connect_cas_pool(coordinator_url).await {
            Ok(pool) => pool,
            Err(err) => {
                tracing::debug!(%coordinator_url, error = %err, "GetCObject CAS pool connect failed");
                return DaemonResponse::CObjectMiss;
            }
        };
        match download_verified_blob_to_file(
            &cas_pool.next_client(),
            &obj.digest,
            obj.size_bytes,
            effective_staging_dir,
            Some(staged_tracker),
            state.preferred_download_zstd_level(coordinator_url),
        )
        .await
        {
            Ok(path) => path,
            Err(OutputDownloadError::Transport(status)) => {
                tracing::debug!(%coordinator_url, %status, "GetCObject CAS download transport error");
                state
                    .evict_cas_pool(coordinator_url, cas_pool.channel_gen)
                    .await;
                return DaemonResponse::CObjectMiss;
            }
            Err(OutputDownloadError::NotFound(_)) | Err(OutputDownloadError::Other(_)) => {
                return DaemonResponse::CObjectMiss;
            }
        }
    };

    DaemonResponse::CObjectHit {
        exit_code: result.exit_code,
        stdout: result.stdout,
        stderr: result.stderr,
        staged_path,
        digest: obj.digest,
        size_bytes: obj.size_bytes,
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_put_c_object(
    state: &DaemonState,
    coordinator_url: &str,
    cache_key: String,
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    object_path: PathBuf,
    rel_path: String,
) -> DaemonResponse {
    if exit_code != 0
        || stdout.len() > MAX_C_OBJECT_STDIO_BYTES
        || stderr.len() > MAX_C_OBJECT_STDIO_BYTES
    {
        return DaemonResponse::CObjectStored { stored: false };
    }

    let (channel_gen, channel) = match state.get_or_connect_channel(coordinator_url).await {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!(%coordinator_url, error = %err, "PutCObject channel connect failed");
            return DaemonResponse::CObjectStored { stored: false };
        }
    };
    if state.is_c_object_cache_unsupported(coordinator_url, channel_gen) {
        return DaemonResponse::CObjectStored { stored: false };
    }

    let Some(_permit) = state
        .upload_scheduler
        .acquire(UploadPriority::BackgroundCacheWrite)
        .await
    else {
        return DaemonResponse::CObjectStored { stored: false };
    };

    let hash_path = object_path.clone();
    let (digest, size_bytes) = match tokio::task::spawn_blocking(move || {
        hash_file_streaming(&hash_path)
    })
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "PutCObject hash_file_streaming failed");
            return DaemonResponse::CObjectStored { stored: false };
        }
        Err(err) => {
            tracing::debug!(error = %err, "PutCObject hash task panicked");
            return DaemonResponse::CObjectStored { stored: false };
        }
    };
    if size_bytes > MAX_CLIENT_C_OBJECT_UPLOAD_BYTES {
        return DaemonResponse::CObjectStored { stored: false };
    }

    let mut lease_cas_client = CasServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut exec_client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let session_id = state
        .ensure_session_lease(coordinator_url, channel_gen, &lease_cas_client)
        .await;

    let inline_object = if size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64 {
        let read_path = object_path.clone();
        let expected_digest = digest.clone();
        match tokio::task::spawn_blocking(move || -> anyhow::Result<InlineBlob> {
            let bytes = std::fs::read(&read_path)?;
            if bytes.len() as u64 != size_bytes {
                anyhow::bail!(
                    "C object size changed during inline read: expected {size_bytes}, got {}",
                    bytes.len()
                );
            }
            let actual_digest = blake3::hash(&bytes).to_hex().to_string();
            if actual_digest != expected_digest {
                anyhow::bail!(
                    "C object digest changed during inline read: expected {expected_digest}, got {actual_digest}"
                );
            }
            Ok(encode_inline_blob(expected_digest, bytes))
        })
        .await
        {
            Ok(Ok(blob)) => Some(blob),
            Ok(Err(err)) => {
                tracing::debug!(error = %err, "PutCObject inline read failed");
                return DaemonResponse::CObjectStored { stored: false };
            }
            Err(err) => {
                tracing::debug!(error = %err, "PutCObject inline read task panicked");
                return DaemonResponse::CObjectStored { stored: false };
            }
        }
    } else {
        let missing = match lease_cas_client
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![digest.clone()],
                crates_io_hints: Vec::new(),
                session_id: session_id.clone(),
            })
            .await
        {
            Ok(resp) => resp.into_inner().missing_digests,
            Err(status) => {
                tracing::debug!(%coordinator_url, %status, "PutCObject FindMissingBlobs failed");
                if is_transport_status(&status) {
                    state.evict_channel(coordinator_url, channel_gen).await;
                }
                return DaemonResponse::CObjectStored { stored: false };
            }
        };

        if !missing.is_empty() {
            let cas_pool = match state.get_or_connect_cas_pool(coordinator_url).await {
                Ok(pool) => pool,
                Err(err) => {
                    tracing::debug!(%coordinator_url, error = %err, "PutCObject CAS pool connect failed");
                    return DaemonResponse::CObjectStored { stored: false };
                }
            };

            let (res_tx, mut res_rx) = mpsc::channel::<Result<BlobChunk, CasError>>(8);
            let (chunk_tx, chunk_rx) = mpsc::channel::<BlobChunk>(8);
            let enc_err: Arc<std::sync::Mutex<Option<String>>> =
                Arc::new(std::sync::Mutex::new(None));
            let mut enc_guard = AbortOnDrop(spawn_stream_encode_file_chunks(
                digest.clone(),
                object_path.clone(),
                size_bytes,
                session_id.clone(),
                None,
                res_tx,
            ));
            let enc_err_c = Arc::clone(&enc_err);
            let mut bridge_guard = AbortOnDrop(tokio::spawn(async move {
                while let Some(res) = res_rx.recv().await {
                    match res {
                        Ok(chunk) => {
                            if chunk_tx.send(chunk).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            *enc_err_c.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(e.to_string());
                            break;
                        }
                    }
                }
                drop(chunk_tx);
            }));

            let rpc_res = cas_pool
                .next_client()
                .upload_blob(ReceiverStream::new(chunk_rx))
                .await;
            if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                tracing::debug!(%digest, error = %err, "PutCObject stream encode failed");
                return DaemonResponse::CObjectStored { stored: false };
            }
            if let Err(status) = rpc_res {
                tracing::debug!(%coordinator_url, %digest, %status, "PutCObject UploadBlob failed");
                if is_transport_status(&status) {
                    state
                        .evict_cas_pool(coordinator_url, cas_pool.channel_gen)
                        .await;
                }
                return DaemonResponse::CObjectStored { stored: false };
            }
            let _ = (&mut bridge_guard.0).await;
            let _ = (&mut enc_guard.0).await;
            if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                tracing::debug!(%digest, error = %err, "PutCObject stream encode failed after UploadBlob");
                return DaemonResponse::CObjectStored { stored: false };
            }
        }
        None
    };

    let put_req = PutCObjectResultRequest {
        cache_key,
        result: Some(CObjectResult {
            exit_code,
            stdout,
            stderr,
            object_file: Some(OutputFile {
                rel_path,
                digest,
                size_bytes,
                is_executable: false,
            }),
        }),
        inline_object,
        session_id,
    };

    match exec_client.put_c_object_result(put_req).await {
        Ok(resp) => DaemonResponse::CObjectStored {
            stored: resp.into_inner().stored,
        },
        Err(status) if status.code() == Code::Unimplemented => {
            state.mark_c_object_cache_unsupported(coordinator_url, channel_gen);
            DaemonResponse::CObjectStored { stored: false }
        }
        Err(status) => {
            tracing::debug!(%coordinator_url, %status, "PutCObjectResult RPC failed");
            if is_transport_status(&status) {
                state.evict_channel(coordinator_url, channel_gen).await;
            }
            DaemonResponse::CObjectStored { stored: false }
        }
    }
}

enum ClusterStatusProbeOutcome {
    Ok(ClusterStatus),
    TimedOut,
    TransportError(anyhow::Error),
    NonTransportError(anyhow::Error),
}

async fn fetch_cluster_status_once_or_retry(
    state: &DaemonState,
    coordinator_url: &str,
    host_triple: Option<String>,
    probe_timeout: Duration,
) -> ClusterStatusProbeOutcome {
    let fut = async {
        for attempt in 0..2 {
            let (channel_gen, channel, was_cached) = match state
                .get_or_connect_control_channel_with_cached_flag(coordinator_url)
                .await
            {
                Ok(res) => res,
                Err(err) => return ClusterStatusProbeOutcome::TransportError(err),
            };
            let mut client = ExecutionServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
            let rtt_started = Instant::now();
            match client
                .get_cluster_status(GetClusterStatusRequest {
                    host_triple: host_triple.clone(),
                })
                .await
            {
                Ok(resp) => {
                    state.record_coordinator_rtt(
                        coordinator_url,
                        rtt_started.elapsed().as_secs_f64() * 1000.0,
                    );
                    return ClusterStatusProbeOutcome::Ok(resp.into_inner());
                }
                Err(status) => {
                    if is_transport_status(&status) {
                        state
                            .evict_control_channel(coordinator_url, channel_gen)
                            .await;
                        if attempt == 0 && was_cached {
                            continue;
                        }
                        return ClusterStatusProbeOutcome::TransportError(status.into());
                    }
                    return ClusterStatusProbeOutcome::NonTransportError(status.into());
                }
            }
        }
        unreachable!("2-attempt probe loop always returns")
    };
    match tokio::time::timeout(probe_timeout, fut).await {
        Ok(outcome) => outcome,
        Err(_elapsed) => ClusterStatusProbeOutcome::TimedOut,
    }
}

async fn fetch_cluster_status_for_probe(
    state: &DaemonState,
    coordinator_url: &str,
    probe_timeout: Duration,
) -> ClusterStatusProbeOutcome {
    fetch_cluster_status_once_or_retry(state, coordinator_url, None, probe_timeout).await
}

#[derive(Debug)]
enum RemotePipelineOutcome {
    Completed {
        result: ActionResult,
        output_blobs: HashMap<String, Vec<u8>>,
        staged_output_files: HashMap<String, PathBuf>,
        from_action_cache: bool,
        remote_duration_ms: u64,
        was_sharded: bool,
        executed_speed_score: f64,
        stats: RemoteTraceStats,
    },
    Fallback {
        reason: String,
        retry_without_tree_bundles: bool,
        missing_native_libs: Vec<String>,
        stats: RemoteTraceStats,
    },
    MissingStubs {
        missing_stubs: Vec<(String, PathBuf)>,
        stats: RemoteTraceStats,
    },
}

#[derive(Debug)]
enum OutputDownloadError {
    NotFound(String),
    Transport(tonic::Status),
    Other(anyhow::Error),
}

enum UploadError {
    Transport(String),
    Other(String),
}

fn is_transport_status(status: &tonic::Status) -> bool {
    if matches!(
        status.code(),
        Code::Unavailable | Code::Unknown | Code::DeadlineExceeded | Code::Aborted
    ) {
        return true;
    }
    let msg = status.message().to_ascii_lowercase();
    msg.contains("connection reset")
        || msg.contains("broken pipe")
        || msg.contains("transport error")
        || msg.contains("h2 protocol error")
}

#[derive(Clone)]
enum InputSource {
    File(PathBuf),
    Bundle(TreeBundleSpec),
    InMemory(Arc<Vec<u8>>),
    Stub,
}

struct ClassifiedInlineInputs {
    small_sources: Vec<(String, InputSource)>,
    non_inlined_digests: Vec<String>,
}

fn classify_inline_inputs_blocking(
    entries: Vec<(String, InputSource)>,
    skip_inline_digests: &HashSet<String>,
) -> Result<ClassifiedInlineInputs, String> {
    let mut small_sources = Vec::new();
    let mut non_inlined_digests = Vec::new();
    let mut inline_total = 0u64;

    for (digest, source) in entries {
        if matches!(source, InputSource::Stub) || skip_inline_digests.contains(&digest) {
            non_inlined_digests.push(digest);
            continue;
        }
        let size = match &source {
            InputSource::File(path) => {
                let meta = std::fs::metadata(path).map_err(|e| {
                    format!(
                        "failed to stat input blob {} for {digest}: {e}",
                        path.display()
                    )
                })?;
                meta.len()
            }
            InputSource::Bundle(spec) => spec.byte_len,
            InputSource::InMemory(bytes) => bytes.len() as u64,
            InputSource::Stub => unreachable!("handled above"),
        };
        if size <= MAX_INLINE_INPUT_FILE_BYTES as u64
            && inline_total.saturating_add(size) <= MAX_INLINE_INPUT_TOTAL_BYTES as u64
        {
            inline_total += size;
            small_sources.push((digest, source));
        } else {
            non_inlined_digests.push(digest);
        }
    }

    Ok(ClassifiedInlineInputs {
        small_sources,
        non_inlined_digests,
    })
}

fn resolve_input_bytes_blocking(
    digest: &str,
    source: &InputSource,
    tree_cache: &TreeBundleCache,
) -> Result<Vec<u8>, String> {
    match source {
        InputSource::File(path) => {
            let data = std::fs::read(path).map_err(|e| {
                format!(
                    "failed to read input blob {} for {digest}: {e}",
                    path.display()
                )
            })?;
            let actual = blake3::hash(&data).to_hex().to_string();
            if actual != digest {
                return Err(format!(
                    "TOCTOU digest mismatch for {}: expected {digest}, got {actual}",
                    path.display()
                ));
            }
            Ok(data)
        }
        InputSource::Bundle(spec) => {
            if let Some(cached) = tree_cache.get_bytes(digest) {
                return Ok((*cached).clone());
            }
            let packed = pack_directory(&spec.root, &spec.exclusions, None, spec.max_bytes)
                .map_err(|e| {
                    format!(
                        "failed to re-pack tree bundle {}: {e:#}",
                        spec.root.display()
                    )
                })?
                .ok_or_else(|| {
                    format!(
                        "tree bundle {} exceeded max_bytes {} on re-pack",
                        spec.root.display(),
                        spec.max_bytes
                    )
                })?;
            if packed.digest != digest {
                return Err(format!(
                    "TOCTOU tree bundle digest mismatch for {}: expected {digest}, got {}",
                    spec.root.display(),
                    packed.digest
                ));
            }
            if packed.bytes.len() <= TREE_BUNDLE_BYTE_CACHE_MAX_ENTRY_BYTES {
                tree_cache.insert_bytes(digest.to_string(), Arc::new(packed.bytes.clone()));
            }
            Ok(packed.bytes)
        }
        InputSource::InMemory(bytes) => Ok(bytes.as_ref().clone()),
        InputSource::Stub => Err(format!("refusing to read or upload stub input digest {digest}")),
    }
}

fn read_inline_inputs_blocking(
    small_sources: Vec<(String, InputSource)>,
    tree_cache: Arc<TreeBundleCache>,
) -> Result<Vec<InlineBlob>, String> {
    let mut out = Vec::with_capacity(small_sources.len());
    for (digest, source) in small_sources {
        let data = resolve_input_bytes_blocking(&digest, &source, &tree_cache)?;
        out.push(encode_inline_blob(digest, data));
    }
    Ok(out)
}

fn verify_inline_blobs(inline_blobs: Vec<InlineBlob>) -> Result<HashMap<String, Vec<u8>>, anyhow::Error> {
    let mut map = HashMap::with_capacity(inline_blobs.len());
    for blob in inline_blobs {
        let (digest, raw) = decode_inline_blob(blob, MAX_INLINE_OUTPUT_TOTAL_BYTES)?;
        map.entry(digest).or_insert(raw);
    }
    Ok(map)
}

fn collect_unique_input_sources(
    state: &DaemonState,
    coordinator_url: &str,
    manifest: &[crate::proto::InputFile],
    input_blob_paths: &HashMap<String, PathBuf>,
    tree_bundle_specs: &HashMap<String, TreeBundleSpec>,
    stub_input_paths: &HashMap<String, PathBuf>,
) -> Result<Vec<(String, InputSource)>, String> {
    let mut seen_digests = HashSet::new();
    let mut unique_entries = Vec::new();
    for entry in manifest {
        if (entry.kind == InputKind::Regular as i32
            || entry.kind == InputKind::TreeBundle as i32)
            && !entry.digest.is_empty()
            && seen_digests.insert(entry.digest.clone())
        {
            if state.is_remote_digest_known(coordinator_url, &entry.digest) {
                continue;
            }
            let source = if entry.kind == InputKind::TreeBundle as i32 {
                if let Some(spec) = tree_bundle_specs.get(&entry.digest).cloned() {
                    InputSource::Bundle(spec)
                } else if let Some(bytes) = state.get_in_memory_blob_bytes(&entry.digest) {
                    InputSource::InMemory(bytes)
                } else {
                    return Err(format!(
                        "missing TreeBundleSpec for input digest {}",
                        entry.digest
                    ));
                }
            } else if let Some(path) = input_blob_paths.get(&entry.digest).cloned() {
                InputSource::File(path)
            } else if let Some(bytes) = state.get_in_memory_blob_bytes(&entry.digest) {
                InputSource::InMemory(bytes)
            } else if stub_input_paths.contains_key(&entry.digest) {
                InputSource::Stub
            } else {
                return Err(format!(
                    "missing local path for input digest {}",
                    entry.digest
                ));
            };
            unique_entries.push((entry.digest.clone(), source));
        }
    }
    Ok(unique_entries)
}

fn find_missing_stub_inputs(
    state: &DaemonState,
    missing: &[String],
    input_blob_paths: &HashMap<String, PathBuf>,
    tree_bundle_specs: &HashMap<String, TreeBundleSpec>,
    stub_input_paths: &HashMap<String, PathBuf>,
) -> Vec<(String, PathBuf)> {
    let mut by_digest: BTreeMap<String, PathBuf> = BTreeMap::new();
    for digest in missing {
        if !input_blob_paths.contains_key(digest)
            && !tree_bundle_specs.contains_key(digest)
            && state.get_in_memory_blob_bytes(digest).is_none()
            && let Some(path) = stub_input_paths.get(digest)
        {
            by_digest
                .entry(digest.clone())
                .or_insert_with(|| path.clone());
        }
    }
    by_digest.into_iter().collect()
}

/// Verifies client-side that an ActionResult's `linked_glibc` is compatible with the
/// request's `max_worker_glibc` (for `WorkerNativeLibc`) or `client_glibc` (for
/// `ClientVirtualSysroot`).
pub fn linked_glibc_compatible_for_request(
    req: &ExecuteRequest,
    result: &ActionResult,
) -> bool {
    match crate::proto::LinkMode::try_from(req.link_mode) {
        Ok(crate::proto::LinkMode::None) => true,
        Ok(crate::proto::LinkMode::WorkerNativeLibc) => matches!(
            (result.linked_glibc, req.max_worker_glibc),
            (Some(built), Some(max_g)) if (built.major, built.minor) <= (max_g.major, max_g.minor)
        ),
        Ok(crate::proto::LinkMode::ClientVirtualSysroot) => {
            if crate::worker::toolchain::is_darwin_target(&req.target_triple) {
                req.client_glibc.is_none() && result.linked_glibc.is_none()
            } else {
                matches!(
                    (result.linked_glibc, req.client_glibc),
                    (Some(built), Some(c)) if (built.major, built.minor) <= (c.major, c.minor)
                )
            }
        }
        Err(_) => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_complete_from_ac_hit(
    state: &DaemonState,
    coordinator_url: &str,
    cas_pool: &CasChannelPool,
    req: &ExecuteRequest,
    result: ActionResult,
    inline_blobs: Vec<InlineBlob>,
    staging_target: Option<(&Path, &SharedStagedTracker)>,
    local_claim: &mut Option<LocalSlotClaim>,
    stats: &mut RemoteTraceStats,
) -> Option<RemotePipelineOutcome> {
    let preloaded = match verify_inline_blobs(inline_blobs) {
        Ok(map) => map,
        Err(err) => {
            return Some(RemotePipelineOutcome::Fallback {
                reason: format!("action cache inline blob verification failed: {err:#}"),
                retry_without_tree_bundles: false,
                missing_native_libs: Vec::new(),
                stats: stats.clone(),
            });
        }
    };
    let dl_started = Instant::now();
    let dl_res = download_outputs_for_pipeline(
        cas_pool,
        &result,
        preloaded,
        req.omit_output_blobs,
        staging_target,
        None,
        state.preferred_download_zstd_level(coordinator_url),
    )
    .await;
    stats.download_ms = stats
        .download_ms
        .saturating_add(dl_started.elapsed().as_millis() as u64);
    match dl_res {
        Ok(dl) => {
            stats.bytes_downloaded = dl.bytes_downloaded;
            stats.bwob_bytes_avoided = dl.bwob_bytes_avoided;
            stats.output_files = result.outputs.len() as u32;
            stats.from_action_cache = true;
            stats.orig_compile_ms = result.orig_compile_ms;
            stats.orig_worker_speed_score = result.orig_worker_speed_score;
            state.mark_remote_digests_known(
                coordinator_url,
                result.outputs.iter().map(|o| o.digest.clone()),
            );
            local_claim.take();
            Some(RemotePipelineOutcome::Completed {
                result,
                output_blobs: dl.output_blobs,
                staged_output_files: dl.staged_output_files,
                from_action_cache: true,
                remote_duration_ms: 0,
                was_sharded: false,
                executed_speed_score: 0.0,
                stats: stats.clone(),
            })
        }
        Err(OutputDownloadError::NotFound(digest)) => {
            state.forget_remote_digests(coordinator_url, std::slice::from_ref(&digest));
            tracing::warn!(
                %digest,
                "action cache output missing from CAS; falling through to Execute"
            );
            None
        }
        Err(OutputDownloadError::Transport(status)) => {
            state
                .evict_cas_pool(coordinator_url, cas_pool.channel_gen)
                .await;
            Some(RemotePipelineOutcome::Fallback {
                reason: format!("action cache output download failed: {status}"),
                retry_without_tree_bundles: false,
                missing_native_libs: Vec::new(),
                stats: stats.clone(),
            })
        }
        Err(OutputDownloadError::Other(err)) => Some(RemotePipelineOutcome::Fallback {
            reason: format!("action cache output verification failed: {err:#}"),
            retry_without_tree_bundles: false,
            missing_native_libs: Vec::new(),
            stats: stats.clone(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_remote_pipeline(
    state: &DaemonState,
    coordinator_url: &str,
    mut req: ExecuteRequest,
    action_key: &str,
    input_blob_paths: &HashMap<String, PathBuf>,
    tree_bundle_specs: &HashMap<String, TreeBundleSpec>,
    stub_input_paths: &HashMap<String, PathBuf>,
    mut local_claim: Option<LocalSlotClaim>,
    event_tx: Option<mpsc::Sender<ExecuteRemoteStreamEvent>>,
    staging_target: Option<(&Path, &SharedStagedTracker)>,
) -> RemotePipelineOutcome {
    let mut stats = RemoteTraceStats::default();
    let has_tree_bundles = request_has_tree_bundles(&req);
    let (channel_gen, channel) = match state.get_or_connect_channel(coordinator_url).await {
        Ok(ch) => ch,
        Err(err) => {
            return RemotePipelineOutcome::Fallback {
                reason: format!("coordinator connect failed: {err:#}"),
                retry_without_tree_bundles: false,
                missing_native_libs: Vec::new(),
                stats,
            };
        }
    };

    let lease_cas_client = CasServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut exec_client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let session_id = state
        .ensure_session_lease(coordinator_url, channel_gen, &lease_cas_client)
        .await;
    req.session_id = session_id.clone();

    let cas_pool = match state.get_or_connect_cas_pool(coordinator_url).await {
        Ok(pool) => pool,
        Err(err) => {
            return RemotePipelineOutcome::Fallback {
                reason: format!("coordinator CAS pool connect failed: {err:#}"),
                retry_without_tree_bundles: false,
                missing_native_libs: Vec::new(),
                stats,
            };
        }
    };

    let unique_entries = match collect_unique_input_sources(
        state,
        coordinator_url,
        &req.input_manifest,
        input_blob_paths,
        tree_bundle_specs,
        stub_input_paths,
    ) {
        Ok(v) => v,
        Err(reason) => {
            return RemotePipelineOutcome::Fallback {
                reason,
                retry_without_tree_bundles: false,
                missing_native_libs: Vec::new(),
                stats,
            };
        }
    };

    let hinted_digests: HashSet<String> = req
        .crates_io_hints
        .iter()
        .map(|h| h.bundle_digest.clone())
        .collect();

    let ClassifiedInlineInputs {
        small_sources,
        non_inlined_digests,
    } = if unique_entries.is_empty() {
        ClassifiedInlineInputs {
            small_sources: Vec::new(),
            non_inlined_digests: Vec::new(),
        }
    } else {
        match tokio::task::spawn_blocking(move || {
            classify_inline_inputs_blocking(unique_entries, &hinted_digests)
        })
        .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(reason)) => {
                return RemotePipelineOutcome::Fallback {
                    reason,
                    retry_without_tree_bundles: false,
                    missing_native_libs: Vec::new(),
                    stats,
                };
            }
            Err(err) => {
                return RemotePipelineOutcome::Fallback {
                    reason: format!("classify_inline_inputs task failed: {err}"),
                    retry_without_tree_bundles: false,
                    missing_native_libs: Vec::new(),
                    stats,
                };
            }
        }
    };

    if non_inlined_digests.is_empty() {
        // 1-RTT fast path: all inputs fit inline, so skip GetActionResult, FindMissingBlobs, and UploadBlob.
        if !small_sources.is_empty() {
            let tree_cache = Arc::clone(&state.tree_cache);
            match tokio::task::spawn_blocking(move || {
                read_inline_inputs_blocking(small_sources, tree_cache)
            })
            .await
            {
                Ok(Ok(inline_inputs)) => req.inline_inputs = inline_inputs,
                Ok(Err(reason)) => {
                    return RemotePipelineOutcome::Fallback {
                        reason,
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
                Err(err) => {
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("read_inline_inputs task failed: {err}"),
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
            }
        }
    } else {
        // Step 2: 1-RTT PrepareAction (AC lookup + FindMissingBlobs + crates.io prefetch + pin)
        // with automatic UNIMPLEMENTED fallback to legacy GetActionResult + FindMissingBlobs.
        let non_inlined_set: HashSet<&str> = non_inlined_digests.iter().map(String::as_str).collect();
        let find_hints: Vec<CratesIoHint> = req
            .crates_io_hints
            .iter()
            .filter(|h| non_inlined_set.contains(h.bundle_digest.as_str()))
            .cloned()
            .collect();
        let secondary_action_key = crate::action_key::compute_sharded_action_key(&req);
        let bitcode_action_key = crate::action_key::compute_bitcode_sharded_action_key(&req);
        let is_linked_binary = crate::action_key::request_is_linked_binary(&req);
        let ac_max_worker_glibc = if req.link_mode == crate::proto::LinkMode::WorkerNativeLibc as i32
        {
            req.max_worker_glibc
        } else {
            None
        };

        let mut prepare_missing: Option<Vec<String>> = None;
        let mut ac_already_checked = false;

        if !req.no_cache && !state.is_prepare_action_unsupported(coordinator_url, channel_gen) {
            let prep_started = Instant::now();
            let prep_res = exec_client
                .prepare_action(PrepareActionRequest {
                    skip_action_cache: false,
                    action_key: action_key.to_string(),
                    secondary_action_key: secondary_action_key.clone(),
                    omit_output_blobs: req.omit_output_blobs,
                    session_id: session_id.clone(),
                    max_worker_glibc: ac_max_worker_glibc,
                    bitcode_action_key: bitcode_action_key.clone(),
                    is_linked_binary,
                    digests: non_inlined_digests.clone(),
                    crates_io_hints: find_hints.clone(),
                })
                .await;
            let prep_elapsed_f64 = prep_started.elapsed().as_secs_f64() * 1000.0;
            let prep_elapsed_ms = prep_started.elapsed().as_millis() as u64;
            match prep_res {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    let server_ms = resp.ac_lookup_ms.saturating_add(resp.find_missing_ms) as f64;
                    state.record_coordinator_rtt(
                        coordinator_url,
                        (prep_elapsed_f64 - server_ms).max(0.0),
                    );
                    ac_already_checked = true;
                    if resp.hit {
                        stats.ac_lookup_ms = stats.ac_lookup_ms.saturating_add(prep_elapsed_ms);
                        if let Some(result) = resp.result
                            && result.exit_code == 0
                            && linked_glibc_compatible_for_request(&req, &result)
                            && let Some(outcome) = try_complete_from_ac_hit(
                                state,
                                coordinator_url,
                                &cas_pool,
                                &req,
                                result,
                                resp.inline_blobs,
                                staging_target,
                                &mut local_claim,
                                &mut stats,
                            )
                            .await
                        {
                            return outcome;
                        }
                    } else {
                        let ac_part = resp.ac_lookup_ms.min(prep_elapsed_ms);
                        let find_part = prep_elapsed_ms.saturating_sub(ac_part);
                        stats.ac_lookup_ms = stats.ac_lookup_ms.saturating_add(ac_part);
                        stats.find_missing_ms = stats.find_missing_ms.saturating_add(find_part);
                        prepare_missing = Some(resp.missing_digests);
                    }
                }
                Err(status) if status.code() == Code::Unimplemented => {
                    state.mark_prepare_action_unsupported(coordinator_url, channel_gen);
                }
                Err(status) => {
                    if is_transport_status(&status) {
                        state.evict_channel(coordinator_url, channel_gen).await;
                    }
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("PrepareAction failed: {status}"),
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
            }
        }

        // Legacy Action Cache lookup when PrepareAction is unsupported or not used.
        if !req.no_cache && !ac_already_checked {
            let ac_started = Instant::now();
            let gar_res = exec_client
                .get_action_result(GetActionResultRequest {
                    action_key: action_key.to_string(),
                    secondary_action_key,
                    omit_output_blobs: req.omit_output_blobs,
                    session_id: session_id.clone(),
                    max_worker_glibc: ac_max_worker_glibc,
                    bitcode_action_key,
                    is_linked_binary,
                })
                .await;
            let ac_elapsed_f64 = ac_started.elapsed().as_secs_f64() * 1000.0;
            let ac_elapsed_ms = ac_started.elapsed().as_millis() as u64;
            match gar_res {
                Ok(resp) => {
                    state.record_coordinator_rtt(coordinator_url, ac_elapsed_f64);
                    stats.ac_lookup_ms = stats.ac_lookup_ms.saturating_add(ac_elapsed_ms);
                    let resp = resp.into_inner();
                    if resp.hit
                        && let Some(result) = resp.result
                        && result.exit_code == 0
                        && linked_glibc_compatible_for_request(&req, &result)
                        && let Some(outcome) = try_complete_from_ac_hit(
                            state,
                            coordinator_url,
                            &cas_pool,
                            &req,
                            result,
                            resp.inline_blobs,
                            staging_target,
                            &mut local_claim,
                            &mut stats,
                        )
                        .await
                    {
                        return outcome;
                    }
                }
                Err(status) => {
                    if is_transport_status(&status) {
                        state.evict_channel(coordinator_url, channel_gen).await;
                    }
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("GetActionResult failed: {status}"),
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
            }
        }

        // Step 3: Read small inline inputs and FindMissingBlobs + upload only for non-inlined inputs.
        if !small_sources.is_empty() {
            let tree_cache = Arc::clone(&state.tree_cache);
            match tokio::task::spawn_blocking(move || {
                read_inline_inputs_blocking(small_sources, tree_cache)
            })
            .await
            {
                Ok(Ok(inline_inputs)) => req.inline_inputs = inline_inputs,
                Ok(Err(reason)) => {
                    return RemotePipelineOutcome::Fallback {
                        reason,
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
                Err(err) => {
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("read_inline_inputs task failed: {err}"),
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
            }
        }

        let missing = if let Some(m) = prepare_missing {
            m
        } else {
            let had_find_hints = !find_hints.is_empty();
            let find_started = Instant::now();
            let find_res = lease_cas_client
                .clone()
                .find_missing_blobs(FindMissingBlobsRequest {
                    digests: non_inlined_digests.clone(),
                    crates_io_hints: find_hints,
                    session_id: session_id.clone(),
                })
                .await;
            let find_elapsed_f64 = find_started.elapsed().as_secs_f64() * 1000.0;
            stats.find_missing_ms = stats
                .find_missing_ms
                .saturating_add(find_started.elapsed().as_millis() as u64);
            match find_res {
                Ok(resp) => {
                    if !had_find_hints {
                        state.record_coordinator_rtt(coordinator_url, find_elapsed_f64);
                    }
                    resp.into_inner().missing_digests
                }
                Err(status) => {
                    if is_transport_status(&status) {
                        state.evict_channel(coordinator_url, channel_gen).await;
                    }
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("FindMissingBlobs failed: {status}"),
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
            }
        };

        let missing_stubs = find_missing_stub_inputs(
            state,
            &missing,
            input_blob_paths,
            tree_bundle_specs,
            stub_input_paths,
        );
        if !missing_stubs.is_empty() {
            return RemotePipelineOutcome::MissingStubs {
                missing_stubs,
                stats,
            };
        }

        let missing_set: HashSet<&str> = missing.iter().map(String::as_str).collect();
        req.crates_io_hints
            .retain(|h| !missing_set.contains(h.bundle_digest.as_str()));
        state.mark_remote_digests_known(
            coordinator_url,
            non_inlined_digests
                .iter()
                .filter(|d| !missing_set.contains(d.as_str()))
                .cloned(),
        );

        let upload_started = Instant::now();
        let upload_res = upload_missing_blobs_from_paths(
            state,
            coordinator_url,
            &cas_pool,
            input_blob_paths,
            tree_bundle_specs,
            &missing,
            &session_id,
            UploadPriority::Foreground,
        )
        .await;
        stats.upload_ms = stats
            .upload_ms
            .saturating_add(upload_started.elapsed().as_millis() as u64);
        match upload_res {
            Ok(uploaded) => {
                stats.bytes_uploaded = stats.bytes_uploaded.saturating_add(uploaded);
            }
            Err(err) => match err {
                UploadError::Transport(status) => {
                    state
                        .evict_cas_pool(coordinator_url, cas_pool.channel_gen)
                        .await;
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("UploadBlob failed: {status}"),
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
                UploadError::Other(reason) => {
                    return RemotePipelineOutcome::Fallback {
                        reason,
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
            },
        }
        state.mark_remote_digests_known(coordinator_url, missing.iter().cloned());
    }

    // Step 4: Up to 2 attempts of streaming Execute.
    for attempt in 0..2 {
        let inline_bytes: u64 = req
            .inline_inputs
            .iter()
            .map(|b| b.data.len() as u64)
            .sum();
        stats.bytes_uploaded = stats.bytes_uploaded.saturating_add(inline_bytes);
        let exec_submit_started = Instant::now();
        let mut saw_accepted = false;
        let mut exec_accepted_at: Option<Instant> = None;

        let mut stream = match exec_client.execute(req.clone()).await {
            Ok(resp) => resp.into_inner(),
            Err(status) => {
                if is_transport_status(&status) {
                    state.evict_channel(coordinator_url, channel_gen).await;
                }
                let retry_without_tree_bundles = has_tree_bundles
                    && status.code() == Code::InvalidArgument
                    && req.link_mode != crate::proto::LinkMode::ClientVirtualSysroot as i32;
                return RemotePipelineOutcome::Fallback {
                    reason: format!("Execute RPC failed: {status}"),
                    retry_without_tree_bundles,
                    missing_native_libs: Vec::new(),
                    stats,
                };
            }
        };

        let mut retry_missing: Option<Vec<String>> = None;
        let mut inline_inputs_marked = false;
        let mut pipelined_blobs: HashMap<String, Vec<u8>> = HashMap::new();
        loop {
            let msg = match stream.message().await {
                Ok(m) => m,
                Err(status) => {
                    if is_transport_status(&status) {
                        state.evict_channel(coordinator_url, channel_gen).await;
                    }
                    let retry_without_tree_bundles = has_tree_bundles
                        && status.code() == Code::InvalidArgument
                        && req.link_mode != crate::proto::LinkMode::ClientVirtualSysroot as i32;
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("Execute stream error: {status}"),
                        retry_without_tree_bundles,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
            };
            let Some(ev) = msg else {
                break;
            };

            if matches!(
                ev.event,
                Some(
                    execute_event::Event::AcceptedJobId(_)
                        | execute_event::Event::PipelinedMetadata(_)
                        | execute_event::Event::Completed(_)
                )
            ) && !inline_inputs_marked
                && !req.inline_inputs.is_empty()
            {
                state.mark_remote_digests_known(
                    coordinator_url,
                    req.inline_inputs.iter().map(|b| b.digest.clone()),
                );
                inline_inputs_marked = true;
            }

            match ev.event {
                Some(execute_event::Event::AcceptedJobId(_)) => {
                    if !saw_accepted {
                        saw_accepted = true;
                        stats.queue_wait_ms = stats
                            .queue_wait_ms
                            .saturating_add(exec_submit_started.elapsed().as_millis() as u64);
                        exec_accepted_at = Some(Instant::now());
                    }
                    local_claim.take();
                    if let Some(ref tx) = event_tx {
                        if ev.is_sharded {
                            let _ = tx.send(ExecuteRemoteStreamEvent::ShardedAccepted).await;
                        }
                        if ev.slow_spillover {
                            let _ = tx.send(ExecuteRemoteStreamEvent::SlowSpillover).await;
                        }
                    }
                }
                Some(execute_event::Event::PipelinedMetadata(pm)) => {
                    local_claim.take();
                    let Some(meta) = pm.metadata else {
                        continue;
                    };
                    if CasStore::validate_digest(&meta.digest).is_err() {
                        tracing::warn!(
                            digest = %meta.digest,
                            "ignoring pipelined metadata with invalid digest"
                        );
                        continue;
                    }
                    if req.omit_output_blobs && is_stub_eligible_output(&meta.rel_path) {
                        state.mark_remote_digests_known(
                            coordinator_url,
                            std::iter::once(meta.digest.clone()),
                        );
                        if let Some(ref tx) = event_tx {
                            let _ = tx
                                .send(ExecuteRemoteStreamEvent::PipelinedMetadata(
                                    PipelinedMetadataDelivery {
                                        rel_path: meta.rel_path,
                                        digest: meta.digest,
                                        size_bytes: meta.size_bytes,
                                        is_stub: true,
                                        data: Vec::new(),
                                        json_artifact_line: pm.json_artifact_line,
                                    },
                                ))
                                .await;
                        }
                        continue;
                    }
                    let inline_res = verify_inline_blobs(ev.inline_blobs);
                    let data_opt = match inline_res {
                        Ok(mut map) => {
                            if let Some(bytes) = map.remove(&meta.digest)
                                && bytes.len() as u64 == meta.size_bytes
                            {
                                Some(bytes)
                            } else {
                                let pm_dl_started = Instant::now();
                                let pm_dl_res = download_verified_blob(
                                    &cas_pool.next_client(),
                                    &meta.digest,
                                    meta.size_bytes,
                                    state.preferred_download_zstd_level(coordinator_url),
                                )
                                .await;
                                stats.download_ms = stats
                                    .download_ms
                                    .saturating_add(pm_dl_started.elapsed().as_millis() as u64);
                                match pm_dl_res {
                                    Ok(bytes) => Some(bytes),
                                    Err(err) => {
                                        tracing::warn!(
                                            digest = %meta.digest,
                                            error = ?err,
                                            "failed downloading pipelined metadata blob"
                                        );
                                        None
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                digest = %meta.digest,
                                error = %err,
                                "pipelined inline metadata verification failed"
                            );
                            None
                        }
                    };
                    if let Some(data) = data_opt {
                        state.mark_remote_digests_known(
                            coordinator_url,
                            std::iter::once(meta.digest.clone()),
                        );
                        pipelined_blobs.insert(meta.digest.clone(), data.clone());
                        if let Some(ref tx) = event_tx {
                            let _ = tx
                                .send(ExecuteRemoteStreamEvent::PipelinedMetadata(
                                    PipelinedMetadataDelivery {
                                        rel_path: meta.rel_path,
                                        digest: meta.digest,
                                        size_bytes: meta.size_bytes,
                                        is_stub: false,
                                        data,
                                        json_artifact_line: pm.json_artifact_line,
                                    },
                                ))
                                .await;
                        }
                    }
                }
                Some(execute_event::Event::MissingBlobs(missing)) => {
                    state.forget_remote_digests(coordinator_url, &missing.digests);
                    let missing_stubs = find_missing_stub_inputs(
                        state,
                        &missing.digests,
                        input_blob_paths,
                        tree_bundle_specs,
                        stub_input_paths,
                    );
                    if !missing_stubs.is_empty() {
                        return RemotePipelineOutcome::MissingStubs {
                            missing_stubs,
                            stats,
                        };
                    }
                    retry_missing = Some(missing.digests);
                    break;
                }
                Some(execute_event::Event::Completed(result)) => {
                    local_claim.take();
                    let is_ac_hit = !req.no_cache
                        && !saw_accepted
                        && !ev.was_sharded
                        && ev.remote_duration_ms == 0
                        && result.exit_code == 0;
                    stats.was_sharded = ev.was_sharded;
                    stats.remote_exec_ms = if ev.remote_duration_ms > 0 {
                        ev.remote_duration_ms
                    } else if !is_ac_hit {
                        exec_accepted_at.map_or(0, |t| t.elapsed().as_millis() as u64)
                    } else {
                        0
                    };
                    if result.exit_code == 0 {
                        if !linked_glibc_compatible_for_request(&req, &result) {
                            return RemotePipelineOutcome::Fallback {
                                reason: "remote linked_glibc incompatible with client glibc"
                                    .into(),
                                retry_without_tree_bundles: false,
                                missing_native_libs: Vec::new(),
                                stats,
                            };
                        }
                        let mut preloaded = match verify_inline_blobs(ev.inline_blobs) {
                            Ok(map) => map,
                            Err(err) => {
                                return RemotePipelineOutcome::Fallback {
                                    reason: format!(
                                        "executed inline blob verification failed: {err:#}"
                                    ),
                                    retry_without_tree_bundles: false,
                                    missing_native_libs: Vec::new(),
                                    stats,
                                };
                            }
                        };
                        for (digest, data) in pipelined_blobs {
                            preloaded.entry(digest).or_insert(data);
                        }
                        let direct_hints = if state.direct_cas_pool.enabled {
                            build_validated_direct_hints(
                                &ev.direct_blob_hints,
                                crate::transport::is_https_url(coordinator_url),
                            )
                        } else {
                            HashMap::new()
                        };
                        let direct_fetch =
                            if state.direct_cas_pool.enabled && !direct_hints.is_empty() {
                                Some((&state.direct_cas_pool, direct_hints))
                            } else {
                                None
                            };
                        if non_inlined_digests.is_empty() && is_ac_hit {
                            stats.ac_lookup_ms = stats
                                .ac_lookup_ms
                                .saturating_add(exec_submit_started.elapsed().as_millis() as u64);
                        }
                        let dl_started = Instant::now();
                        let dl_res = download_outputs_for_pipeline(
                            &cas_pool,
                            &result,
                            preloaded,
                            req.omit_output_blobs,
                            staging_target,
                            direct_fetch,
                            state.preferred_download_zstd_level(coordinator_url),
                        )
                        .await;
                        stats.download_ms = stats
                            .download_ms
                            .saturating_add(dl_started.elapsed().as_millis() as u64);
                        match dl_res {
                            Ok(dl) => {
                                stats.from_action_cache = is_ac_hit;
                                stats.bytes_downloaded = dl.bytes_downloaded;
                                stats.bwob_bytes_avoided = dl.bwob_bytes_avoided;
                                stats.output_files = result.outputs.len() as u32;
                                stats.orig_compile_ms = if result.orig_compile_ms > 0 {
                                    result.orig_compile_ms
                                } else {
                                    ev.remote_duration_ms
                                };
                                stats.orig_worker_speed_score =
                                    if result.orig_worker_speed_score > 0.0 {
                                        result.orig_worker_speed_score
                                    } else {
                                        ev.executed_speed_score
                                    };
                                state.mark_remote_digests_known(
                                    coordinator_url,
                                    result.outputs.iter().map(|o| o.digest.clone()),
                                );
                                return RemotePipelineOutcome::Completed {
                                    result,
                                    output_blobs: dl.output_blobs,
                                    staged_output_files: dl.staged_output_files,
                                    from_action_cache: is_ac_hit,
                                    remote_duration_ms: ev.remote_duration_ms,
                                    was_sharded: ev.was_sharded,
                                    executed_speed_score: ev.executed_speed_score,
                                    stats,
                                };
                            }
                            Err(OutputDownloadError::NotFound(digest)) => {
                                state.forget_remote_digests(
                                    coordinator_url,
                                    std::slice::from_ref(&digest),
                                );
                                return RemotePipelineOutcome::Fallback {
                                    reason: format!("executed output {digest} missing from CAS"),
                                    retry_without_tree_bundles: false,
                                    missing_native_libs: Vec::new(),
                                    stats,
                                };
                            }
                            Err(OutputDownloadError::Transport(status)) => {
                                state
                                    .evict_cas_pool(coordinator_url, cas_pool.channel_gen)
                                    .await;
                                return RemotePipelineOutcome::Fallback {
                                    reason: format!("executed output download failed: {status}"),
                                    retry_without_tree_bundles: false,
                                    missing_native_libs: Vec::new(),
                                    stats,
                                };
                            }
                            Err(OutputDownloadError::Other(err)) => {
                                return RemotePipelineOutcome::Fallback {
                                    reason: format!(
                                        "executed output verification failed: {err:#}"
                                    ),
                                    retry_without_tree_bundles: false,
                                    missing_native_libs: Vec::new(),
                                    stats,
                                };
                            }
                        }
                    } else {
                        stats.orig_compile_ms = if result.orig_compile_ms > 0 {
                            result.orig_compile_ms
                        } else {
                            ev.remote_duration_ms
                        };
                        stats.orig_worker_speed_score = if result.orig_worker_speed_score > 0.0 {
                            result.orig_worker_speed_score
                        } else {
                            ev.executed_speed_score
                        };
                        return RemotePipelineOutcome::Completed {
                            result,
                            output_blobs: HashMap::new(),
                            staged_output_files: HashMap::new(),
                            from_action_cache: false,
                            remote_duration_ms: ev.remote_duration_ms,
                            was_sharded: ev.was_sharded,
                            executed_speed_score: ev.executed_speed_score,
                            stats,
                        };
                    }
                }
                Some(execute_event::Event::TryLocalReason(reason)) => {
                    if let Some(claim) = local_claim.take() {
                        state.park_handoff_claim(claim);
                    }
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("coordinator advised TryLocal: {reason}"),
                        retry_without_tree_bundles: false,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
                Some(execute_event::Event::UnavailableReason(reason)) => {
                    let retry_without_tree_bundles = has_tree_bundles
                        && req.link_mode == crate::proto::LinkMode::None as i32
                        && crate::action_key::requested_manifest_dir_mount(&req).is_none()
                        && crate::action_key::canonical_ws_rel_dir(&req).is_none()
                        && reason.to_ascii_lowercase().contains("no eligible");
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("coordinator unavailable: {reason}"),
                        retry_without_tree_bundles,
                        missing_native_libs: Vec::new(),
                        stats,
                    };
                }
                Some(execute_event::Event::LinkFallback(fb)) => {
                    local_claim.take();
                    return RemotePipelineOutcome::Fallback {
                        reason: format!("remote link fallback: {}", fb.reason),
                        retry_without_tree_bundles: false,
                        missing_native_libs: fb.missing_native_libs,
                        stats,
                    };
                }
                None => {}
            }
        }

        if let Some(ref missing_digests) = retry_missing
            && attempt == 0
        {
            let upload_started = Instant::now();
            let upload_res = upload_missing_blobs_from_paths(
                state,
                coordinator_url,
                &cas_pool,
                input_blob_paths,
                tree_bundle_specs,
                missing_digests,
                &session_id,
                UploadPriority::Foreground,
            )
            .await;
            stats.upload_ms = stats
                .upload_ms
                .saturating_add(upload_started.elapsed().as_millis() as u64);
            match upload_res {
                Ok(uploaded) => {
                    stats.bytes_uploaded = stats.bytes_uploaded.saturating_add(uploaded);
                }
                Err(err) => match err {
                    UploadError::Transport(status) => {
                        state
                            .evict_cas_pool(coordinator_url, cas_pool.channel_gen)
                            .await;
                        return RemotePipelineOutcome::Fallback {
                            reason: format!("retry UploadBlob failed: {status}"),
                            retry_without_tree_bundles: false,
                            missing_native_libs: Vec::new(),
                            stats,
                        };
                    }
                    UploadError::Other(reason) => {
                        return RemotePipelineOutcome::Fallback {
                            reason,
                            retry_without_tree_bundles: false,
                            missing_native_libs: Vec::new(),
                            stats,
                        };
                    }
                },
            }
            state.mark_remote_digests_known(coordinator_url, missing_digests.iter().cloned());
            if !req.inline_inputs.is_empty() {
                state.mark_remote_digests_known(
                    coordinator_url,
                    req.inline_inputs.iter().map(|b| b.digest.clone()),
                );
                req.inline_inputs.clear();
            }
            req.crates_io_hints.clear();
            continue;
        }

        return RemotePipelineOutcome::Fallback {
            reason: "Execute stream ended without completion".to_string(),
            retry_without_tree_bundles: false,
            missing_native_libs: Vec::new(),
            stats,
        };
    }

    RemotePipelineOutcome::Fallback {
        reason: "Execute failed after retry".to_string(),
        retry_without_tree_bundles: false,
        missing_native_libs: Vec::new(),
        stats,
    }
}

async fn send_shards_unavailable(
    write_half: &mut OwnedWriteHalf,
    reason: String,
    retry_without_tree_bundles: bool,
) -> anyhow::Result<()> {
    write_json_frame(
        write_half,
        &DaemonResponse::ExecuteShardsUnavailable {
            reason,
            retry_without_tree_bundles,
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_execute_shards_uds(
    state: &DaemonState,
    coordinator_url: &str,
    mut exec_req: ExecuteRequest,
    input_blob_paths: &HashMap<String, PathBuf>,
    tree_bundle_specs: &HashMap<String, TreeBundleSpec>,
    stub_input_paths: &HashMap<String, PathBuf>,
    exclude_worker_id: Option<String>,
    max_remote_shards: u32,
    explicit_codegen_units: Option<u32>,
    inject_lto_off: bool,
    remap_overrides: Vec<WireRemapOverride>,
    write_half: &mut OwnedWriteHalf,
) -> anyhow::Result<()> {
    let has_tree_bundles = request_has_tree_bundles(&exec_req);
    let unique_entries = match collect_unique_input_sources(
        state,
        coordinator_url,
        &exec_req.input_manifest,
        input_blob_paths,
        tree_bundle_specs,
        stub_input_paths,
    ) {
        Ok(v) => v,
        Err(reason) => {
            send_shards_unavailable(write_half, reason, false).await?;
            return Ok(());
        }
    };

    if !unique_entries.is_empty() {
        let hinted_digests: HashSet<String> = exec_req
            .crates_io_hints
            .iter()
            .map(|h| h.bundle_digest.clone())
            .collect();
        let classified = match tokio::task::spawn_blocking(move || {
            classify_inline_inputs_blocking(unique_entries, &hinted_digests)
        })
        .await
        {
                Ok(Ok(res)) => res,
                Ok(Err(reason)) => {
                    send_shards_unavailable(write_half, reason, false).await?;
                    return Ok(());
                }
                Err(err) => {
                    send_shards_unavailable(
                        write_half,
                        format!("classify_inline_inputs task failed: {err}"),
                        false,
                    )
                    .await?;
                    return Ok(());
                }
            };

        if !classified.small_sources.is_empty() {
            let small_sources = classified.small_sources;
            let tree_cache = Arc::clone(&state.tree_cache);
            match tokio::task::spawn_blocking(move || {
                read_inline_inputs_blocking(small_sources, tree_cache)
            })
            .await
            {
                Ok(Ok(inline_inputs)) => exec_req.inline_inputs = inline_inputs,
                Ok(Err(reason)) => {
                    send_shards_unavailable(write_half, reason, false).await?;
                    return Ok(());
                }
                Err(err) => {
                    send_shards_unavailable(
                        write_half,
                        format!("read_inline_inputs task failed: {err}"),
                        false,
                    )
                    .await?;
                    return Ok(());
                }
            }
        }
    }

    let (channel_gen, channel) = match state.get_or_connect_channel(coordinator_url).await {
        Ok(ch) => ch,
        Err(err) => {
            send_shards_unavailable(
                write_half,
                format!("coordinator connect failed: {err:#}"),
                false,
            )
            .await?;
            return Ok(());
        }
    };

    let lease_cas_client = CasServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut exec_client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let session_id = state
        .ensure_session_lease(coordinator_url, channel_gen, &lease_cas_client)
        .await;
    exec_req.session_id = session_id.clone();

    let cas_pool = match state.get_or_connect_cas_pool(coordinator_url).await {
        Ok(pool) => pool,
        Err(err) => {
            send_shards_unavailable(
                write_half,
                format!("coordinator CAS pool connect failed: {err:#}"),
                false,
            )
            .await?;
            return Ok(());
        }
    };

    let proto_overrides: Vec<RemapOverride> = remap_overrides
        .into_iter()
        .map(|r| RemapOverride {
            from_canonical: r.from_canonical,
            to: r.to,
        })
        .collect();

    let mut stats = RemoteTraceStats {
        was_sharded: true,
        ..Default::default()
    };

    for attempt in 0..2 {
        let inline_bytes: u64 = exec_req
            .inline_inputs
            .iter()
            .map(|b| b.data.len() as u64)
            .sum();
        stats.bytes_uploaded = stats.bytes_uploaded.saturating_add(inline_bytes);
        let exec_submit_started = Instant::now();
        let mut accepted_at: Option<Instant> = None;

        let shard_req = ExecuteShardsRequest {
            base_request: Some(exec_req.clone()),
            exclude_worker_id: exclude_worker_id.clone(),
            max_remote_shards,
            explicit_codegen_units,
            inject_lto_off,
            remap_overrides: proto_overrides.clone(),
        };

        let mut stream = match exec_client.execute_shards(shard_req).await {
            Ok(resp) => resp.into_inner(),
            Err(status) => {
                if is_transport_status(&status) {
                    state.evict_channel(coordinator_url, channel_gen).await;
                }
                let retry_without_tree_bundles =
                    has_tree_bundles && status.code() == Code::InvalidArgument;
                send_shards_unavailable(
                    write_half,
                    format!("ExecuteShards RPC failed: {status}"),
                    retry_without_tree_bundles,
                )
                .await?;
                return Ok(());
            }
        };

        let mut retry_missing: Option<Vec<String>> = None;
        let mut inline_inputs_marked = false;
        loop {
            let msg = match stream.message().await {
                Ok(m) => m,
                Err(status) => {
                    if is_transport_status(&status) {
                        state.evict_channel(coordinator_url, channel_gen).await;
                    }
                    let retry_without_tree_bundles =
                        has_tree_bundles && status.code() == Code::InvalidArgument;
                    send_shards_unavailable(
                        write_half,
                        format!("ExecuteShards stream error: {status}"),
                        retry_without_tree_bundles,
                    )
                    .await?;
                    return Ok(());
                }
            };
            let Some(ev) = msg else {
                break;
            };

            match ev.event {
                Some(execute_shards_event::Event::MissingBlobs(missing)) => {
                    state.forget_remote_digests(coordinator_url, &missing.digests);
                    let missing_stubs = find_missing_stub_inputs(
                        state,
                        &missing.digests,
                        input_blob_paths,
                        tree_bundle_specs,
                        stub_input_paths,
                    );
                    if !missing_stubs.is_empty() {
                        write_json_frame(
                            write_half,
                            &DaemonResponse::ExecuteShardsMissingStubs { missing_stubs },
                        )
                        .await?;
                        return Ok(());
                    }
                    retry_missing = Some(missing.digests);
                    break;
                }
                Some(execute_shards_event::Event::ShardsAccepted(acc)) => {
                    if accepted_at.is_none() {
                        stats.queue_wait_ms = stats
                            .queue_wait_ms
                            .saturating_add(exec_submit_started.elapsed().as_millis() as u64);
                        accepted_at = Some(Instant::now());
                    }
                    if !inline_inputs_marked && !exec_req.inline_inputs.is_empty() {
                        state.mark_remote_digests_known(
                            coordinator_url,
                            exec_req.inline_inputs.iter().map(|b| b.digest.clone()),
                        );
                        inline_inputs_marked = true;
                    }
                    write_json_frame(
                        write_half,
                        &DaemonResponse::ExecuteShardsAccepted {
                            shard_total: acc.shard_total,
                        },
                    )
                    .await?;
                }
                Some(execute_shards_event::Event::ShardObjects(mut obj_ev)) => {
                    let inline_outputs = std::mem::take(&mut obj_ev.inline_outputs);
                    let preloaded = match verify_inline_blobs(inline_outputs) {
                        Ok(map) => map,
                        Err(err) => {
                            send_shards_unavailable(
                                write_half,
                                format!("shard inline output verification failed: {err:#}"),
                                false,
                            )
                            .await?;
                            return Ok(());
                        }
                    };

                    let mut outputs: Vec<OutputFile> =
                        Vec::with_capacity(obj_ev.artifacts.len() * 2);
                    for art in &obj_ev.artifacts {
                        let Some(ref obj) = art.object else {
                            send_shards_unavailable(
                                write_half,
                                format!("shard artifact {} missing object file", art.cgu_name),
                                false,
                            )
                            .await?;
                            return Ok(());
                        };
                        outputs.push(obj.clone());
                        if let Some(ref asm) = art.global_asm_object {
                            outputs.push(asm.clone());
                        }
                        if let Some(ref dwo) = art.dwarf_object {
                            outputs.push(dwo.clone());
                        }
                    }

                    let dl_started = Instant::now();
                    let dl_res = download_action_outputs(
                        &cas_pool,
                        &ActionResult {
                            exit_code: 0,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            outputs,
                            linked_glibc: None,
                            orig_compile_ms: 0,
                            orig_worker_speed_score: 0.0,
                            embeds_canonical_src_path: false,
                            embeds_canonical_out_path: false,
                        },
                        preloaded,
                        false,
                        None,
                        state.preferred_download_zstd_level(coordinator_url),
                    )
                    .await;
                    stats.download_ms = stats
                        .download_ms
                        .saturating_add(dl_started.elapsed().as_millis() as u64);
                    let blobs = match dl_res {
                        Ok((b, _bwob_avoided)) => b,
                        Err(OutputDownloadError::NotFound(digest)) => {
                            state.forget_remote_digests(
                                coordinator_url,
                                std::slice::from_ref(&digest),
                            );
                            send_shards_unavailable(
                                write_half,
                                format!("shard output {digest} missing from CAS"),
                                false,
                            )
                            .await?;
                            return Ok(());
                        }
                        Err(OutputDownloadError::Transport(status)) => {
                            state
                                .evict_cas_pool(coordinator_url, cas_pool.channel_gen)
                                .await;
                            send_shards_unavailable(
                                write_half,
                                format!("shard output download failed: {status}"),
                                false,
                            )
                            .await?;
                            return Ok(());
                        }
                        Err(OutputDownloadError::Other(err)) => {
                            send_shards_unavailable(
                                write_half,
                                format!("shard output verification failed: {err:#}"),
                                false,
                            )
                            .await?;
                            return Ok(());
                        }
                    };

                    let shard_bytes: u64 = blobs.values().map(|v| v.len() as u64).sum();
                    stats.bytes_downloaded = stats.bytes_downloaded.saturating_add(shard_bytes);
                    let blob_count = u32::try_from(blobs.len())
                        .context("shard output blob count exceeds u32::MAX")?;
                    stats.output_files = stats.output_files.saturating_add(blob_count);
                    let prost_bytes = obj_ev.encode_to_vec();
                    write_json_frame(
                        write_half,
                        &DaemonResponse::ExecuteShardsObjects {
                            event: SerializedShardObjectsEvent { prost_bytes },
                            blob_count,
                        },
                    )
                    .await?;
                    if blob_count > 0 {
                        write_binary_blobs(write_half, &blobs).await?;
                    }
                }
                Some(execute_shards_event::Event::ShardCompileError(ce)) => {
                    write_json_frame(
                        write_half,
                        &DaemonResponse::ExecuteShardsCompileError {
                            exit_code: ce.exit_code,
                            stdout: ce.stdout,
                            stderr: ce.stderr,
                        },
                    )
                    .await?;
                    return Ok(());
                }
                Some(execute_shards_event::Event::UnavailableReason(reason)) => {
                    let retry_without_tree_bundles = has_tree_bundles
                        && reason.to_ascii_lowercase().contains("no eligible");
                    send_shards_unavailable(write_half, reason, retry_without_tree_bundles).await?;
                    return Ok(());
                }
                None => {}
            }
        }

        if let Some(ref missing_digests) = retry_missing
            && attempt == 0
        {
            let upload_started = Instant::now();
            let upload_res = upload_missing_blobs_from_paths(
                state,
                coordinator_url,
                &cas_pool,
                input_blob_paths,
                tree_bundle_specs,
                missing_digests,
                &session_id,
                UploadPriority::Foreground,
            )
            .await;
            stats.upload_ms = stats
                .upload_ms
                .saturating_add(upload_started.elapsed().as_millis() as u64);
            match upload_res {
                Ok(uploaded) => {
                    stats.bytes_uploaded = stats.bytes_uploaded.saturating_add(uploaded);
                }
                Err(err) => {
                    let reason = match err {
                        UploadError::Transport(status) => {
                            state
                                .evict_cas_pool(coordinator_url, cas_pool.channel_gen)
                                .await;
                            format!("ExecuteShards retry UploadBlob failed: {status}")
                        }
                        UploadError::Other(msg) => msg,
                    };
                    send_shards_unavailable(write_half, reason, false).await?;
                    return Ok(());
                }
            }
            state.mark_remote_digests_known(coordinator_url, missing_digests.iter().cloned());
            if !exec_req.inline_inputs.is_empty() {
                state.mark_remote_digests_known(
                    coordinator_url,
                    exec_req.inline_inputs.iter().map(|b| b.digest.clone()),
                );
                exec_req.inline_inputs.clear();
            }
            exec_req.crates_io_hints.clear();
            continue;
        }

        if retry_missing.is_some() {
            send_shards_unavailable(
                write_half,
                "ExecuteShards missing blobs after upload retry".to_string(),
                false,
            )
            .await?;
            return Ok(());
        }

        if let Some(t) = accepted_at {
            stats.remote_exec_ms = (t.elapsed().as_millis() as u64).saturating_sub(stats.download_ms);
        }
        write_json_frame(write_half, &DaemonResponse::ExecuteShardsDone { stats }).await?;
        return Ok(());
    }

    send_shards_unavailable(
        write_half,
        "ExecuteShards failed after retry".to_string(),
        false,
    )
    .await?;
    Ok(())
}

struct InFlightUploadGuard {
    map: InFlightUploadMap,
    key: (String, String),
    tx: Option<watch::Sender<Option<Result<(), UploadOutcome>>>>,
}

impl InFlightUploadGuard {
    fn complete(mut self, res: Result<(), UploadOutcome>) {
        {
            let mut guard = self
                .map
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(&self.key);
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(res));
        }
    }
}

impl Drop for InFlightUploadGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            {
                let mut guard = self
                    .map
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.remove(&self.key);
            }
            let _ = tx.send(Some(Err(UploadOutcome::Other(
                "upload task aborted".to_string(),
            ))));
        }
    }
}

async fn wait_upload_rx(
    digest: &str,
    mut rx: watch::Receiver<Option<Result<(), UploadOutcome>>>,
) -> Result<(), UploadError> {
    loop {
        if let Some(ref outcome) = *rx.borrow_and_update() {
            return match outcome {
                Ok(()) => Ok(()),
                Err(UploadOutcome::Transport(msg)) => Err(UploadError::Transport(msg.clone())),
                Err(UploadOutcome::Other(msg)) => Err(UploadError::Other(msg.clone())),
            };
        }
        if rx.changed().await.is_err() {
            return Err(UploadError::Other(format!(
                "singleflight upload channel closed unexpectedly for {digest}"
            )));
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn upload_missing_blobs_from_paths(
    state: &DaemonState,
    coordinator_url: &str,
    cas_pool: &CasChannelPool,
    input_blob_paths: &HashMap<String, PathBuf>,
    tree_bundle_specs: &HashMap<String, TreeBundleSpec>,
    missing_digests: &[String],
    session_id: &str,
    priority: UploadPriority,
) -> Result<u64, UploadError> {
    if missing_digests.is_empty() {
        return Ok(0);
    }

    let mut seen = HashSet::with_capacity(missing_digests.len());
    let mut upload_items: Vec<(String, InputSource)> = Vec::with_capacity(missing_digests.len());
    for digest in missing_digests {
        if seen.insert(digest.clone()) {
            let source = if let Some(spec) = tree_bundle_specs.get(digest).cloned() {
                InputSource::Bundle(spec)
            } else if let Some(bytes) = state.get_in_memory_blob_bytes(digest) {
                InputSource::InMemory(bytes)
            } else if let Some(path) = input_blob_paths.get(digest).cloned() {
                InputSource::File(path)
            } else {
                return Err(UploadError::Other(format!(
                    "missing local path for input digest {digest}"
                )));
            };
            upload_items.push((digest.clone(), source));
        }
    }

    struct OwnedUploadItem {
        digest: String,
        source: InputSource,
        est_bytes: u64,
        guard: InFlightUploadGuard,
        rx: UploadOutcomeRx,
    }

    let est_sizes: Vec<u64> = {
        let sources_for_stat: Vec<Option<PathBuf>> = upload_items
            .iter()
            .map(|(_, source)| match source {
                InputSource::File(p) => Some(p.clone()),
                InputSource::Bundle(_) | InputSource::InMemory(_) | InputSource::Stub => None,
            })
            .collect();
        let bundle_sizes: Vec<u64> = upload_items
            .iter()
            .map(|(_, source)| match source {
                InputSource::File(_) | InputSource::Stub => 0,
                InputSource::Bundle(spec) => spec.byte_len,
                InputSource::InMemory(bytes) => bytes.len() as u64,
            })
            .collect();
        let item_count = upload_items.len();
        let file_sizes = tokio::task::spawn_blocking(move || {
            sources_for_stat
                .into_iter()
                .map(|opt| {
                    opt.and_then(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                        .unwrap_or(0)
                })
                .collect::<Vec<u64>>()
        })
        .await
        .unwrap_or_else(|_| vec![0; item_count]);
        bundle_sizes
            .into_iter()
            .zip(file_sizes)
            .map(|(b, f)| b.max(f))
            .collect()
    };

    let mut waiters: Vec<(String, UploadOutcomeRx)> = Vec::new();
    let mut owned: Vec<OwnedUploadItem> = Vec::new();
    {
        let mut map = state
            .in_flight_uploads
            .lock()
            .expect("in_flight_uploads mutex poisoned");
        for ((digest, source), est_bytes) in upload_items.into_iter().zip(est_sizes) {
            let key = (coordinator_url.to_string(), digest.clone());
            if let Some(existing_rx) = map.get(&key) {
                waiters.push((digest, existing_rx.clone()));
            } else {
                let (tx, rx) = watch::channel::<Option<Result<(), UploadOutcome>>>(None);
                map.insert(key.clone(), rx.clone());
                let guard = InFlightUploadGuard {
                    map: Arc::clone(&state.in_flight_uploads),
                    key,
                    tx: Some(tx),
                };
                owned.push(OwnedUploadItem {
                    digest,
                    source,
                    est_bytes,
                    guard,
                    rx,
                });
            }
        }
    }

    if !owned.is_empty() {
        owned.sort_by_key(|item| item.est_bytes);

        let uploaded_bytes = Arc::new(AtomicU64::new(0));
        let mut all_receivers: Vec<(String, UploadOutcomeRx)> =
            Vec::with_capacity(waiters.len() + owned.len());
        all_receivers.extend(waiters);

        let mut streaming_files: Vec<(String, PathBuf, u64, InFlightUploadGuard)> = Vec::new();
        let mut batches: Vec<Vec<(String, InputSource, InFlightUploadGuard)>> = Vec::new();
        let mut current_batch: Vec<(String, InputSource, InFlightUploadGuard)> = Vec::new();
        let mut current_bytes: u64 = 0;

        for item in owned {
            all_receivers.push((item.digest.clone(), item.rx));
            match item.source {
                InputSource::File(path) if item.est_bytes > ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES => {
                    streaming_files.push((item.digest, path, item.est_bytes, item.guard));
                }
                source => {
                    if !current_batch.is_empty()
                        && (current_batch.len() >= MAX_BATCH_UPLOAD_BLOBS
                            || current_bytes.saturating_add(item.est_bytes)
                                > MAX_BATCH_UPLOAD_BYTES)
                    {
                        batches.push(std::mem::take(&mut current_batch));
                        current_bytes = 0;
                    }
                    current_bytes = current_bytes.saturating_add(item.est_bytes);
                    current_batch.push((item.digest, source, item.guard));
                }
            }
        }
        if !current_batch.is_empty() {
            batches.push(current_batch);
        }

        let pool_gen = cas_pool.channel_gen;
        for batch in batches {
            let Some(permit) = state.upload_scheduler.acquire(priority).await else {
                for (_, _, guard) in batch {
                    guard.complete(Err(UploadOutcome::Other(
                        "daemon CAS upload semaphore closed".to_string(),
                    )));
                }
                continue;
            };
            let tree_cache = Arc::clone(&state.tree_cache);
            let batch_cas_unsupported = Arc::clone(&state.batch_cas_unsupported);
            let uploaded_bytes = Arc::clone(&uploaded_bytes);
            let coord_url = coordinator_url.to_string();
            let sid = session_id.to_string();
            let mut client = cas_pool.next_client();

            tokio::spawn(async move {
                let _permit = permit;

                let mut prep_inputs: Vec<(String, InputSource)> = Vec::with_capacity(batch.len());
                let mut guards: Vec<(String, InFlightUploadGuard)> = Vec::with_capacity(batch.len());
                for (digest, source, guard) in batch {
                    prep_inputs.push((digest.clone(), source));
                    guards.push((digest, guard));
                }

                let encoded_res = tokio::task::spawn_blocking(move || {
                    let mut out = Vec::with_capacity(prep_inputs.len());
                    for (digest, source) in prep_inputs {
                        let res = resolve_input_bytes_blocking(&digest, &source, &tree_cache)
                            .and_then(|bytes| {
                                let byte_len = bytes.len() as u64;
                                encode_blob_chunks(&digest, &bytes)
                                    .map(|chunks| (chunks, byte_len))
                                    .map_err(|e| format!("failed to encode chunks for {digest}: {e}"))
                            });
                        out.push(res);
                    }
                    out
                })
                .await;

                let encoded_vec = match encoded_res {
                    Ok(v) => v,
                    Err(e) => {
                        for (_, guard) in guards {
                            guard.complete(Err(UploadOutcome::Other(format!(
                                "upload prep task failed: {e}"
                            ))));
                        }
                        return;
                    }
                };

                let mut valid_blobs: Vec<(String, Vec<BlobChunk>, u64, InFlightUploadGuard)> =
                    Vec::with_capacity(guards.len());
                for ((digest, guard), res) in guards.into_iter().zip(encoded_vec) {
                    match res {
                        Ok((mut chunks, byte_len)) => {
                            if !sid.is_empty()
                                && let Some(first) = chunks.first_mut()
                            {
                                first.session_id = sid.clone();
                            }
                            valid_blobs.push((digest, chunks, byte_len, guard));
                        }
                        Err(msg) => guard.complete(Err(UploadOutcome::Other(msg))),
                    }
                }

                if valid_blobs.is_empty() {
                    return;
                }

                let use_batch = {
                    let map = batch_cas_unsupported
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    map.get(&coord_url).copied() != Some(pool_gen)
                };

                if use_batch {
                    let all_chunks: Vec<BlobChunk> = valid_blobs
                        .iter()
                        .flat_map(|(_, chunks, _, _)| chunks.iter().cloned())
                        .collect();
                    match client
                        .batch_upload_blobs(tokio_stream::iter(all_chunks))
                        .await
                    {
                        Ok(_) => {
                            let batch_bytes: u64 = valid_blobs
                                .iter()
                                .map(|(_, _, byte_len, _)| *byte_len)
                                .fold(0u64, |acc, n| acc.saturating_add(n));
                            uploaded_bytes.fetch_add(batch_bytes, Ordering::Release);
                            for (_, _, _, guard) in valid_blobs {
                                guard.complete(Ok(()));
                            }
                            return;
                        }
                        Err(status) if status.code() == Code::Unimplemented => {
                            let mut map = batch_cas_unsupported
                                .lock()
                                .unwrap_or_else(|p| p.into_inner());
                            map.insert(coord_url.clone(), pool_gen);
                        }
                        Err(status) => {
                            let outcome = if is_transport_status(&status) {
                                UploadOutcome::Transport(status.to_string())
                            } else {
                                UploadOutcome::Other(format!("BatchUploadBlobs failed: {status}"))
                            };
                            for (_, _, _, guard) in valid_blobs {
                                guard.complete(Err(outcome.clone()));
                            }
                            return;
                        }
                    }
                }

                for (digest, chunks, byte_len, guard) in valid_blobs {
                    let outcome = match client.upload_blob(tokio_stream::iter(chunks)).await {
                        Ok(_) => {
                            uploaded_bytes.fetch_add(byte_len, Ordering::Release);
                            Ok(())
                        }
                        Err(status) => {
                            if is_transport_status(&status) {
                                Err(UploadOutcome::Transport(status.to_string()))
                            } else {
                                Err(UploadOutcome::Other(format!(
                                    "UploadBlob failed for {digest}: {status}"
                                )))
                            }
                        }
                    };
                    guard.complete(outcome);
                }
            });
        }

        for (digest, path, est_bytes, guard) in streaming_files {
            let Some(permit) = state.upload_scheduler.acquire(priority).await else {
                guard.complete(Err(UploadOutcome::Other(
                    "daemon CAS upload semaphore closed".to_string(),
                )));
                continue;
            };
            let uploaded_bytes = Arc::clone(&uploaded_bytes);
            let sid = session_id.to_string();
            let mut client = cas_pool.next_client();

            tokio::spawn(async move {
                let _permit = permit;

                let (res_tx, mut res_rx) = mpsc::channel::<Result<BlobChunk, CasError>>(8);
                let (chunk_tx, chunk_rx) = mpsc::channel::<BlobChunk>(8);
                let enc_err: Arc<std::sync::Mutex<Option<String>>> =
                    Arc::new(std::sync::Mutex::new(None));
                let mut enc_guard = AbortOnDrop(spawn_stream_encode_file_chunks(
                    digest.clone(),
                    path,
                    est_bytes,
                    sid,
                    None,
                    res_tx,
                ));
                let enc_err_c = Arc::clone(&enc_err);
                let mut bridge_guard = AbortOnDrop(tokio::spawn(async move {
                    while let Some(res) = res_rx.recv().await {
                        match res {
                            Ok(chunk) => {
                                if chunk_tx.send(chunk).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                *enc_err_c.lock().unwrap_or_else(|p| p.into_inner()) =
                                    Some(e.to_string());
                                break;
                            }
                        }
                    }
                    drop(chunk_tx);
                }));

                let rpc_res = client.upload_blob(ReceiverStream::new(chunk_rx)).await;
                if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                    guard.complete(Err(UploadOutcome::Other(format!(
                        "stream encode failed for {digest}: {err}"
                    ))));
                    return;
                }
                if let Err(status) = rpc_res {
                    let outcome = if is_transport_status(&status) {
                        UploadOutcome::Transport(status.to_string())
                    } else {
                        UploadOutcome::Other(format!("UploadBlob failed for {digest}: {status}"))
                    };
                    guard.complete(Err(outcome));
                    return;
                }
                let _ = (&mut bridge_guard.0).await;
                let _ = (&mut enc_guard.0).await;
                if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                    guard.complete(Err(UploadOutcome::Other(format!(
                        "stream encode failed for {digest}: {err}"
                    ))));
                    return;
                }
                uploaded_bytes.fetch_add(est_bytes, Ordering::Release);
                guard.complete(Ok(()));
            });
        }

        for (digest, rx) in all_receivers {
            wait_upload_rx(&digest, rx).await?;
        }
        return Ok(uploaded_bytes.load(Ordering::Acquire));
    }

    for (digest, rx) in waiters {
        wait_upload_rx(&digest, rx).await?;
    }
    Ok(0)
}

type DirectBlobHintMap = HashMap<String, (String, String)>;

fn build_validated_direct_hints(
    hints: &[DirectBlobHint],
    require_https: bool,
) -> DirectBlobHintMap {
    let mut map = HashMap::new();
    if hints.is_empty() {
        return map;
    }
    let now = current_unix_secs();
    for hint in hints {
        if hint.digest.is_empty() || hint.token.is_empty() || hint.expires_at_unix_secs < now {
            continue;
        }
        if CasStore::validate_digest(&hint.digest).is_err() {
            continue;
        }
        match validate_direct_cas_url(&hint.url) {
            Ok(canonical_url) => {
                if require_https && !crate::transport::is_https_url(&canonical_url) {
                    tracing::debug!(
                        digest = %hint.digest,
                        url = %canonical_url,
                        "ignoring plaintext http:// direct blob hint for https:// coordinator"
                    );
                    continue;
                }
                map.entry(hint.digest.clone())
                    .or_insert((canonical_url, hint.token.clone()));
            }
            Err(err) => {
                tracing::debug!(
                    digest = %hint.digest,
                    url = %hint.url,
                    error = %err,
                    "ignoring invalid direct blob hint URL"
                );
            }
        }
    }
    map
}

async fn fetch_with_direct_fallback<T, F, Fut, G, GFut>(
    digest: &str,
    direct_attempt: Option<(DirectCasPool, (String, String))>,
    direct_fn: F,
    coord_fn: G,
) -> Result<T, OutputDownloadError>
where
    F: FnOnce(CasServiceClient<Channel>, String, Duration) -> Fut,
    Fut: std::future::Future<Output = Result<T, OutputDownloadError>>,
    G: FnOnce() -> GFut,
    GFut: std::future::Future<Output = Result<T, OutputDownloadError>>,
{
    if let Some((direct_pool, (canonical_url, token))) = direct_attempt {
        let header_timeout = direct_pool.connect_timeout.max(Duration::from_secs(1));
        match direct_pool.get_or_connect(&canonical_url).await {
            Ok(direct_client) => match direct_fn(direct_client, token, header_timeout).await {
                Ok(val) => return Ok(val),
                Err(err) => {
                    tracing::debug!(
                        %digest,
                        url = %canonical_url,
                        error = ?err,
                        "direct worker fetch failed; falling back to coordinator CAS"
                    );
                    direct_pool.evict(&canonical_url).await;
                }
            },
            Err(err) => {
                tracing::debug!(
                    %digest,
                    url = %canonical_url,
                    error = ?err,
                    "direct worker fetch failed; falling back to coordinator CAS"
                );
                direct_pool.evict(&canonical_url).await;
            }
        }
    }
    coord_fn().await
}

async fn download_action_outputs(
    cas_pool: &CasChannelPool,
    result: &ActionResult,
    mut preloaded: HashMap<String, Vec<u8>>,
    omit_stub_eligible: bool,
    direct_fetch: Option<(&DirectCasPool, DirectBlobHintMap)>,
    preferred_zstd_level: u32,
) -> Result<(HashMap<String, Vec<u8>>, u64), OutputDownloadError> {
    let mut expected_sizes: HashMap<String, u64> = HashMap::with_capacity(result.outputs.len());
    let mut unique_outputs: Vec<(String, u64)> = Vec::with_capacity(result.outputs.len());
    let mut skipped_digests: HashSet<&str> = HashSet::new();
    let mut bwob_bytes_avoided: u64 = 0;
    for output in &result.outputs {
        if omit_stub_eligible && is_stub_eligible_output(&output.rel_path) {
            if skipped_digests.insert(output.digest.as_str()) {
                bwob_bytes_avoided = bwob_bytes_avoided.saturating_add(output.size_bytes);
            }
            continue;
        }
        if let Some(&existing_size) = expected_sizes.get(&output.digest) {
            if existing_size != output.size_bytes {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "duplicate output digest {} size mismatch: cached {} vs {}",
                    output.digest,
                    existing_size,
                    output.size_bytes
                )));
            }
            continue;
        }
        expected_sizes.insert(output.digest.clone(), output.size_bytes);
        unique_outputs.push((output.digest.clone(), output.size_bytes));
    }

    let (direct_pool_opt, mut direct_hints) = match direct_fetch {
        Some((pool, hints)) if pool.enabled && !hints.is_empty() => (Some(pool.clone()), hints),
        _ => (None, HashMap::new()),
    };

    let mut output_blobs: HashMap<String, Vec<u8>> = HashMap::with_capacity(unique_outputs.len());
    let mut join_set: JoinSet<Result<(String, Vec<u8>), OutputDownloadError>> = JoinSet::new();
    for (digest, expected_size) in unique_outputs {
        if let Some(data) = preloaded.remove(&digest) {
            if data.len() as u64 != expected_size {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "inline output digest {} size mismatch: expected {}, got {}",
                    digest,
                    expected_size,
                    data.len()
                )));
            }
            output_blobs.insert(digest, data);
            continue;
        }
        while join_set.len() >= MAX_CONCURRENT_CAS_TRANSFERS {
            let (d, data) = join_set
                .join_next()
                .await
                .expect("join_set non-empty")
                .map_err(|e| {
                    OutputDownloadError::Other(anyhow::anyhow!(
                        "output download task failed: {e}"
                    ))
                })??;
            output_blobs.insert(d, data);
        }
        let client = cas_pool.next_client();
        let direct_attempt = direct_pool_opt
            .as_ref()
            .and_then(|pool| direct_hints.remove(&digest).map(|hint| (pool.clone(), hint)));
        join_set.spawn(async move {
            let data = fetch_with_direct_fallback(
                &digest,
                direct_attempt,
                |direct_client, token, header_timeout| {
                    let digest = &digest;
                    async move {
                        download_verified_blob_with_options(
                            &direct_client,
                            digest,
                            expected_size,
                            Some(&token),
                            Some(header_timeout),
                            preferred_zstd_level,
                        )
                        .await
                    }
                },
                || download_verified_blob(&client, &digest, expected_size, preferred_zstd_level),
            )
            .await?;
            Ok((digest, data))
        });
    }

    while let Some(joined) = join_set.join_next().await {
        let (d, data) = joined.map_err(|e| {
            OutputDownloadError::Other(anyhow::anyhow!("output download task failed: {e}"))
        })??;
        output_blobs.insert(d, data);
    }
    Ok((output_blobs, bwob_bytes_avoided))
}

async fn open_download_blob_stream<T>(
    cas_client: &CasServiceClient<T>,
    digest: &str,
    bearer_token: Option<&str>,
    header_timeout: Option<Duration>,
    preferred_zstd_level: u32,
) -> Result<tonic::Streaming<BlobChunk>, OutputDownloadError>
where
    T: tonic::client::GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<tonic::codegen::StdError>,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
{
    CasStore::validate_digest(digest).map_err(|e| OutputDownloadError::Other(e.into()))?;

    let mut req = tonic::Request::new(DownloadBlobRequest {
        digest: digest.to_string(),
        preferred_zstd_level,
    });
    if let Some(tok) = bearer_token {
        let val = tonic::metadata::MetadataValue::try_from(format!("Bearer {tok}")).map_err(
            |e| OutputDownloadError::Other(anyhow::anyhow!("invalid direct-fetch bearer token: {e}")),
        )?;
        req.metadata_mut().insert("authorization", val);
    }

    let mut client = cas_client.clone();
    let rpc_res = match header_timeout {
        Some(t) => tokio::time::timeout(t, client.download_blob(req))
            .await
            .map_err(|_| {
                OutputDownloadError::Transport(tonic::Status::deadline_exceeded(format!(
                    "DownloadBlob response headers timed out for {digest}"
                )))
            })?,
        None => client.download_blob(req).await,
    };

    match rpc_res {
        Ok(resp) => Ok(resp.into_inner()),
        Err(status) if status.code() == Code::NotFound => {
            Err(OutputDownloadError::NotFound(digest.to_string()))
        }
        Err(status) if is_transport_status(&status) => Err(OutputDownloadError::Transport(status)),
        Err(status) => Err(OutputDownloadError::Other(status.into())),
    }
}

async fn download_verified_blob(
    cas_client: &CasServiceClient<CoordinatorChannel>,
    digest: &str,
    expected_size: u64,
    preferred_zstd_level: u32,
) -> Result<Vec<u8>, OutputDownloadError> {
    download_verified_blob_with_options(
        cas_client,
        digest,
        expected_size,
        None,
        None,
        preferred_zstd_level,
    )
    .await
}

async fn download_verified_blob_with_options<T>(
    cas_client: &CasServiceClient<T>,
    digest: &str,
    expected_size: u64,
    bearer_token: Option<&str>,
    header_timeout: Option<Duration>,
    preferred_zstd_level: u32,
) -> Result<Vec<u8>, OutputDownloadError>
where
    T: tonic::client::GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<tonic::codegen::StdError>,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
{
    let mut stream = open_download_blob_stream(
        cas_client,
        digest,
        bearer_token,
        header_timeout,
        preferred_zstd_level,
    )
    .await?;

    let initial_cap = usize::try_from(expected_size)
        .unwrap_or(usize::MAX)
        .min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(initial_cap);
    let mut chunk_idx = 0usize;
    let mut declared_total = 0u64;
    let mut expected_offset = 0u64;

    loop {
        let maybe_chunk = match stream.message().await {
            Ok(c) => c,
            Err(status) if status.code() == Code::NotFound => {
                return Err(OutputDownloadError::NotFound(digest.to_string()));
            }
            Err(status) if is_transport_status(&status) => {
                return Err(OutputDownloadError::Transport(status));
            }
            Err(status) => return Err(OutputDownloadError::Other(status.into())),
        };
        let Some(chunk) = maybe_chunk else {
            break;
        };

        if chunk_idx == 0 {
            if chunk.digest != digest {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk 0 digest mismatch: expected {}, got {}",
                    digest,
                    chunk.digest
                )));
            }
            if chunk.offset != 0 {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk 0 offset must be 0, got {}",
                    chunk.offset
                )));
            }
            declared_total = chunk.total_size;
            if declared_total != expected_size {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk 0 total_size mismatch for {digest}: expected {expected_size}, got {declared_total}"
                )));
            }
        } else {
            if !chunk.digest.is_empty() && chunk.digest != digest {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk {chunk_idx} digest mismatch: expected {}, got {}",
                    digest,
                    chunk.digest
                )));
            }
            if chunk.total_size != 0 && chunk.total_size != declared_total {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk {chunk_idx} total_size mismatch: expected {}, got {}",
                    declared_total,
                    chunk.total_size
                )));
            }
            if declared_total == 0 || chunk.raw_len == 0 {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob unexpected empty or trailing chunk {chunk_idx} for {digest}"
                )));
            }
        }

        if chunk.offset != expected_offset {
            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                "DownloadBlob non-contiguous offset: expected {}, got {}",
                expected_offset,
                chunk.offset
            )));
        }

        let raw_len = usize::try_from(chunk.raw_len).map_err(|_| {
            OutputDownloadError::Other(anyhow::anyhow!("DownloadBlob chunk raw_len overflow"))
        })?;
        let raw = decompress_chunk(&chunk.zstd_data, raw_len)
            .map_err(|e| OutputDownloadError::Other(e.into()))?;
        let next_offset = expected_offset
            .checked_add(raw.len() as u64)
            .ok_or_else(|| {
                OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob size overflow for {digest}"
                ))
            })?;
        if next_offset > declared_total {
            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                "DownloadBlob exceeded declared total_size for {digest}: {next_offset} > {declared_total}"
            )));
        }
        buf.extend_from_slice(&raw);
        expected_offset = next_offset;
        chunk_idx += 1;
    }

    if chunk_idx == 0 {
        return Err(OutputDownloadError::Other(anyhow::anyhow!(
            "empty DownloadBlob stream for {digest}"
        )));
    }
    if expected_offset != declared_total || expected_offset != expected_size {
        return Err(OutputDownloadError::Other(anyhow::anyhow!(
            "DownloadBlob size mismatch for {digest}: got {expected_offset}, declared {declared_total}, expected {expected_size}"
        )));
    }

    let actual_digest = blake3::hash(&buf).to_hex().to_string();
    if actual_digest != digest {
        return Err(OutputDownloadError::Other(anyhow::anyhow!(
            "DownloadBlob BLAKE3 mismatch: expected {digest}, got {actual_digest}"
        )));
    }

    Ok(buf)
}

enum DownloadWriterMsg {
    Chunk { zstd_data: Vec<u8>, raw_len: usize },
    Eof,
}

fn spawn_staging_file_writer(
    staging_dir: PathBuf,
    expected_digest: String,
    expected_size: u64,
    tracker: Option<SharedStagedTracker>,
) -> (
    mpsc::Sender<DownloadWriterMsg>,
    tokio::task::JoinHandle<anyhow::Result<PathBuf>>,
) {
    let (msg_tx, mut msg_rx) = mpsc::channel::<DownloadWriterMsg>(8);
    let handle = tokio::task::spawn_blocking(move || -> anyhow::Result<PathBuf> {
        struct UnlinkOnDrop {
            path: Option<PathBuf>,
        }
        impl Drop for UnlinkOnDrop {
            fn drop(&mut self) {
                if let Some(p) = self.path.take() {
                    let _ = std::fs::remove_file(p);
                }
            }
        }

        std::fs::create_dir_all(&staging_dir).with_context(|| {
            format!(
                "failed to create client staging directory {}",
                staging_dir.display()
            )
        })?;
        let path = staging_dir.join(format!(
            "{STAGING_FILE_PREFIX}{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("failed to create staging file {}", path.display()))?;
        let mut unlink_guard = UnlinkOnDrop {
            path: Some(path.clone()),
        };

        let mut writer = BufWriter::new(file);
        let mut hasher = blake3::Hasher::new();
        let mut written: u64 = 0;
        let mut saw_eof = false;

        while let Some(msg) = msg_rx.blocking_recv() {
            match msg {
                DownloadWriterMsg::Chunk { zstd_data, raw_len } => {
                    let raw = decompress_chunk(&zstd_data, raw_len)?;
                    let next_written = written
                        .checked_add(raw.len() as u64)
                        .ok_or_else(|| {
                            anyhow::anyhow!("staging file size overflow for {expected_digest}")
                        })?;
                    if next_written > expected_size {
                        anyhow::bail!(
                            "staging file exceeded expected size for {expected_digest}: {next_written} > {expected_size}"
                        );
                    }
                    hasher.update(&raw);
                    writer.write_all(&raw)?;
                    written = next_written;
                }
                DownloadWriterMsg::Eof => {
                    saw_eof = true;
                    break;
                }
            }
        }

        if !saw_eof {
            anyhow::bail!("staging download stream aborted before EOF for {expected_digest}");
        }
        if written != expected_size {
            anyhow::bail!(
                "staging download size mismatch for {expected_digest}: expected {expected_size}, got {written}"
            );
        }
        writer.flush()?;
        drop(writer);

        let actual_digest = hasher.finalize().to_hex();
        if actual_digest.as_str() != expected_digest {
            anyhow::bail!(
                "DownloadBlob BLAKE3 mismatch: expected {expected_digest}, got {actual_digest}"
            );
        }

        let accepted = tracker.as_ref().is_none_or(|t| t.record(path.clone()));
        if !accepted {
            anyhow::bail!("staging guard already closed");
        }
        unlink_guard.path = None;
        Ok(path)
    });
    (msg_tx, handle)
}

async fn download_verified_blob_to_file(
    cas_client: &CasServiceClient<CoordinatorChannel>,
    digest: &str,
    expected_size: u64,
    staging_dir: &Path,
    tracker: Option<&SharedStagedTracker>,
    preferred_zstd_level: u32,
) -> Result<PathBuf, OutputDownloadError> {
    download_verified_blob_to_file_with_options(
        cas_client,
        digest,
        expected_size,
        staging_dir,
        tracker,
        None,
        None,
        preferred_zstd_level,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn download_verified_blob_to_file_with_options<T>(
    cas_client: &CasServiceClient<T>,
    digest: &str,
    expected_size: u64,
    staging_dir: &Path,
    tracker: Option<&SharedStagedTracker>,
    bearer_token: Option<&str>,
    header_timeout: Option<Duration>,
    preferred_zstd_level: u32,
) -> Result<PathBuf, OutputDownloadError>
where
    T: tonic::client::GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<tonic::codegen::StdError>,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
{
    let mut stream = open_download_blob_stream(
        cas_client,
        digest,
        bearer_token,
        header_timeout,
        preferred_zstd_level,
    )
    .await?;

    let (msg_tx, writer_handle) = spawn_staging_file_writer(
        staging_dir.to_path_buf(),
        digest.to_string(),
        expected_size,
        tracker.cloned(),
    );

    let recv_res: Result<bool, OutputDownloadError> = async move {
        let mut chunk_idx = 0usize;
        let mut declared_total = 0u64;
        let mut expected_offset = 0u64;

        loop {
            let maybe_chunk = match stream.message().await {
                Ok(c) => c,
                Err(status) if status.code() == Code::NotFound => {
                    return Err(OutputDownloadError::NotFound(digest.to_string()));
                }
                Err(status) if is_transport_status(&status) => {
                    return Err(OutputDownloadError::Transport(status));
                }
                Err(status) => return Err(OutputDownloadError::Other(status.into())),
            };
            let Some(chunk) = maybe_chunk else {
                break;
            };

            if chunk_idx == 0 {
                if chunk.digest != digest {
                    return Err(OutputDownloadError::Other(anyhow::anyhow!(
                        "DownloadBlob chunk 0 digest mismatch: expected {}, got {}",
                        digest,
                        chunk.digest
                    )));
                }
                if chunk.offset != 0 {
                    return Err(OutputDownloadError::Other(anyhow::anyhow!(
                        "DownloadBlob chunk 0 offset must be 0, got {}",
                        chunk.offset
                    )));
                }
                declared_total = chunk.total_size;
                if declared_total != expected_size {
                    return Err(OutputDownloadError::Other(anyhow::anyhow!(
                        "DownloadBlob chunk 0 total_size mismatch for {digest}: expected {expected_size}, got {declared_total}"
                    )));
                }
            } else {
                if !chunk.digest.is_empty() && chunk.digest != digest {
                    return Err(OutputDownloadError::Other(anyhow::anyhow!(
                        "DownloadBlob chunk {chunk_idx} digest mismatch: expected {}, got {}",
                        digest,
                        chunk.digest
                    )));
                }
                if chunk.total_size != 0 && chunk.total_size != declared_total {
                    return Err(OutputDownloadError::Other(anyhow::anyhow!(
                        "DownloadBlob chunk {chunk_idx} total_size mismatch: expected {}, got {}",
                        declared_total,
                        chunk.total_size
                    )));
                }
                if declared_total == 0 || chunk.raw_len == 0 {
                    return Err(OutputDownloadError::Other(anyhow::anyhow!(
                        "DownloadBlob unexpected empty or trailing chunk {chunk_idx} for {digest}"
                    )));
                }
            }

            if chunk.offset != expected_offset {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob non-contiguous offset: expected {}, got {}",
                    expected_offset,
                    chunk.offset
                )));
            }

            let raw_len = usize::try_from(chunk.raw_len).map_err(|_| {
                OutputDownloadError::Other(anyhow::anyhow!("DownloadBlob chunk raw_len overflow"))
            })?;
            if raw_len > CHUNK_SIZE_BYTES {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk raw_len {raw_len} exceeds CHUNK_SIZE_BYTES ({CHUNK_SIZE_BYTES}) for {digest}"
                )));
            }
            if (declared_total > 0 || chunk_idx > 0) && raw_len == 0 {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob zero-length chunk {chunk_idx} for non-empty blob {digest}"
                )));
            }
            let next_offset = expected_offset
                .checked_add(raw_len as u64)
                .ok_or_else(|| {
                    OutputDownloadError::Other(anyhow::anyhow!(
                        "DownloadBlob size overflow for {digest}"
                    ))
                })?;
            if next_offset > declared_total {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "DownloadBlob exceeded declared total_size for {digest}: {next_offset} > {declared_total}"
                )));
            }

            if msg_tx
                .send(DownloadWriterMsg::Chunk {
                    zstd_data: chunk.zstd_data,
                    raw_len,
                })
                .await
                .is_err()
            {
                return Ok(false);
            }
            expected_offset = next_offset;
            chunk_idx += 1;
        }

        if chunk_idx == 0 {
            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                "empty DownloadBlob stream for {digest}"
            )));
        }
        if expected_offset != declared_total || expected_offset != expected_size {
            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                "DownloadBlob size mismatch for {digest}: got {expected_offset}, declared {declared_total}, expected {expected_size}"
            )));
        }

        let _ = msg_tx.send(DownloadWriterMsg::Eof).await;
        Ok(true)
    }
    .await;

    match recv_res {
        Err(err) => {
            let _ = writer_handle.await;
            Err(err)
        }
        Ok(false) => match writer_handle.await {
            Ok(Err(e)) => Err(OutputDownloadError::Other(e)),
            Err(je) => Err(OutputDownloadError::Other(anyhow::anyhow!(
                "staging writer task failed: {je}"
            ))),
            Ok(Ok(_)) => Err(OutputDownloadError::Other(anyhow::anyhow!(
                "staging writer exited early"
            ))),
        },
        Ok(true) => writer_handle
            .await
            .map_err(|je| {
                OutputDownloadError::Other(anyhow::anyhow!("staging writer task failed: {je}"))
            })?
            .map_err(OutputDownloadError::Other),
    }
}

struct DownloadedActionOutputs {
    output_blobs: HashMap<String, Vec<u8>>,
    staged_output_files: HashMap<String, PathBuf>,
    bytes_downloaded: u64,
    bwob_bytes_avoided: u64,
}

async fn download_outputs_for_pipeline(
    cas_pool: &CasChannelPool,
    result: &ActionResult,
    preloaded: HashMap<String, Vec<u8>>,
    omit_stub_eligible: bool,
    staging_target: Option<(&Path, &SharedStagedTracker)>,
    direct_fetch: Option<(&DirectCasPool, DirectBlobHintMap)>,
    preferred_zstd_level: u32,
) -> Result<DownloadedActionOutputs, OutputDownloadError> {
    if let Some((staging_dir, tracker)) = staging_target {
        download_action_outputs_staged(
            cas_pool,
            result,
            preloaded,
            omit_stub_eligible,
            staging_dir,
            tracker,
            direct_fetch,
            preferred_zstd_level,
        )
        .await
    } else {
        let (output_blobs, bwob_bytes_avoided) = download_action_outputs(
            cas_pool,
            result,
            preloaded,
            omit_stub_eligible,
            direct_fetch,
            preferred_zstd_level,
        )
        .await?;
        let bytes_downloaded = output_blobs.values().map(|v| v.len() as u64).sum();
        Ok(DownloadedActionOutputs {
            output_blobs,
            staged_output_files: HashMap::new(),
            bytes_downloaded,
            bwob_bytes_avoided,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn download_action_outputs_staged(
    cas_pool: &CasChannelPool,
    result: &ActionResult,
    mut preloaded: HashMap<String, Vec<u8>>,
    omit_stub_eligible: bool,
    staging_dir: &Path,
    tracker: &SharedStagedTracker,
    direct_fetch: Option<(&DirectCasPool, DirectBlobHintMap)>,
    preferred_zstd_level: u32,
) -> Result<DownloadedActionOutputs, OutputDownloadError> {
    let mut expected_sizes: HashMap<String, u64> = HashMap::with_capacity(result.outputs.len());
    let mut unique_outputs: Vec<(String, u64)> = Vec::with_capacity(result.outputs.len());
    let mut skipped_digests: HashSet<&str> = HashSet::new();
    let mut bwob_bytes_avoided: u64 = 0;
    for output in &result.outputs {
        if omit_stub_eligible && is_stub_eligible_output(&output.rel_path) {
            if skipped_digests.insert(output.digest.as_str()) {
                bwob_bytes_avoided = bwob_bytes_avoided.saturating_add(output.size_bytes);
            }
            continue;
        }
        if let Some(&existing_size) = expected_sizes.get(&output.digest) {
            if existing_size != output.size_bytes {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "duplicate output digest {} size mismatch: cached {} vs {}",
                    output.digest,
                    existing_size,
                    output.size_bytes
                )));
            }
            continue;
        }
        expected_sizes.insert(output.digest.clone(), output.size_bytes);
        unique_outputs.push((output.digest.clone(), output.size_bytes));
    }

    let (direct_pool_opt, mut direct_hints) = match direct_fetch {
        Some((pool, hints)) if pool.enabled && !hints.is_empty() => (Some(pool.clone()), hints),
        _ => (None, HashMap::new()),
    };

    let mut output_blobs: HashMap<String, Vec<u8>> = HashMap::new();
    let mut staged_output_files: HashMap<String, PathBuf> =
        HashMap::with_capacity(unique_outputs.len());
    let mut bytes_downloaded: u64 = 0;
    let mut join_set: JoinSet<Result<(String, u64, PathBuf), OutputDownloadError>> = JoinSet::new();

    for (digest, expected_size) in unique_outputs {
        if let Some(data) = preloaded.remove(&digest) {
            if data.len() as u64 != expected_size {
                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                    "inline output digest {} size mismatch: expected {}, got {}",
                    digest,
                    expected_size,
                    data.len()
                )));
            }
            bytes_downloaded = bytes_downloaded.saturating_add(expected_size);
            output_blobs.insert(digest, data);
            continue;
        }
        while join_set.len() >= MAX_CONCURRENT_CAS_TRANSFERS {
            let (d, sz, path) = join_set
                .join_next()
                .await
                .expect("join_set non-empty")
                .map_err(|e| {
                    OutputDownloadError::Other(anyhow::anyhow!(
                        "output download task failed: {e}"
                    ))
                })??;
            bytes_downloaded = bytes_downloaded.saturating_add(sz);
            staged_output_files.insert(d, path);
        }
        let client = cas_pool.next_client();
        let dir = staging_dir.to_path_buf();
        let tr = tracker.clone();
        let direct_attempt = direct_pool_opt
            .as_ref()
            .and_then(|pool| direct_hints.remove(&digest).map(|hint| (pool.clone(), hint)));
        join_set.spawn(async move {
            let path = fetch_with_direct_fallback(
                &digest,
                direct_attempt,
                |direct_client, token, header_timeout| {
                    let digest = &digest;
                    let dir = &dir;
                    let tr = &tr;
                    async move {
                        download_verified_blob_to_file_with_options(
                            &direct_client,
                            digest,
                            expected_size,
                            dir,
                            Some(tr),
                            Some(&token),
                            Some(header_timeout),
                            preferred_zstd_level,
                        )
                        .await
                    }
                },
                || {
                    download_verified_blob_to_file(
                        &client,
                        &digest,
                        expected_size,
                        &dir,
                        Some(&tr),
                        preferred_zstd_level,
                    )
                },
            )
            .await?;
            Ok((digest, expected_size, path))
        });
    }

    while let Some(joined) = join_set.join_next().await {
        let (d, sz, path) = joined.map_err(|e| {
            OutputDownloadError::Other(anyhow::anyhow!("output download task failed: {e}"))
        })??;
        bytes_downloaded = bytes_downloaded.saturating_add(sz);
        staged_output_files.insert(d, path);
    }

    Ok(DownloadedActionOutputs {
        output_blobs,
        staged_output_files,
        bytes_downloaded,
        bwob_bytes_avoided,
    })
}

fn hydrate_targets_from_staged_file(
    digest: &str,
    staged_path: &Path,
    group_targets: &[HydrateTarget],
) -> anyhow::Result<(usize, u64)> {
    let res = (|| -> anyhow::Result<(usize, u64)> {
        let mut count = 0usize;
        let mut bytes_total = 0u64;
        for (idx, target) in group_targets.iter().enumerate() {
            let consume_staged = idx + 1 == group_targets.len();
            if hydrate_stub_from_file(
                &target.path,
                &target.stub,
                staged_path,
                digest,
                consume_staged,
            )? {
                count += 1;
                bytes_total = bytes_total.saturating_add(target.stub.size_bytes);
            }
        }
        Ok((count, bytes_total))
    })();
    let _ = std::fs::remove_file(staged_path);
    res
}

async fn hydrate_targets_via_cas(
    cas_pool: &CasChannelPool,
    batch_unsupported: bool,
    staging_dir: &Path,
    tracker: Option<&SharedStagedTracker>,
    targets: &[HydrateTarget],
    preferred_zstd_level: u32,
) -> Result<(HydrateOutcome, bool), OutputDownloadError> {
    if targets.is_empty() {
        return Ok((
            HydrateOutcome::Ok {
                hydrated_count: 0,
                hydrated_bytes: 0,
            },
            false,
        ));
    }

    let mut remaining: BTreeMap<String, Vec<HydrateTarget>> = BTreeMap::new();
    for target in targets {
        CasStore::validate_digest(&target.stub.digest)
            .map_err(|e| OutputDownloadError::Other(e.into()))?;
        let group = remaining.entry(target.stub.digest.clone()).or_default();
        if let Some(first) = group.first()
            && first.stub.size_bytes != target.stub.size_bytes
        {
            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                "stub digest {} size_bytes mismatch across targets: {} vs {}",
                target.stub.digest,
                first.stub.size_bytes,
                target.stub.size_bytes
            )));
        }
        group.push(target.clone());
    }

    let digests: Vec<String> = remaining.keys().cloned().collect();
    let mut newly_detected_batch_unsupported = false;
    let mut hydrated_count = 0usize;
    let mut hydrated_bytes = 0u64;
    let mut missing_digests: Vec<String> = Vec::new();
    let mut use_fallback = batch_unsupported;

    if !use_fallback {
        let mut client = cas_pool.next_client();
        match client
            .batch_download_blobs(BatchDownloadBlobsRequest {
                digests,
                preferred_zstd_level,
            })
            .await
        {
            Ok(resp) => {
                let mut stream = resp.into_inner();
                match stream.message().await {
                    Ok(Some(first_ev)) => {
                        struct ActiveBlob {
                            digest: String,
                            expected_size: u64,
                            received_bytes: u64,
                            msg_tx: mpsc::Sender<DownloadWriterMsg>,
                            writer_handle: tokio::task::JoinHandle<anyhow::Result<PathBuf>>,
                            targets: Vec<HydrateTarget>,
                        }

                        let mut active: Option<ActiveBlob> = None;
                        let mut next_event = Some(first_ev);

                        let stream_res: Result<(), OutputDownloadError> = async {
                            loop {
                                let ev = match next_event.take() {
                                    Some(ev) => ev,
                                    None => match stream.message().await {
                                        Ok(Some(ev)) => ev,
                                        Ok(None) => break,
                                        Err(status) => {
                                            if is_transport_status(&status) {
                                                return Err(OutputDownloadError::Transport(status));
                                            }
                                            return Err(OutputDownloadError::Other(status.into()));
                                        }
                                    },
                                };

                                match ev.event {
                                    Some(batch_download_blob_event::Event::NotFoundDigest(d)) => {
                                        if active.is_some() {
                                            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                "BatchDownloadBlobs received NotFoundDigest({d}) mid-blob"
                                            )));
                                        }
                                        CasStore::validate_digest(&d)
                                            .map_err(|e| OutputDownloadError::Other(e.into()))?;
                                        if remaining.remove(&d).is_none() {
                                            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                "BatchDownloadBlobs unexpected or duplicate NotFoundDigest({d})"
                                            )));
                                        }
                                        missing_digests.push(d);
                                    }
                                    Some(batch_download_blob_event::Event::Chunk(chunk)) => {
                                        if chunk.offset == 0 {
                                            if active.is_some() {
                                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                    "BatchDownloadBlobs received offset 0 chunk for {} before previous blob completed",
                                                    chunk.digest
                                                )));
                                            }
                                            let Some(group_targets) = remaining.remove(&chunk.digest) else {
                                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                    "BatchDownloadBlobs unexpected or duplicate chunk digest: {}",
                                                    chunk.digest
                                                )));
                                            };
                                            let expected_size = group_targets[0].stub.size_bytes;
                                            if chunk.total_size != expected_size {
                                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                    "BatchDownloadBlobs chunk 0 total_size mismatch for {}: expected {}, got {}",
                                                    chunk.digest,
                                                    expected_size,
                                                    chunk.total_size
                                                )));
                                            }
                                            if expected_size > 0 && chunk.raw_len == 0 {
                                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                    "BatchDownloadBlobs zero-progress chunk 0 for non-empty blob {}",
                                                    chunk.digest
                                                )));
                                            }
                                            let (msg_tx, writer_handle) = spawn_staging_file_writer(
                                                staging_dir.to_path_buf(),
                                                chunk.digest.clone(),
                                                expected_size,
                                                tracker.cloned(),
                                            );
                                            active = Some(ActiveBlob {
                                                digest: chunk.digest,
                                                expected_size,
                                                received_bytes: 0,
                                                msg_tx,
                                                writer_handle,
                                                targets: group_targets,
                                            });
                                        } else {
                                            let Some(ref blob) = active else {
                                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                    "BatchDownloadBlobs non-zero offset {} chunk without active blob",
                                                    chunk.offset
                                                )));
                                            };
                                            if !chunk.digest.is_empty() && chunk.digest != blob.digest {
                                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                    "BatchDownloadBlobs continuation digest mismatch: expected {}, got {}",
                                                    blob.digest,
                                                    chunk.digest
                                                )));
                                            }
                                            if chunk.total_size != 0
                                                && chunk.total_size != blob.expected_size
                                            {
                                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                    "BatchDownloadBlobs continuation total_size mismatch for {}: expected {}, got {}",
                                                    blob.digest,
                                                    blob.expected_size,
                                                    chunk.total_size
                                                )));
                                            }
                                            if chunk.raw_len == 0 {
                                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                    "BatchDownloadBlobs zero-length continuation chunk for {}",
                                                    blob.digest
                                                )));
                                            }
                                            if chunk.offset != blob.received_bytes {
                                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                    "BatchDownloadBlobs non-contiguous offset for {}: expected {}, got {}",
                                                    blob.digest,
                                                    blob.received_bytes,
                                                    chunk.offset
                                                )));
                                            }
                                        }

                                        let blob = active.as_mut().expect("active initialized above");
                                        let raw_len = usize::try_from(chunk.raw_len).map_err(|_| {
                                            OutputDownloadError::Other(anyhow::anyhow!(
                                                "BatchDownloadBlobs chunk raw_len overflow"
                                            ))
                                        })?;
                                        if raw_len > CHUNK_SIZE_BYTES {
                                            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                "BatchDownloadBlobs chunk raw_len {raw_len} exceeds CHUNK_SIZE_BYTES ({CHUNK_SIZE_BYTES}) for {}",
                                                blob.digest
                                            )));
                                        }
                                        let next_received =
                                            blob.received_bytes.checked_add(raw_len as u64);
                                        if next_received.is_none_or(|n| n > blob.expected_size) {
                                            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                                "BatchDownloadBlobs chunk exceeded declared total_size {} for {}",
                                                blob.expected_size,
                                                blob.digest
                                            )));
                                        }

                                        if blob
                                            .msg_tx
                                            .send(DownloadWriterMsg::Chunk {
                                                zstd_data: chunk.zstd_data,
                                                raw_len,
                                            })
                                            .await
                                            .is_err()
                                        {
                                            let ActiveBlob {
                                                msg_tx,
                                                writer_handle,
                                                ..
                                            } = active.take().expect("active initialized above");
                                            drop(msg_tx);
                                            return match writer_handle.await {
                                                Ok(Err(e)) => Err(OutputDownloadError::Other(e)),
                                                Err(je) => Err(OutputDownloadError::Other(
                                                    anyhow::anyhow!(
                                                        "staging writer task failed: {je}"
                                                    ),
                                                )),
                                                Ok(Ok(_)) => Err(OutputDownloadError::Other(
                                                    anyhow::anyhow!("staging writer exited early"),
                                                )),
                                            };
                                        }
                                        blob.received_bytes = next_received.expect("checked above");

                                        if blob.received_bytes == blob.expected_size {
                                            let ActiveBlob {
                                                digest,
                                                targets,
                                                msg_tx,
                                                writer_handle,
                                                ..
                                            } = active.take().expect("active present");
                                            let _ = msg_tx.send(DownloadWriterMsg::Eof).await;
                                            drop(msg_tx);
                                            let staged_path = writer_handle
                                                .await
                                                .map_err(|je| {
                                                    OutputDownloadError::Other(anyhow::anyhow!(
                                                        "staging writer task failed: {je}"
                                                    ))
                                                })?
                                                .map_err(OutputDownloadError::Other)?;
                                            let (count, bytes) = tokio::task::spawn_blocking(move || {
                                                hydrate_targets_from_staged_file(
                                                    &digest,
                                                    &staged_path,
                                                    &targets,
                                                )
                                            })
                                            .await
                                            .map_err(|e| {
                                                OutputDownloadError::Other(anyhow::anyhow!(
                                                    "hydrate blocking task failed: {e}"
                                                ))
                                            })?
                                            .map_err(OutputDownloadError::Other)?;
                                            hydrated_count += count;
                                            hydrated_bytes = hydrated_bytes.saturating_add(bytes);
                                        }
                                    }
                                    None => {
                                        return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                            "BatchDownloadBlobs event missing payload"
                                        )));
                                    }
                                }
                            }
                            Ok(())
                        }
                        .await;

                        if let Some(ActiveBlob {
                            msg_tx,
                            writer_handle,
                            ..
                        }) = active.take()
                        {
                            drop(msg_tx);
                            let _ = writer_handle.await;
                            if stream_res.is_ok() {
                                return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                    "BatchDownloadBlobs stream ended mid-blob"
                                )));
                            }
                        }
                        stream_res?;

                        if !remaining.is_empty() {
                            return Err(OutputDownloadError::Other(anyhow::anyhow!(
                                "BatchDownloadBlobs stream ended without delivering {} requested digest(s)",
                                remaining.len()
                            )));
                        }
                    }
                    Ok(None) => {
                        return Err(OutputDownloadError::Other(anyhow::anyhow!(
                            "BatchDownloadBlobs returned empty stream"
                        )));
                    }
                    Err(status) if status.code() == Code::Unimplemented => {
                        newly_detected_batch_unsupported = true;
                        use_fallback = true;
                    }
                    Err(status) => {
                        if is_transport_status(&status) {
                            return Err(OutputDownloadError::Transport(status));
                        }
                        return Err(OutputDownloadError::Other(status.into()));
                    }
                }
            }
            Err(status) if status.code() == Code::Unimplemented => {
                newly_detected_batch_unsupported = true;
                use_fallback = true;
            }
            Err(status) => {
                if is_transport_status(&status) {
                    return Err(OutputDownloadError::Transport(status));
                }
                return Err(OutputDownloadError::Other(status.into()));
            }
        }
    }

    if use_fallback {
        enum FallbackHydrateOutcome {
            Hydrated { count: usize, bytes: u64 },
            NotFound(String),
        }

        let mut join_set: JoinSet<Result<FallbackHydrateOutcome, OutputDownloadError>> =
            JoinSet::new();
        for (digest, group_targets) in remaining {
            while join_set.len() >= MAX_CONCURRENT_CAS_TRANSFERS {
                match join_set
                    .join_next()
                    .await
                    .expect("join_set non-empty")
                    .map_err(|e| {
                        OutputDownloadError::Other(anyhow::anyhow!("hydrate task failed: {e}"))
                    })?? {
                    FallbackHydrateOutcome::Hydrated { count, bytes } => {
                        hydrated_count += count;
                        hydrated_bytes = hydrated_bytes.saturating_add(bytes);
                    }
                    FallbackHydrateOutcome::NotFound(d) => {
                        missing_digests.push(d);
                    }
                }
            }
            let client = cas_pool.next_client();
            let expected_size = group_targets[0].stub.size_bytes;
            let staging_dir_c = staging_dir.to_path_buf();
            let tracker_c = tracker.cloned();
            join_set.spawn(async move {
                match download_verified_blob_to_file(
                    &client,
                    &digest,
                    expected_size,
                    &staging_dir_c,
                    tracker_c.as_ref(),
                    preferred_zstd_level,
                )
                .await
                {
                    Ok(staged_path) => {
                        let (count, bytes) = tokio::task::spawn_blocking(move || {
                            hydrate_targets_from_staged_file(&digest, &staged_path, &group_targets)
                        })
                        .await
                        .map_err(|e| {
                            OutputDownloadError::Other(anyhow::anyhow!(
                                "hydrate blocking task failed: {e}"
                            ))
                        })?
                        .map_err(OutputDownloadError::Other)?;
                        Ok(FallbackHydrateOutcome::Hydrated { count, bytes })
                    }
                    Err(OutputDownloadError::NotFound(d)) => Ok(FallbackHydrateOutcome::NotFound(d)),
                    Err(e) => Err(e),
                }
            });
        }
        while let Some(joined) = join_set.join_next().await {
            match joined.map_err(|e| {
                OutputDownloadError::Other(anyhow::anyhow!("hydrate task failed: {e}"))
            })?? {
                FallbackHydrateOutcome::Hydrated { count, bytes } => {
                    hydrated_count += count;
                    hydrated_bytes = hydrated_bytes.saturating_add(bytes);
                }
                FallbackHydrateOutcome::NotFound(d) => {
                    missing_digests.push(d);
                }
            }
        }
    }

    if !missing_digests.is_empty() {
        missing_digests.sort();
        missing_digests.dedup();
        Ok((
            HydrateOutcome::MissingBlobs { missing_digests },
            newly_detected_batch_unsupported,
        ))
    } else {
        Ok((
            HydrateOutcome::Ok {
                hydrated_count,
                hydrated_bytes,
            },
            newly_detected_batch_unsupported,
        ))
    }
}

#[derive(Debug)]
pub struct ClientShardsStream {
    stream: UnixStream,
}

impl ClientShardsStream {
    pub async fn next_event(&mut self) -> anyhow::Result<ClientShardsEvent> {
        match read_json_frame::<_, DaemonResponse>(&mut self.stream).await? {
            DaemonResponse::ExecuteShardsAccepted { shard_total } => {
                Ok(ClientShardsEvent::Accepted { shard_total })
            }
            DaemonResponse::ExecuteShardsObjects { event, blob_count } => {
                let decoded = ShardObjectsEvent::decode(event.prost_bytes.as_slice())
                    .context("failed to decode ShardObjectsEvent from daemon")?;
                let blobs = if blob_count > 0 {
                    read_binary_blobs(&mut self.stream, blob_count).await?
                } else {
                    HashMap::new()
                };
                Ok(ClientShardsEvent::ShardObjects {
                    event: decoded,
                    blobs,
                })
            }
            DaemonResponse::ExecuteShardsCompileError {
                exit_code,
                stdout,
                stderr,
            } => Ok(ClientShardsEvent::CompileError {
                exit_code,
                stdout,
                stderr,
            }),
            DaemonResponse::ExecuteShardsUnavailable {
                reason,
                retry_without_tree_bundles,
            } => Ok(ClientShardsEvent::Unavailable {
                reason,
                retry_without_tree_bundles,
            }),
            DaemonResponse::ExecuteShardsMissingStubs { missing_stubs } => {
                Ok(ClientShardsEvent::MissingStubs { missing_stubs })
            }
            DaemonResponse::ExecuteShardsDone { stats } => Ok(ClientShardsEvent::Done { stats }),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response for ExecuteShards: {other:?}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket_path: PathBuf,
}

#[derive(Debug)]
pub struct LocalPermitHandle {
    pub fifo_path: PathBuf,
    stream: Option<UnixStream>,
}

impl LocalPermitHandle {
    pub fn fifo_path(&self) -> &Path {
        &self.fifo_path
    }

    pub async fn release(mut self, signal_killed: bool) {
        if let Some(mut stream) = self.stream.take()
            && write_json_frame(
                &mut stream,
                &DaemonRequest::ReleaseLocalPermit { signal_killed },
            )
            .await
            .is_ok()
        {
            let _ = read_json_frame::<_, DaemonResponse>(&mut stream).await;
        }
    }
}

impl DaemonClient {
    pub async fn connect_or_spawn(config: &Config) -> anyhow::Result<Self> {
        let socket_path = config.resolved_daemon_socket()?;
        let idle_secs = config.client.daemon_idle_timeout_secs.to_string();
        let data_dir = config.data_dir.clone();
        let max_local_jobs = config.client.max_local_jobs;
        let cas_pool_size = config.client.cas_pool_size;
        let direct_fetch = config.client.direct_fetch;
        let direct_fetch_connect_timeout_ms = config.client.direct_fetch_connect_timeout_ms;
        let wan_rtt_threshold_ms = config.client.wan_rtt_threshold_ms;
        let wan_zstd_level = config.client.wan_zstd_level;
        let tls_ca_cert = config.client.tls_ca_cert.clone();
        let auth_token_file = config.client.auth_token_file.clone();
        let auth_token_env = config.client.auth_token_env.clone();
        let allow_insecure_http_token = config.client.allow_insecure_http_token;

        Self::connect_or_spawn_with(socket_path, move |sock| async move {
            let exe = std::env::current_exe().context("failed to locate current executable")?;
            let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
            let mut cmd = tokio::process::Command::new(exe);
            cmd.arg("--config")
                .arg("/dev/null")
                .arg("daemon")
                .arg("--socket")
                .arg(&sock)
                .arg("--idle-timeout")
                .arg(&idle_secs)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .env_remove("SHARDC_WRAPPER_MODE")
                .env_remove("SHARDC_DISABLE")
                .env_remove("SHARDC_CONFIG")
                .env_remove("SHARDC_BUILD_ID");
            if let Some(ref dd) = data_dir {
                cmd.env("SHARDC_DATA_DIR", dd);
            } else {
                cmd.env_remove("SHARDC_DATA_DIR");
            }
            if let Some(mj) = max_local_jobs {
                cmd.env("SHARDC_MAX_LOCAL_JOBS", mj.to_string());
            } else {
                cmd.env_remove("SHARDC_MAX_LOCAL_JOBS");
            }
            cmd.env_remove("SHARDC_TLS_CA_CERT")
                .env_remove("SHARDC_AUTH_TOKEN_FILE");
            if let Some(ref ca) = tls_ca_cert {
                cmd.env("SHARDC_CLIENT_TLS_CA_CERT", ca);
            } else {
                cmd.env_remove("SHARDC_CLIENT_TLS_CA_CERT");
            }
            if let Some(ref tf) = auth_token_file {
                cmd.env("SHARDC_CLIENT_AUTH_TOKEN_FILE", tf);
            } else {
                cmd.env_remove("SHARDC_CLIENT_AUTH_TOKEN_FILE");
            }
            if let Some(ref tok) = auth_token_env {
                cmd.env("SHARDC_AUTH_TOKEN", tok.as_str());
            } else {
                cmd.env_remove("SHARDC_AUTH_TOKEN");
            }
            cmd.env(
                "SHARDC_ALLOW_INSECURE_HTTP_TOKEN",
                allow_insecure_http_token.to_string(),
            );
            cmd.env("SHARDC_CLIENT_CAS_POOL_SIZE", cas_pool_size.to_string());
            cmd.env("SHARDC_CLIENT_DIRECT_FETCH", direct_fetch.to_string());
            cmd.env(
                "SHARDC_CLIENT_DIRECT_FETCH_TIMEOUT_MS",
                direct_fetch_connect_timeout_ms.to_string(),
            );
            cmd.env(
                "SHARDC_CLIENT_WAN_RTT_THRESHOLD_MS",
                wan_rtt_threshold_ms.to_string(),
            );
            cmd.env("SHARDC_CLIENT_WAN_ZSTD_LEVEL", wan_zstd_level.to_string());
            // SAFETY: `setsid()` is async-signal-safe and detaches the spawned daemon into
            // its own session so terminal signals sent to a foreground job do not kill it.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            cmd.spawn()
                .context("failed to spawn shardc daemon process")?;
            Ok(())
        })
        .await
    }

    pub async fn connect_or_spawn_with<F, Fut>(
        socket_path: PathBuf,
        spawn_fn: F,
    ) -> anyhow::Result<Self>
    where
        F: FnOnce(PathBuf) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<()>>,
    {
        if UnixStream::connect(&socket_path).await.is_ok() {
            return Ok(Self { socket_path });
        }

        let socket_parent = normalize_socket_parent(&socket_path);
        std::fs::create_dir_all(&socket_parent).with_context(|| {
            format!(
                "failed to create daemon socket parent directory {}",
                socket_parent.display()
            )
        })?;

        let lock_path = {
            let mut name = socket_path
                .file_name()
                .filter(|n| !n.is_empty())
                .map(|n| n.to_os_string())
                .unwrap_or_else(|| std::ffi::OsString::from("daemon"));
            name.push(".lock");
            socket_parent.join(name)
        };
        let _lock_file = tokio::task::spawn_blocking(move || -> anyhow::Result<std::fs::File> {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(&lock_path)
                .with_context(|| {
                    format!("failed to open daemon lockfile {}", lock_path.display())
                })?;
            loop {
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).with_context(|| {
                    format!("failed to lock daemon lockfile {}", lock_path.display())
                });
            }
            Ok(file)
        })
        .await
        .context("daemon lockfile task panicked")??;

        if UnixStream::connect(&socket_path).await.is_ok() {
            return Ok(Self { socket_path });
        }

        match std::fs::remove_file(&socket_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to remove stale daemon socket {}",
                        socket_path.display()
                    )
                });
            }
        }

        spawn_fn(socket_path.clone()).await?;

        let deadline = tokio::time::Instant::now() + SPAWN_POLL_TIMEOUT;
        loop {
            if UnixStream::connect(&socket_path).await.is_ok() {
                return Ok(Self { socket_path });
            }
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!(
                    "timed out waiting for daemon socket {} to become ready",
                    socket_path.display()
                );
            }
            tokio::time::sleep(SPAWN_POLL_INTERVAL).await;
        }
    }

    pub fn for_socket(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub async fn acquire_local_permit(&self) -> anyhow::Result<LocalPermitHandle> {
        self.acquire_permit_with(&DaemonRequest::AcquireLocalPermit)
            .await
    }

    pub async fn acquire_speculative_permit(&self) -> anyhow::Result<LocalPermitHandle> {
        self.acquire_permit_with(&DaemonRequest::AcquireSpeculativePermit)
            .await
    }

    async fn acquire_permit_with(&self, req: &DaemonRequest) -> anyhow::Result<LocalPermitHandle> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(&mut stream, req).await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::LocalPermitGranted { fifo_path } => Ok(LocalPermitHandle {
                fifo_path,
                stream: Some(stream),
            }),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn probe_driver(
        &self,
        rustc_path: &Path,
        cwd: &Path,
        client_env: &HashMap<String, String>,
    ) -> anyhow::Result<(Option<CachedToolchainProbe>, Option<GlibcVersion>)> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::ProbeDriver {
                rustc_path: rustc_path.to_path_buf(),
                cwd: cwd.to_path_buf(),
                client_env: client_env.clone(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::ProbeResult { toolchain, glibc } => Ok((
                toolchain,
                glibc.map(|(major, minor)| GlibcVersion { major, minor }),
            )),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::HashFiles {
                paths: paths.to_vec(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::HashedFiles { digests } => Ok(digests),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn inspect_dep_files(
        &self,
        paths: &[PathBuf],
    ) -> anyhow::Result<Vec<Option<DepFileInfo>>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::InspectDepFiles {
                paths: paths.to_vec(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::InspectedDepFiles { entries } => Ok(entries),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn execute_remote(
        &self,
        coordinator_url: &str,
        req: &ExecuteRequest,
        input_blob_paths: &HashMap<String, PathBuf>,
        colocated_worker: bool,
    ) -> anyhow::Result<RemoteDaemonOutcome> {
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();
        self.execute_remote_streaming(
            coordinator_url,
            req,
            input_blob_paths,
            &empty_specs,
            &empty_stubs,
            colocated_worker,
            None,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn execute_remote_streaming(
        &self,
        coordinator_url: &str,
        req: &ExecuteRequest,
        input_blob_paths: &HashMap<String, PathBuf>,
        tree_bundle_specs: &HashMap<String, TreeBundleSpec>,
        stub_input_paths: &HashMap<String, PathBuf>,
        colocated_worker: bool,
        crate_time_key: Option<&str>,
        on_event: Option<mpsc::Sender<ExecuteRemoteStreamEvent>>,
        output_staging_dir: Option<&Path>,
    ) -> anyhow::Result<RemoteDaemonOutcome> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::ExecuteRemote {
                coordinator_url: coordinator_url.to_string(),
                request: SerializedExecuteRequest {
                    prost_bytes: req.encode_to_vec(),
                },
                input_blob_paths: input_blob_paths.clone(),
                tree_bundle_specs: tree_bundle_specs.clone(),
                stub_input_paths: stub_input_paths.clone(),
                colocated_worker,
                crate_time_key: crate_time_key.map(ToOwned::to_owned),
                output_staging_dir: output_staging_dir.map(Path::to_path_buf),
            },
        )
        .await?;

        loop {
            match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
                DaemonResponse::ExecuteRemotePipelinedMetadata {
                    rel_path,
                    digest,
                    size_bytes,
                    json_artifact_line,
                    is_stub,
                } => {
                    if is_stub {
                        if let Some(ref tx) = on_event {
                            let _ = tx
                                .send(ExecuteRemoteStreamEvent::PipelinedMetadata(
                                    PipelinedMetadataDelivery {
                                        rel_path,
                                        digest,
                                        size_bytes,
                                        is_stub: true,
                                        data: Vec::new(),
                                        json_artifact_line,
                                    },
                                ))
                                .await;
                        }
                    } else {
                        let mut blobs = read_binary_blobs(&mut stream, 1).await?;
                        if let Some(ref tx) = on_event
                            && let Some(data) = blobs.remove(&digest)
                            && data.len() as u64 == size_bytes
                        {
                            let _ = tx
                                .send(ExecuteRemoteStreamEvent::PipelinedMetadata(
                                    PipelinedMetadataDelivery {
                                        rel_path,
                                        digest,
                                        size_bytes,
                                        is_stub: false,
                                        data,
                                        json_artifact_line,
                                    },
                                ))
                                .await;
                        }
                    }
                }
                DaemonResponse::ExecuteRemoteSpillover => {
                    if let Some(ref tx) = on_event {
                        let _ = tx.send(ExecuteRemoteStreamEvent::SlowSpillover).await;
                    }
                }
                DaemonResponse::ExecuteRemoteEstimate {
                    estimated_duration_ms,
                    min_worker_rtt_ms,
                } => {
                    if let Some(ref tx) = on_event {
                        let _ = tx
                            .send(ExecuteRemoteStreamEvent::EstimatedDuration {
                                estimated_duration_ms,
                                min_worker_rtt_ms,
                            })
                            .await;
                    }
                }
                DaemonResponse::ExecuteRemoteShardedAccepted => {
                    if let Some(ref tx) = on_event {
                        let _ = tx.send(ExecuteRemoteStreamEvent::ShardedAccepted).await;
                    }
                }
                DaemonResponse::ExecuteRemoteResult { outcome } => match outcome {
                    RemoteDaemonOutcomeWire::Completed {
                        result,
                        output_blob_count,
                        staged_output_files,
                        from_action_cache,
                        was_sharded,
                        stats,
                    } => {
                        let action_result = ActionResult::decode(result.prost_bytes.as_slice())
                            .context("failed to decode ActionResult from daemon")?;
                        let output_blobs = if output_blob_count > 0 {
                            read_binary_blobs(&mut stream, output_blob_count).await?
                        } else {
                            HashMap::new()
                        };
                        let uds_claim_guard = (!staged_output_files.is_empty())
                            .then_some(UdsClaimGuard { _stream: stream });
                        return Ok(RemoteDaemonOutcome::Completed {
                            result: action_result,
                            output_blobs,
                            staged_output_files,
                            uds_claim_guard,
                            from_action_cache,
                            was_sharded,
                            stats,
                        });
                    }
                    RemoteDaemonOutcomeWire::Fallback {
                        reason,
                        retry_without_tree_bundles,
                        missing_native_libs,
                        stats,
                    } => {
                        return Ok(RemoteDaemonOutcome::Fallback {
                            reason,
                            retry_without_tree_bundles,
                            missing_native_libs,
                            stats,
                        });
                    }
                    RemoteDaemonOutcomeWire::MissingStubs {
                        missing_stubs,
                        stats,
                    } => {
                        return Ok(RemoteDaemonOutcome::MissingStubs {
                            missing_stubs,
                            stats,
                        });
                    }
                },
                DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn open_execute_shards(
        &self,
        coordinator_url: &str,
        req: &ExecuteRequest,
        input_blob_paths: &HashMap<String, PathBuf>,
        tree_bundle_specs: &HashMap<String, TreeBundleSpec>,
        stub_input_paths: &HashMap<String, PathBuf>,
        crate_time_key: Option<&str>,
        exclude_worker_id: Option<&str>,
        max_remote_shards: u32,
        explicit_codegen_units: Option<u32>,
        inject_lto_off: bool,
        remap_overrides: Vec<WireRemapOverride>,
    ) -> anyhow::Result<ClientShardsStream> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::ExecuteShards {
                coordinator_url: coordinator_url.to_string(),
                request: SerializedExecuteRequest {
                    prost_bytes: req.encode_to_vec(),
                },
                input_blob_paths: input_blob_paths.clone(),
                tree_bundle_specs: tree_bundle_specs.clone(),
                stub_input_paths: stub_input_paths.clone(),
                crate_time_key: crate_time_key.map(ToOwned::to_owned),
                exclude_worker_id: exclude_worker_id.map(ToOwned::to_owned),
                max_remote_shards,
                explicit_codegen_units,
                inject_lto_off,
                remap_overrides,
            },
        )
        .await?;
        Ok(ClientShardsStream { stream })
    }

    pub async fn hydrate_stubs(
        &self,
        coordinator_url: &str,
        targets: &[HydrateTarget],
    ) -> anyhow::Result<HydrateOutcome> {
        if targets.is_empty() {
            return Ok(HydrateOutcome::Ok {
                hydrated_count: 0,
                hydrated_bytes: 0,
            });
        }
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::HydrateStubs {
                coordinator_url: coordinator_url.to_string(),
                targets: targets.to_vec(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::HydrateStubsResult { outcome } => Ok(outcome),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn hydrate_stubs_direct(
        coordinator_url: &str,
        targets: &[HydrateTarget],
    ) -> anyhow::Result<HydrateOutcome> {
        Self::hydrate_stubs_direct_with_transport(
            coordinator_url,
            targets,
            &CoordinatorClientTransport::default(),
        )
        .await
    }

    pub async fn hydrate_stubs_direct_with_transport(
        coordinator_url: &str,
        targets: &[HydrateTarget],
        transport: &CoordinatorClientTransport,
    ) -> anyhow::Result<HydrateOutcome> {
        if targets.is_empty() {
            return Ok(HydrateOutcome::Ok {
                hydrated_count: 0,
                hydrated_bytes: 0,
            });
        }
        let channel = transport
            .connect_channel(
                coordinator_url,
                coordinator_connect_timeout(coordinator_url),
                Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)),
            )
            .await?;
        let cas_pool = CasChannelPool::from_single_channel(0, channel);
        let staging_tmp =
            tempfile::tempdir().context("failed to create direct hydrate staging dir")?;
        match hydrate_targets_via_cas(&cas_pool, false, staging_tmp.path(), None, targets, 0).await {
            Ok((outcome, _)) => Ok(outcome),
            Err(OutputDownloadError::Transport(status)) => Err(status.into()),
            Err(OutputDownloadError::NotFound(digest)) => Ok(HydrateOutcome::MissingBlobs {
                missing_digests: vec![digest],
            }),
            Err(OutputDownloadError::Other(err)) => Err(err),
        }
    }

    pub async fn record_crate_time(&self, key: &str, duration_ms: u64) -> anyhow::Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::RecordCrateTime {
                key: key.to_string(),
                duration_ms,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::CrateTimeRecorded => Ok(()),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn get_learned_env(&self, key: &str) -> anyhow::Result<Vec<String>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::GetLearnedEnv {
                key: key.to_string(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::LearnedEnv { keys } => Ok(keys),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn record_learned_env(&self, key: &str, keys: &[String]) -> anyhow::Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::RecordLearnedEnv {
                key: key.to_string(),
                keys: keys.to_vec(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::LearnedEnvRecorded => Ok(()),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn get_cluster_status(
        &self,
        coordinator_url: &str,
        host_triple: Option<String>,
        timeout: Duration,
    ) -> anyhow::Result<Option<ClusterStatus>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        write_json_frame(
            &mut stream,
            &DaemonRequest::GetClusterStatus {
                coordinator_url: coordinator_url.to_string(),
                host_triple,
                timeout_ms,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::ClusterStatusResult { prost_bytes } => match prost_bytes {
                Some(bytes) => {
                    let status = ClusterStatus::decode(bytes.as_slice())
                        .context("failed to decode ClusterStatus from daemon")?;
                    Ok(Some(status))
                }
                None => Ok(None),
            },
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn has_matching_host_worker(
        &self,
        coordinator_url: &str,
        host_triple: &str,
    ) -> anyhow::Result<Option<bool>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::HasMatchingHostWorker {
                coordinator_url: coordinator_url.to_string(),
                host_triple: host_triple.to_string(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::MatchingHostWorker {
                has_worker,
                probe_unavailable,
            } => Ok(if probe_unavailable {
                None
            } else {
                Some(has_worker)
            }),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn resolve_shadow_host(
        &self,
        coordinator_url: &str,
        rustc_release: &str,
        commit_hash: &str,
        llvm_version: &str,
        target_triple: &str,
    ) -> anyhow::Result<Option<crate::client::shadow::ShadowHostSelection>> {
        self.resolve_shadow_host_for_link(
            coordinator_url,
            rustc_release,
            commit_hash,
            llvm_version,
            target_triple,
            false,
        )
        .await
    }

    pub async fn resolve_shadow_host_for_link(
        &self,
        coordinator_url: &str,
        rustc_release: &str,
        commit_hash: &str,
        llvm_version: &str,
        target_triple: &str,
        require_darwin_lld: bool,
    ) -> anyhow::Result<Option<crate::client::shadow::ShadowHostSelection>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::ResolveShadowHost {
                coordinator_url: coordinator_url.to_string(),
                rustc_release: rustc_release.to_string(),
                commit_hash: commit_hash.to_string(),
                llvm_version: llvm_version.to_string(),
                target_triple: target_triple.to_string(),
                require_darwin_lld,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::ShadowHost {
                worker_host_triple,
                min_native_linking_glibc,
                probe_unavailable,
            } => {
                if probe_unavailable {
                    return Ok(None);
                }
                match (worker_host_triple, min_native_linking_glibc) {
                    (Some(worker_host_triple), Some(min_native_linking_glibc)) => {
                        Ok(Some(crate::client::shadow::ShadowHostSelection {
                            worker_host_triple,
                            min_native_linking_glibc,
                        }))
                    }
                    _ => Ok(None),
                }
            }
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn check_shadow_negative(
        &self,
        coordinator_url: &str,
        macos_digest: &str,
        worker_host_triple: &str,
    ) -> anyhow::Result<Option<String>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::CheckShadowNegative {
                coordinator_url: coordinator_url.to_string(),
                macos_digest: macos_digest.to_string(),
                worker_host_triple: worker_host_triple.to_string(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::ShadowNegative {
                is_negative,
                reason,
            } => {
                if is_negative {
                    Ok(Some(
                        reason.unwrap_or_else(|| "shadow_negative_cached".to_string()),
                    ))
                } else {
                    Ok(None)
                }
            }
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn record_shadow_negative(
        &self,
        coordinator_url: &str,
        macos_digest: &str,
        worker_host_triple: &str,
        reason: &str,
    ) -> anyhow::Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::RecordShadowNegative {
                coordinator_url: coordinator_url.to_string(),
                macos_digest: macos_digest.to_string(),
                worker_host_triple: worker_host_triple.to_string(),
                reason: reason.to_string(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::Ack => Ok(()),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn cluster_capabilities(
        &self,
        coordinator_url: &str,
    ) -> anyhow::Result<Option<ClusterCapabilities>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::HasTreeBundleWorker {
                coordinator_url: coordinator_url.to_string(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::TreeBundleWorker {
                supported,
                supports_crates_io_fetch,
                has_native_linking_worker,
                has_sysroot_lld_worker,
                has_darwin_lld_worker,
                min_native_linking_glibc,
                has_manifest_dir_mount_worker,
                has_workspace_layout_worker,
                probe_unavailable,
            } => Ok(if probe_unavailable {
                None
            } else {
                Some(ClusterCapabilities {
                    has_tree_bundle_worker: supported,
                    supports_crates_io_fetch,
                    has_native_linking_worker,
                    has_sysroot_lld_worker,
                    has_darwin_lld_worker,
                    min_native_linking_glibc,
                    has_manifest_dir_mount_worker,
                    has_workspace_layout_worker,
                })
            }),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn prewarm_sysroot(
        &self,
        coordinator_url: &str,
        target_triple: &str,
    ) -> anyhow::Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::PrewarmSysroot {
                coordinator_url: coordinator_url.to_string(),
                target_triple: target_triple.to_string(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::PrewarmSysrootAck => Ok(()),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_build(
        &self,
        build_id: String,
        coordinator_url: String,
        workspace_dir: PathBuf,
        repo: String,
        branch: String,
        commit_sha: String,
        command: String,
        source: i32,
        started_at_unix_ms: u64,
        local_cores: u32,
    ) -> anyhow::Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::StartBuild {
                build_id,
                coordinator_url,
                workspace_dir,
                repo,
                branch,
                commit_sha,
                command,
                source,
                started_at_unix_ms,
                local_cores,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::Ack => Ok(()),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn record_crate_span(
        &self,
        build_id: Option<String>,
        coordinator_url: String,
        workspace_dir: PathBuf,
        source: i32,
        span: CrateSpanWire,
    ) -> anyhow::Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::RecordCrateSpan {
                build_id,
                coordinator_url,
                workspace_dir,
                source,
                span,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::Ack => Ok(()),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn finish_build(
        &self,
        build_id: String,
        exit_code: i32,
        wall_ms: u64,
    ) -> anyhow::Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::FinishBuild {
                build_id,
                exit_code,
                wall_ms,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::Ack => Ok(()),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn get_base_sysroot(
        &self,
        target_triple: &str,
    ) -> anyhow::Result<Option<CachedBaseSysrootMeta>> {
        self.get_base_sysroot_with_options(target_triple, None)
            .await
    }

    pub async fn get_base_sysroot_with_options(
        &self,
        target_triple: &str,
        min_macos_version: Option<String>,
    ) -> anyhow::Result<Option<CachedBaseSysrootMeta>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::GetBaseSysroot {
                target_triple: target_triple.to_string(),
                min_macos_version,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::BaseSysroot { result } => Ok(result),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn build_augmented_sysroot(
        &self,
        target_triple: &str,
        external_search_dirs: Vec<PathBuf>,
        in_target_native_dirs: Vec<PathBuf>,
        libs: Vec<crate::client::sysroot::ExternalLibRequest>,
        allow_external_dylibs: bool,
        max_external_static_bytes: u64,
    ) -> anyhow::Result<Result<CachedBaseSysrootMeta, String>> {
        self.build_augmented_sysroot_with_options(
            target_triple,
            external_search_dirs,
            Vec::new(),
            in_target_native_dirs,
            libs,
            allow_external_dylibs,
            max_external_static_bytes,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn build_augmented_sysroot_with_options(
        &self,
        target_triple: &str,
        external_search_dirs: Vec<PathBuf>,
        external_framework_search_dirs: Vec<PathBuf>,
        in_target_native_dirs: Vec<PathBuf>,
        libs: Vec<crate::client::sysroot::ExternalLibRequest>,
        allow_external_dylibs: bool,
        max_external_static_bytes: u64,
        min_macos_version: Option<String>,
    ) -> anyhow::Result<Result<CachedBaseSysrootMeta, String>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::BuildAugmentedSysroot {
                target_triple: target_triple.to_string(),
                external_search_dirs,
                external_framework_search_dirs,
                in_target_native_dirs,
                libs,
                allow_external_dylibs,
                max_external_static_bytes,
                min_macos_version,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::AugmentedSysroot { result } => Ok(result),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn collect_in_target_native_stubs(
        &self,
        dir: &Path,
    ) -> anyhow::Result<Result<Vec<InTargetNativeStubMeta>, String>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::CollectInTargetNativeStubs {
                dir: dir.to_path_buf(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::InTargetNativeStubs { result } => Ok(result),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn has_tree_bundle_worker(&self, coordinator_url: &str) -> anyhow::Result<bool> {
        self.cluster_capabilities(coordinator_url)
            .await
            .map(|caps| caps.is_some_and(|c| c.has_tree_bundle_worker))
    }

    pub async fn invalidate_cluster_status(&self, coordinator_url: &str) -> anyhow::Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::InvalidateClusterStatus {
                coordinator_url: coordinator_url.to_string(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::ClusterStatusInvalidated => Ok(()),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn pack_tree_bundle(
        &self,
        root: &Path,
        exclusions: &TreePackExclusions,
        track_rel_path: Option<&str>,
        max_bytes: u64,
    ) -> anyhow::Result<Option<PackedTreeMeta>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::PackTreeBundle {
                root: root.to_path_buf(),
                exclusions: exclusions.clone(),
                track_rel_path: track_rel_path.map(ToOwned::to_owned),
                max_bytes,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::PackedTreeBundle { result } => Ok(result),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn get_c_object(
        &self,
        coordinator_url: &str,
        cache_key: &str,
        staging_dir: &Path,
    ) -> anyhow::Result<Option<CObjectHitOutcome>> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::GetCObject {
                coordinator_url: coordinator_url.to_string(),
                cache_key: cache_key.to_string(),
                staging_dir: staging_dir.to_path_buf(),
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::CObjectHit {
                exit_code,
                stdout,
                stderr,
                staged_path,
                digest,
                size_bytes,
            } => Ok(Some(CObjectHitOutcome {
                exit_code,
                stdout,
                stderr,
                staged_path,
                digest,
                size_bytes,
                uds_claim_guard: UdsClaimGuard { _stream: stream },
            })),
            DaemonResponse::CObjectMiss => Ok(None),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn put_c_object(
        &self,
        coordinator_url: &str,
        cache_key: &str,
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        object_path: &Path,
        rel_path: &str,
    ) -> anyhow::Result<bool> {
        self.put_c_object_with_mode(
            coordinator_url,
            cache_key,
            exit_code,
            stdout,
            stderr,
            object_path,
            rel_path,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn put_c_object_with_mode(
        &self,
        coordinator_url: &str,
        cache_key: &str,
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        object_path: &Path,
        rel_path: &str,
        async_mode: bool,
    ) -> anyhow::Result<bool> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(
            &mut stream,
            &DaemonRequest::PutCObject {
                coordinator_url: coordinator_url.to_string(),
                cache_key: cache_key.to_string(),
                exit_code,
                stdout,
                stderr,
                object_path: object_path.to_path_buf(),
                rel_path: rel_path.to_string(),
                async_mode,
            },
        )
        .await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::CObjectStored { stored } => Ok(stored),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }

    pub async fn shutdown(&self) -> anyhow::Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to daemon socket {}",
                    self.socket_path.display()
                )
            })?;
        write_json_frame(&mut stream, &DaemonRequest::Shutdown).await?;
        match read_json_frame::<_, DaemonResponse>(&mut stream).await? {
            DaemonResponse::ShutdownAck => Ok(()),
            DaemonResponse::Error { message } => anyhow::bail!("daemon error: {message}"),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_CLIENT_CAS_POOL_SIZE;
    use std::os::unix::fs::PermissionsExt;
    use tokio::sync::Barrier;

    fn test_config(data_dir: &Path, max_local_jobs: Option<u32>) -> Config {
        Config {
            data_dir: Some(data_dir.to_path_buf()),
            client: crate::config::ClientConfig {
                max_local_jobs,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    async fn wait_socket_ready(socket_path: &Path) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if UnixStream::connect(socket_path).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("daemon socket {} never became ready", socket_path.display());
    }

    #[tokio::test]
    async fn daemon_permit_acquire_release_and_disconnect_rotates_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("daemon.sock");
        let cfg = test_config(dir.path(), Some(2));
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let daemon_sock = socket_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&cfg, daemon_sock, Duration::from_secs(30), shutdown_rx).await
        });
        wait_socket_ready(&socket_path).await;

        let client = DaemonClient::for_socket(&socket_path);
        let p1 = client.acquire_local_permit().await.unwrap();
        let p2 = client.acquire_local_permit().await.unwrap();
        let e0_fifo = p1.fifo_path().to_path_buf();
        assert_eq!(p2.fifo_path(), e0_fifo.as_path());
        assert!(e0_fifo.exists());

        // 3rd permit must block while budget 2 is full.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), client.acquire_local_permit())
                .await
                .is_err()
        );

        // Drop p1 without calling release() -> simulates shim death / abnormal disconnect.
        drop(p1);

        // Epoch rotates immediately, giving 1 available slot while p2 is draining.
        let p3 = tokio::time::timeout(Duration::from_secs(2), client.acquire_local_permit())
            .await
            .unwrap()
            .unwrap();
        let e1_fifo = p3.fifo_path().to_path_buf();
        assert_ne!(e1_fifo, e0_fifo);

        // 2nd slot in new epoch is blocked until p2 finishes draining.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), client.acquire_local_permit())
                .await
                .is_err()
        );

        // Releasing draining p2 cleanly restores full budget of 2 in the new epoch.
        p2.release(false).await;
        let p4 = tokio::time::timeout(Duration::from_secs(2), client.acquire_local_permit())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p4.fifo_path(), e1_fifo.as_path());

        p3.release(false).await;
        p4.release(false).await;

        // Confirm full budget of 2 is still usable.
        let a = client.acquire_local_permit().await.unwrap();
        let b = client.acquire_local_permit().await.unwrap();
        assert_eq!(a.fifo_path(), e1_fifo.as_path());
        assert_eq!(b.fifo_path(), e1_fifo.as_path());
        a.release(false).await;
        b.release(false).await;

        let _ = shutdown_tx.send(());
        daemon_task.await.unwrap().unwrap();
        assert!(!socket_path.exists());
    }

    #[tokio::test]
    async fn daemon_probe_and_hash_caches_work_over_uds() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let sysroot_bin = dir.path().join("sysroot").join("bin");
        let project_dir = dir.path().join("project");
        let home_dir = dir.path().join("home");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&sysroot_bin).unwrap();
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();

        let sysroot_rustc = sysroot_bin.join("rustc");
        std::fs::write(&sysroot_rustc, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&sysroot_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fake_rustc = bin_dir.join("rustc");
        let script = format!(
            r#"#!/bin/sh
case "$*" in
  "-V")
    echo "rustc 1.88.0 (6b00bc388 2025-06-23)"
    ;;
  "-vV")
    echo "rustc 1.88.0 (6b00bc388 2025-06-23)"
    echo "binary: rustc"
    echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
    echo "commit-date: 2025-06-23"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.88.0"
    echo "LLVM version: 20.1.5"
    ;;
  "--print sysroot")
    echo "{sysroot}"
    ;;
  *)
    exit 1
    ;;
esac
"#,
            sysroot = dir.path().join("sysroot").display(),
        );
        std::fs::write(&fake_rustc, script).unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sample_file = project_dir.join("lib.rs");
        let payload = b"pub fn answer() -> u32 { 42 }\n";
        std::fs::write(&sample_file, payload).unwrap();
        let missing_file = project_dir.join("does_not_exist.rs");

        let socket_path = dir.path().join("daemon.sock");
        let cfg = test_config(dir.path(), Some(2));
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_sock = socket_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&cfg, daemon_sock, Duration::from_secs(30), shutdown_rx).await
        });
        wait_socket_ready(&socket_path).await;

        let client = DaemonClient::for_socket(&socket_path);
        let mut env = HashMap::new();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert("HOME".to_string(), home_dir.to_string_lossy().into_owned());

        let (probe1, glibc1) = client
            .probe_driver(Path::new("rustc"), &project_dir, &env)
            .await
            .unwrap();
        let probe1 = probe1.expect("fake rustc probe should succeed");
        assert_eq!(probe1.release, "1.88.0");
        assert_eq!(probe1.host_triple, "x86_64-unknown-linux-gnu");
        assert_eq!(probe1.llvm_version, "20.1.5");
        assert_eq!(probe1.sysroot_rustc, sysroot_rustc);
        assert_eq!(
            glibc1,
            crate::worker::toolchain::detect_glibc_version()
        );

        let (probe2, _) = client
            .probe_driver(Path::new("rustc"), &project_dir, &env)
            .await
            .unwrap();
        assert_eq!(probe2, Some(probe1));

        let hashes = client
            .hash_files(&[sample_file.clone(), missing_file.clone()])
            .await
            .unwrap();
        let expected_hash = blake3::hash(payload).to_hex().to_string();
        assert_eq!(hashes, vec![Some(expected_hash), None]);

        client.shutdown().await.unwrap();
        daemon_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn daemon_inspect_dep_files_returns_stub_and_real_metadata() {
        use crate::stub::{StubArtifactKind, StubMetadata, write_stub_atomic};

        let dir = tempfile::tempdir().unwrap();
        let deps_dir = dir.path().join("deps");
        std::fs::create_dir_all(&deps_dir).unwrap();

        let real_file = deps_dir.join("libreal-111.rlib");
        let real_bytes = b"real rlib archive bytes";
        std::fs::write(&real_file, real_bytes).unwrap();
        let real_digest = blake3::hash(real_bytes).to_hex().to_string();

        let stub_file = deps_dir.join("libstub-222.so");
        let stub_real_digest = blake3::hash(b"remote proc macro so").to_hex().to_string();
        let stub_meta = StubMetadata {
            digest: stub_real_digest.clone(),
            size_bytes: 55_123,
            is_executable: true,
            artifact_kind: StubArtifactKind::So,
            linked_glibc: Some((2, 34)),
        };
        write_stub_atomic(&stub_file, &stub_meta).unwrap();

        let missing_file = deps_dir.join("missing.rlib");

        let socket_path = dir.path().join("inspect.sock");
        let cfg = test_config(dir.path(), Some(2));
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_sock = socket_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&cfg, daemon_sock, Duration::from_secs(30), shutdown_rx).await
        });
        wait_socket_ready(&socket_path).await;

        let client = DaemonClient::for_socket(&socket_path);
        assert!(client.inspect_dep_files(&[]).await.unwrap().is_empty());

        let entries = client
            .inspect_dep_files(&[real_file, stub_file, missing_file])
            .await
            .unwrap();
        assert_eq!(
            entries,
            vec![
                Some(DepFileInfo {
                    digest: real_digest,
                    size_bytes: real_bytes.len() as u64,
                    is_stub: false,
                    is_executable: false,
                    linked_glibc: None,
                }),
                Some(DepFileInfo {
                    digest: stub_real_digest,
                    size_bytes: 55_123,
                    is_stub: true,
                    is_executable: true,
                    linked_glibc: Some((2, 34)),
                }),
                None,
            ]
        );

        client.shutdown().await.unwrap();
        daemon_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn daemon_idle_timeout_exits_and_removes_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("idle.sock");
        let cfg = test_config(dir.path(), Some(1));
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();

        let daemon_sock = socket_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(
                &cfg,
                daemon_sock,
                Duration::from_millis(200),
                shutdown_rx,
            )
            .await
        });

        wait_socket_ready(&socket_path).await;
        assert!(socket_path.exists());

        tokio::time::timeout(Duration::from_secs(3), daemon_task)
            .await
            .expect("daemon should exit after idle timeout")
            .unwrap()
            .unwrap();

        assert!(!socket_path.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn daemon_concurrent_connect_or_spawn_with_spawns_single_instance() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("concurrent.sock");
        let spawn_count = Arc::new(AtomicUsize::new(0));
        let daemon_handle = Arc::new(Mutex::new(None));
        let barrier = Arc::new(Barrier::new(8));

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let sock = socket_path.clone();
            let count = spawn_count.clone();
            let handle_slot = daemon_handle.clone();
            let data_dir = dir.path().to_path_buf();
            let b = barrier.clone();
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                DaemonClient::connect_or_spawn_with(sock, move |spawn_sock| async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    let cfg = test_config(&data_dir, Some(2));
                    let (tx, rx) = oneshot::channel();
                    let jh = tokio::spawn(async move {
                        run_daemon_with_shutdown(
                            &cfg,
                            spawn_sock,
                            Duration::from_secs(30),
                            rx,
                        )
                        .await
                    });
                    *handle_slot.lock().await = Some((tx, jh));
                    Ok(())
                })
                .await
            }));
        }

        for task in tasks {
            let client = task.await.unwrap().unwrap();
            let digests = client.hash_files(&[]).await.unwrap();
            assert!(digests.is_empty());
        }

        assert_eq!(spawn_count.load(Ordering::SeqCst), 1);

        DaemonClient::for_socket(&socket_path)
            .shutdown()
            .await
            .unwrap();
        if let Some((_tx, jh)) = daemon_handle.lock().await.take() {
            jh.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn daemon_binary_blob_framing_and_unreachable_cluster_status() {
        // Test binary blob write/read roundtrip over an in-memory duplex stream.
        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
        let mut blobs = HashMap::new();
        let d1 = blake3::hash(b"artifact-one").to_hex().to_string();
        let d2 = blake3::hash(b"").to_hex().to_string();
        blobs.insert(d1.clone(), b"artifact-one".to_vec());
        blobs.insert(d2.clone(), Vec::new());

        let expected = blobs.clone();
        let write_task = tokio::spawn(async move {
            write_binary_blobs(&mut writer, &blobs).await.unwrap();
        });
        let read_back = read_binary_blobs(&mut reader, 2).await.unwrap();
        write_task.await.unwrap();
        assert_eq!(read_back, expected);

        // Test GetClusterStatus returns None within timeout on unreachable coordinator.
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("status.sock");
        let cfg = test_config(dir.path(), Some(1));
        let (_tx, rx) = oneshot::channel();
        let daemon_sock = socket_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&cfg, daemon_sock, Duration::from_secs(30), rx).await
        });
        wait_socket_ready(&socket_path).await;

        let client = DaemonClient::for_socket(&socket_path);
        let status = client
            .get_cluster_status("http://127.0.0.1:1", None, Duration::from_millis(150))
            .await
            .unwrap();
        assert!(status.is_none());

        client.shutdown().await.unwrap();
        daemon_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn daemon_concurrent_cas_upload_and_download() {
        use crate::cas::CasBlobKey;
        use crate::coordinator::service::serve_coordinator_on_listener;
        use crate::coordinator::state::CoordinatorState;
        use crate::proto::OutputFile;
        use tokio::net::TcpListener;

        let coord_dir = tempfile::tempdir().unwrap();
        let src_dir = tempfile::tempdir().unwrap();
        let coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
            .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)
            .tcp_nodelay(true)
            .connect()
            .await
            .unwrap();
        let cas_pool = CasChannelPool::from_single_channel(
            1,
            crate::transport::wrap_unauthenticated_channel(channel),
        );

        // 1. Concurrent multi-blob upload (> MAX_CONCURRENT_CAS_TRANSFERS) with duplicate digest.
        let mut blob_paths = HashMap::new();
        let mut missing_digests = Vec::new();
        let mut expected = HashMap::new();
        for i in 0..20usize {
            let data = format!("daemon-upload-blob-{i:02}-{}", "z".repeat(i * 64)).into_bytes();
            let digest = blake3::hash(&data).to_hex().to_string();
            let path = src_dir.path().join(format!("blob_{i}.bin"));
            std::fs::write(&path, &data).unwrap();
            blob_paths.insert(digest.clone(), path);
            missing_digests.push(digest.clone());
            expected.insert(digest, data);
        }
        missing_digests.push(missing_digests[0].clone());

        let daemon_dir = tempfile::tempdir().unwrap();
        let daemon_state = make_daemon_state_for_test(daemon_dir.path());
        let coord_url = format!("http://{addr}");
        let empty_specs = HashMap::new();

        upload_missing_blobs_from_paths(
            &daemon_state,
            &coord_url,
            &cas_pool,
            &blob_paths,
            &empty_specs,
            &missing_digests,
            "",
            UploadPriority::Foreground,
        )
        .await
        .map_err(|e| match e {
            UploadError::Transport(s) => anyhow::anyhow!("transport: {s}"),
            UploadError::Other(s) => anyhow::anyhow!("other: {s}"),
        })
        .unwrap();

        for (digest, data) in &expected {
            let stored = state.cas.read_bytes(&CasBlobKey::new(digest, false)).unwrap();
            assert_eq!(&stored, data);
        }

        // TOCTOU mismatch is detected cleanly.
        let first_digest = missing_digests[0].clone();
        std::fs::write(blob_paths.get(&first_digest).unwrap(), b"mutated").unwrap();
        let toctou_res = upload_missing_blobs_from_paths(
            &daemon_state,
            &coord_url,
            &cas_pool,
            &blob_paths,
            &empty_specs,
            &[first_digest],
            "",
            UploadPriority::Foreground,
        )
        .await;
        assert!(matches!(toctou_res, Err(UploadError::Other(msg)) if msg.contains("TOCTOU")));

        // 2. Concurrent multi-blob download with duplicate output digest.
        let mut outputs = Vec::new();
        for (i, (digest, data)) in expected.iter().enumerate() {
            outputs.push(OutputFile {
                rel_path: format!("out/file_{i}.rlib"),
                digest: digest.clone(),
                size_bytes: data.len() as u64,
                is_executable: false,
            });
        }
        outputs.push(OutputFile {
            rel_path: "out/dup.rlib".to_string(),
            digest: outputs[0].digest.clone(),
            size_bytes: outputs[0].size_bytes,
            is_executable: false,
        });

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: outputs.clone(),
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let (downloaded, bwob_avoided) =
            download_action_outputs(&cas_pool, &result, HashMap::new(), false, None, 0)
                .await
                .map_err(|e| match e {
                    OutputDownloadError::NotFound(d) => anyhow::anyhow!("not found: {d}"),
                    OutputDownloadError::Transport(s) => anyhow::anyhow!("transport: {s}"),
                    OutputDownloadError::Other(err) => err,
                })
                .unwrap();
        assert_eq!(downloaded, expected);
        assert_eq!(bwob_avoided, 0);

        // Duplicate digest size mismatch fails fast with OutputDownloadError::Other.
        let mut bad_size_outputs = outputs.clone();
        bad_size_outputs.last_mut().unwrap().size_bytes += 1;
        let bad_size_res = download_action_outputs(
            &cas_pool,
            &ActionResult {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                outputs: bad_size_outputs,
                linked_glibc: None,
                orig_compile_ms: 0,
                orig_worker_speed_score: 0.0,
                embeds_canonical_src_path: false,
                embeds_canonical_out_path: false,
            },
            HashMap::new(),
            false,
            None,
            0,
        )
        .await;
        assert!(matches!(bad_size_res, Err(OutputDownloadError::Other(_))));

        // Missing digest classifies as OutputDownloadError::NotFound.
        let missing_digest = blake3::hash(b"missing-output").to_hex().to_string();
        let not_found_res = download_action_outputs(
            &cas_pool,
            &ActionResult {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                outputs: vec![OutputFile {
                    rel_path: "out/missing.rlib".to_string(),
                    digest: missing_digest.clone(),
                    size_bytes: 14,
                    is_executable: false,
                }],
                linked_glibc: None,
                orig_compile_ms: 0,
                orig_worker_speed_score: 0.0,
                embeds_canonical_src_path: false,
                embeds_canonical_out_path: false,
            },
            HashMap::new(),
            false,
            None,
            0,
        )
        .await;
        assert!(matches!(not_found_res, Err(OutputDownloadError::NotFound(d)) if d == missing_digest));

        server_task.abort();
    }

    #[tokio::test]
    async fn daemon_try_claim_local_slot_prevents_overcommit_and_releases_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let jobserver = EpochJobserver::new(dir.path().to_path_buf(), 2).unwrap();
        let (rpc_shutdown_tx, _rx) = watch::channel(false);
        let state = DaemonState {
            jobserver,
            hash_cache: Arc::new(FileHashCache::new(16)),
            probe_cache: ProbeCache::new(PROBE_CACHE_TTL),
            transport: CoordinatorClientTransport::default(),
            channels: Mutex::new(HashMap::new()),
            cas_channels: Mutex::new(HashMap::new()),
            cas_pool_size: DEFAULT_CLIENT_CAS_POOL_SIZE,
            direct_cas_pool: DirectCasPool::disabled(),
            control_channels: Mutex::new(HashMap::new()),
            next_channel_gen: AtomicU64::new(1),
            active_conns: AtomicUsize::new(0),
            last_activity: std::sync::Mutex::new(Instant::now()),
            rpc_shutdown_tx,
            local_speed_score: 4.0,
            pending_local_claims: Arc::new(AtomicUsize::new(0)),
            handoff_claims: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            normal_permit_waiters: Arc::new(AtomicUsize::new(0)),
            speculative_notify: Arc::new(Notify::new()),
            known_remote_digests: std::sync::Mutex::new(HashMap::new()),
            cluster_host_snapshots: std::sync::Mutex::new(HashMap::new()),
            cluster_status_in_flight: std::sync::Mutex::new(HashMap::new()),
            crate_times: CrateTimeStore::open(dir.path().join("crate_times.json")),
            learned_env: LearnedEnvStore::open(dir.path().join("learned_env.json")),
            in_flight_uploads: Arc::new(std::sync::Mutex::new(HashMap::new())),
            upload_scheduler: UploadScheduler::new(
                MAX_CONCURRENT_CAS_TRANSFERS,
                MAX_CONCURRENT_BG_C_PUTS,
            ),
            bg_c_put_queue_sem: Arc::new(Semaphore::new(MAX_QUEUED_BG_C_PUTS)),
            bg_c_puts_in_flight: AtomicUsize::new(0),
            bg_c_puts_notify: Notify::new(),
            tree_cache: Arc::new(TreeBundleCache::new(
                TREE_BUNDLE_META_CACHE_MAX_ENTRIES,
                TREE_BUNDLE_BYTE_CACHE_MAX_BYTES,
            )),
            batch_cas_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_leases: Arc::new(Mutex::new(HashMap::new())),
            session_lease_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_lease_in_flight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_session_seq: AtomicU64::new(1),
            base_sysroots: Mutex::new(HashMap::new()),
            base_sysroot_bytes: std::sync::RwLock::new(HashMap::new()),
            elf_stub_cache: Arc::new(std::sync::Mutex::new(
                crate::client::sysroot::ElfStubCache::new(),
            )),
            in_memory_blobs: std::sync::RwLock::new(InMemoryBlobCache::default()),
            staging_dir: dir.path().join("staging"),
            swept_staging_dirs: std::sync::Mutex::new(HashSet::new()),
            prepare_action_unsupported: std::sync::Mutex::new(HashMap::new()),
            c_object_cache_unsupported: std::sync::Mutex::new(HashMap::new()),
            build_telemetry: Mutex::new(BuildTelemetryAggregator::default()),
            build_telemetry_unsupported: std::sync::Mutex::new(HashMap::new()),
            bg_telemetry_in_flight: AtomicUsize::new(0),
            bg_telemetry_notify: Notify::new(),
            coordinator_rtt_ms: std::sync::Mutex::new(HashMap::new()),
            sysroot_prewarm_started: std::sync::Mutex::new(HashSet::new()),
            wan_rtt_threshold_ms: 10,
            wan_zstd_level: 5,
            shadow_negative_cache: std::sync::Mutex::new(HashMap::new()),
        };

        let (c1, slots1) = state.try_claim_local_slot().expect("first claim");
        assert_eq!(slots1, 2);
        let (c2, slots2) = state.try_claim_local_slot().expect("second claim");
        assert_eq!(slots2, 1);
        assert!(state.try_claim_local_slot().is_none());

        drop(c1);
        let (c3, slots3) = state.try_claim_local_slot().expect("reclaimed slot");
        assert_eq!(slots3, 1);
        assert!(state.try_claim_local_slot().is_none());

        // Park c2 as a TryLocal handoff claim, then consume it immediately on permit acquire.
        state.park_handoff_claim(c2);
        assert_eq!(state.pending_local_claims.load(Ordering::Relaxed), 2);
        state.consume_handoff_claim();
        assert_eq!(state.pending_local_claims.load(Ordering::Relaxed), 1);

        drop(c3);
        assert_eq!(state.pending_local_claims.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn daemon_speculative_permit_yields_to_normal_waiters_and_wakes_on_release() {
        async fn open_permit_stream(state: &Arc<DaemonState>, req: DaemonRequest) -> UnixStream {
            let (mut client_stream, server_stream) = UnixStream::pair().unwrap();
            let conn_state = Arc::clone(state);
            tokio::spawn(async move {
                let _ = handle_connection(conn_state, server_stream).await;
            });
            write_json_frame(&mut client_stream, &req).await.unwrap();
            client_stream
        }

        async fn recv_permit(mut stream: UnixStream) -> LocalPermitHandle {
            match read_json_frame::<_, DaemonResponse>(&mut stream)
                .await
                .unwrap()
            {
                DaemonResponse::LocalPermitGranted { fifo_path } => LocalPermitHandle {
                    fifo_path,
                    stream: Some(stream),
                },
                other => panic!("unexpected daemon response: {other:?}"),
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let jobserver = EpochJobserver::new(dir.path().to_path_buf(), 1).unwrap();
        let (rpc_shutdown_tx, _rx) = watch::channel(false);
        let state = Arc::new(DaemonState {
            jobserver,
            hash_cache: Arc::new(FileHashCache::new(16)),
            probe_cache: ProbeCache::new(PROBE_CACHE_TTL),
            transport: CoordinatorClientTransport::default(),
            channels: Mutex::new(HashMap::new()),
            cas_channels: Mutex::new(HashMap::new()),
            cas_pool_size: DEFAULT_CLIENT_CAS_POOL_SIZE,
            direct_cas_pool: DirectCasPool::disabled(),
            control_channels: Mutex::new(HashMap::new()),
            next_channel_gen: AtomicU64::new(1),
            active_conns: AtomicUsize::new(0),
            last_activity: std::sync::Mutex::new(Instant::now()),
            rpc_shutdown_tx,
            local_speed_score: 4.0,
            pending_local_claims: Arc::new(AtomicUsize::new(0)),
            handoff_claims: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            normal_permit_waiters: Arc::new(AtomicUsize::new(0)),
            speculative_notify: Arc::new(Notify::new()),
            known_remote_digests: std::sync::Mutex::new(HashMap::new()),
            cluster_host_snapshots: std::sync::Mutex::new(HashMap::new()),
            cluster_status_in_flight: std::sync::Mutex::new(HashMap::new()),
            crate_times: CrateTimeStore::open(dir.path().join("crate_times.json")),
            learned_env: LearnedEnvStore::open(dir.path().join("learned_env.json")),
            in_flight_uploads: Arc::new(std::sync::Mutex::new(HashMap::new())),
            upload_scheduler: UploadScheduler::new(
                MAX_CONCURRENT_CAS_TRANSFERS,
                MAX_CONCURRENT_BG_C_PUTS,
            ),
            bg_c_put_queue_sem: Arc::new(Semaphore::new(MAX_QUEUED_BG_C_PUTS)),
            bg_c_puts_in_flight: AtomicUsize::new(0),
            bg_c_puts_notify: Notify::new(),
            tree_cache: Arc::new(TreeBundleCache::new(
                TREE_BUNDLE_META_CACHE_MAX_ENTRIES,
                TREE_BUNDLE_BYTE_CACHE_MAX_BYTES,
            )),
            batch_cas_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_leases: Arc::new(Mutex::new(HashMap::new())),
            session_lease_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_lease_in_flight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_session_seq: AtomicU64::new(1),
            base_sysroots: Mutex::new(HashMap::new()),
            base_sysroot_bytes: std::sync::RwLock::new(HashMap::new()),
            elf_stub_cache: Arc::new(std::sync::Mutex::new(
                crate::client::sysroot::ElfStubCache::new(),
            )),
            in_memory_blobs: std::sync::RwLock::new(InMemoryBlobCache::default()),
            staging_dir: dir.path().join("staging"),
            swept_staging_dirs: std::sync::Mutex::new(HashSet::new()),
            prepare_action_unsupported: std::sync::Mutex::new(HashMap::new()),
            c_object_cache_unsupported: std::sync::Mutex::new(HashMap::new()),
            build_telemetry: Mutex::new(BuildTelemetryAggregator::default()),
            build_telemetry_unsupported: std::sync::Mutex::new(HashMap::new()),
            bg_telemetry_in_flight: AtomicUsize::new(0),
            bg_telemetry_notify: Notify::new(),
            coordinator_rtt_ms: std::sync::Mutex::new(HashMap::new()),
            sysroot_prewarm_started: std::sync::Mutex::new(HashSet::new()),
            wan_rtt_threshold_ms: 10,
            wan_zstd_level: 5,
            shadow_negative_cache: std::sync::Mutex::new(HashMap::new()),
        });

        // 1. Speculative permit blocks while a normal permit is held and wakes immediately on release.
        let p1 = recv_permit(open_permit_stream(&state, DaemonRequest::AcquireLocalPermit).await).await;
        let mut spec_task1 = tokio::spawn({
            let s = Arc::clone(&state);
            async move {
                let stream = open_permit_stream(&s, DaemonRequest::AcquireSpeculativePermit).await;
                recv_permit(stream).await
            }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut spec_task1)
                .await
                .is_err()
        );
        p1.release(false).await;
        let s1 = tokio::time::timeout(Duration::from_millis(500), spec_task1)
            .await
            .expect("speculative permit should wake on normal release")
            .unwrap();
        s1.release(false).await;

        // 2. Speculative permit does not cut ahead of a queued normal waiter.
        let p2 = recv_permit(open_permit_stream(&state, DaemonRequest::AcquireLocalPermit).await).await;
        let mut normal_waiter = tokio::spawn({
            let s = Arc::clone(&state);
            async move {
                let stream = open_permit_stream(&s, DaemonRequest::AcquireLocalPermit).await;
                recv_permit(stream).await
            }
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while state.normal_permit_waiters.load(Ordering::Acquire) == 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let mut spec_task2 = tokio::spawn({
            let s = Arc::clone(&state);
            async move {
                let stream = open_permit_stream(&s, DaemonRequest::AcquireSpeculativePermit).await;
                recv_permit(stream).await
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        p2.release(false).await;
        let p3 = tokio::time::timeout(Duration::from_millis(500), &mut normal_waiter)
            .await
            .expect("normal waiter must receive permit before speculative waiter")
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut spec_task2)
                .await
                .is_err(),
            "speculative waiter must still be blocked while normal waiter holds permit"
        );
        p3.release(false).await;
        let s2 = tokio::time::timeout(Duration::from_millis(500), spec_task2)
            .await
            .expect("speculative waiter should wake once normal waiter releases")
            .unwrap();
        s2.release(false).await;

        // 3. Speculative permit respects pending_local_claims and wakes on LocalSlotClaim drop.
        let (claim, _) = state.try_claim_local_slot().expect("claim 1 slot");
        let mut spec_task3 = tokio::spawn({
            let s = Arc::clone(&state);
            async move {
                let stream = open_permit_stream(&s, DaemonRequest::AcquireSpeculativePermit).await;
                recv_permit(stream).await
            }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(70), &mut spec_task3)
                .await
                .is_err()
        );
        drop(claim);
        let s3 = tokio::time::timeout(Duration::from_millis(500), spec_task3)
            .await
            .expect("speculative waiter should wake when LocalSlotClaim drops")
            .unwrap();
        s3.release(false).await;

        // 4. Speculative waiter cancels cleanly on UDS drop without leaking slots.
        let p4 = recv_permit(open_permit_stream(&state, DaemonRequest::AcquireLocalPermit).await).await;
        let cancelled_stream = open_permit_stream(&state, DaemonRequest::AcquireSpeculativePermit).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(cancelled_stream);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(state.jobserver.free_slots_estimate(), 0);
        p4.release(false).await;
        assert_eq!(state.jobserver.free_slots_estimate(), 1);

        // Dropping an already-granted speculative permit rotates/frees without leaking.
        let s4 = recv_permit(open_permit_stream(&state, DaemonRequest::AcquireSpeculativePermit).await).await;
        assert_eq!(state.jobserver.free_slots_estimate(), 0);
        drop(s4);
        let free_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while state.jobserver.free_slots_estimate() != 1 {
            assert!(tokio::time::Instant::now() < free_deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let p5 = recv_permit(open_permit_stream(&state, DaemonRequest::AcquireLocalPermit).await).await;
        p5.release(false).await;
        assert_eq!(state.jobserver.free_slots_estimate(), 1);
    }

    #[tokio::test]
    async fn daemon_known_remote_digests_skips_reinlining_and_recovers_on_eviction() {
        use crate::cas::CasBlobKey;
        use crate::coordinator::service::serve_coordinator_on_listener;
        use crate::coordinator::state::CoordinatorState;
        use crate::proto::worker_service_client::WorkerServiceClient;
        use crate::proto::{
            InputFile, JobCompleted, OutputFile, PROTOCOL_VERSION, ToolchainInfo, WorkerRegister,
            WorkerToCoordinator, coordinator_to_worker, worker_to_coordinator,
        };
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::ReceiverStream;

        let dir = tempfile::tempdir().unwrap();
        let jobserver = EpochJobserver::new(dir.path().to_path_buf(), 2).unwrap();
        let (rpc_shutdown_tx, _rx) = watch::channel(false);
        let state = DaemonState {
            jobserver,
            hash_cache: Arc::new(FileHashCache::new(16)),
            probe_cache: ProbeCache::new(PROBE_CACHE_TTL),
            transport: CoordinatorClientTransport::default(),
            channels: Mutex::new(HashMap::new()),
            cas_channels: Mutex::new(HashMap::new()),
            cas_pool_size: DEFAULT_CLIENT_CAS_POOL_SIZE,
            direct_cas_pool: DirectCasPool::disabled(),
            control_channels: Mutex::new(HashMap::new()),
            next_channel_gen: AtomicU64::new(1),
            active_conns: AtomicUsize::new(0),
            last_activity: std::sync::Mutex::new(Instant::now()),
            rpc_shutdown_tx,
            local_speed_score: 4.0,
            pending_local_claims: Arc::new(AtomicUsize::new(0)),
            handoff_claims: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            normal_permit_waiters: Arc::new(AtomicUsize::new(0)),
            speculative_notify: Arc::new(Notify::new()),
            known_remote_digests: std::sync::Mutex::new(HashMap::new()),
            cluster_host_snapshots: std::sync::Mutex::new(HashMap::new()),
            cluster_status_in_flight: std::sync::Mutex::new(HashMap::new()),
            crate_times: CrateTimeStore::open(dir.path().join("crate_times.json")),
            learned_env: LearnedEnvStore::open(dir.path().join("learned_env.json")),
            in_flight_uploads: Arc::new(std::sync::Mutex::new(HashMap::new())),
            upload_scheduler: UploadScheduler::new(
                MAX_CONCURRENT_CAS_TRANSFERS,
                MAX_CONCURRENT_BG_C_PUTS,
            ),
            bg_c_put_queue_sem: Arc::new(Semaphore::new(MAX_QUEUED_BG_C_PUTS)),
            bg_c_puts_in_flight: AtomicUsize::new(0),
            bg_c_puts_notify: Notify::new(),
            tree_cache: Arc::new(TreeBundleCache::new(
                TREE_BUNDLE_META_CACHE_MAX_ENTRIES,
                TREE_BUNDLE_BYTE_CACHE_MAX_BYTES,
            )),
            batch_cas_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_leases: Arc::new(Mutex::new(HashMap::new())),
            session_lease_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_lease_in_flight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_session_seq: AtomicU64::new(1),
            base_sysroots: Mutex::new(HashMap::new()),
            base_sysroot_bytes: std::sync::RwLock::new(HashMap::new()),
            elf_stub_cache: Arc::new(std::sync::Mutex::new(
                crate::client::sysroot::ElfStubCache::new(),
            )),
            in_memory_blobs: std::sync::RwLock::new(InMemoryBlobCache::default()),
            staging_dir: dir.path().join("staging"),
            swept_staging_dirs: std::sync::Mutex::new(HashSet::new()),
            prepare_action_unsupported: std::sync::Mutex::new(HashMap::new()),
            c_object_cache_unsupported: std::sync::Mutex::new(HashMap::new()),
            build_telemetry: Mutex::new(BuildTelemetryAggregator::default()),
            build_telemetry_unsupported: std::sync::Mutex::new(HashMap::new()),
            bg_telemetry_in_flight: AtomicUsize::new(0),
            bg_telemetry_notify: Notify::new(),
            coordinator_rtt_ms: std::sync::Mutex::new(HashMap::new()),
            sysroot_prewarm_started: std::sync::Mutex::new(HashSet::new()),
            wan_rtt_threshold_ms: 10,
            wan_zstd_level: 5,
            shadow_negative_cache: std::sync::Mutex::new(HashMap::new()),
        };

        // 1. Unit behavior: mark, check, forget, clear, and bounding.
        let coord_a = "http://coord-a:50051";
        let coord_b = "http://coord-b:50051";
        state.mark_remote_digests_known(
            coord_a,
            vec!["d1".to_string(), String::new(), "d2".to_string()],
        );
        assert!(state.is_remote_digest_known(coord_a, "d1"));
        assert!(state.is_remote_digest_known(coord_a, "d2"));
        assert!(!state.is_remote_digest_known(coord_a, ""));
        assert!(!state.is_remote_digest_known(coord_b, "d1"));

        state.forget_remote_digests(coord_a, &["d1".to_string()]);
        assert!(!state.is_remote_digest_known(coord_a, "d1"));
        assert!(state.is_remote_digest_known(coord_a, "d2"));

        state.clear_remote_digests(coord_a);
        assert!(!state.is_remote_digest_known(coord_a, "d2"));

        let coord_bound = "http://coord-bound:50051";
        state.mark_remote_digests_known(
            coord_bound,
            (0..MAX_KNOWN_REMOTE_DIGESTS_PER_COORDINATOR).map(|i| format!("digest-{i:05}")),
        );
        assert!(state.is_remote_digest_known(coord_bound, "digest-00000"));
        assert!(state.is_remote_digest_known(
            coord_bound,
            &format!("digest-{:05}", MAX_KNOWN_REMOTE_DIGESTS_PER_COORDINATOR - 1)
        ));
        state.mark_remote_digests_known(coord_bound, std::iter::once("digest-overflow".to_string()));
        assert!(!state.is_remote_digest_known(coord_bound, "digest-00000"));
        assert!(state.is_remote_digest_known(coord_bound, "digest-overflow"));

        // 2. Real in-process Coordinator setup.
        let coord_dir = tempfile::tempdir().unwrap();
        let coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        let coord_state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");
        let server_state = Arc::clone(&coord_state);
        let server_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        // evict_channel only clears known digests when expected_gen matches.
        let (channel_gen, channel) = state.get_or_connect_channel(&coord_url).await.unwrap();
        state.mark_remote_digests_known(&coord_url, std::iter::once("stale-digest".to_string()));
        state.evict_channel(&coord_url, channel_gen + 99).await;
        assert!(state.is_remote_digest_known(&coord_url, "stale-digest"));
        state.evict_channel(&coord_url, channel_gen).await;
        assert!(!state.is_remote_digest_known(&coord_url, "stale-digest"));

        // Register a mock worker that produces a CAS output blob per job.
        let mut worker_client = WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let (worker_tx, worker_rx_in) = mpsc::channel(32);
        let toolchain = ToolchainInfo {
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
        };
        worker_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: "mock-worker-1".to_string(),
                    cpu_cores: 2,
                    max_concurrent_jobs: 2,
                    toolchains: vec![toolchain.clone()],
                    glibc_version: None,
                    auto_install_toolchains: false,
                    speed_score: 10.0,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
        let mut worker_stream = worker_client
            .worker_session(ReceiverStream::new(worker_rx_in))
            .await
            .unwrap()
            .into_inner();
        match worker_stream.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::Registered(_)) => {}
            other => panic!("expected WorkerRegistered, got {other:?}"),
        }

        let worker_cas = Arc::clone(&coord_state.cas);
        let worker_jobs = Arc::new(AtomicUsize::new(0));
        let worker_jobs_ref = Arc::clone(&worker_jobs);
        let worker_task = tokio::spawn(async move {
            while let Ok(Some(msg)) = worker_stream.message().await {
                if let Some(coordinator_to_worker::Msg::AssignJob(aj)) = msg.msg {
                    let seq = worker_jobs_ref.fetch_add(1, Ordering::Relaxed);
                    let out_bytes = format!("compiled-output-{seq}").into_bytes();
                    let out_digest = worker_cas
                        .put_bytes(None, false, &out_bytes, Duration::from_secs(60))
                        .unwrap();
                    worker_tx
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                                job_id: aj.job_id,
                                result: Some(ActionResult {
                                    exit_code: 0,
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    outputs: vec![OutputFile {
                                        rel_path: format!("libout_{seq}.rlib"),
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
                                duration_ms: 1,
                                inline_outputs: Vec::new(),
                            })),
                        })
                        .await
                        .unwrap();
                }
            }
        });

        let src_dir = tempfile::tempdir().unwrap();
        let dep_bytes = b"shared-dependency-rlib-bytes-for-shardc".to_vec();
        let dep_digest = blake3::hash(&dep_bytes).to_hex().to_string();
        let dep_path = src_dir.path().join("libdep.rlib");
        std::fs::write(&dep_path, &dep_bytes).unwrap();

        let make_req = |crate_name: &str, src_digest: &str| ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: toolchain.rustc_release.clone(),
            rustc_commit_hash: toolchain.commit_hash.clone(),
            rustc_commit_date: toolchain.commit_date.clone(),
            host_triple: toolchain.host_triple.clone(),
            target_triple: toolchain.host_triple.clone(),
            llvm_version: toolchain.llvm_version.clone(),
            normalized_args: vec![
                "--crate-name".to_string(),
                crate_name.to_string(),
                "--crate-type".to_string(),
                "rlib".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            normalized_env: Vec::new(),
            input_manifest: vec![
                InputFile {
                    canonical_path: "deps/libdep.rlib".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: dep_digest.clone(),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: src_digest.to_string(),
                    symlink_target: String::new(),
                },
            ],
            no_cache: false,
            client_glibc: None,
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
        };

        // Run 1: dep_digest is unknown -> inlined and marked known on completion.
        let src1_bytes = b"pub fn one() -> i32 { 1 }".to_vec();
        let src1_digest = blake3::hash(&src1_bytes).to_hex().to_string();
        let src1_path = src_dir.path().join("lib1.rs");
        std::fs::write(&src1_path, &src1_bytes).unwrap();
        let mut paths1 = HashMap::new();
        paths1.insert(dep_digest.clone(), dep_path.clone());
        paths1.insert(src1_digest.clone(), src1_path);
        let req1 = make_req("crate_one", &src1_digest);
        let key1 = compute_action_key(&req1);
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();
        let out1 = execute_remote_pipeline(
            &state,
            &coord_url,
            req1,
            &key1,
            &paths1,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        match out1 {
            RemotePipelineOutcome::Completed {
                result,
                output_blobs,
                from_action_cache,
                ..
            } => {
                assert_eq!(result.exit_code, 0);
                assert!(!from_action_cache);
                for out_digest in output_blobs.keys() {
                    assert!(state.is_remote_digest_known(&coord_url, out_digest));
                }
            }
            RemotePipelineOutcome::Fallback { reason, .. } => panic!("run 1 fallback: {reason}"),
            RemotePipelineOutcome::MissingStubs { missing_stubs, .. } => {
                panic!("run 1 missing stubs: {missing_stubs:?}")
            }
        }
        assert!(state.is_remote_digest_known(&coord_url, &dep_digest));
        assert!(state.is_remote_digest_known(&coord_url, &src1_digest));

        // Run 2: dep_digest is known -> skipped completely (even without dep_digest in paths2!).
        let src2_bytes = b"pub fn two() -> i32 { 2 }".to_vec();
        let src2_digest = blake3::hash(&src2_bytes).to_hex().to_string();
        let src2_path = src_dir.path().join("lib2.rs");
        std::fs::write(&src2_path, &src2_bytes).unwrap();
        let mut paths2 = HashMap::new();
        paths2.insert(src2_digest.clone(), src2_path);
        let req2 = make_req("crate_two", &src2_digest);
        let key2 = compute_action_key(&req2);
        let out2 = execute_remote_pipeline(
            &state,
            &coord_url,
            req2,
            &key2,
            &paths2,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        match out2 {
            RemotePipelineOutcome::Completed { result, .. } => assert_eq!(result.exit_code, 0),
            RemotePipelineOutcome::Fallback { reason, .. } => panic!("run 2 fallback: {reason}"),
            RemotePipelineOutcome::MissingStubs { missing_stubs, .. } => {
                panic!("run 2 missing stubs: {missing_stubs:?}")
            }
        }
        assert!(state.is_remote_digest_known(&coord_url, &src2_digest));

        // Run 3: Evict dep_digest from Coordinator CAS while DaemonState still thinks it's known.
        // Execute returns MissingBlobs on attempt 0; execute_remote_pipeline forgets, uploads,
        // clears req.inline_inputs, and succeeds on attempt 1.
        let cas_blob_path = coord_state
            .cas
            .blob_path(&CasBlobKey::new(&dep_digest, false))
            .unwrap();
        std::fs::remove_file(&cas_blob_path).unwrap();
        assert!(state.is_remote_digest_known(&coord_url, &dep_digest));

        let src3_bytes = b"pub fn three() -> i32 { 3 }".to_vec();
        let src3_digest = blake3::hash(&src3_bytes).to_hex().to_string();
        let src3_path = src_dir.path().join("lib3.rs");
        std::fs::write(&src3_path, &src3_bytes).unwrap();
        let mut paths3 = HashMap::new();
        paths3.insert(dep_digest.clone(), dep_path);
        paths3.insert(src3_digest.clone(), src3_path);
        let req3 = make_req("crate_three", &src3_digest);
        let key3 = compute_action_key(&req3);
        let out3 = execute_remote_pipeline(
            &state,
            &coord_url,
            req3,
            &key3,
            &paths3,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        match out3 {
            RemotePipelineOutcome::Completed { result, .. } => assert_eq!(result.exit_code, 0),
            RemotePipelineOutcome::Fallback { reason, .. } => panic!("run 3 fallback: {reason}"),
            RemotePipelineOutcome::MissingStubs { missing_stubs, .. } => {
                panic!("run 3 missing stubs: {missing_stubs:?}")
            }
        }
        assert!(
            coord_state
                .cas
                .contains_and_touch(&CasBlobKey::new(&dep_digest, false))
        );
        assert!(state.is_remote_digest_known(&coord_url, &dep_digest));
        assert!(state.is_remote_digest_known(&coord_url, &src3_digest));
        assert_eq!(worker_jobs.load(Ordering::Relaxed), 3);

        worker_task.abort();
        server_task.abort();
    }

    #[test]
    fn daemon_cluster_host_snapshot_matches_hosts_and_unprobed_auto_install() {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        let linux_only = ClusterStatus {
            workers: vec![WorkerSummary {
                worker_id: "w-linux".to_string(),
                cpu_cores: 16,
                max_concurrent_jobs: 16,
                active_jobs: 0,
                toolchains: vec![ToolchainInfo {
                    rustc_release: "1.99.1".to_string(),
                    commit_hash: "abc".to_string(),
                    commit_date: "2026-10-13".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    llvm_version: "23.1.1".to_string(),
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
                }],
                glibc_version: None,
                speed_score: 4.0,
                auto_install_toolchains: true,
                last_heartbeat_ms_ago: 0,
                rtt_ms: 1.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                supports_manifest_dir_mount: false,
                supports_workspace_layout: false,
            }],
            cluster_cores: 16,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: false,
        };

        let snap = ClusterHostSnapshot::from_status(&linux_only);
        assert!(snap.matches("x86_64-unknown-linux-gnu"));
        assert!(!snap.matches("aarch64-apple-darwin"));
        assert_eq!(snap.min_worker_rtt_ms, 1);

        // A worker with empty toolchains and auto_install_toolchains=true is treated as a potential match.
        let mut with_unprobed = linux_only;
        with_unprobed.workers.push(WorkerSummary {
            worker_id: "w-bootstrap".to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            active_jobs: 0,
            toolchains: Vec::new(),
            glibc_version: None,
            speed_score: 1.0,
            auto_install_toolchains: true,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: false,
            supports_native_linking: false,
            supports_manifest_dir_mount: false,
            supports_workspace_layout: false,
        });
        let snap2 = ClusterHostSnapshot::from_status(&with_unprobed);
        assert!(snap2.matches("aarch64-apple-darwin"));

        // min_worker_rtt_ms ignores zero/negative/non-finite RTTs and rounds the minimum positive RTT.
        let mut rtt_status = with_unprobed;
        rtt_status.workers[0].rtt_ms = 0.0;
        rtt_status.workers[1].rtt_ms = f64::NAN;
        assert_eq!(ClusterHostSnapshot::from_status(&rtt_status).min_worker_rtt_ms, 0);

        rtt_status.workers[0].rtt_ms = -5.0;
        rtt_status.workers[1].rtt_ms = f64::INFINITY;
        assert_eq!(ClusterHostSnapshot::from_status(&rtt_status).min_worker_rtt_ms, 0);

        rtt_status.workers[0].rtt_ms = 148.6;
        rtt_status.workers[1].rtt_ms = 210.2;
        assert_eq!(
            ClusterHostSnapshot::from_status(&rtt_status).min_worker_rtt_ms,
            149
        );
    }

    #[tokio::test]
    async fn cluster_host_snapshot_best_eligible_worker_speed_respects_abi_and_exclusions() {
        use crate::proto::{GlibcVersion, InputFile, ToolchainInfo, WorkerSummary};

        let mut req_pure = make_client_test_request("1.101.0-nightly", true);
        req_pure.client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });

        let arm_tc = ToolchainInfo {
            rustc_release: req_pure.rustc_release.clone(),
            commit_hash: req_pure.rustc_commit_hash.clone(),
            commit_date: req_pure.rustc_commit_date.clone(),
            host_triple: "aarch64-unknown-linux-gnu".to_string(),
            llvm_version: req_pure.llvm_version.clone(),
            target_triples: vec![
                "aarch64-unknown-linux-gnu".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
            ],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
        };
        let x86_tc = ToolchainInfo {
            rustc_release: req_pure.rustc_release.clone(),
            commit_hash: req_pure.rustc_commit_hash.clone(),
            commit_date: req_pure.rustc_commit_date.clone(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: req_pure.llvm_version.clone(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
        };

        let status = ClusterStatus {
            workers: vec![
                WorkerSummary {
                    worker_id: "arm64".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![arm_tc],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 39,
                    }),
                    speed_score: 9.4,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                },
                WorkerSummary {
                    worker_id: "x86".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![x86_tc],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 39,
                    }),
                    speed_score: 5.9,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                },
            ],
            cluster_cores: 16,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: false,
        };
        let snap = ClusterHostSnapshot::from_status(&status);

        // Pure-Rust x86_64 request (requires_host_abi = false) picks 9.4.
        assert_eq!(snap.best_eligible_worker_speed(&req_pure, None, false), Some(9.4));

        // exclude_worker_id = Some("arm64") picks 5.9.
        assert_eq!(
            snap.best_eligible_worker_speed(&req_pure, Some("arm64"), false),
            Some(5.9)
        );

        // require_cgu_sharding = true skips arm64 (cgu_sharding_supported = false), picks 5.9.
        assert_eq!(
            snap.best_eligible_worker_speed(&req_pure, None, true),
            Some(5.9)
        );

        // Proc-macro consumer (deps/0/libpm.so) requires host ABI + compatible glibc -> picks 5.9.
        let mut req_pm = req_pure.clone();
        req_pm.input_manifest.push(InputFile {
            canonical_path: "deps/0/libpm.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        });
        assert_eq!(snap.best_eligible_worker_speed(&req_pm, None, false), Some(5.9));

        // Missing client_glibc on request or glibc_version on worker is fail-closed (None).
        let mut req_pm_no_glibc = req_pm.clone();
        req_pm_no_glibc.client_glibc = None;
        assert_eq!(
            snap.best_eligible_worker_speed(&req_pm_no_glibc, None, false),
            None
        );

        let mut status_no_glibc = status.clone();
        status_no_glibc.workers[1].glibc_version = None;
        let snap_no_glibc = ClusterHostSnapshot::from_status(&status_no_glibc);
        assert_eq!(
            snap_no_glibc.best_eligible_worker_speed(&req_pm, None, false),
            None
        );

        // When no worker matches, returns None and DaemonState falls back to 1.0.
        let mut req_unknown_target = req_pure;
        req_unknown_target.target_triple = "riscv64gc-unknown-linux-gnu".to_string();
        assert_eq!(
            snap.best_eligible_worker_speed(&req_unknown_target, None, false),
            None
        );

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        state.record_cluster_status("http://127.0.0.1:50051", &status);
        assert_eq!(
            state.cached_best_eligible_worker_speed(
                "http://127.0.0.1:50051",
                &req_unknown_target,
                None,
                false,
            ),
            1.0
        );
    }

    #[test]
    fn cluster_host_snapshot_best_eligible_worker_speed_respects_cranelift() {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        let base_req = make_client_test_request("1.101.0-nightly", false);

        let make_tc = |cranelift_supported: bool| ToolchainInfo {
            rustc_release: base_req.rustc_release.clone(),
            commit_hash: base_req.rustc_commit_hash.clone(),
            commit_date: base_req.rustc_commit_date.clone(),
            host_triple: base_req.host_triple.clone(),
            llvm_version: base_req.llvm_version.clone(),
            target_triples: vec![base_req.target_triple.clone()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported,
            supports_darwin_lld_linking: false,
        };
        let make_worker = |id: &str, speed: f64, cranelift_supported: bool| WorkerSummary {
            worker_id: id.to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            active_jobs: 0,
            toolchains: vec![make_tc(cranelift_supported)],
            glibc_version: None,
            speed_score: speed,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: false,
            supports_native_linking: false,
            supports_manifest_dir_mount: false,
            supports_workspace_layout: false,
        };

        let status_both = ClusterStatus {
            workers: vec![
                make_worker("w-fast-llvm", 10.0, false),
                make_worker("w-slow-clif", 3.5, true),
            ],
            ..Default::default()
        };
        let snap_both = ClusterHostSnapshot::from_status(&status_both);

        let mut req_clif = base_req.clone();
        req_clif.normalized_args.splice(
            0..0,
            ["-Z".to_string(), "codegen-backend=cranelift".to_string()],
        );
        assert_eq!(
            snap_both.best_eligible_worker_speed(&req_clif, None, false),
            Some(3.5)
        );

        let mut req_llvm = base_req.clone();
        req_llvm.normalized_args.splice(
            0..0,
            ["-Z".to_string(), "codegen-backend=llvm".to_string()],
        );
        assert_eq!(
            snap_both.best_eligible_worker_speed(&req_llvm, None, false),
            Some(10.0)
        );

        let mut req_last_wins_llvm = base_req.clone();
        req_last_wins_llvm.normalized_args.splice(
            0..0,
            [
                "-Z".to_string(),
                "codegen-backend=cranelift".to_string(),
                "-Z".to_string(),
                "codegen-backend=llvm".to_string(),
            ],
        );
        assert_eq!(
            snap_both.best_eligible_worker_speed(&req_last_wins_llvm, None, false),
            Some(10.0)
        );

        let status_llvm_only = ClusterStatus {
            workers: vec![make_worker("w-fast-llvm", 10.0, false)],
            ..Default::default()
        };
        let snap_llvm_only = ClusterHostSnapshot::from_status(&status_llvm_only);
        assert_eq!(
            snap_llvm_only.best_eligible_worker_speed(&req_clif, None, false),
            None
        );
    }

    #[derive(Clone)]
    struct MockCoordExec {
        is_sharded: Arc<std::sync::atomic::AtomicBool>,
        was_sharded: Arc<std::sync::atomic::AtomicBool>,
        remote_duration_ms: u64,
        executed_speed_score: Arc<AtomicU64>,
        recorded_get_action_results: Arc<std::sync::Mutex<Vec<GetActionResultRequest>>>,
        complete_gate: Option<Arc<Notify>>,
    }

    #[tonic::async_trait]
    impl crate::proto::execution_service_server::ExecutionService for MockCoordExec {
        async fn get_cluster_status(
            &self,
            _request: tonic::Request<GetClusterStatusRequest>,
        ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
            Ok(tonic::Response::new(ClusterStatus::default()))
        }

        async fn get_action_result(
            &self,
            request: tonic::Request<GetActionResultRequest>,
        ) -> Result<tonic::Response<crate::proto::GetActionResultResponse>, tonic::Status> {
            self.recorded_get_action_results
                .lock()
                .unwrap()
                .push(request.into_inner());
            Ok(tonic::Response::new(crate::proto::GetActionResultResponse {
                hit: false,
                result: None,
                inline_blobs: Vec::new(),
            }))
        }

        async fn prepare_action(
            &self,
            _request: tonic::Request<crate::proto::PrepareActionRequest>,
        ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("PrepareAction not implemented"))
        }

        async fn get_c_object_result(
            &self,
            _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
        ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented(
                "GetCObjectResult not implemented",
            ))
        }

        async fn put_c_object_result(
            &self,
            _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
        ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented(
                "PutCObjectResult not implemented",
            ))
        }

        type ExecuteStream = tokio_stream::wrappers::ReceiverStream<
            Result<crate::proto::ExecuteEvent, tonic::Status>,
        >;

        async fn execute(
            &self,
            _request: tonic::Request<ExecuteRequest>,
        ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
            let (tx, rx) = mpsc::channel(4);
            let is_sharded = self.is_sharded.load(Ordering::Acquire);
            let was_sharded = self.was_sharded.load(Ordering::Acquire);
            let remote_duration_ms = self.remote_duration_ms;
            let executed_speed_score = f64::from_bits(self.executed_speed_score.load(Ordering::Acquire));
            let complete_gate = self.complete_gate.clone();
            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(crate::proto::ExecuteEvent {
                        event: Some(execute_event::Event::AcceptedJobId("job-1".to_string())),
                        inline_blobs: Vec::new(),
                        slow_spillover: false,
                        remote_duration_ms: 0,
                        is_sharded,
                        was_sharded: false,
                        executed_speed_score: 0.0,
                        direct_blob_hints: Vec::new(),
                    }))
                    .await;
                if let Some(gate) = complete_gate
                    && is_sharded
                {
                    gate.notified().await;
                }
                let _ = tx
                    .send(Ok(crate::proto::ExecuteEvent {
                        event: Some(execute_event::Event::Completed(ActionResult {
                            exit_code: 0,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            outputs: Vec::new(),
                            linked_glibc: None,
                            orig_compile_ms: 0,
                            orig_worker_speed_score: 0.0,
                            embeds_canonical_src_path: false,
                            embeds_canonical_out_path: false,
                        })),
                        inline_blobs: Vec::new(),
                        slow_spillover: false,
                        remote_duration_ms,
                        is_sharded,
                        was_sharded,
                        executed_speed_score,
                        direct_blob_hints: Vec::new(),
                    }))
                    .await;
            });
            Ok(tonic::Response::new(
                tokio_stream::wrappers::ReceiverStream::new(rx),
            ))
        }

        type ExecuteShardsStream = tokio_stream::wrappers::ReceiverStream<
            Result<crate::proto::ExecuteShardsEvent, tonic::Status>,
        >;

        async fn execute_shards(
            &self,
            _request: tonic::Request<crate::proto::ExecuteShardsRequest>,
        ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("mock"))
        }
    }

    #[derive(Clone)]
    struct MockCoordCas;

    #[tonic::async_trait]
    impl crate::proto::cas_service_server::CasService for MockCoordCas {
        async fn find_missing_blobs(
            &self,
            _request: tonic::Request<FindMissingBlobsRequest>,
        ) -> Result<tonic::Response<crate::proto::FindMissingBlobsResponse>, tonic::Status> {
            Ok(tonic::Response::new(
                crate::proto::FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                },
            ))
        }

        async fn upload_blob(
            &self,
            _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
        ) -> Result<tonic::Response<crate::proto::UploadBlobResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("upload_blob not needed in mock"))
        }

        type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
            Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
        >;

        async fn upload_blob_live(
            &self,
            _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
        ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
            Err(tonic::Status::unimplemented(
                "UploadBlobLive not implemented",
            ))
        }

        type DownloadBlobStream = tokio_stream::wrappers::ReceiverStream<
            Result<crate::proto::BlobChunk, tonic::Status>,
        >;

        async fn download_blob(
            &self,
            _request: tonic::Request<DownloadBlobRequest>,
        ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
            Err(tonic::Status::not_found("download_blob not needed in mock"))
        }

        async fn batch_upload_blobs(
            &self,
            _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
        ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("batch CAS not yet implemented"))
        }

        type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
            Result<crate::proto::BatchDownloadBlobEvent, tonic::Status>,
        >;

        async fn batch_download_blobs(
            &self,
            _request: tonic::Request<crate::proto::BatchDownloadBlobsRequest>,
        ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("batch CAS not yet implemented"))
        }

        async fn renew_session_lease(
            &self,
            _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
        ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("session lease not implemented in mock"))
        }

        async fn release_session_lease(
            &self,
            _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
        ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("session lease not implemented in mock"))
        }
    }

    async fn spawn_mock_coordinator(
        mock_exec: MockCoordExec,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use crate::proto::cas_service_server::CasServiceServer;
        use crate::proto::execution_service_server::ExecutionServiceServer;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let handle = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ExecutionServiceServer::new(mock_exec))
                .add_service(CasServiceServer::new(MockCoordCas))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });
        (format!("http://{addr}"), handle)
    }

    fn make_daemon_state_for_test(dir: &Path) -> Arc<DaemonState> {
        let jobserver = EpochJobserver::new(dir.to_path_buf(), 2).unwrap();
        let (rpc_shutdown_tx, _rx) = watch::channel(false);
        Arc::new(DaemonState {
            jobserver,
            hash_cache: Arc::new(FileHashCache::new(16)),
            probe_cache: ProbeCache::new(PROBE_CACHE_TTL),
            transport: CoordinatorClientTransport::default(),
            channels: Mutex::new(HashMap::new()),
            cas_channels: Mutex::new(HashMap::new()),
            cas_pool_size: DEFAULT_CLIENT_CAS_POOL_SIZE,
            direct_cas_pool: DirectCasPool::disabled(),
            control_channels: Mutex::new(HashMap::new()),
            next_channel_gen: AtomicU64::new(1),
            active_conns: AtomicUsize::new(0),
            last_activity: std::sync::Mutex::new(Instant::now()),
            rpc_shutdown_tx,
            local_speed_score: 4.0,
            pending_local_claims: Arc::new(AtomicUsize::new(0)),
            handoff_claims: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            normal_permit_waiters: Arc::new(AtomicUsize::new(0)),
            speculative_notify: Arc::new(Notify::new()),
            known_remote_digests: std::sync::Mutex::new(HashMap::new()),
            cluster_host_snapshots: std::sync::Mutex::new(HashMap::new()),
            cluster_status_in_flight: std::sync::Mutex::new(HashMap::new()),
            crate_times: CrateTimeStore::open(dir.join("crate_times.json")),
            learned_env: LearnedEnvStore::open(dir.join("learned_env.json")),
            in_flight_uploads: Arc::new(std::sync::Mutex::new(HashMap::new())),
            upload_scheduler: UploadScheduler::new(
                MAX_CONCURRENT_CAS_TRANSFERS,
                MAX_CONCURRENT_BG_C_PUTS,
            ),
            bg_c_put_queue_sem: Arc::new(Semaphore::new(MAX_QUEUED_BG_C_PUTS)),
            bg_c_puts_in_flight: AtomicUsize::new(0),
            bg_c_puts_notify: Notify::new(),
            tree_cache: Arc::new(TreeBundleCache::new(
                TREE_BUNDLE_META_CACHE_MAX_ENTRIES,
                TREE_BUNDLE_BYTE_CACHE_MAX_BYTES,
            )),
            batch_cas_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_leases: Arc::new(Mutex::new(HashMap::new())),
            session_lease_unsupported: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_lease_in_flight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_session_seq: AtomicU64::new(1),
            base_sysroots: Mutex::new(HashMap::new()),
            base_sysroot_bytes: std::sync::RwLock::new(HashMap::new()),
            elf_stub_cache: Arc::new(std::sync::Mutex::new(
                crate::client::sysroot::ElfStubCache::new(),
            )),
            in_memory_blobs: std::sync::RwLock::new(InMemoryBlobCache::default()),
            staging_dir: dir.join("staging"),
            swept_staging_dirs: std::sync::Mutex::new(HashSet::new()),
            prepare_action_unsupported: std::sync::Mutex::new(HashMap::new()),
            c_object_cache_unsupported: std::sync::Mutex::new(HashMap::new()),
            build_telemetry: Mutex::new(BuildTelemetryAggregator::default()),
            build_telemetry_unsupported: std::sync::Mutex::new(HashMap::new()),
            bg_telemetry_in_flight: AtomicUsize::new(0),
            bg_telemetry_notify: Notify::new(),
            coordinator_rtt_ms: std::sync::Mutex::new(HashMap::new()),
            sysroot_prewarm_started: std::sync::Mutex::new(HashSet::new()),
            wan_rtt_threshold_ms: 10,
            wan_zstd_level: 5,
            shadow_negative_cache: std::sync::Mutex::new(HashMap::new()),
        })
    }

    fn make_client_test_request(rustc_release: &str, allow_cgu_sharding: bool) -> ExecuteRequest {
        use crate::proto::{InputFile, PROTOCOL_VERSION};

        ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: rustc_release.to_string(),
            rustc_commit_hash: "1c3a6506".to_string(),
            rustc_commit_date: "2026-11-02".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "23.1.5".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "heavy_lib".to_string(),
                "--crate-type".to_string(),
                "rlib".to_string(),
                "-C".to_string(),
                "opt-level=3".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            normalized_env: Vec::new(),
            input_manifest: Vec::<InputFile>::new(),
            no_cache: false,
            client_glibc: None,
            local_idle_slots: 0,
            rustup_toolchain_hint: None,
            local_speed_score: 0.0,
            inline_inputs: Vec::new(),
            estimated_duration_ms: 0,
            allow_cgu_sharding,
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
        }
    }

    #[tokio::test]
    async fn daemon_sharded_completion_does_not_overwrite_crate_times() {
        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let key = "heavy_lib|3|x86_64-unknown-linux-gnu|build";
        state.crate_times.record_normalized(key, 4500, 1.0);
        assert_eq!(state.crate_times.estimate_unit_ms(key), Some(4500.0));

        let is_sharded = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let was_sharded = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let executed_speed_score = Arc::new(AtomicU64::new(0.0_f64.to_bits()));
        let complete_gate = Arc::new(Notify::new());
        let (coord_url, server_handle) = spawn_mock_coordinator(MockCoordExec {
            is_sharded: Arc::clone(&is_sharded),
            was_sharded: Arc::clone(&was_sharded),
            remote_duration_ms: 1200,
            executed_speed_score: Arc::clone(&executed_speed_score),
            recorded_get_action_results: Arc::new(std::sync::Mutex::new(Vec::new())),
            complete_gate: Some(Arc::clone(&complete_gate)),
        })
        .await;

        let sock_path = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });

        let client = DaemonClient {
            socket_path: sock_path,
        };
        let req = make_client_test_request("1.101.0-nightly", true);

        // 1. Sharded run emits ShardedAccepted and completes with was_sharded = true:
        //    CrateTimeStore baseline (4500ms) MUST NOT be overwritten.
        let (ev_tx, mut ev_rx) = mpsc::channel(8);
        let gate_for_ev = Arc::clone(&complete_gate);
        let ev_task = tokio::spawn(async move {
            let mut saw_sharded_accepted = false;
            while let Some(ev) = ev_rx.recv().await {
                if matches!(ev, ExecuteRemoteStreamEvent::ShardedAccepted) {
                    saw_sharded_accepted = true;
                    gate_for_ev.notify_one();
                }
            }
            saw_sharded_accepted
        });
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();
        let outcome = client
            .execute_remote_streaming(
                &coord_url,
                &req,
                &HashMap::new(),
                &empty_specs,
                &empty_stubs,
                false,
                Some(key),
                Some(ev_tx),
                None,
            )
            .await
            .unwrap();
        assert!(matches!(outcome, RemoteDaemonOutcome::Completed { .. }));
        assert!(ev_task.await.unwrap());
        assert_eq!(state.crate_times.estimate_unit_ms(key), Some(4500.0));

        // 2. Unsharded run completes with was_sharded = false and executed_speed_score = 2.0:
        //    Normalized sample = 1200 * 2.0 = 2400; EWMA(4500, 2400, 0.35) = 3765.0 unit-ms.
        is_sharded.store(false, Ordering::Release);
        was_sharded.store(false, Ordering::Release);
        executed_speed_score.store(2.0_f64.to_bits(), Ordering::Release);
        let outcome2 = client
            .execute_remote_streaming(
                &coord_url,
                &req,
                &HashMap::new(),
                &empty_specs,
                &empty_stubs,
                false,
                Some(key),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(matches!(outcome2, RemoteDaemonOutcome::Completed { .. }));
        assert_eq!(state.crate_times.estimate_unit_ms(key), Some(3765.0));

        // 3. Unsharded run with executed_speed_score = 0.0 falls back to 1.0:
        //    Normalized sample = 1200 * 1.0 = 1200; EWMA(3765, 1200, 0.35) = 2867.25 unit-ms.
        executed_speed_score.store(0.0_f64.to_bits(), Ordering::Release);
        let outcome3 = client
            .execute_remote_streaming(
                &coord_url,
                &req,
                &HashMap::new(),
                &empty_specs,
                &empty_stubs,
                false,
                Some(key),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(matches!(outcome3, RemoteDaemonOutcome::Completed { .. }));
        assert_eq!(state.crate_times.estimate_unit_ms(key), Some(2867.25));
        assert_eq!(state.crate_times.estimate_wall_ms(key, 1.0), Some(2867));

        accept_task.abort();
        server_handle.abort();
    }

    #[tokio::test]
    async fn daemon_dual_get_action_result_sends_secondary_key_for_nightly_opt_only() {
        use crate::action_key::compute_sharded_action_key;
        use crate::proto::{InputFile, MAX_INLINE_INPUT_FILE_BYTES};

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (coord_url, server_handle) = spawn_mock_coordinator(MockCoordExec {
            is_sharded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            was_sharded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            remote_duration_ms: 500,
            executed_speed_score: Arc::new(AtomicU64::new(0.0_f64.to_bits())),
            recorded_get_action_results: Arc::clone(&recorded),
            complete_gate: None,
        })
        .await;

        // Include distinct >MAX_INLINE_INPUT_FILE_BYTES inputs so each execute_remote_pipeline
        // call takes the GetActionResult lookup path rather than the inline-only 1-RTT fast path.
        let mut blob_paths = HashMap::new();
        let mut make_with_distinct_input = |idx: u8, rustc_release: &str, allow_cgu_sharding: bool| {
            let bytes = vec![b'a' + idx; MAX_INLINE_INPUT_FILE_BYTES + 128];
            let digest = blake3::hash(&bytes).to_hex().to_string();
            let path = dir.path().join(format!("lib_{idx}.rs"));
            std::fs::write(&path, &bytes).unwrap();
            blob_paths.insert(digest.clone(), path);
            let mut req = make_client_test_request(rustc_release, allow_cgu_sharding);
            req.input_manifest.push(InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest,
                symlink_target: String::new(),
            });
            req
        };

        let req_nightly_opt = make_with_distinct_input(0, "1.101.0-nightly", true);
        let expected_secondary = compute_sharded_action_key(&req_nightly_opt);
        assert!(expected_secondary.is_some());

        let req_stable = make_with_distinct_input(1, "1.88.0", true);
        assert_eq!(compute_sharded_action_key(&req_stable), None);

        let req_nightly_disabled = make_with_distinct_input(2, "1.101.0-nightly", false);
        assert_eq!(compute_sharded_action_key(&req_nightly_disabled), None);

        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();
        for req in [req_nightly_opt, req_stable, req_nightly_disabled] {
            let key = compute_action_key(&req);
            let out = execute_remote_pipeline(
                &state,
                &coord_url,
                req,
                &key,
                &blob_paths,
                &empty_specs,
                &empty_stubs,
                None,
                None,
                None,
            )
            .await;
            assert!(matches!(out, RemotePipelineOutcome::Completed { .. }));
        }

        let captured = recorded.lock().unwrap();
        assert_eq!(captured.len(), 3);
        assert_eq!(captured[0].secondary_action_key, expected_secondary);
        assert_eq!(captured[1].secondary_action_key, None);
        assert_eq!(captured[2].secondary_action_key, None);

        server_handle.abort();
    }

    #[tokio::test]
    async fn daemon_execute_shards_streams_accepted_objects_and_cancels_on_uds_drop() {
        use crate::proto::cas_service_server::CasServiceServer;
        use crate::proto::execution_service_server::ExecutionServiceServer;
        use crate::proto::{
            ShardCguArtifact, ShardCompileError, ShardsAccepted, execute_shards_event,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        enum MockShardsMode {
            ObjectsAndCancelWait,
            CompileError,
        }

        #[derive(Clone)]
        struct MockShardsCoordExec {
            mode: Arc<std::sync::Mutex<MockShardsMode>>,
            cas_obj_bytes: Vec<u8>,
            cas_obj_digest: String,
            inline_obj_bytes: Vec<u8>,
            inline_obj_digest: String,
            stream_closed_tx: Arc<std::sync::Mutex<Option<oneshot::Sender<()>>>>,
            cancel_gate: Arc<Notify>,
        }

        #[tonic::async_trait]
        impl crate::proto::execution_service_server::ExecutionService for MockShardsCoordExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetActionResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteEvent, tonic::Status>,
            >;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type ExecuteShardsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteShardsEvent, tonic::Status>,
            >;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                let (tx, rx) = mpsc::channel(8);
                let mode = self.mode.lock().unwrap().clone();
                let cas_obj_bytes = self.cas_obj_bytes.clone();
                let cas_obj_digest = self.cas_obj_digest.clone();
                let inline_obj_bytes = self.inline_obj_bytes.clone();
                let inline_obj_digest = self.inline_obj_digest.clone();
                let stream_closed_tx = Arc::clone(&self.stream_closed_tx);
                let cancel_gate = Arc::clone(&self.cancel_gate);

                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(crate::proto::ExecuteShardsEvent {
                            event: Some(execute_shards_event::Event::ShardsAccepted(
                                ShardsAccepted { shard_total: 3 },
                            )),
                        }))
                        .await;
                    match mode {
                        MockShardsMode::ObjectsAndCancelWait => {
                            let _ = tx
                                .send(Ok(crate::proto::ExecuteShardsEvent {
                                    event: Some(execute_shards_event::Event::ShardObjects(
                                        ShardObjectsEvent {
                                            shard_index: 1,
                                            all_cgu_names: vec![
                                                "cgu0".to_string(),
                                                "cgu1".to_string(),
                                                "cgu2".to_string(),
                                            ],
                                            artifacts: vec![
                                                ShardCguArtifact {
                                                    cgu_name: "cgu1".to_string(),
                                                    object: Some(OutputFile {
                                                        rel_path: "cgu1.o".to_string(),
                                                        digest: inline_obj_digest.clone(),
                                                        size_bytes: inline_obj_bytes.len() as u64,
                                                        is_executable: false,
                                                    }),
                                                    global_asm_object: None,
                                                    dwarf_object: None,
                                                },
                                                ShardCguArtifact {
                                                    cgu_name: "cgu2".to_string(),
                                                    object: Some(OutputFile {
                                                        rel_path: "cgu2.o".to_string(),
                                                        digest: cas_obj_digest,
                                                        size_bytes: cas_obj_bytes.len() as u64,
                                                        is_executable: false,
                                                    }),
                                                    global_asm_object: None,
                                                    dwarf_object: None,
                                                },
                                            ],
                                            inline_outputs: vec![encode_inline_blob(
                                                inline_obj_digest,
                                                inline_obj_bytes,
                                            )],
                                            env_dep_lines: vec!["# env-dep:FOO=bar".to_string()],
                                        },
                                    )),
                                }))
                                .await;
                            tokio::select! {
                                () = tx.closed() => {
                                    if let Some(done_tx) = stream_closed_tx.lock().unwrap().take() {
                                        let _ = done_tx.send(());
                                    }
                                }
                                () = cancel_gate.notified() => {}
                            }
                        }
                        MockShardsMode::CompileError => {
                            let _ = tx
                                .send(Ok(crate::proto::ExecuteShardsEvent {
                                    event: Some(execute_shards_event::Event::ShardCompileError(
                                        ShardCompileError {
                                            job_id: "job-1".to_string(),
                                            shard_index: 1,
                                            exit_code: 1,
                                            stdout: Vec::new(),
                                            stderr: b"error: simulated shard error\n".to_vec(),
                                        },
                                    )),
                                }))
                                .await;
                        }
                    }
                });

                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }
        }

        #[derive(Clone)]
        struct MockShardsCoordCas {
            cas_obj_digest: String,
            cas_obj_bytes: Vec<u8>,
        }

        #[tonic::async_trait]
        impl crate::proto::cas_service_server::CasService for MockShardsCoordCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<crate::proto::FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(
                    crate::proto::FindMissingBlobsResponse {
                        missing_digests: Vec::new(),
                    },
                ))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<crate::proto::UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::BlobChunk, tonic::Status>,
            >;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let req = request.into_inner();
                if req.digest != self.cas_obj_digest {
                    return Err(tonic::Status::not_found("unknown digest"));
                }
                let chunks = encode_blob_chunks(&self.cas_obj_digest, &self.cas_obj_bytes)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    for c in chunks {
                        let _ = tx.send(Ok(c)).await;
                    }
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("batch CAS not yet implemented"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<crate::proto::BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("batch CAS not yet implemented"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());

        let inline_obj_bytes = b"inline-object-bytes".to_vec();
        let inline_obj_digest = blake3::hash(&inline_obj_bytes).to_hex().to_string();
        let cas_obj_bytes = b"cas-downloaded-object-bytes".to_vec();
        let cas_obj_digest = blake3::hash(&cas_obj_bytes).to_hex().to_string();

        let (closed_tx, closed_rx) = oneshot::channel();
        let mode = Arc::new(std::sync::Mutex::new(MockShardsMode::ObjectsAndCancelWait));
        let cancel_gate = Arc::new(Notify::new());

        let mock_exec = MockShardsCoordExec {
            mode: Arc::clone(&mode),
            cas_obj_bytes: cas_obj_bytes.clone(),
            cas_obj_digest: cas_obj_digest.clone(),
            inline_obj_bytes: inline_obj_bytes.clone(),
            inline_obj_digest: inline_obj_digest.clone(),
            stream_closed_tx: Arc::new(std::sync::Mutex::new(Some(closed_tx))),
            cancel_gate: Arc::clone(&cancel_gate),
        };
        let mock_cas = MockShardsCoordCas {
            cas_obj_digest: cas_obj_digest.clone(),
            cas_obj_bytes: cas_obj_bytes.clone(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_handle = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ExecutionServiceServer::new(mock_exec))
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let sock_path = dir.path().join("daemon.sock");
        let u_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = u_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });

        let client = DaemonClient {
            socket_path: sock_path,
        };
        let req = make_client_test_request("1.101.0-nightly", true);

        // 1. Accepted -> ShardObjects (inline + non-inline CAS download) -> drop UDS cancels gRPC stream.
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();
        let mut stream1 = client
            .open_execute_shards(
                &coord_url,
                &req,
                &HashMap::new(),
                &empty_specs,
                &empty_stubs,
                Some("bin_app|bin|3|x86_64-unknown-linux-gnu|build"),
                Some("worker-local"),
                7,
                None,
                true,
                vec![WireRemapOverride {
                    from_canonical: "/__shardc__/src".to_string(),
                    to: "/work/app".to_string(),
                }],
            )
            .await
            .unwrap();

        match stream1.next_event().await.unwrap() {
            ClientShardsEvent::Accepted { shard_total } => assert_eq!(shard_total, 3),
            other => panic!("expected Accepted, got {other:?}"),
        }
        match stream1.next_event().await.unwrap() {
            ClientShardsEvent::ShardObjects { event, blobs } => {
                assert_eq!(event.shard_index, 1);
                assert_eq!(event.env_dep_lines, vec!["# env-dep:FOO=bar".to_string()]);
                assert!(event.inline_outputs.is_empty());
                assert_eq!(blobs.get(&inline_obj_digest), Some(&inline_obj_bytes));
                assert_eq!(blobs.get(&cas_obj_digest), Some(&cas_obj_bytes));
            }
            other => panic!("expected ShardObjects, got {other:?}"),
        }

        // Dropping ClientShardsStream must cancel the gRPC stream on the coordinator side.
        drop(stream1);
        tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await
            .expect("coordinator stream must close on UDS drop")
            .unwrap();

        // 2. ShardCompileError propagates cleanly.
        *mode.lock().unwrap() = MockShardsMode::CompileError;
        let mut stream2 = client
            .open_execute_shards(
                &coord_url,
                &req,
                &HashMap::new(),
                &empty_specs,
                &empty_stubs,
                None,
                None,
                7,
                None,
                false,
                Vec::new(),
            )
            .await
            .unwrap();
        match stream2.next_event().await.unwrap() {
            ClientShardsEvent::Accepted { shard_total } => assert_eq!(shard_total, 3),
            other => panic!("expected Accepted, got {other:?}"),
        }
        match stream2.next_event().await.unwrap() {
            ClientShardsEvent::CompileError {
                exit_code,
                stderr,
                ..
            } => {
                assert_eq!(exit_code, 1);
                assert!(String::from_utf8_lossy(&stderr).contains("simulated shard error"));
            }
            other => panic!("expected CompileError, got {other:?}"),
        }

        cancel_gate.notify_waiters();
        accept_task.abort();
        server_handle.abort();
    }

    #[tokio::test]
    async fn daemon_upload_missing_blobs_singleflight_deduplicates_concurrent_uploads() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{BlobChunk, FindMissingBlobsResponse, UploadBlobResponse};
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct CountingUploadMockCas {
            expected_digest: String,
            upload_calls: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl CasService for CountingUploadMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                let mut stream = request.into_inner();
                let mut committed_bytes = 0u64;
                while let Some(chunk) = stream.message().await? {
                    committed_bytes += u64::from(chunk.raw_len);
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest: self.expected_digest.clone(),
                    committed_bytes,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("not used"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("batch CAS not yet implemented"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<crate::proto::BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("batch CAS not yet implemented"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let payload = b"shared-singleflight-upload-rlib-bytes".to_vec();
        let digest = blake3::hash(&payload).to_hex().to_string();
        let blob_path = dir.path().join("libshared.rlib");
        std::fs::write(&blob_path, &payload).unwrap();

        let upload_calls = Arc::new(AtomicUsize::new(0));
        let mock_cas = CountingUploadMockCas {
            expected_digest: digest.clone(),
            upload_calls: Arc::clone(&upload_calls),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
            .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)
            .tcp_nodelay(true)
            .connect()
            .await
            .unwrap();
        let cas_pool = Arc::new(CasChannelPool::from_single_channel(
            1,
            crate::transport::wrap_unauthenticated_channel(channel),
        ));

        let mut input_blob_paths = HashMap::new();
        input_blob_paths.insert(digest.clone(), blob_path);
        let missing = vec![digest];

        let mut tasks = JoinSet::new();
        for _ in 0..8 {
            let st = Arc::clone(&state);
            let url = coord_url.clone();
            let pool = Arc::clone(&cas_pool);
            let paths = input_blob_paths.clone();
            let m = missing.clone();
            tasks.spawn(async move {
                let empty_specs = HashMap::new();
                upload_missing_blobs_from_paths(
                    &st,
                    &url,
                    &pool,
                    &paths,
                    &empty_specs,
                    &m,
                    "",
                    UploadPriority::Foreground,
                )
                    .await
            });
        }

        while let Some(res) = tasks.join_next().await {
            res.unwrap().unwrap_or_else(|e| match e {
                UploadError::Transport(s) => panic!("unexpected transport error: {s}"),
                UploadError::Other(s) => panic!("unexpected upload error: {s}"),
            });
        }

        assert_eq!(upload_calls.load(Ordering::SeqCst), 1);
        assert!(state.in_flight_uploads.lock().unwrap().is_empty());
        server_task.abort();
    }

    #[tokio::test]
    async fn daemon_tree_bundle_cache_skips_reread_on_warm_and_repacks_on_byte_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_a = dir.path().join("pkg_a");
        let pkg_b = dir.path().join("pkg_b");
        std::fs::create_dir_all(pkg_a.join("src")).unwrap();
        std::fs::create_dir_all(pkg_b.join("src")).unwrap();

        let lib_a = pkg_a.join("src/lib.rs");
        let bin_a = pkg_a.join("src/main.rs");
        std::fs::write(&lib_a, "pub fn a() -> i32 { 1 }\n").unwrap();
        std::fs::write(&bin_a, "fn main() {}\n").unwrap();
        std::fs::write(
            pkg_b.join("src/lib.rs"),
            "pub fn b() -> &'static str { \"0123456789012345678901234567890123456789\" }\n",
        )
        .unwrap();

        // Wait past the 1s racy-mtime window so meta_cache populates and hits.
        std::thread::sleep(Duration::from_millis(1100));

        // Use a small byte budget (128 bytes) so pkg_a (~97B) and pkg_b (~110B) each fit alone
        // but packing pkg_b evicts pkg_a from byte_cache.
        let cache = Arc::new(TreeBundleCache::new(4_096, 128));
        let exclusions = TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs: Vec::new(),
            ..Default::default()
        };

        // 1. Cold pack with track_rel_path = "src/lib.rs" -> packs and caches meta + bytes.
        let m1 = pack_tree_bundle_with_cache(
            &cache,
            &pkg_a,
            &exclusions,
            Some("src/lib.rs"),
            64 * 1024,
        )
        .unwrap()
        .unwrap();
        assert!(m1.saw_tracked_path);
        assert_eq!(m1.entry_count, 2);
        assert_eq!(cache.pack_calls.load(Ordering::Relaxed), 1);
        assert_eq!(cache.meta_hits.load(Ordering::Relaxed), 0);
        assert!(cache.get_bytes(&m1.digest).is_some());

        // 2. Warm stat hit across different track_rel_path targets without re-reading files.
        let m2 = pack_tree_bundle_with_cache(
            &cache,
            &pkg_a,
            &exclusions,
            Some("src/main.rs"),
            64 * 1024,
        )
        .unwrap()
        .unwrap();
        assert!(m2.saw_tracked_path);
        assert_eq!(m2.digest, m1.digest);
        assert_eq!(m2.entry_count, 2);
        assert_eq!(cache.pack_calls.load(Ordering::Relaxed), 1);
        assert_eq!(cache.meta_hits.load(Ordering::Relaxed), 1);

        let m3 = pack_tree_bundle_with_cache(
            &cache,
            &pkg_a,
            &exclusions,
            Some("src/missing.rs"),
            64 * 1024,
        )
        .unwrap()
        .unwrap();
        assert!(!m3.saw_tracked_path);
        assert_eq!(m3.digest, m1.digest);
        assert_eq!(cache.pack_calls.load(Ordering::Relaxed), 1);
        assert_eq!(cache.meta_hits.load(Ordering::Relaxed), 2);

        // 3. Evicting pkg_a from byte_cache by packing pkg_b still allows resolve_input_bytes_blocking
        //    to re-pack cleanly via TreeBundleSpec.
        let mb = pack_tree_bundle_with_cache(
            &cache,
            &pkg_b,
            &exclusions,
            Some("src/lib.rs"),
            64 * 1024,
        )
        .unwrap()
        .unwrap();
        assert!(mb.saw_tracked_path);
        assert!(cache.get_bytes(&m1.digest).is_none());

        let spec_a = TreeBundleSpec {
            root: pkg_a.clone(),
            exclusions: exclusions.clone(),
            max_bytes: 64 * 1024,
            byte_len: m1.byte_len,
        };
        let resolved_bytes = resolve_input_bytes_blocking(
            &m1.digest,
            &InputSource::Bundle(spec_a),
            &cache,
        )
        .expect("evicted TreeBundleSpec should re-pack cleanly");
        assert_eq!(
            blake3::hash(&resolved_bytes).to_hex().as_str(),
            m1.digest.as_str()
        );
        assert!(cache.get_bytes(&m1.digest).is_some());

        // 4. Editing a file invalidates meta_cache and produces a new digest.
        std::fs::write(&lib_a, "pub fn a() -> i32 { 99 }\n").unwrap();
        let m4 = pack_tree_bundle_with_cache(
            &cache,
            &pkg_a,
            &exclusions,
            Some("src/lib.rs"),
            64 * 1024,
        )
        .unwrap()
        .unwrap();
        assert!(m4.saw_tracked_path);
        assert_ne!(m4.digest, m1.digest);
        assert_eq!(cache.pack_calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn tree_bundle_cache_exclusions_hash_distinguishes_hygiene_fields() {
        let base = TreePackExclusions::default();
        let with_hygiene = TreePackExclusions {
            out_dir_hygiene: true,
            ..Default::default()
        };
        let with_dedup_a = TreePackExclusions {
            out_dir_hygiene: true,
            dedup_archive_rel_dirs: vec!["".to_string(), "build".to_string()],
            ..Default::default()
        };
        let with_dedup_reordered = TreePackExclusions {
            out_dir_hygiene: true,
            dedup_archive_rel_dirs: vec!["build".to_string(), "".to_string()],
            ..Default::default()
        };
        let with_keep_a = TreePackExclusions {
            out_dir_hygiene: true,
            dedup_archive_rel_dirs: vec!["".to_string(), "build".to_string()],
            keep_rel_paths: vec!["a.o".to_string(), "b.a".to_string()],
            ..Default::default()
        };
        let with_keep_reordered = TreePackExclusions {
            out_dir_hygiene: true,
            dedup_archive_rel_dirs: vec!["build".to_string(), "".to_string()],
            keep_rel_paths: vec!["b.a".to_string(), "a.o".to_string()],
            ..Default::default()
        };

        let h_base = TreeBundleCache::exclusions_hash(&base);
        let h_hygiene = TreeBundleCache::exclusions_hash(&with_hygiene);
        let h_dedup_a = TreeBundleCache::exclusions_hash(&with_dedup_a);
        let h_dedup_reordered = TreeBundleCache::exclusions_hash(&with_dedup_reordered);
        let h_keep_a = TreeBundleCache::exclusions_hash(&with_keep_a);
        let h_keep_reordered = TreeBundleCache::exclusions_hash(&with_keep_reordered);

        assert_ne!(h_base, h_hygiene);
        assert_ne!(h_hygiene, h_dedup_a);
        assert_ne!(h_dedup_a, h_keep_a);
        assert_eq!(h_dedup_a, h_dedup_reordered);
        assert_eq!(h_keep_a, h_keep_reordered);

        // Verify TreeBundleCache meta entries are keyed separately when toggling hygiene
        // on the same non-racy directory.
        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("out");
        std::fs::create_dir_all(out_dir.join("build")).unwrap();
        let gen_rs = out_dir.join("gen.rs");
        let a_o = out_dir.join("a.o");
        let lib_a = out_dir.join("build/libfoo.a");
        std::fs::write(&gen_rs, b"pub const X: u32 = 1;\n").unwrap();
        std::fs::write(&a_o, b"obj").unwrap();
        std::fs::write(&lib_a, b"archive").unwrap();

        let past = std::time::SystemTime::now() - Duration::from_secs(10);
        for f in [&gen_rs, &a_o, &lib_a] {
            std::fs::OpenOptions::new()
                .write(true)
                .open(f)
                .unwrap()
                .set_modified(past)
                .unwrap();
        }

        let cache = TreeBundleCache::new(64, 1024 * 1024);

        let m_base = pack_tree_bundle_with_cache(&cache, &out_dir, &base, None, 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(m_base.entry_count, 3);
        assert_eq!(cache.pack_calls.load(Ordering::Relaxed), 1);
        assert_eq!(cache.meta_hits.load(Ordering::Relaxed), 0);

        let m_hygiene =
            pack_tree_bundle_with_cache(&cache, &out_dir, &with_hygiene, None, 1024 * 1024)
                .unwrap()
                .unwrap();
        assert_eq!(m_hygiene.entry_count, 2);
        assert_ne!(m_hygiene.digest, m_base.digest);
        assert_eq!(cache.pack_calls.load(Ordering::Relaxed), 2);
        assert_eq!(cache.meta_hits.load(Ordering::Relaxed), 0);

        let m_dedup =
            pack_tree_bundle_with_cache(&cache, &out_dir, &with_dedup_a, None, 1024 * 1024)
                .unwrap()
                .unwrap();
        assert_eq!(m_dedup.entry_count, 1);
        assert_ne!(m_dedup.digest, m_hygiene.digest);
        assert_eq!(cache.pack_calls.load(Ordering::Relaxed), 3);

        // Reordered equivalent exclusions hit meta_cache.
        let m_dedup_hit = pack_tree_bundle_with_cache(
            &cache,
            &out_dir,
            &with_dedup_reordered,
            None,
            1024 * 1024,
        )
        .unwrap()
        .unwrap();
        assert_eq!(m_dedup_hit.digest, m_dedup.digest);
        assert_eq!(cache.pack_calls.load(Ordering::Relaxed), 3);
        assert_eq!(cache.meta_hits.load(Ordering::Relaxed), 1);

        let m_keep =
            pack_tree_bundle_with_cache(&cache, &out_dir, &with_keep_a, None, 1024 * 1024)
                .unwrap()
                .unwrap();
        assert_eq!(m_keep.entry_count, 2);
        assert_ne!(m_keep.digest, m_dedup.digest);
        assert_eq!(cache.pack_calls.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn daemon_batch_upload_and_unimplemented_fallback() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            BlobChunk, FindMissingBlobsResponse, UploadBlobResponse,
        };
        use std::sync::atomic::AtomicBool;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct BatchMockCas {
            batch_unimplemented: Arc<AtomicBool>,
            batch_calls: Arc<AtomicUsize>,
            upload_calls: Arc<AtomicUsize>,
            stored_blobs: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
        }

        #[tonic::async_trait]
        impl CasService for BatchMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut total = 0u64;
                let mut buf = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    if digest.is_empty() {
                        digest = chunk.digest;
                        total = chunk.total_size;
                    }
                    let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                        .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                    buf.extend_from_slice(&raw);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
                self.stored_blobs
                    .lock()
                    .unwrap()
                    .insert(digest.clone(), buf);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: total,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("not used"))
            }

            async fn batch_upload_blobs(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                self.batch_calls.fetch_add(1, Ordering::SeqCst);
                if self.batch_unimplemented.load(Ordering::Acquire) {
                    return Err(tonic::Status::unimplemented("batch CAS disabled"));
                }
                let mut stream = request.into_inner();
                let mut uploaded = Vec::new();
                let mut cur_digest = String::new();
                let mut cur_total = 0u64;
                let mut cur_offset = 0u64;
                let mut cur_buf = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    if cur_digest.is_empty() {
                        cur_digest = chunk.digest;
                        cur_total = chunk.total_size;
                        cur_offset = 0;
                        cur_buf.clear();
                    }
                    let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                        .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                    cur_offset += raw.len() as u64;
                    cur_buf.extend_from_slice(&raw);
                    if cur_offset == cur_total {
                        let d = std::mem::take(&mut cur_digest);
                        let data = std::mem::take(&mut cur_buf);
                        self.stored_blobs.lock().unwrap().insert(d.clone(), data);
                        uploaded.push(UploadBlobResponse {
                            digest: d,
                            committed_bytes: cur_total,
                        });
                    }
                }
                assert!(cur_digest.is_empty(), "incomplete blob in mock batch");
                Ok(tonic::Response::new(BatchUploadBlobsResponse { uploaded }))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let batch_unimplemented = Arc::new(AtomicBool::new(false));
        let batch_calls = Arc::new(AtomicUsize::new(0));
        let upload_calls = Arc::new(AtomicUsize::new(0));
        let stored_blobs = Arc::new(std::sync::Mutex::new(HashMap::new()));

        let mock_cas = BatchMockCas {
            batch_unimplemented: Arc::clone(&batch_unimplemented),
            batch_calls: Arc::clone(&batch_calls),
            upload_calls: Arc::clone(&upload_calls),
            stored_blobs: Arc::clone(&stored_blobs),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
            .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)
            .tcp_nodelay(true)
            .connect()
            .await
            .unwrap();
        let wrapped = crate::transport::wrap_unauthenticated_channel(channel);
        let pool_gen1 = Arc::new(CasChannelPool::from_single_channel(1, wrapped.clone()));
        let pool_gen2 = Arc::new(CasChannelPool::from_single_channel(2, wrapped));

        // 1. BatchUploadBlobs splits blobs >32 MiB total into multiple batch streams (without streaming >8 MiB).
        let b1 = b"small-blob-1".to_vec();
        let d1 = blake3::hash(&b1).to_hex().to_string();
        let p1 = dir.path().join("b1.bin");
        std::fs::write(&p1, &b1).unwrap();

        let b2 = b"small-blob-2".to_vec();
        let d2 = blake3::hash(&b2).to_hex().to_string();
        let p2 = dir.path().join("b2.bin");
        std::fs::write(&p2, &b2).unwrap();

        let mut paths = HashMap::new();
        paths.insert(d1.clone(), p1);
        paths.insert(d2.clone(), p2);

        let mut batch_digests = vec![d1.clone(), d2.clone()];
        let mut expected_large = Vec::new();
        for i in 0..5usize {
            let chunk = vec![(i + 1) as u8; 7 * 1024 * 1024];
            let digest = blake3::hash(&chunk).to_hex().to_string();
            let path = dir.path().join(format!("med_{i}.bin"));
            std::fs::write(&path, &chunk).unwrap();
            paths.insert(digest.clone(), path);
            batch_digests.push(digest.clone());
            expected_large.push((digest, chunk.len()));
        }

        let empty_specs = HashMap::new();
        upload_missing_blobs_from_paths(
            &state,
            &coord_url,
            &pool_gen1,
            &paths,
            &empty_specs,
            &batch_digests,
            "",
            UploadPriority::Foreground,
        )
        .await
        .map_err(|e| match e {
            UploadError::Transport(s) => anyhow::anyhow!("transport: {s}"),
            UploadError::Other(s) => anyhow::anyhow!("other: {s}"),
        })
        .unwrap();

        assert_eq!(batch_calls.load(Ordering::SeqCst), 2);
        assert_eq!(upload_calls.load(Ordering::SeqCst), 0);
        {
            let map = stored_blobs.lock().unwrap();
            assert_eq!(map.get(&d1), Some(&b1));
            assert_eq!(map.get(&d2), Some(&b2));
            for (d, len) in &expected_large {
                assert_eq!(map.get(d).map(Vec::len), Some(*len));
            }
        }

        // 2. Per-blob TOCTOU isolation: valid blob b3 in same batch succeeds for concurrent waiter
        //    even though b_bad fails TOCTOU.
        let b3 = b"valid-peer-blob".to_vec();
        let d3 = blake3::hash(&b3).to_hex().to_string();
        let p3 = dir.path().join("b3.bin");
        std::fs::write(&p3, &b3).unwrap();

        let d_bad = blake3::hash(b"original-content").to_hex().to_string();
        let p_bad = dir.path().join("bad.bin");
        std::fs::write(&p_bad, b"mutated-content").unwrap();

        paths.insert(d3.clone(), p3);
        paths.insert(d_bad.clone(), p_bad);

        let st_a = Arc::clone(&state);
        let url_a = coord_url.clone();
        let pool_a = Arc::clone(&pool_gen1);
        let paths_a = paths.clone();
        let d_bad_c = d_bad.clone();
        let d3_c = d3.clone();
        let job_a = tokio::spawn(async move {
            let empty = HashMap::new();
            upload_missing_blobs_from_paths(
                &st_a,
                &url_a,
                &pool_a,
                &paths_a,
                &empty,
                &[d_bad_c, d3_c],
                "",
                UploadPriority::Foreground,
            )
            .await
        });

        let st_b = Arc::clone(&state);
        let url_b = coord_url.clone();
        let pool_b = Arc::clone(&pool_gen1);
        let paths_b = paths.clone();
        let d3_c2 = d3.clone();
        let job_b = tokio::spawn(async move {
            let empty = HashMap::new();
            upload_missing_blobs_from_paths(
                &st_b,
                &url_b,
                &pool_b,
                &paths_b,
                &empty,
                &[d3_c2],
                "",
                UploadPriority::Foreground,
            )
            .await
        });

        let res_a = job_a.await.unwrap();
        let res_b = job_b.await.unwrap();
        assert!(matches!(res_a, Err(UploadError::Other(msg)) if msg.contains("TOCTOU")));
        assert!(res_b.is_ok(), "concurrent waiter for valid blob d3 must succeed");
        assert_eq!(stored_blobs.lock().unwrap().get(&d3), Some(&b3));

        // 3. UNIMPLEMENTED fallback cached per channel_gen while preserving singleflight.
        batch_unimplemented.store(true, Ordering::Release);
        batch_calls.store(0, Ordering::SeqCst);
        let b4 = b"fallback-singleflight-blob".to_vec();
        let d4 = blake3::hash(&b4).to_hex().to_string();
        let p4 = dir.path().join("b4.bin");
        std::fs::write(&p4, &b4).unwrap();
        paths.insert(d4.clone(), p4);

        let mut tasks = JoinSet::new();
        for _ in 0..4 {
            let st = Arc::clone(&state);
            let url = coord_url.clone();
            let pool = Arc::clone(&pool_gen2);
            let ps = paths.clone();
            let d4_c = d4.clone();
            tasks.spawn(async move {
                let empty = HashMap::new();
                upload_missing_blobs_from_paths(
                    &st,
                    &url,
                    &pool,
                    &ps,
                    &empty,
                    &[d4_c],
                    "",
                    UploadPriority::Foreground,
                )
                .await
            });
        }
        while let Some(res) = tasks.join_next().await {
            assert!(res.unwrap().is_ok());
        }
        assert_eq!(batch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(upload_calls.load(Ordering::SeqCst), 1);
        assert_eq!(stored_blobs.lock().unwrap().get(&d4), Some(&b4));

        // Subsequent call on the same channel_gen=2 skips BatchUploadBlobs directly.
        let b5 = b"cached-unsupported-blob".to_vec();
        let d5 = blake3::hash(&b5).to_hex().to_string();
        let p5 = dir.path().join("b5.bin");
        std::fs::write(&p5, &b5).unwrap();
        paths.insert(d5.clone(), p5);
        assert!(
            upload_missing_blobs_from_paths(
                &state,
                &coord_url,
                &pool_gen2,
                &paths,
                &empty_specs,
                std::slice::from_ref(&d5),
                "",
                UploadPriority::Foreground,
            )
            .await
            .is_ok()
        );
        assert_eq!(batch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(upload_calls.load(Ordering::SeqCst), 2);
        assert!(state.in_flight_uploads.lock().unwrap().is_empty());

        server_task.abort();
    }

    #[tokio::test]
    async fn hinted_small_tree_bundle_skips_inlining_and_sends_find_missing_hints() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, InputFile, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        let tmp = tempfile::tempdir().unwrap();
        let pkg = tmp.path().join("pkg");
        std::fs::create_dir_all(pkg.join("src")).unwrap();
        std::fs::write(pkg.join("src/lib.rs"), "pub fn tiny() -> i32 { 1 }\n").unwrap();

        let exclusions = TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs: Vec::new(),
            ..Default::default()
        };
        let packed = pack_directory(&pkg, &exclusions, Some("src/lib.rs"), 1024 * 1024)
            .unwrap()
            .unwrap();
        assert!(
            packed.bytes.len() <= MAX_INLINE_INPUT_FILE_BYTES,
            "test bundle must be smaller than inline threshold"
        );
        let bundle_digest = packed.digest.clone();
        let hint = CratesIoHint {
            bundle_digest: bundle_digest.clone(),
            crate_name: "tiny-crate".to_string(),
            crate_version: "0.1.0".to_string(),
            package_sha256: "a".repeat(64),
        };

        let recorded_find_missing = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_executes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let upload_calls = Arc::new(AtomicUsize::new(0));

        #[derive(Clone)]
        struct HintMockCas {
            recorded_find_missing: Arc<std::sync::Mutex<Vec<FindMissingBlobsRequest>>>,
            upload_calls: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl CasService for HintMockCas {
            async fn find_missing_blobs(
                &self,
                request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                self.recorded_find_missing
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest: String::new(),
                    committed_bytes: 0,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                Ok(tonic::Response::new(BatchUploadBlobsResponse {
                    uploaded: Vec::new(),
                }))
            }

            type BatchDownloadBlobsStream =
                tokio_stream::wrappers::ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }
        }

        #[derive(Clone)]
        struct HintMockExec {
            recorded_executes: Arc<std::sync::Mutex<Vec<ExecuteRequest>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for HintMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.recorded_executes
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 1,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let mock_cas = HintMockCas {
            recorded_find_missing: Arc::clone(&recorded_find_missing),
            upload_calls: Arc::clone(&upload_calls),
        };
        let mock_exec = HintMockExec {
            recorded_executes: Arc::clone(&recorded_executes),
        };
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let state = make_daemon_state_for_test(tmp.path());
        let mut req = make_client_test_request("1.85.0", false);
        req.input_manifest = vec![InputFile {
            canonical_path: "src".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: bundle_digest.clone(),
            symlink_target: String::new(),
        }];
        req.crates_io_hints = vec![hint.clone()];

        let mut tree_bundle_specs = HashMap::new();
        tree_bundle_specs.insert(
            bundle_digest.clone(),
            TreeBundleSpec {
                root: pkg.clone(),
                exclusions,
                max_bytes: 1024 * 1024,
                byte_len: packed.bytes.len() as u64,
            },
        );
        let input_blob_paths = HashMap::new();
        let empty_stubs = HashMap::new();
        let action_key = compute_action_key(&req);

        let outcome = execute_remote_pipeline(
            &state,
            &coord_url,
            req,
            &action_key,
            &input_blob_paths,
            &tree_bundle_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        match outcome {
            RemotePipelineOutcome::Completed { result, .. } => assert_eq!(result.exit_code, 0),
            RemotePipelineOutcome::Fallback { reason, .. } => panic!("unexpected fallback: {reason}"),
            RemotePipelineOutcome::MissingStubs { missing_stubs, .. } => {
                panic!("unexpected missing stubs: {missing_stubs:?}")
            }
        }

        let find_reqs = recorded_find_missing.lock().unwrap();
        assert_eq!(find_reqs.len(), 1);
        assert_eq!(find_reqs[0].digests, vec![bundle_digest.clone()]);
        assert_eq!(find_reqs[0].crates_io_hints, vec![hint.clone()]);
        assert_eq!(upload_calls.load(Ordering::SeqCst), 0);

        let exec_reqs = recorded_executes.lock().unwrap();
        assert_eq!(exec_reqs.len(), 1);
        assert!(
            exec_reqs[0].inline_inputs.is_empty(),
            "hinted tiny TreeBundle must not be inlined"
        );
        assert_eq!(exec_reqs[0].crates_io_hints, vec![hint]);

        server_task.abort();
    }

    #[tokio::test]
    async fn cluster_capabilities_propagates_supports_crates_io_fetch() {
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, GetActionResultResponse,
            WorkerSummary,
        };
        use std::sync::atomic::AtomicBool;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct CapsExec {
            supports_tree_bundles: Arc<AtomicBool>,
            supports_crates_io_fetch: Arc<AtomicBool>,
        }

        #[tonic::async_trait]
        impl ExecutionService for CapsExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![WorkerSummary {
                        worker_id: "w-1".to_string(),
                        cpu_cores: 8,
                        max_concurrent_jobs: 8,
                        active_jobs: 0,
                        toolchains: Vec::new(),
                        glibc_version: None,
                        speed_score: 1.0,
                        auto_install_toolchains: false,
                        last_heartbeat_ms_ago: 0,
                        rtt_ms: 1.0,
                        supports_tree_bundles: self.supports_tree_bundles.load(Ordering::Acquire),
                        supports_native_linking: false,
                        supports_manifest_dir_mount: false,
                        supports_workspace_layout: false,
                    }],
                    cluster_cores: 8,
                    total_active_jobs: 0,
                    cas_blob_count: 0,
                    cas_total_bytes: 0,
                    action_cache_entries: 0,
                    action_cache_hits: 0,
                    action_cache_misses: 0,
                    supports_crates_io_fetch: self.supports_crates_io_fetch.load(Ordering::Acquire),
                }))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let supports_tree_bundles = Arc::new(AtomicBool::new(true));
        let supports_crates_io_fetch = Arc::new(AtomicBool::new(true));
        let mock_exec = CapsExec {
            supports_tree_bundles: Arc::clone(&supports_tree_bundles),
            supports_crates_io_fetch: Arc::clone(&supports_crates_io_fetch),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = uds_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });

        let client = DaemonClient {
            socket_path: sock_path,
        };
        let caps1 = client
            .cluster_capabilities(&coord_url)
            .await
            .unwrap()
            .expect("known capabilities");
        assert_eq!(
            caps1,
            ClusterCapabilities {
                has_tree_bundle_worker: true,
                supports_crates_io_fetch: true,
                has_native_linking_worker: false,
                has_sysroot_lld_worker: false,
                has_darwin_lld_worker: false,
                min_native_linking_glibc: None,
                has_manifest_dir_mount_worker: false,
                has_workspace_layout_worker: false,
            }
        );
        assert!(client.has_tree_bundle_worker(&coord_url).await.unwrap());

        supports_crates_io_fetch.store(false, Ordering::Release);
        supports_tree_bundles.store(false, Ordering::Release);
        client.invalidate_cluster_status(&coord_url).await.unwrap();

        let caps2 = client
            .cluster_capabilities(&coord_url)
            .await
            .unwrap()
            .expect("known capabilities");
        assert_eq!(
            caps2,
            ClusterCapabilities {
                has_tree_bundle_worker: false,
                supports_crates_io_fetch: false,
                has_native_linking_worker: false,
                has_sysroot_lld_worker: false,
                has_darwin_lld_worker: false,
                min_native_linking_glibc: None,
                has_manifest_dir_mount_worker: false,
                has_workspace_layout_worker: false,
            }
        );
        assert!(!client.has_tree_bundle_worker(&coord_url).await.unwrap());

        accept_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn stub_input_never_inlined_or_uploaded_and_missing_stub_returns_missing_stubs() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, InputFile, UploadBlobResponse,
        };
        use crate::stub::{StubArtifactKind, write_stub_atomic};
        use std::sync::atomic::AtomicBool;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct StubInputMockCas {
            report_stub_missing: Arc<AtomicBool>,
            stub_digest: String,
            upload_calls: Arc<AtomicUsize>,
            find_missing_calls: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
        }

        #[tonic::async_trait]
        impl CasService for StubInputMockCas {
            async fn find_missing_blobs(
                &self,
                request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                let digests = request.into_inner().digests;
                self.find_missing_calls.lock().unwrap().push(digests.clone());
                let missing_digests = if self.report_stub_missing.load(Ordering::Acquire)
                    && digests.iter().any(|d| d == &self.stub_digest)
                {
                    vec![self.stub_digest.clone()]
                } else {
                    Vec::new()
                };
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests,
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest: String::new(),
                    committed_bytes: 0,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }
        }

        #[derive(Clone)]
        struct StubInputMockExec {
            recorded_executes: Arc<std::sync::Mutex<Vec<ExecuteRequest>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for StubInputMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.recorded_executes
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 1,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("lib.rs");
        let src_bytes = b"pub fn hello() -> u32 { 1 }\n";
        std::fs::write(&src_path, src_bytes).unwrap();
        let src_digest = blake3::hash(src_bytes).to_hex().to_string();

        let stub_path = dir.path().join("libdep.rlib");
        let stub_digest = blake3::hash(b"remote-real-dep-rlib").to_hex().to_string();
        write_stub_atomic(
            &stub_path,
            &StubMetadata {
                digest: stub_digest.clone(),
                size_bytes: 4096,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rlib,
                linked_glibc: None,
            },
        )
        .unwrap();

        let report_stub_missing = Arc::new(AtomicBool::new(false));
        let upload_calls = Arc::new(AtomicUsize::new(0));
        let find_missing_calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_executes = Arc::new(std::sync::Mutex::new(Vec::new()));

        let mock_cas = StubInputMockCas {
            report_stub_missing: Arc::clone(&report_stub_missing),
            stub_digest: stub_digest.clone(),
            upload_calls: Arc::clone(&upload_calls),
            find_missing_calls: Arc::clone(&find_missing_calls),
        };
        let mock_exec = StubInputMockExec {
            recorded_executes: Arc::clone(&recorded_executes),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let u_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = u_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient {
            socket_path: sock_path,
        };

        let mut req = make_client_test_request("1.88.0", false);
        req.input_manifest = vec![
            InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "deps/0/libdep.rlib".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: stub_digest.clone(),
                symlink_target: String::new(),
            },
        ];

        let mut blob_paths = HashMap::new();
        blob_paths.insert(src_digest.clone(), src_path);
        let empty_specs = HashMap::new();
        let mut stub_input_paths = HashMap::new();
        stub_input_paths.insert(stub_digest.clone(), stub_path.clone());

        // Case A: FindMissingBlobs reports stub digest present -> 0 UploadBlob calls,
        // stub is NOT in inline_inputs, succeeds.
        let outcome_a = client
            .execute_remote_streaming(
                &coord_url,
                &req,
                &blob_paths,
                &empty_specs,
                &stub_input_paths,
                false,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome_a,
            RemoteDaemonOutcome::Completed { ref result, .. } if result.exit_code == 0
        ));
        assert_eq!(upload_calls.load(Ordering::SeqCst), 0);
        {
            let fms = find_missing_calls.lock().unwrap();
            assert_eq!(fms.len(), 1);
            assert!(fms[0].contains(&stub_digest));
        }
        {
            let execs = recorded_executes.lock().unwrap();
            assert_eq!(execs.len(), 1);
            assert!(
                execs[0]
                    .inline_inputs
                    .iter()
                    .all(|b| b.digest != stub_digest),
                "stub digest must never be inlined"
            );
            assert!(execs[0].inline_inputs.iter().any(|b| b.digest == src_digest));
        }

        // Case B: Forget remote digests, FindMissingBlobs reports stub digest missing ->
        // returns RemoteDaemonOutcome::MissingStubs with 0 UploadBlob calls.
        state.forget_remote_digests(&coord_url, std::slice::from_ref(&stub_digest));
        report_stub_missing.store(true, Ordering::Release);
        let outcome_b = client
            .execute_remote_streaming(
                &coord_url,
                &req,
                &blob_paths,
                &empty_specs,
                &stub_input_paths,
                false,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        match outcome_b {
            RemoteDaemonOutcome::MissingStubs { missing_stubs, .. } => {
                assert_eq!(missing_stubs, vec![(stub_digest, stub_path)]);
            }
            other => panic!("expected MissingStubs, got {other:?}"),
        }
        assert_eq!(upload_calls.load(Ordering::SeqCst), 0);

        accept_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn omit_output_blobs_skips_stub_downloads_on_completed_and_pipelined() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, OutputFile, PipelinedMetadataEvent, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct BwobOutputMockCas {
            cas_d_digest: String,
            cas_d_bytes: Vec<u8>,
            download_requests: Arc<std::sync::Mutex<Vec<String>>>,
        }

        #[tonic::async_trait]
        impl CasService for BwobOutputMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let req = request.into_inner();
                self.download_requests.lock().unwrap().push(req.digest.clone());
                if req.digest != self.cas_d_digest {
                    return Err(tonic::Status::not_found(format!(
                        "unexpected download for stubbed output {}",
                        req.digest
                    )));
                }
                let chunks = encode_blob_chunks(&self.cas_d_digest, &self.cas_d_bytes)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    for c in chunks {
                        let _ = tx.send(Ok(c)).await;
                    }
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }
        }

        #[derive(Clone)]
        struct BwobOutputMockExec {
            rmeta_output: OutputFile,
            rlib_output: OutputFile,
            inline_d_output: OutputFile,
            inline_d_bytes: Vec<u8>,
            cas_d_output: OutputFile,
            recorded_get_action_results: Arc<std::sync::Mutex<Vec<GetActionResultRequest>>>,
            recorded_executes: Arc<std::sync::Mutex<Vec<ExecuteRequest>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for BwobOutputMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                self.recorded_get_action_results
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.recorded_executes
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                let rmeta = self.rmeta_output.clone();
                let rlib = self.rlib_output.clone();
                let inline_d = self.inline_d_output.clone();
                let inline_d_bytes = self.inline_d_bytes.clone();
                let cas_d = self.cas_d_output.clone();
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::PipelinedMetadata(
                                PipelinedMetadataEvent {
                                    metadata: Some(rmeta.clone()),
                                    json_artifact_line: br#"{"$message_type":"artifact","artifact":"/__shardc__/emit/libfoo.rmeta","emit":"metadata"}"#.to_vec(),
                                },
                            )),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 0,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs: vec![rmeta, rlib, inline_d.clone(), cas_d],
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: vec![encode_inline_blob(
                                inline_d.digest,
                                inline_d_bytes,
                            )],
                            slow_spillover: false,
                            remote_duration_ms: 10,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let rmeta_digest = blake3::hash(b"remote-rmeta").to_hex().to_string();
        let rlib_digest = blake3::hash(b"remote-rlib").to_hex().to_string();
        let inline_d_bytes = b"/__shardc__/emit/libfoo.rlib: /__shardc__/src/lib.rs\n".to_vec();
        let inline_d_digest = blake3::hash(&inline_d_bytes).to_hex().to_string();
        let cas_d_bytes = vec![b'd'; 256 * 1024];
        let cas_d_digest = blake3::hash(&cas_d_bytes).to_hex().to_string();

        let rmeta_output = OutputFile {
            rel_path: "libfoo.rmeta".to_string(),
            digest: rmeta_digest.clone(),
            size_bytes: 12_345,
            is_executable: false,
        };
        let rlib_output = OutputFile {
            rel_path: "libfoo.rlib".to_string(),
            digest: rlib_digest.clone(),
            size_bytes: 99_999,
            is_executable: false,
        };
        let inline_d_output = OutputFile {
            rel_path: "libfoo.d".to_string(),
            digest: inline_d_digest.clone(),
            size_bytes: inline_d_bytes.len() as u64,
            is_executable: false,
        };
        let cas_d_output = OutputFile {
            rel_path: "libfoo_big.d".to_string(),
            digest: cas_d_digest.clone(),
            size_bytes: cas_d_bytes.len() as u64,
            is_executable: false,
        };

        let download_requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_gar = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_exec = Arc::new(std::sync::Mutex::new(Vec::new()));

        let mock_cas = BwobOutputMockCas {
            cas_d_digest: cas_d_digest.clone(),
            cas_d_bytes: cas_d_bytes.clone(),
            download_requests: Arc::clone(&download_requests),
        };
        let mock_exec = BwobOutputMockExec {
            rmeta_output,
            rlib_output,
            inline_d_output,
            inline_d_bytes: inline_d_bytes.clone(),
            cas_d_output,
            recorded_get_action_results: Arc::clone(&recorded_gar),
            recorded_executes: Arc::clone(&recorded_exec),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let u_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = u_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient {
            socket_path: sock_path,
        };

        // Include a >MAX_INLINE_INPUT_FILE_BYTES input so GetActionResult runs too.
        let src_bytes = vec![b's'; MAX_INLINE_INPUT_FILE_BYTES + 64];
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
        let src_path = dir.path().join("lib.rs");
        std::fs::write(&src_path, &src_bytes).unwrap();
        let mut blob_paths = HashMap::new();
        blob_paths.insert(src_digest.clone(), src_path);

        let mut req = make_client_test_request("1.88.0", false);
        req.omit_output_blobs = true;
        req.input_manifest = vec![crate::proto::InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest,
            symlink_target: String::new(),
        }];

        let (ev_tx, mut ev_rx) = mpsc::channel(8);
        let ev_task = tokio::spawn(async move {
            let mut pipelined = Vec::new();
            while let Some(ev) = ev_rx.recv().await {
                if let ExecuteRemoteStreamEvent::PipelinedMetadata(pm) = ev {
                    pipelined.push(pm);
                }
            }
            pipelined
        });

        let outcome = client
            .execute_remote_streaming(
                &coord_url,
                &req,
                &blob_paths,
                &HashMap::new(),
                &HashMap::new(),
                false,
                None,
                Some(ev_tx),
                None,
            )
            .await
            .unwrap();

        let pipelined = ev_task.await.unwrap();
        assert_eq!(pipelined.len(), 1);
        assert_eq!(pipelined[0].rel_path, "libfoo.rmeta");
        assert_eq!(pipelined[0].digest, rmeta_digest);
        assert_eq!(pipelined[0].size_bytes, 12_345);
        assert!(pipelined[0].is_stub);
        assert!(pipelined[0].data.is_empty());

        match outcome {
            RemoteDaemonOutcome::Completed {
                result,
                output_blobs,
                ..
            } => {
                assert_eq!(result.exit_code, 0);
                assert_eq!(output_blobs.get(&inline_d_digest), Some(&inline_d_bytes));
                assert_eq!(output_blobs.get(&cas_d_digest), Some(&cas_d_bytes));
                assert!(!output_blobs.contains_key(&rmeta_digest));
                assert!(!output_blobs.contains_key(&rlib_digest));
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // Only oversized .d was downloaded via CAS; .rmeta and .rlib had 0 DownloadBlob calls.
        assert_eq!(*download_requests.lock().unwrap(), vec![cas_d_digest.clone()]);
        assert_eq!(
            recorded_gar
                .lock()
                .unwrap()
                .iter()
                .map(|r| r.omit_output_blobs)
                .collect::<Vec<_>>(),
            vec![true]
        );
        assert!(state.is_remote_digest_known(&coord_url, &rmeta_digest));
        assert!(state.is_remote_digest_known(&coord_url, &rlib_digest));
        assert!(state.is_remote_digest_known(&coord_url, &inline_d_digest));
        assert!(state.is_remote_digest_known(&coord_url, &cas_d_digest));

        accept_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn hydrate_stubs_batch_download_fallback_and_missing_reporting() {
        use crate::proto::CHUNK_SIZE_BYTES;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            FindMissingBlobsResponse, UploadBlobResponse,
        };
        use crate::stub::{StubArtifactKind, write_stub_atomic};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration as StdDuration, SystemTime};
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct HydrateMockCas {
            blobs: Arc<HashMap<String, Vec<u8>>>,
            unimplemented_batch: Arc<AtomicBool>,
            batch_calls: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
            download_calls: Arc<std::sync::Mutex<Vec<String>>>,
        }

        #[tonic::async_trait]
        impl CasService for HydrateMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let digest = request.into_inner().digest;
                self.download_calls.lock().unwrap().push(digest.clone());
                let Some(bytes) = self.blobs.get(&digest) else {
                    return Err(tonic::Status::not_found(format!("missing {digest}")));
                };
                let chunks = encode_blob_chunks(&digest, bytes)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    for c in chunks {
                        let _ = tx.send(Ok(c)).await;
                    }
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                let digests = request.into_inner().digests;
                self.batch_calls.lock().unwrap().push(digests.clone());
                if self.unimplemented_batch.load(Ordering::Acquire) {
                    return Err(tonic::Status::unimplemented(
                        "legacy coordinator without BatchDownloadBlobs",
                    ));
                }
                let blobs = Arc::clone(&self.blobs);
                let (tx, rx) = mpsc::channel(16);
                tokio::spawn(async move {
                    for digest in digests {
                        if let Some(bytes) = blobs.get(&digest) {
                            let chunks = encode_blob_chunks(&digest, bytes).unwrap();
                            for c in chunks {
                                let _ = tx
                                    .send(Ok(BatchDownloadBlobEvent {
                                        event: Some(batch_download_blob_event::Event::Chunk(c)),
                                    }))
                                    .await;
                            }
                        } else {
                            let _ = tx
                                .send(Ok(BatchDownloadBlobEvent {
                                    event: Some(
                                        batch_download_blob_event::Event::NotFoundDigest(digest),
                                    ),
                                }))
                                .await;
                        }
                    }
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("session lease not implemented in mock"))
            }
        }

        let small1_bytes = b"small-rlib-artifact-1".to_vec();
        let small1_digest = blake3::hash(&small1_bytes).to_hex().to_string();
        let small2_bytes = b"small-so-artifact-2".to_vec();
        let small2_digest = blake3::hash(&small2_bytes).to_hex().to_string();
        let big_len = CHUNK_SIZE_BYTES + (512 * 1024); // 1.5 MiB -> multi-chunk!
        let big_bytes: Vec<u8> = (0..big_len).map(|i| (i % 251) as u8).collect();
        let big_digest = blake3::hash(&big_bytes).to_hex().to_string();
        let missing_digest = blake3::hash(b"never-uploaded").to_hex().to_string();

        let mut blob_map = HashMap::new();
        blob_map.insert(small1_digest.clone(), small1_bytes.clone());
        blob_map.insert(small2_digest.clone(), small2_bytes.clone());
        blob_map.insert(big_digest.clone(), big_bytes.clone());

        let unimplemented_batch = Arc::new(AtomicBool::new(false));
        let batch_calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let download_calls = Arc::new(std::sync::Mutex::new(Vec::new()));

        let mock_cas = HydrateMockCas {
            blobs: Arc::new(blob_map),
            unimplemented_batch: Arc::clone(&unimplemented_batch),
            batch_calls: Arc::clone(&batch_calls),
            download_calls: Arc::clone(&download_calls),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let u_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = u_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient {
            socket_path: sock_path,
        };

        let make_stub_on_disk = |path: &Path, meta: &StubMetadata, mtime: SystemTime| {
            write_stub_atomic(path, meta).unwrap();
            let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            f.set_times(std::fs::FileTimes::new().set_modified(mtime))
                .unwrap();
        };

        // 1. BatchDownloadBlobs happy path via DaemonClient::hydrate_stubs (including duplicate digest).
        let t_base = SystemTime::UNIX_EPOCH + StdDuration::from_secs(1_700_000_000);
        let t1 = t_base + StdDuration::from_secs(10);
        let t2 = t_base + StdDuration::from_secs(20);
        let t3 = t_base + StdDuration::from_secs(30);

        let p1 = dir.path().join("liba.rlib");
        let p1_dup = dir.path().join("liba_copy.rlib");
        let p2 = dir.path().join("libb.so");
        let p3 = dir.path().join("libbig.rlib");

        let m1 = StubMetadata {
            digest: small1_digest.clone(),
            size_bytes: small1_bytes.len() as u64,
            is_executable: false,
            artifact_kind: StubArtifactKind::Rlib,
            linked_glibc: None,
        };
        let m2 = StubMetadata {
            digest: small2_digest.clone(),
            size_bytes: small2_bytes.len() as u64,
            is_executable: true,
            artifact_kind: StubArtifactKind::So,
            linked_glibc: None,
        };
        let m3 = StubMetadata {
            digest: big_digest.clone(),
            size_bytes: big_bytes.len() as u64,
            is_executable: false,
            artifact_kind: StubArtifactKind::Rlib,
            linked_glibc: None,
        };

        make_stub_on_disk(&p1, &m1, t1);
        make_stub_on_disk(&p1_dup, &m1, t1);
        make_stub_on_disk(&p2, &m2, t2);
        make_stub_on_disk(&p3, &m3, t3);

        let targets = vec![
            HydrateTarget {
                path: p1.clone(),
                stub: m1.clone(),
            },
            HydrateTarget {
                path: p1_dup.clone(),
                stub: m1.clone(),
            },
            HydrateTarget {
                path: p2.clone(),
                stub: m2.clone(),
            },
            HydrateTarget {
                path: p3.clone(),
                stub: m3.clone(),
            },
        ];

        let outcome = client.hydrate_stubs(&coord_url, &targets).await.unwrap();
        let expected_bytes =
            (small1_bytes.len() * 2 + small2_bytes.len() + big_bytes.len()) as u64;
        assert_eq!(
            outcome,
            HydrateOutcome::Ok {
                hydrated_count: 4,
                hydrated_bytes: expected_bytes,
            }
        );
        assert_eq!(std::fs::read(&p1).unwrap(), small1_bytes);
        assert_eq!(std::fs::read(&p1_dup).unwrap(), small1_bytes);
        assert_eq!(std::fs::read(&p2).unwrap(), small2_bytes);
        assert_eq!(std::fs::read(&p3).unwrap(), big_bytes);
        assert_eq!(
            std::fs::metadata(&p1).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::metadata(&p2).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(std::fs::metadata(&p1).unwrap().modified().unwrap(), t1);
        assert_eq!(std::fs::metadata(&p2).unwrap().modified().unwrap(), t2);
        assert_eq!(std::fs::metadata(&p3).unwrap().modified().unwrap(), t3);
        assert!(download_calls.lock().unwrap().is_empty());
        {
            let bcalls = batch_calls.lock().unwrap();
            assert_eq!(bcalls.len(), 1);
            // Shared small1_digest must be deduplicated in BatchDownloadBlobsRequest.
            assert_eq!(bcalls[0].len(), 3);
        }

        // 2. BatchDownloadBlobs returning NotFoundDigest -> HydrateOutcome::MissingBlobs.
        let p_missing = dir.path().join("missing.rlib");
        let m_missing = StubMetadata {
            digest: missing_digest.clone(),
            size_bytes: 555,
            is_executable: false,
            artifact_kind: StubArtifactKind::Rlib,
            linked_glibc: None,
        };
        make_stub_on_disk(&p_missing, &m_missing, t1);
        let p1_again = dir.path().join("liba_again.rlib");
        make_stub_on_disk(&p1_again, &m1, t1);
        let missing_outcome = client
            .hydrate_stubs(
                &coord_url,
                &[
                    HydrateTarget {
                        path: p1_again.clone(),
                        stub: m1.clone(),
                    },
                    HydrateTarget {
                        path: p_missing.clone(),
                        stub: m_missing.clone(),
                    },
                ],
            )
            .await
            .unwrap();
        assert_eq!(
            missing_outcome,
            HydrateOutcome::MissingBlobs {
                missing_digests: vec![missing_digest.clone()],
            }
        );
        assert_eq!(std::fs::read(&p1_again).unwrap(), small1_bytes);

        // 3. Legacy Coordinator returning UNIMPLEMENTED -> transparent fallback to DownloadBlob
        //    for both DaemonClient::hydrate_stubs and DaemonClient::hydrate_stubs_direct.
        unimplemented_batch.store(true, Ordering::Release);
        batch_calls.lock().unwrap().clear();
        download_calls.lock().unwrap().clear();

        let p_fb1 = dir.path().join("fallback_daemon.rlib");
        let p_fb2 = dir.path().join("fallback_direct.rlib");
        make_stub_on_disk(&p_fb1, &m1, t1);
        make_stub_on_disk(&p_fb2, &m2, t2);

        let fb_daemon_res = client
            .hydrate_stubs(
                &coord_url,
                &[HydrateTarget {
                    path: p_fb1.clone(),
                    stub: m1.clone(),
                }],
            )
            .await
            .unwrap();
        assert_eq!(
            fb_daemon_res,
            HydrateOutcome::Ok {
                hydrated_count: 1,
                hydrated_bytes: small1_bytes.len() as u64,
            }
        );
        assert_eq!(std::fs::read(&p_fb1).unwrap(), small1_bytes);

        // Second call through the daemon should remember batch_cas_unsupported and skip BatchDownloadBlobs.
        let p_fb1b = dir.path().join("fallback_daemon_2.rlib");
        make_stub_on_disk(&p_fb1b, &m1, t1);
        let fb_daemon_res2 = client
            .hydrate_stubs(
                &coord_url,
                &[HydrateTarget {
                    path: p_fb1b.clone(),
                    stub: m1,
                }],
            )
            .await
            .unwrap();
        assert_eq!(
            fb_daemon_res2,
            HydrateOutcome::Ok {
                hydrated_count: 1,
                hydrated_bytes: small1_bytes.len() as u64,
            }
        );
        assert_eq!(batch_calls.lock().unwrap().len(), 1);

        let fb_direct_res = DaemonClient::hydrate_stubs_direct(
            &coord_url,
            &[HydrateTarget {
                path: p_fb2.clone(),
                stub: m2,
            }],
        )
        .await
        .unwrap();
        assert_eq!(
            fb_direct_res,
            HydrateOutcome::Ok {
                hydrated_count: 1,
                hydrated_bytes: small2_bytes.len() as u64,
            }
        );
        assert_eq!(std::fs::read(&p_fb2).unwrap(), small2_bytes);
        assert_eq!(
            *download_calls.lock().unwrap(),
            vec![small1_digest.clone(), small1_digest, small2_digest]
        );

        accept_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn session_lease_attaches_session_id_and_releases_on_shutdown() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, InputFile, MAX_INLINE_INPUT_FILE_BYTES,
            ReleaseSessionLeaseResponse, RenewSessionLeaseResponse, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct LeaseMockCas {
            renew_calls: Arc<std::sync::Mutex<Vec<String>>>,
            release_calls: Arc<std::sync::Mutex<Vec<String>>>,
            find_missing_session_ids: Arc<std::sync::Mutex<Vec<String>>>,
            upload_session_ids: Arc<std::sync::Mutex<Vec<String>>>,
            stored: Arc<std::sync::Mutex<HashSet<String>>>,
        }

        #[tonic::async_trait]
        impl CasService for LeaseMockCas {
            async fn find_missing_blobs(
                &self,
                request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                let req = request.into_inner();
                self.find_missing_session_ids
                    .lock()
                    .unwrap()
                    .push(req.session_id);
                let stored = self.stored.lock().unwrap();
                let missing_digests = req
                    .digests
                    .into_iter()
                    .filter(|d| !stored.contains(d))
                    .collect();
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests,
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut total = 0u64;
                while let Some(chunk) = stream.message().await? {
                    if digest.is_empty() {
                        digest = chunk.digest.clone();
                        total = chunk.total_size;
                        self.upload_session_ids
                            .lock()
                            .unwrap()
                            .push(chunk.session_id.clone());
                    }
                }
                self.stored.lock().unwrap().insert(digest.clone());
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: total,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                let mut stream = request.into_inner();
                let mut uploaded = Vec::new();
                let mut cur_digest = String::new();
                let mut cur_total = 0u64;
                let mut cur_offset = 0u64;
                while let Some(chunk) = stream.message().await? {
                    if cur_digest.is_empty() {
                        cur_digest = chunk.digest.clone();
                        cur_total = chunk.total_size;
                        cur_offset = 0;
                        self.upload_session_ids
                            .lock()
                            .unwrap()
                            .push(chunk.session_id.clone());
                    }
                    cur_offset += u64::from(chunk.raw_len);
                    if cur_offset == cur_total {
                        let d = std::mem::take(&mut cur_digest);
                        self.stored.lock().unwrap().insert(d.clone());
                        uploaded.push(UploadBlobResponse {
                            digest: d,
                            committed_bytes: cur_total,
                        });
                    }
                }
                Ok(tonic::Response::new(BatchUploadBlobsResponse { uploaded }))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
                self.renew_calls
                    .lock()
                    .unwrap()
                    .push(request.into_inner().session_id);
                Ok(tonic::Response::new(RenewSessionLeaseResponse {
                    ttl_secs: 300,
                }))
            }

            async fn release_session_lease(
                &self,
                request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
                self.release_calls
                    .lock()
                    .unwrap()
                    .push(request.into_inner().session_id);
                Ok(tonic::Response::new(ReleaseSessionLeaseResponse {}))
            }
        }

        #[derive(Clone)]
        struct LeaseMockExec {
            ac_session_ids: Arc<std::sync::Mutex<Vec<String>>>,
            execute_session_ids: Arc<std::sync::Mutex<Vec<String>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for LeaseMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                self.ac_session_ids
                    .lock()
                    .unwrap()
                    .push(request.into_inner().session_id);
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.execute_session_ids
                    .lock()
                    .unwrap()
                    .push(request.into_inner().session_id);
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 1,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let renew_calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let release_calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let find_missing_session_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        let upload_session_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        let ac_session_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        let execute_session_ids = Arc::new(std::sync::Mutex::new(Vec::new()));

        let mock_cas = LeaseMockCas {
            renew_calls: Arc::clone(&renew_calls),
            release_calls: Arc::clone(&release_calls),
            find_missing_session_ids: Arc::clone(&find_missing_session_ids),
            upload_session_ids: Arc::clone(&upload_session_ids),
            stored: Arc::new(std::sync::Mutex::new(HashSet::new())),
        };
        let mock_exec = LeaseMockExec {
            ac_session_ids: Arc::clone(&ac_session_ids),
            execute_session_ids: Arc::clone(&execute_session_ids),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("lease-daemon.sock");
        let cfg = test_config(dir.path(), Some(2));
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&cfg, daemon_sock, Duration::from_secs(30), shutdown_rx).await
        });
        wait_socket_ready(&sock_path).await;

        let client = DaemonClient::for_socket(&sock_path);

        // Distinct non-inlined inputs (> MAX_INLINE_INPUT_FILE_BYTES) ensure both calls
        // exercise GetActionResult, FindMissingBlobs, BatchUploadBlobs, and Execute.
        for idx in 0..2u8 {
            let src_bytes = vec![b'x' + idx; MAX_INLINE_INPUT_FILE_BYTES + 128];
            let src_path = dir.path().join(format!("big_lib_{idx}.rs"));
            std::fs::write(&src_path, &src_bytes).unwrap();
            let src_digest = blake3::hash(&src_bytes).to_hex().to_string();

            let mut req = make_client_test_request("1.88.0", false);
            req.input_manifest = vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest.clone(),
                symlink_target: String::new(),
            }];
            let mut blob_paths = HashMap::new();
            blob_paths.insert(src_digest, src_path);
            let empty_specs = HashMap::new();
            let empty_stubs = HashMap::new();

            let outcome = client
                .execute_remote_streaming(
                    &coord_url,
                    &req,
                    &blob_paths,
                    &empty_specs,
                    &empty_stubs,
                    false,
                    None,
                    None,
                    None,
                )
                .await
                .unwrap();
            assert!(matches!(
                outcome,
                RemoteDaemonOutcome::Completed { ref result, .. } if result.exit_code == 0
            ));
        }

        let renewed = renew_calls.lock().unwrap().clone();
        assert_eq!(renewed.len(), 1, "RenewSessionLease must be called once");
        let sid = renewed[0].clone();
        assert!(!sid.is_empty());

        assert_eq!(*ac_session_ids.lock().unwrap(), vec![sid.clone(), sid.clone()]);
        assert_eq!(
            *find_missing_session_ids.lock().unwrap(),
            vec![sid.clone(), sid.clone()]
        );
        assert_eq!(
            *upload_session_ids.lock().unwrap(),
            vec![sid.clone(), sid.clone()]
        );
        assert_eq!(
            *execute_session_ids.lock().unwrap(),
            vec![sid.clone(), sid.clone()]
        );

        let _ = shutdown_tx.send(());
        daemon_task.await.unwrap().unwrap();
        assert_eq!(*release_calls.lock().unwrap(), vec![sid]);

        server_task.abort();
    }

    #[tokio::test]
    async fn session_lease_disables_cleanly_on_legacy_unimplemented() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, InputFile, MAX_INLINE_INPUT_FILE_BYTES,
            ReleaseSessionLeaseResponse, RenewSessionLeaseResponse, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct LegacyMockCas {
            renew_attempts: Arc<AtomicUsize>,
            find_missing_session_ids: Arc<std::sync::Mutex<Vec<String>>>,
            upload_session_ids: Arc<std::sync::Mutex<Vec<String>>>,
            stored: Arc<std::sync::Mutex<HashSet<String>>>,
        }

        #[tonic::async_trait]
        impl CasService for LegacyMockCas {
            async fn find_missing_blobs(
                &self,
                request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                let req = request.into_inner();
                self.find_missing_session_ids
                    .lock()
                    .unwrap()
                    .push(req.session_id);
                let stored = self.stored.lock().unwrap();
                let missing_digests = req
                    .digests
                    .into_iter()
                    .filter(|d| !stored.contains(d))
                    .collect();
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests,
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut total = 0u64;
                while let Some(chunk) = stream.message().await? {
                    if digest.is_empty() {
                        digest = chunk.digest.clone();
                        total = chunk.total_size;
                        self.upload_session_ids
                            .lock()
                            .unwrap()
                            .push(chunk.session_id.clone());
                    }
                }
                self.stored.lock().unwrap().insert(digest.clone());
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: total,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                let mut stream = request.into_inner();
                let mut uploaded = Vec::new();
                let mut cur_digest = String::new();
                let mut cur_total = 0u64;
                let mut cur_offset = 0u64;
                while let Some(chunk) = stream.message().await? {
                    if cur_digest.is_empty() {
                        cur_digest = chunk.digest.clone();
                        cur_total = chunk.total_size;
                        cur_offset = 0;
                        self.upload_session_ids
                            .lock()
                            .unwrap()
                            .push(chunk.session_id.clone());
                    }
                    cur_offset += u64::from(chunk.raw_len);
                    if cur_offset == cur_total {
                        let d = std::mem::take(&mut cur_digest);
                        self.stored.lock().unwrap().insert(d.clone());
                        uploaded.push(UploadBlobResponse {
                            digest: d,
                            committed_bytes: cur_total,
                        });
                    }
                }
                Ok(tonic::Response::new(BatchUploadBlobsResponse { uploaded }))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
                self.renew_attempts.fetch_add(1, Ordering::SeqCst);
                Err(tonic::Status::unimplemented(
                    "legacy coordinator has no session leases",
                ))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "legacy coordinator has no session leases",
                ))
            }
        }

        #[derive(Clone)]
        struct LegacyMockExec {
            ac_session_ids: Arc<std::sync::Mutex<Vec<String>>>,
            execute_session_ids: Arc<std::sync::Mutex<Vec<String>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for LegacyMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                self.ac_session_ids
                    .lock()
                    .unwrap()
                    .push(request.into_inner().session_id);
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.execute_session_ids
                    .lock()
                    .unwrap()
                    .push(request.into_inner().session_id);
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 1,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let renew_attempts = Arc::new(AtomicUsize::new(0));
        let find_missing_session_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        let upload_session_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        let ac_session_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        let execute_session_ids = Arc::new(std::sync::Mutex::new(Vec::new()));

        let mock_cas = LegacyMockCas {
            renew_attempts: Arc::clone(&renew_attempts),
            find_missing_session_ids: Arc::clone(&find_missing_session_ids),
            upload_session_ids: Arc::clone(&upload_session_ids),
            stored: Arc::new(std::sync::Mutex::new(HashSet::new())),
        };
        let mock_exec = LegacyMockExec {
            ac_session_ids: Arc::clone(&ac_session_ids),
            execute_session_ids: Arc::clone(&execute_session_ids),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let src_bytes = vec![b'l'; MAX_INLINE_INPUT_FILE_BYTES + 128];
        let src_path = dir.path().join("legacy_lib.rs");
        std::fs::write(&src_path, &src_bytes).unwrap();
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();

        let mut req = make_client_test_request("1.88.0", false);
        req.input_manifest = vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest.clone(),
            symlink_target: String::new(),
        }];
        let action_key = compute_action_key(&req);
        let mut blob_paths = HashMap::new();
        blob_paths.insert(src_digest, src_path);
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();

        for _ in 0..2 {
            let outcome = execute_remote_pipeline(
                &state,
                &coord_url,
                req.clone(),
                &action_key,
                &blob_paths,
                &empty_specs,
                &empty_stubs,
                None,
                None,
                None,
            )
            .await;
            assert!(matches!(
                outcome,
                RemotePipelineOutcome::Completed { ref result, .. } if result.exit_code == 0
            ));
        }

        assert_eq!(renew_attempts.load(Ordering::SeqCst), 1);
        assert!(ac_session_ids.lock().unwrap().iter().all(String::is_empty));
        assert!(
            find_missing_session_ids
                .lock()
                .unwrap()
                .iter()
                .all(String::is_empty)
        );
        assert!(
            upload_session_ids
                .lock()
                .unwrap()
                .iter()
                .all(String::is_empty)
        );
        assert!(
            execute_session_ids
                .lock()
                .unwrap()
                .iter()
                .all(String::is_empty)
        );

        let key = state.channel_cache_key(&coord_url);
        let channel_gen = state.channels.lock().await.get(&key).unwrap().0;
        state.evict_channel(&coord_url, channel_gen).await;

        let outcome3 = execute_remote_pipeline(
            &state,
            &coord_url,
            req,
            &action_key,
            &blob_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        assert!(matches!(
            outcome3,
            RemotePipelineOutcome::Completed { ref result, .. } if result.exit_code == 0
        ));
        assert_eq!(renew_attempts.load(Ordering::SeqCst), 2);

        server_task.abort();
    }

    #[tokio::test]
    async fn prefer_remote_queue_keeps_local_idle_slots_zero() {
        use crate::proto::cas_service_server::CasServiceServer;
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, GetActionResultResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct QueueMockExec {
            recorded_executes: Arc<std::sync::Mutex<Vec<ExecuteRequest>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for QueueMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.recorded_executes
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 1,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let recorded_executes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock_exec = QueueMockExec {
            recorded_executes: Arc::clone(&recorded_executes),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(MockCoordCas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let u_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = u_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient {
            socket_path: sock_path,
        };

        let empty_paths = HashMap::new();
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();

        let mut req_prefer = make_client_test_request("1.88.0", false);
        req_prefer.prefer_remote_queue = true;
        let out_prefer = client
            .execute_remote_streaming(
                &coord_url,
                &req_prefer,
                &empty_paths,
                &empty_specs,
                &empty_stubs,
                false,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(matches!(
            out_prefer,
            RemoteDaemonOutcome::Completed { ref result, .. } if result.exit_code == 0
        ));
        assert_eq!(state.pending_local_claims.load(Ordering::SeqCst), 0);

        let mut req_normal = make_client_test_request("1.88.0", false);
        req_normal.prefer_remote_queue = false;
        let out_normal = client
            .execute_remote_streaming(
                &coord_url,
                &req_normal,
                &empty_paths,
                &empty_specs,
                &empty_stubs,
                false,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(matches!(
            out_normal,
            RemoteDaemonOutcome::Completed { ref result, .. } if result.exit_code == 0
        ));

        let execs = recorded_executes.lock().unwrap();
        assert_eq!(execs.len(), 2);
        assert!(execs[0].prefer_remote_queue);
        assert_eq!(execs[0].local_idle_slots, 0);
        assert!(!execs[1].prefer_remote_queue);
        assert!(execs[1].local_idle_slots > 0);

        accept_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn cluster_capabilities_propagates_has_native_linking_worker_and_link_fallback_falls_back() {
        use crate::proto::cas_service_server::CasServiceServer;
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, GetActionResultResponse,
            InputFile, LinkFallbackEvent, LinkMode, MAX_INLINE_INPUT_FILE_BYTES, WorkerSummary,
        };
        use std::sync::atomic::AtomicBool;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        enum MockExecBehavior {
            CompletedWithGlibc(Option<GlibcVersion>),
            LinkFallback(String),
            Unavailable(String),
        }

        #[derive(Clone)]
        struct NativeLinkMockExec {
            supports_native_linking: Arc<AtomicBool>,
            gar_hit_glibc: Arc<std::sync::Mutex<Option<GlibcVersion>>>,
            exec_behavior: Arc<std::sync::Mutex<MockExecBehavior>>,
            recorded_gar: Arc<std::sync::Mutex<Vec<GetActionResultRequest>>>,
            execute_count: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl ExecutionService for NativeLinkMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![WorkerSummary {
                        worker_id: "w-link".to_string(),
                        cpu_cores: 8,
                        max_concurrent_jobs: 8,
                        active_jobs: 0,
                        toolchains: Vec::new(),
                        glibc_version: Some(GlibcVersion {
                            major: 2,
                            minor: 35,
                        }),
                        speed_score: 1.0,
                        auto_install_toolchains: false,
                        last_heartbeat_ms_ago: 0,
                        rtt_ms: 1.0,
                        supports_tree_bundles: false,
                        supports_native_linking: self
                            .supports_native_linking
                            .load(Ordering::Acquire),
                        supports_manifest_dir_mount: false,
                        supports_workspace_layout: false,
                    }],
                    cluster_cores: 8,
                    total_active_jobs: 0,
                    cas_blob_count: 0,
                    cas_total_bytes: 0,
                    action_cache_entries: 0,
                    action_cache_hits: 0,
                    action_cache_misses: 0,
                    supports_crates_io_fetch: false,
                }))
            }

            async fn get_action_result(
                &self,
                request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                self.recorded_gar.lock().unwrap().push(request.into_inner());
                let hit_glibc = *self.gar_hit_glibc.lock().unwrap();
                if let Some(g) = hit_glibc {
                    Ok(tonic::Response::new(GetActionResultResponse {
                        hit: true,
                        result: Some(ActionResult {
                            exit_code: 0,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            outputs: Vec::new(),
                            linked_glibc: Some(g),
                            orig_compile_ms: 0,
                            orig_worker_speed_score: 0.0,
                            embeds_canonical_src_path: false,
                            embeds_canonical_out_path: false,
                        }),
                        inline_blobs: Vec::new(),
                    }))
                } else {
                    Ok(tonic::Response::new(GetActionResultResponse {
                        hit: false,
                        result: None,
                        inline_blobs: Vec::new(),
                    }))
                }
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.execute_count.fetch_add(1, Ordering::SeqCst);
                let behavior = self.exec_behavior.lock().unwrap().clone();
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let event = match behavior {
                        MockExecBehavior::CompletedWithGlibc(linked_glibc) => {
                            execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })
                        }
                        MockExecBehavior::LinkFallback(reason) => {
                            execute_event::Event::LinkFallback(LinkFallbackEvent {
                                reason,
                                missing_native_libs: Vec::new(),
                            })
                        }
                        MockExecBehavior::Unavailable(reason) => {
                            execute_event::Event::UnavailableReason(reason)
                        }
                    };
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(event),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 1,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let supports_native_linking = Arc::new(AtomicBool::new(true));
        let gar_hit_glibc = Arc::new(std::sync::Mutex::new(None));
        let exec_behavior = Arc::new(std::sync::Mutex::new(
            MockExecBehavior::CompletedWithGlibc(Some(GlibcVersion {
                major: 2,
                minor: 35,
            })),
        ));
        let recorded_gar = Arc::new(std::sync::Mutex::new(Vec::new()));
        let execute_count = Arc::new(AtomicUsize::new(0));

        let mock_exec = NativeLinkMockExec {
            supports_native_linking: Arc::clone(&supports_native_linking),
            gar_hit_glibc: Arc::clone(&gar_hit_glibc),
            exec_behavior: Arc::clone(&exec_behavior),
            recorded_gar: Arc::clone(&recorded_gar),
            execute_count: Arc::clone(&execute_count),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(MockCoordCas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = uds_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });

        let client = DaemonClient {
            socket_path: sock_path,
        };

        // 1. DaemonClient::cluster_capabilities reports has_native_linking_worker == true and false.
        let caps1 = client
            .cluster_capabilities(&coord_url)
            .await
            .unwrap()
            .expect("known capabilities");
        assert!(caps1.has_native_linking_worker);

        supports_native_linking.store(false, Ordering::Release);
        client.invalidate_cluster_status(&coord_url).await.unwrap();
        let caps2 = client
            .cluster_capabilities(&coord_url)
            .await
            .unwrap()
            .expect("known capabilities");
        assert!(!caps2.has_native_linking_worker);

        let g235 = GlibcVersion {
            major: 2,
            minor: 35,
        };
        let g239 = GlibcVersion {
            major: 2,
            minor: 39,
        };

        // 2. GetActionResult hit with linked_glibc 2.39 > max_worker_glibc 2.35 is treated as a miss
        //    and proceeds to Execute (non-inline path via > MAX_INLINE_INPUT_FILE_BYTES input).
        let big_bytes = vec![b'a'; MAX_INLINE_INPUT_FILE_BYTES + 64];
        let big_digest = blake3::hash(&big_bytes).to_hex().to_string();
        let big_path = dir.path().join("big.rlib");
        std::fs::write(&big_path, &big_bytes).unwrap();
        let mut input_paths = HashMap::new();
        input_paths.insert(big_digest.clone(), big_path);
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();

        *gar_hit_glibc.lock().unwrap() = Some(g239);
        *exec_behavior.lock().unwrap() = MockExecBehavior::CompletedWithGlibc(Some(g235));

        let mut req_gar = make_client_test_request("1.88.0", false);
        req_gar.link_mode = LinkMode::WorkerNativeLibc as i32;
        req_gar.max_worker_glibc = Some(g235);
        req_gar.input_manifest = vec![InputFile {
            canonical_path: "deps/libbig.rlib".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: big_digest.clone(),
            symlink_target: String::new(),
        }];
        let key_gar = compute_action_key(&req_gar);
        let out_gar = execute_remote_pipeline(
            &state,
            &coord_url,
            req_gar,
            &key_gar,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        match out_gar {
            RemotePipelineOutcome::Completed {
                result,
                from_action_cache,
                ..
            } => {
                assert!(!from_action_cache);
                assert_eq!(result.linked_glibc, Some(g235));
            }
            RemotePipelineOutcome::Fallback { reason, .. } => {
                panic!("expected Completed after incompatible AC miss, got Fallback({reason})")
            }
            RemotePipelineOutcome::MissingStubs { .. } => {
                panic!("expected Completed after incompatible AC miss, got MissingStubs")
            }
        }
        assert_eq!(execute_count.load(Ordering::SeqCst), 1);
        {
            let recorded = recorded_gar.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].max_worker_glibc, Some(g235));
        }

        // 3. 1-RTT inline fast path Completed with incompatible linked_glibc 2.39 > 2.35 falls back
        //    and drops local_claim cleanly without parking.
        *gar_hit_glibc.lock().unwrap() = None;
        *exec_behavior.lock().unwrap() = MockExecBehavior::CompletedWithGlibc(Some(g239));
        let mut req_inline = make_client_test_request("1.88.0", false);
        req_inline.link_mode = LinkMode::WorkerNativeLibc as i32;
        req_inline.max_worker_glibc = Some(g235);
        let key_inline = compute_action_key(&req_inline);
        let (claim_inline, _) = state.try_claim_local_slot().unwrap();
        let empty_paths = HashMap::new();
        let out_inline = execute_remote_pipeline(
            &state,
            &coord_url,
            req_inline,
            &key_inline,
            &empty_paths,
            &empty_specs,
            &empty_stubs,
            Some(claim_inline),
            None,
            None,
        )
        .await;
        match out_inline {
            RemotePipelineOutcome::Fallback {
                retry_without_tree_bundles,
                ..
            } => assert!(!retry_without_tree_bundles),
            _ => panic!("expected Fallback on incompatible 1-RTT linked_glibc"),
        }
        assert_eq!(state.pending_local_claims.load(Ordering::SeqCst), 0);
        assert!(state.handoff_claims.lock().unwrap().is_empty());

        // 4. ExecuteEvent::LinkFallback returns Fallback cleanly and drops local_claim without parking.
        *exec_behavior.lock().unwrap() =
            MockExecBehavior::LinkFallback("disallowed DT_NEEDED: libssl.so.3".to_string());
        let mut req_fb = make_client_test_request("1.88.0", false);
        req_fb.link_mode = LinkMode::WorkerNativeLibc as i32;
        req_fb.max_worker_glibc = Some(g235);
        let key_fb = compute_action_key(&req_fb);
        let (claim_fb, _) = state.try_claim_local_slot().unwrap();
        let out_fb = execute_remote_pipeline(
            &state,
            &coord_url,
            req_fb,
            &key_fb,
            &empty_paths,
            &empty_specs,
            &empty_stubs,
            Some(claim_fb),
            None,
            None,
        )
        .await;
        match out_fb {
            RemotePipelineOutcome::Fallback {
                reason,
                retry_without_tree_bundles,
                ..
            } => {
                assert!(!retry_without_tree_bundles);
                assert!(reason.contains("disallowed DT_NEEDED: libssl.so.3"));
            }
            _ => panic!("expected Fallback on LinkFallback"),
        }
        assert_eq!(state.pending_local_claims.load(Ordering::SeqCst), 0);
        assert!(state.handoff_claims.lock().unwrap().is_empty());

        // 5. UnavailableReason with tree bundles + link_mode != None does not set retry_without_tree_bundles.
        *exec_behavior.lock().unwrap() =
            MockExecBehavior::Unavailable("no eligible native-linking worker".to_string());
        let tb_root = dir.path().join("tb_crate");
        std::fs::create_dir_all(tb_root.join("src")).unwrap();
        std::fs::write(tb_root.join("src/lib.rs"), "pub fn f() {}").unwrap();
        let tb_exclusions = TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: false,
            excluded_abs_dirs: Vec::new(),
            ..Default::default()
        };
        let tb_packed = pack_directory(&tb_root, &tb_exclusions, None, 1024 * 1024)
            .unwrap()
            .expect("tree bundle fits");
        let mut tb_specs = HashMap::new();
        tb_specs.insert(
            tb_packed.digest.clone(),
            TreeBundleSpec {
                root: tb_root,
                exclusions: tb_exclusions,
                max_bytes: 1024 * 1024,
                byte_len: tb_packed.bytes.len() as u64,
            },
        );
        let mut req_unavail = make_client_test_request("1.88.0", false);
        req_unavail.link_mode = LinkMode::WorkerNativeLibc as i32;
        req_unavail.max_worker_glibc = Some(g235);
        req_unavail.input_manifest = vec![InputFile {
            canonical_path: "tb_crate".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: tb_packed.digest,
            symlink_target: String::new(),
        }];
        let key_unavail = compute_action_key(&req_unavail);
        let out_unavail = execute_remote_pipeline(
            &state,
            &coord_url,
            req_unavail,
            &key_unavail,
            &empty_paths,
            &tb_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        match out_unavail {
            RemotePipelineOutcome::Fallback {
                retry_without_tree_bundles,
                ..
            } => assert!(!retry_without_tree_bundles),
            _ => panic!("expected Fallback on UnavailableReason"),
        }

        accept_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn cluster_capabilities_tracks_sysroot_lld_and_min_native_glibc() {
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, GetActionResultResponse,
            ToolchainInfo, WorkerSummary,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        fn make_tc(supports_sysroot_lld_linking: bool) -> ToolchainInfo {
            ToolchainInfo {
                rustc_release: "1.99.1".to_string(),
                commit_hash: "deadbeef".to_string(),
                commit_date: "2026-11-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "23.1.5".to_string(),
                target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                cgu_sharding_supported: true,
                supports_sysroot_lld_linking,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
            }
        }

        // 1. Direct ClusterCapabilities::from_status checks.
        let empty = ClusterStatus {
            workers: Vec::new(),
            cluster_cores: 0,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: false,
        };
        assert_eq!(
            ClusterCapabilities::from_status(&empty),
            ClusterCapabilities::default()
        );

        // Worker with supports_sysroot_lld_linking=true but supports_tree_bundles=false does NOT
        // enable has_sysroot_lld_worker; worker with supports_native_linking=false is ignored for
        // min_native_linking_glibc even when its glibc is older.
        let gated_status = ClusterStatus {
            workers: vec![WorkerSummary {
                worker_id: "w-no-bundle".to_string(),
                cpu_cores: 8,
                max_concurrent_jobs: 8,
                active_jobs: 0,
                toolchains: vec![make_tc(true)],
                glibc_version: Some(GlibcVersion {
                    major: 2,
                    minor: 28,
                }),
                speed_score: 1.0,
                auto_install_toolchains: false,
                last_heartbeat_ms_ago: 0,
                rtt_ms: 1.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                supports_manifest_dir_mount: false,
                supports_workspace_layout: false,
            }],
            cluster_cores: 8,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: false,
        };
        assert_eq!(
            ClusterCapabilities::from_status(&gated_status),
            ClusterCapabilities {
                has_tree_bundle_worker: false,
                supports_crates_io_fetch: false,
                has_native_linking_worker: false,
                has_sysroot_lld_worker: false,
                has_darwin_lld_worker: false,
                min_native_linking_glibc: None,
                has_manifest_dir_mount_worker: false,
                has_workspace_layout_worker: false,
            }
        );

        let mixed_status = ClusterStatus {
            workers: vec![
                WorkerSummary {
                    worker_id: "w-non-native-old".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    active_jobs: 0,
                    toolchains: vec![make_tc(true)],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 31,
                    }),
                    speed_score: 1.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                },
                WorkerSummary {
                    worker_id: "w-native-new".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![make_tc(false)],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 39,
                    }),
                    speed_score: 1.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: true,
                    supports_native_linking: true,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                },
                WorkerSummary {
                    worker_id: "w-native-mid-lld".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![make_tc(false), make_tc(true)],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    }),
                    speed_score: 1.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: true,
                    supports_native_linking: true,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                },
            ],
            cluster_cores: 20,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: true,
        };
        assert_eq!(
            ClusterCapabilities::from_status(&mixed_status),
            ClusterCapabilities {
                has_tree_bundle_worker: true,
                supports_crates_io_fetch: true,
                has_native_linking_worker: true,
                has_sysroot_lld_worker: true,
                has_darwin_lld_worker: false,
                min_native_linking_glibc: Some((2, 35)),
                has_manifest_dir_mount_worker: false,
                has_workspace_layout_worker: false,
            }
        );

        // 2. Round-trip through DaemonClient::cluster_capabilities over UDS.
        #[derive(Clone)]
        struct DynamicCapsExec {
            status: Arc<std::sync::Mutex<ClusterStatus>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for DynamicCapsExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(self.status.lock().unwrap().clone()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let shared_status = Arc::new(std::sync::Mutex::new(mixed_status));
        let mock_exec = DynamicCapsExec {
            status: Arc::clone(&shared_status),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = uds_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });

        let client = DaemonClient {
            socket_path: sock_path,
        };
        let caps1 = client
            .cluster_capabilities(&coord_url)
            .await
            .unwrap()
            .expect("known capabilities");
        assert_eq!(
            caps1,
            ClusterCapabilities {
                has_tree_bundle_worker: true,
                supports_crates_io_fetch: true,
                has_native_linking_worker: true,
                has_sysroot_lld_worker: true,
                has_darwin_lld_worker: false,
                min_native_linking_glibc: Some((2, 35)),
                has_manifest_dir_mount_worker: false,
                has_workspace_layout_worker: false,
            }
        );

        *shared_status.lock().unwrap() = gated_status;
        client.invalidate_cluster_status(&coord_url).await.unwrap();
        let caps2 = client
            .cluster_capabilities(&coord_url)
            .await
            .unwrap()
            .expect("known capabilities");
        assert_eq!(
            caps2,
            ClusterCapabilities {
                has_tree_bundle_worker: false,
                supports_crates_io_fetch: false,
                has_native_linking_worker: false,
                has_sysroot_lld_worker: false,
                has_darwin_lld_worker: false,
                min_native_linking_glibc: None,
                has_manifest_dir_mount_worker: false,
                has_workspace_layout_worker: false,
            }
        );

        accept_task.abort();
        server_task.abort();
    }

    #[test]
    fn linked_glibc_compatible_checks_client_virtual_sysroot() {
        use crate::proto::LinkMode;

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

        let make_res = |linked_glibc: Option<GlibcVersion>| ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: Vec::new(),
            linked_glibc,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        // LinkMode::None always passes.
        let mut req_none = make_client_test_request("1.99.1", false);
        req_none.link_mode = LinkMode::None as i32;
        assert!(linked_glibc_compatible_for_request(
            &req_none,
            &make_res(None)
        ));
        assert!(linked_glibc_compatible_for_request(
            &req_none,
            &make_res(Some(g239))
        ));

        // LinkMode::WorkerNativeLibc checks max_worker_glibc.
        let mut req_native = make_client_test_request("1.99.1", false);
        req_native.link_mode = LinkMode::WorkerNativeLibc as i32;
        req_native.max_worker_glibc = Some(g235);
        assert!(linked_glibc_compatible_for_request(
            &req_native,
            &make_res(Some(g235))
        ));
        assert!(linked_glibc_compatible_for_request(
            &req_native,
            &make_res(Some(g231))
        ));
        assert!(!linked_glibc_compatible_for_request(
            &req_native,
            &make_res(Some(g239))
        ));
        assert!(!linked_glibc_compatible_for_request(
            &req_native,
            &make_res(None)
        ));
        req_native.max_worker_glibc = None;
        assert!(!linked_glibc_compatible_for_request(
            &req_native,
            &make_res(Some(g235))
        ));

        // LinkMode::ClientVirtualSysroot checks client_glibc and fails closed on None.
        let mut req_sysroot = make_client_test_request("1.99.1", false);
        req_sysroot.link_mode = LinkMode::ClientVirtualSysroot as i32;
        req_sysroot.client_glibc = Some(g235);
        assert!(linked_glibc_compatible_for_request(
            &req_sysroot,
            &make_res(Some(g235))
        ));
        assert!(linked_glibc_compatible_for_request(
            &req_sysroot,
            &make_res(Some(g231))
        ));
        assert!(!linked_glibc_compatible_for_request(
            &req_sysroot,
            &make_res(Some(g239))
        ));
        assert!(!linked_glibc_compatible_for_request(
            &req_sysroot,
            &make_res(None)
        ));
        req_sysroot.client_glibc = None;
        assert!(!linked_glibc_compatible_for_request(
            &req_sysroot,
            &make_res(Some(g235))
        ));

        // Unknown link_mode fails closed.
        let mut req_invalid = make_client_test_request("1.99.1", false);
        req_invalid.link_mode = 999;
        assert!(!linked_glibc_compatible_for_request(
            &req_invalid,
            &make_res(Some(g235))
        ));
    }

    #[test]
    fn linked_glibc_compatible_allows_none_for_darwin_sysroot_and_fails_closed_for_linux() {
        let g235 = GlibcVersion {
            major: 2,
            minor: 35,
        };
        let make_res = |linked_glibc: Option<GlibcVersion>| ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: Vec::new(),
            linked_glibc,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        // Darwin ClientVirtualSysroot requires (None, None) and rejects any glibc version.
        let mut darwin_req = make_client_test_request("1.99.1", false);
        darwin_req.target_triple = "aarch64-apple-darwin".to_string();
        darwin_req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        darwin_req.client_glibc = None;
        assert!(linked_glibc_compatible_for_request(
            &darwin_req,
            &make_res(None)
        ));
        assert!(!linked_glibc_compatible_for_request(
            &darwin_req,
            &make_res(Some(g235))
        ));
        darwin_req.client_glibc = Some(g235);
        assert!(!linked_glibc_compatible_for_request(
            &darwin_req,
            &make_res(None)
        ));
        assert!(!linked_glibc_compatible_for_request(
            &darwin_req,
            &make_res(Some(g235))
        ));

        // Linux ClientVirtualSysroot fails closed when either side is None.
        let mut linux_req = make_client_test_request("1.99.1", false);
        linux_req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        linux_req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        linux_req.client_glibc = None;
        assert!(!linked_glibc_compatible_for_request(
            &linux_req,
            &make_res(None)
        ));
        assert!(!linked_glibc_compatible_for_request(
            &linux_req,
            &make_res(Some(g235))
        ));
        linux_req.client_glibc = Some(g235);
        assert!(!linked_glibc_compatible_for_request(
            &linux_req,
            &make_res(None)
        ));
        assert!(linked_glibc_compatible_for_request(
            &linux_req,
            &make_res(Some(g235))
        ));
    }

    #[tokio::test]
    async fn in_memory_sysroot_input_source_resolves_and_caches() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, InputFile, LinkMode, MAX_INLINE_INPUT_FILE_BYTES,
            UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct InMemMockCas {
            uploaded_bytes: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
        }

        #[tonic::async_trait]
        impl CasService for InMemMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut raw = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    if digest.is_empty() {
                        digest = chunk.digest.clone();
                    }
                    let part = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                        .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                    raw.extend_from_slice(&part);
                }
                let committed_bytes = raw.len() as u64;
                self.uploaded_bytes
                    .lock()
                    .unwrap()
                    .insert(digest.clone(), raw);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("not used"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream =
                tokio_stream::wrappers::ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        #[derive(Clone)]
        struct InvalidArgExec;

        #[tonic::async_trait]
        impl ExecutionService for InvalidArgExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::invalid_argument(
                    "unknown TreeBundle root sysroot",
                ))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let uploaded_bytes = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mock_cas = InMemMockCas {
            uploaded_bytes: Arc::clone(&uploaded_bytes),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(InvalidArgExec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect()
            .await
            .unwrap();
        let cas_pool = CasChannelPool::from_single_channel(
            1,
            crate::transport::wrap_unauthenticated_channel(channel),
        );

        // 1. Small and large InMemory entries resolve via collect_unique_input_sources, classify
        //    inline vs non-inline, resolve bytes, and upload via upload_missing_blobs_from_paths.
        let small_bytes = b"small-virtual-sysroot-bundle".to_vec();
        let small_digest = blake3::hash(&small_bytes).to_hex().to_string();
        let large_bytes = vec![0x5au8; MAX_INLINE_INPUT_FILE_BYTES + 128];
        let large_digest = blake3::hash(&large_bytes).to_hex().to_string();
        {
            let mut guard = state.base_sysroot_bytes.write().unwrap();
            guard.insert(small_digest.clone(), Arc::new(small_bytes.clone()));
            guard.insert(large_digest.clone(), Arc::new(large_bytes.clone()));
        }

        let manifest = vec![
            InputFile {
                canonical_path: "sysroot".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: small_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "out".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: large_digest.clone(),
                symlink_target: String::new(),
            },
        ];
        let empty_paths = HashMap::new();
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();
        let resolved = collect_unique_input_sources(
            &state,
            &coord_url,
            &manifest,
            &empty_paths,
            &empty_specs,
            &empty_stubs,
        )
        .unwrap();
        assert_eq!(resolved.len(), 2);

        let tree_cache = Arc::clone(&state.tree_cache);
        for (d, src) in &resolved {
            let bytes = resolve_input_bytes_blocking(d, src, &tree_cache).unwrap();
            if d == &small_digest {
                assert_eq!(bytes, small_bytes);
            } else {
                assert_eq!(bytes, large_bytes);
            }
        }

        let classified = classify_inline_inputs_blocking(resolved, &HashSet::new()).unwrap();
        assert_eq!(classified.small_sources.len(), 1);
        assert_eq!(classified.small_sources[0].0, small_digest);
        assert_eq!(classified.non_inlined_digests, vec![large_digest.clone()]);

        // Missing TreeBundle digest not in specs or base_sysroot_bytes still errors.
        let missing_manifest = vec![InputFile {
            canonical_path: "sysroot".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: "0".repeat(64),
            symlink_target: String::new(),
        }];
        assert!(
            collect_unique_input_sources(
                &state,
                &coord_url,
                &missing_manifest,
                &empty_paths,
                &empty_specs,
                &empty_stubs,
            )
            .is_err()
        );

        upload_missing_blobs_from_paths(
            &state,
            &coord_url,
            &cas_pool,
            &empty_paths,
            &empty_specs,
            std::slice::from_ref(&large_digest),
            "",
            UploadPriority::Foreground,
        )
        .await
        .unwrap_or_else(|e| match e {
            UploadError::Transport(s) => panic!("unexpected transport error: {s}"),
            UploadError::Other(s) => panic!("unexpected upload error: {s}"),
        });
        assert_eq!(
            uploaded_bytes.lock().unwrap().get(&large_digest),
            Some(&large_bytes)
        );

        // 2. ClientVirtualSysroot rejected with Code::InvalidArgument does NOT set retry_without_tree_bundles.
        let mut req_sysroot = make_client_test_request("1.99.1", false);
        req_sysroot.link_mode = LinkMode::ClientVirtualSysroot as i32;
        req_sysroot.client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });
        req_sysroot.input_manifest = vec![InputFile {
            canonical_path: "sysroot".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: small_digest,
            symlink_target: String::new(),
        }];
        let key_sysroot = compute_action_key(&req_sysroot);
        let out = execute_remote_pipeline(
            &state,
            &coord_url,
            req_sysroot,
            &key_sysroot,
            &empty_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        match out {
            RemotePipelineOutcome::Fallback {
                retry_without_tree_bundles,
                ..
            } => assert!(!retry_without_tree_bundles),
            _ => panic!("expected Fallback on InvalidArgument"),
        }

        // 3. GetBaseSysroot UDS RPC caches failures (None) and real Linux sysroot bundles.
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = uds_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient {
            socket_path: sock_path,
        };

        assert_eq!(client.get_base_sysroot("../bad").await.unwrap(), None);
        assert!(state.base_sysroots.lock().await.contains_key("../bad"));

        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            let vv = std::process::Command::new("rustc")
                .arg("-vV")
                .output()
                .expect("rustc -vV");
            assert!(vv.status.success());
            let (_, _, _, host_triple, _) =
                crate::worker::toolchain::parse_rustc_vv(&String::from_utf8_lossy(&vv.stdout))
                    .expect("parse rustc -vV");

            let (r1, r2) = tokio::join!(
                client.get_base_sysroot(&host_triple),
                client.get_base_sysroot(&host_triple)
            );
            let meta1 = r1.unwrap().expect("expected cached Linux base sysroot");
            let meta2 = r2.unwrap().expect("expected cached Linux base sysroot");
            assert_eq!(meta1, meta2);
            assert!(meta1.byte_len > 0);
            let cached_bytes = state
                .get_base_sysroot_bytes(&meta1.digest)
                .expect("base_sysroot_bytes populated");
            assert_eq!(cached_bytes.len() as u64, meta1.byte_len);

            let sysroot_manifest = vec![InputFile {
                canonical_path: "sysroot".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: meta1.digest.clone(),
                symlink_target: String::new(),
            }];
            let resolved_sysroot = collect_unique_input_sources(
                &state,
                &coord_url,
                &sysroot_manifest,
                &empty_paths,
                &empty_specs,
                &empty_stubs,
            )
            .unwrap();
            assert_eq!(resolved_sysroot.len(), 1);
            assert_eq!(resolved_sysroot[0].0, meta1.digest);
            let roundtrip_bytes =
                resolve_input_bytes_blocking(&meta1.digest, &resolved_sysroot[0].1, &tree_cache)
                    .unwrap();
            assert_eq!(roundtrip_bytes, *cached_bytes);
        }

        accept_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn in_memory_blob_cache_evicts_and_resolves_regular_and_bundle_inputs() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            DownloadBlobRequest, ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest,
            FindMissingBlobsResponse, GetActionResultResponse, InputFile,
            MAX_INLINE_INPUT_FILE_BYTES, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::ReceiverStream;
        use tonic::transport::server::TcpIncoming;

        // 1. Entry-count eviction and duplicate-insert no-op.
        let mut cache = InMemoryBlobCache::default();
        let d0 = "d-0".to_string();
        cache.insert(d0.clone(), Arc::new(vec![1, 2, 3]));
        cache.insert(d0.clone(), Arc::new(vec![9, 9, 9]));
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.total_bytes, 3);
        assert_eq!(cache.get(&d0).as_deref(), Some(&vec![1, 2, 3]));

        for i in 1..MAX_IN_MEMORY_BLOB_CACHE_ENTRIES {
            cache.insert(format!("d-{i}"), Arc::new(vec![i as u8]));
        }
        assert_eq!(cache.entries.len(), MAX_IN_MEMORY_BLOB_CACHE_ENTRIES);
        // Inserting one more evicts the oldest entry (d-0).
        cache.insert("d-overflow".to_string(), Arc::new(vec![42]));
        assert_eq!(cache.entries.len(), MAX_IN_MEMORY_BLOB_CACHE_ENTRIES);
        assert!(cache.get(&d0).is_none());
        assert!(cache.get("d-overflow").is_some());

        // 2. Byte-budget eviction (128 MiB) & single-large-blob retention when order becomes empty.
        let mut byte_cache = InMemoryBlobCache::default();
        let half_plus = vec![0x11u8; 65 * 1024 * 1024];
        byte_cache.insert("big-1".to_string(), Arc::new(half_plus.clone()));
        assert_eq!(byte_cache.entries.len(), 1);
        byte_cache.insert("big-2".to_string(), Arc::new(half_plus));
        assert_eq!(byte_cache.entries.len(), 1);
        assert!(byte_cache.get("big-1").is_none());
        assert!(byte_cache.get("big-2").is_some());

        let single_oversize = vec![0x22u8; MAX_IN_MEMORY_BLOB_CACHE_BYTES + 1024];
        byte_cache.insert("single-over".to_string(), Arc::new(single_oversize));
        assert_eq!(byte_cache.entries.len(), 1);
        assert!(byte_cache.get("big-2").is_none());
        assert!(byte_cache.get("single-over").is_some());
        drop(byte_cache);

        // 3. DaemonState::in_memory_blobs resolves both TreeBundle and Regular inputs and
        //    never gets misclassified as a missing MRSTUB01 stub.
        #[derive(Clone)]
        struct CaptureCas {
            uploaded: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
        }

        #[tonic::async_trait]
        impl CasService for CaptureCas {
            async fn find_missing_blobs(
                &self,
                request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: request.into_inner().digests,
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut data = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    if digest.is_empty() && !chunk.digest.is_empty() {
                        digest = chunk.digest.clone();
                    }
                    let piece = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                        .map_err(|e| tonic::Status::internal(e.to_string()))?;
                    data.extend_from_slice(&piece);
                }
                let committed_bytes = data.len() as u64;
                self.uploaded.lock().unwrap().insert(digest.clone(), data);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;
            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("unused"))
            }

            type BatchDownloadBlobsStream =
                ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;
            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        struct UnusedExec;
        #[tonic::async_trait]
        impl ExecutionService for UnusedExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream = ReceiverStream<Result<ExecuteEvent, tonic::Status>>;
            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;
            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let uploaded = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mock_cas = CaptureCas {
            uploaded: Arc::clone(&uploaded),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(UnusedExec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });
        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect()
            .await
            .unwrap();
        let cas_pool = CasChannelPool::from_single_channel(
            1,
            crate::transport::wrap_unauthenticated_channel(channel),
        );

        let reg_bytes = vec![0x33u8; MAX_INLINE_INPUT_FILE_BYTES + 64];
        let reg_digest = blake3::hash(&reg_bytes).to_hex().to_string();
        let bundle_bytes = b"augmented-sysroot-tree-bundle".to_vec();
        let bundle_digest = blake3::hash(&bundle_bytes).to_hex().to_string();
        {
            let mut blobs = state.in_memory_blobs.write().unwrap();
            blobs.insert(reg_digest.clone(), Arc::new(reg_bytes.clone()));
            blobs.insert(bundle_digest.clone(), Arc::new(bundle_bytes.clone()));
        }

        let manifest = vec![
            InputFile {
                canonical_path: "native/0/libfoo.so".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: reg_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "sysroot".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: bundle_digest.clone(),
                symlink_target: String::new(),
            },
        ];
        let empty_paths = HashMap::new();
        let empty_specs = HashMap::new();
        let mut stub_paths = HashMap::new();
        stub_paths.insert(reg_digest.clone(), dir.path().join("shadowed-stub"));

        let missing_stubs = find_missing_stub_inputs(
            &state,
            std::slice::from_ref(&reg_digest),
            &empty_paths,
            &empty_specs,
            &stub_paths,
        );
        assert!(
            missing_stubs.is_empty(),
            "in_memory_blobs digest must never be flagged as missing stub"
        );

        let resolved = collect_unique_input_sources(
            &state,
            &coord_url,
            &manifest,
            &empty_paths,
            &empty_specs,
            &stub_paths,
        )
        .unwrap();
        assert_eq!(resolved.len(), 2);
        let tree_cache = Arc::clone(&state.tree_cache);
        for (d, src) in &resolved {
            let bytes = resolve_input_bytes_blocking(d, src, &tree_cache).unwrap();
            if d == &reg_digest {
                assert_eq!(bytes, reg_bytes);
            } else {
                assert_eq!(bytes, bundle_bytes);
            }
        }

        upload_missing_blobs_from_paths(
            &state,
            &coord_url,
            &cas_pool,
            &empty_paths,
            &empty_specs,
            &[reg_digest.clone(), bundle_digest.clone()],
            "",
            UploadPriority::Foreground,
        )
        .await
        .unwrap_or_else(|e| match e {
            UploadError::Transport(s) => panic!("unexpected transport error: {s}"),
            UploadError::Other(s) => panic!("unexpected upload error: {s}"),
        });
        let uploaded_guard = uploaded.lock().unwrap();
        assert_eq!(uploaded_guard.get(&reg_digest), Some(&reg_bytes));
        assert_eq!(uploaded_guard.get(&bundle_digest), Some(&bundle_bytes));

        server_task.abort();
    }

    #[tokio::test]
    async fn fallback_wire_roundtrips_missing_native_libs_with_default() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            DownloadBlobRequest, ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest,
            FindMissingBlobsResponse, GetActionResultResponse, LinkFallbackEvent,
            UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::ReceiverStream;
        use tonic::transport::server::TcpIncoming;

        // 1. Serde roundtrip with missing_native_libs populated.
        let wire = DaemonResponse::ExecuteRemoteResult {
            outcome: RemoteDaemonOutcomeWire::Fallback {
                reason: "missing native lib".to_string(),
                retry_without_tree_bundles: false,
                missing_native_libs: vec!["ssl".to_string(), ":libcrypto.so.3".to_string()],
                stats: RemoteTraceStats::default(),
            },
        };
        let json = serde_json::to_vec(&wire).unwrap();
        let decoded: DaemonResponse = serde_json::from_slice(&json).unwrap();
        match decoded {
            DaemonResponse::ExecuteRemoteResult {
                outcome:
                    RemoteDaemonOutcomeWire::Fallback {
                        reason,
                        retry_without_tree_bundles,
                        missing_native_libs,
                        ..
                    },
            } => {
                assert_eq!(reason, "missing native lib");
                assert!(!retry_without_tree_bundles);
                assert_eq!(missing_native_libs, vec!["ssl", ":libcrypto.so.3"]);
            }
            other => panic!("unexpected decoded wire: {other:?}"),
        }

        // 2. Legacy wire JSON omitting missing_native_libs defaults to empty Vec.
        let legacy_json = br#"{"ExecuteRemoteResult":{"outcome":{"Fallback":{"reason":"legacy","retry_without_tree_bundles":true}}}}"#;
        let legacy_decoded: DaemonResponse = serde_json::from_slice(legacy_json).unwrap();
        match legacy_decoded {
            DaemonResponse::ExecuteRemoteResult {
                outcome:
                    RemoteDaemonOutcomeWire::Fallback {
                        reason,
                        retry_without_tree_bundles,
                        missing_native_libs,
                        ..
                    },
            } => {
                assert_eq!(reason, "legacy");
                assert!(retry_without_tree_bundles);
                assert!(missing_native_libs.is_empty());
            }
            other => panic!("unexpected legacy wire: {other:?}"),
        }

        // 3. End-to-end LinkFallback -> RemotePipelineOutcome::Fallback -> DaemonClient::execute_remote.
        struct LinkFallbackCas;
        #[tonic::async_trait]
        impl CasService for LinkFallbackCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }
            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest: String::new(),
                    committed_bytes: 0,
                }))
            }
            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;
            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }
            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
            type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;
            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("unused"))
            }
            type BatchDownloadBlobsStream =
                ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;
            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }
            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        struct LinkFallbackExec;
        #[tonic::async_trait]
        impl ExecutionService for LinkFallbackExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }
            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }
            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }
            type ExecuteStream = ReceiverStream<Result<ExecuteEvent, tonic::Status>>;
            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::LinkFallback(LinkFallbackEvent {
                                reason: "cannot find -lextreact".to_string(),
                                missing_native_libs: vec!["extreact".to_string()],
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 0,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }
            type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;
            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(LinkFallbackCas))
                .add_service(ExecutionServiceServer::new(LinkFallbackExec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = uds_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient {
            socket_path: sock_path,
        };
        let req = make_client_test_request("1.99.1", false);
        let empty_paths = HashMap::new();
        let out = client
            .execute_remote(&coord_url, &req, &empty_paths, false)
            .await
            .unwrap();
        match out {
            RemoteDaemonOutcome::Fallback {
                reason,
                retry_without_tree_bundles,
                missing_native_libs,
                ..
            } => {
                assert!(reason.contains("cannot find -lextreact"));
                assert!(!retry_without_tree_bundles);
                assert_eq!(missing_native_libs, vec!["extreact"]);
            }
            other => panic!("expected Fallback, got {other:?}"),
        }

        accept_task.abort();
        server_task.abort();
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[tokio::test]
    async fn daemon_build_augmented_sysroot_and_collect_in_target_stubs() {
        use crate::client::sysroot::{ExternalLibKind, ExternalLibRequest};
        use crate::proto::InputFile;

        let dir = tempfile::tempdir().unwrap();
        let ext_dir = dir.path().join("ext");
        let in_target_dir = dir.path().join("in_target");
        let build_dir = dir.path().join("build");
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::create_dir_all(&in_target_dir).unwrap();
        std::fs::create_dir_all(&build_dir).unwrap();

        let ext_c = build_dir.join("ext.c");
        std::fs::write(&ext_c, "int ext_rpc_fn(void) { return 7; }\n").unwrap();
        let ext_so_1 = ext_dir.join("libextrpc.so.1");
        let st = std::process::Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-O2",
                "-Wl,-soname,libextrpc.so.1",
            ])
            .arg(&ext_c)
            .arg("-o")
            .arg(&ext_so_1)
            .status()
            .expect("compile libextrpc.so.1");
        assert!(st.success());
        std::os::unix::fs::symlink("libextrpc.so.1", ext_dir.join("libextrpc.so")).unwrap();

        let intarget_so_1 = in_target_dir.join("libintargetrpc.so.1");
        let st = std::process::Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-O2",
                "-Wl,-soname,libintargetrpc.so.1",
            ])
            .arg(&ext_c)
            .arg("-o")
            .arg(&intarget_so_1)
            .status()
            .expect("compile libintargetrpc.so.1");
        assert!(st.success());
        std::os::unix::fs::symlink(
            "libintargetrpc.so.1",
            in_target_dir.join("libintargetrpc.so"),
        )
        .unwrap();

        let vv = std::process::Command::new("rustc")
            .arg("-vV")
            .output()
            .expect("rustc -vV");
        assert!(vv.status.success());
        let (_, _, _, host_triple, _) =
            crate::worker::toolchain::parse_rustc_vv(&String::from_utf8_lossy(&vv.stdout))
                .expect("parse rustc -vV");

        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = uds_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient {
            socket_path: sock_path,
        };

        // 1. Invalid target returns Err("client base sysroot unavailable").
        let bad_res = client
            .build_augmented_sysroot("../bad", vec![], vec![], vec![], true, 1024)
            .await
            .unwrap();
        assert_eq!(bad_res, Err("client base sysroot unavailable".to_string()));

        // 2. Empty libs hits fast path: matches base sysroot and does NOT duplicate into in_memory_blobs.
        let base_meta = client
            .get_base_sysroot(&host_triple)
            .await
            .unwrap()
            .expect("base sysroot");
        let empty_aug = client
            .build_augmented_sysroot(&host_triple, vec![], vec![], vec![], true, 1024 * 1024)
            .await
            .unwrap()
            .expect("empty augmented sysroot");
        assert_eq!(empty_aug, base_meta);
        assert!(
            state
                .in_memory_blobs
                .read()
                .unwrap()
                .get(&base_meta.digest)
                .is_none()
        );

        // 3. Disallowed dylib for proc-macro returns Err.
        let disallowed = client
            .build_augmented_sysroot(
                &host_triple,
                vec![ext_dir.clone()],
                vec![],
                vec![ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "extrpc".to_string(),
                    verbatim: false,
                }],
                false,
                1024 * 1024,
            )
            .await
            .unwrap();
        assert!(
            disallowed
                .as_ref()
                .is_err_and(|e| e.contains("disallowed")),
            "expected disallowed dylib error, got {disallowed:?}"
        );

        // 4. Allowed external dylib builds augmented sysroot and stores bundle in in_memory_blobs.
        let aug_meta = client
            .build_augmented_sysroot(
                &host_triple,
                vec![ext_dir.clone()],
                vec![],
                vec![ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "extrpc".to_string(),
                    verbatim: false,
                }],
                true,
                1024 * 1024,
            )
            .await
            .unwrap()
            .expect("augmented sysroot");
        assert_eq!(aug_meta.metadata.ext_dirs, vec!["ext/0".to_string()]);
        assert_ne!(aug_meta.digest, base_meta.digest);
        assert!(state.get_base_sysroot_bytes(&aug_meta.digest).is_none());
        let aug_bytes = state
            .get_in_memory_blob_bytes(&aug_meta.digest)
            .expect("augmented sysroot stored in in_memory_blobs");
        assert_eq!(aug_bytes.len() as u64, aug_meta.byte_len);

        // 5. CollectInTargetNativeStubs stores stub bytes in in_memory_blobs and returns Stub + Symlink metas.
        let stub_metas = client
            .collect_in_target_native_stubs(&in_target_dir)
            .await
            .unwrap()
            .expect("collect in-target stubs");
        let mut stub_digest = None;
        let mut saw_symlink = false;
        for meta in &stub_metas {
            match meta {
                InTargetNativeStubMeta::Stub { filename, digest } => {
                    assert_eq!(filename, "libintargetrpc.so.1");
                    assert!(state.get_in_memory_blob_bytes(digest).is_some());
                    stub_digest = Some(digest.clone());
                }
                InTargetNativeStubMeta::Symlink { filename, target } => {
                    assert_eq!(filename, "libintargetrpc.so");
                    assert_eq!(target, "libintargetrpc.so.1");
                    saw_symlink = true;
                }
            }
        }
        let stub_digest = stub_digest.expect("expected Stub meta");
        assert!(saw_symlink, "expected Symlink meta");

        // 6. Both TreeBundle (augmented sysroot) and Regular (in-target stub) resolve via collect_unique_input_sources.
        let manifest = vec![
            InputFile {
                canonical_path: "sysroot".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: aug_meta.digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "native/0/libintargetrpc.so.1".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: stub_digest.clone(),
                symlink_target: String::new(),
            },
        ];
        let empty_paths = HashMap::new();
        let empty_specs = HashMap::new();
        let resolved = collect_unique_input_sources(
            &state,
            "http://unused:50051",
            &manifest,
            &empty_paths,
            &empty_specs,
            &empty_paths,
        )
        .unwrap();
        assert_eq!(resolved.len(), 2);

        accept_task.abort();
    }

    #[tokio::test]
    async fn cluster_status_probe_singleflight_stale_grace_invalidation_and_transport_eviction() {
        use std::sync::atomic::AtomicU64;
        use tonic::transport::Server;

        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ClusterStatus, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest,
            GetActionResultRequest, GetActionResultResponse, GetClusterStatusRequest, GlibcVersion,
            ToolchainInfo, WorkerSummary,
        };

        #[derive(Clone)]
        struct ProbeMockExec {
            calls: Arc<AtomicUsize>,
            delay_ms: Arc<AtomicU64>,
            fail_unavailable: Arc<AtomicBool>,
            fail_unauthenticated: Arc<AtomicBool>,
        }

        #[tonic::async_trait]
        impl ExecutionService for ProbeMockExec {
            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;
            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute(
                &self,
                _req: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn execute_shards(
                &self,
                _req: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_cluster_status(
                &self,
                _req: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let delay = self.delay_ms.load(Ordering::SeqCst);
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                if self.fail_unauthenticated.load(Ordering::SeqCst) {
                    return Err(tonic::Status::unauthenticated("simulated auth failure"));
                }
                if self.fail_unavailable.load(Ordering::SeqCst) {
                    return Err(tonic::Status::unavailable("simulated transport drop"));
                }
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![WorkerSummary {
                        worker_id: "w-x86".to_string(),
                        cpu_cores: 16,
                        max_concurrent_jobs: 16,
                        active_jobs: 0,
                        toolchains: vec![ToolchainInfo {
                            rustc_release: "1.99.1".to_string(),
                            commit_hash: "abc".to_string(),
                            commit_date: "2026-01-01".to_string(),
                            host_triple: "x86_64-unknown-linux-gnu".to_string(),
                            llvm_version: "19.1".to_string(),
                            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                            cgu_sharding_supported: false,
                            supports_sysroot_lld_linking: true,
                            bitcode_sharding_supported: false,
                            llvm_targets: Vec::new(),
                            parallel_frontend_supported: false,
                            cranelift_supported: false,
                            supports_darwin_lld_linking: false,
                        }],
                        glibc_version: Some(GlibcVersion {
                            major: 2,
                            minor: 39,
                        }),
                        speed_score: 6.0,
                        auto_install_toolchains: false,
                        last_heartbeat_ms_ago: 0,
                        rtt_ms: 1.0,
                        supports_tree_bundles: true,
                        supports_native_linking: true,
                        supports_manifest_dir_mount: false,
                        supports_workspace_layout: false,
                    }],
                    cluster_cores: 16,
                    total_active_jobs: 0,
                    cas_blob_count: 0,
                    cas_total_bytes: 0,
                    action_cache_entries: 0,
                    action_cache_hits: 0,
                    action_cache_misses: 0,
                    supports_crates_io_fetch: true,
                }))
            }

            async fn get_action_result(
                &self,
                _req: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

        let calls = Arc::new(AtomicUsize::new(0));
        let delay_ms = Arc::new(AtomicU64::new(40));
        let fail_unavailable = Arc::new(AtomicBool::new(false));
        let fail_unauthenticated = Arc::new(AtomicBool::new(false));
        let svc = ProbeMockExec {
            calls: Arc::clone(&calls),
            delay_ms: Arc::clone(&delay_ms),
            fail_unavailable: Arc::clone(&fail_unavailable),
            fail_unauthenticated: Arc::clone(&fail_unauthenticated),
        };
        let server_task = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(ExecutionServiceServer::new(svc))
                .serve_with_incoming(incoming)
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());

        // 1. Singleflight: 8 concurrent callers on an empty cache trigger exactly 1 RPC.
        let mut futs = Vec::new();
        for _ in 0..8 {
            let st = Arc::clone(&state);
            let url = coord_url.clone();
            futs.push(tokio::spawn(async move {
                st.resolve_cluster_host_snapshot_with_timeout(&url, Duration::from_secs(2))
                    .await
            }));
        }
        for f in futs {
            let snap = f.await.unwrap().expect("initial probe must succeed");
            assert!(snap.matches("x86_64-unknown-linux-gnu"));
            assert!(snap.capabilities.has_tree_bundle_worker);
            assert!(snap.capabilities.has_sysroot_lld_worker);
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "concurrent probes must coalesce via singleflight"
        );

        // 2. Stale-on-timeout grace: age snapshot past TTL (within STALE_GRACE) and force timeout.
        {
            let mut guard = state.cluster_host_snapshots.lock().unwrap();
            let snap = guard.get_mut(&coord_url).unwrap();
            snap.fetched_at = Instant::now() - CLUSTER_HOSTS_CACHE_TTL - Duration::from_secs(5);
        }
        delay_ms.store(250, Ordering::SeqCst);
        let stale_snap = state
            .resolve_cluster_host_snapshot_with_timeout(&coord_url, Duration::from_millis(50))
            .await
            .expect("transient timeout must serve stale snapshot within grace window");
        assert!(stale_snap.matches("x86_64-unknown-linux-gnu"));
        assert!(stale_snap.capabilities.has_tree_bundle_worker);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Subsequent immediate call during retry_after cooldown serves stale without another RPC.
        let cooled_snap = state
            .resolve_cluster_host_snapshot_with_timeout(&coord_url, Duration::from_millis(50))
            .await
            .expect("cooldown call must serve stale snapshot immediately");
        assert!(cooled_snap.matches("x86_64-unknown-linux-gnu"));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "retry_after cooldown must prevent back-to-back timeout storms"
        );

        // 3. Explicit invalidation clears snapshot; timeout afterwards must NOT resurrect stale data.
        state.invalidate_cluster_status(&coord_url);
        let after_inval = state
            .resolve_cluster_host_snapshot_with_timeout(&coord_url, Duration::from_millis(50))
            .await;
        assert!(
            after_inval.is_none(),
            "invalidated snapshot must not be served on timeout"
        );

        // 4. Re-populate snapshot, expire TTL, then simulate transient transport error (Unavailable):
        //    must serve stale snapshot within grace with retry_after cooldown, and NEVER serve stale
        //    on non-transport error (Unauthenticated).
        delay_ms.store(0, Ordering::SeqCst);
        assert!(
            state
                .resolve_cluster_host_snapshot_with_timeout(&coord_url, Duration::from_secs(2))
                .await
                .is_some()
        );
        {
            let mut guard = state.cluster_host_snapshots.lock().unwrap();
            let snap = guard.get_mut(&coord_url).unwrap();
            snap.fetched_at = Instant::now() - CLUSTER_HOSTS_CACHE_TTL - Duration::from_secs(5);
            snap.retry_after = None;
        }
        fail_unavailable.store(true, Ordering::SeqCst);
        let after_err = state
            .resolve_cluster_host_snapshot_with_timeout(&coord_url, Duration::from_secs(2))
            .await
            .expect("transient transport error must serve stale snapshot within grace window");
        assert!(after_err.matches("x86_64-unknown-linux-gnu"));
        assert!(after_err.capabilities.has_tree_bundle_worker);
        {
            let guard = state.cluster_host_snapshots.lock().unwrap();
            let snap = guard.get(&coord_url).expect("stale snapshot must be preserved");
            assert!(
                snap.retry_after.is_some(),
                "transient transport error must set retry_after cooldown"
            );
        }

        fail_unavailable.store(false, Ordering::SeqCst);
        {
            let mut guard = state.cluster_host_snapshots.lock().unwrap();
            let snap = guard.get_mut(&coord_url).unwrap();
            snap.retry_after = None;
        }
        fail_unauthenticated.store(true, Ordering::SeqCst);
        let after_unauth = state
            .resolve_cluster_host_snapshot_with_timeout(&coord_url, Duration::from_secs(2))
            .await;
        assert!(
            after_unauth.is_none(),
            "non-transport auth error must never serve stale snapshot"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn control_channel_probe_retries_once_after_stale_channel_transport_error() {
        use tonic::transport::Server;

        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ClusterStatus, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest,
            GetActionResultRequest, GetActionResultResponse, GetClusterStatusRequest, GlibcVersion,
            ToolchainInfo, WorkerSummary,
        };

        #[derive(Clone)]
        struct RetryOnceMockExec {
            calls: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl ExecutionService for RetryOnceMockExec {
            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;
            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute(
                &self,
                _req: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn execute_shards(
                &self,
                _req: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_cluster_status(
                &self,
                _req: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                let call_idx = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if call_idx == 2 {
                    return Err(tonic::Status::unavailable("simulated stale channel drop"));
                }
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![WorkerSummary {
                        worker_id: "w-x86".to_string(),
                        cpu_cores: 16,
                        max_concurrent_jobs: 16,
                        active_jobs: 0,
                        toolchains: vec![ToolchainInfo {
                            rustc_release: "1.99.1".to_string(),
                            commit_hash: "abc".to_string(),
                            commit_date: "2026-01-01".to_string(),
                            host_triple: "x86_64-unknown-linux-gnu".to_string(),
                            llvm_version: "19.1".to_string(),
                            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                            cgu_sharding_supported: false,
                            supports_sysroot_lld_linking: true,
                            bitcode_sharding_supported: false,
                            llvm_targets: Vec::new(),
                            parallel_frontend_supported: false,
                            cranelift_supported: false,
                            supports_darwin_lld_linking: false,
                        }],
                        glibc_version: Some(GlibcVersion {
                            major: 2,
                            minor: 39,
                        }),
                        speed_score: 6.0,
                        auto_install_toolchains: false,
                        last_heartbeat_ms_ago: 0,
                        rtt_ms: 1.0,
                        supports_tree_bundles: true,
                        supports_native_linking: true,
                        supports_manifest_dir_mount: false,
                        supports_workspace_layout: false,
                    }],
                    cluster_cores: 16,
                    total_active_jobs: 0,
                    cas_blob_count: 0,
                    cas_total_bytes: 0,
                    action_cache_entries: 0,
                    action_cache_hits: 0,
                    action_cache_misses: 0,
                    supports_crates_io_fetch: true,
                }))
            }

            async fn get_action_result(
                &self,
                _req: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

        let calls = Arc::new(AtomicUsize::new(0));
        let svc = RetryOnceMockExec {
            calls: Arc::clone(&calls),
        };
        let server_task = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(ExecutionServiceServer::new(svc))
                .serve_with_incoming(incoming)
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());

        // Call 1 populates both cached control channel and snapshot.
        let initial = state
            .resolve_cluster_host_snapshot_with_timeout(&coord_url, Duration::from_secs(2))
            .await
            .expect("initial probe must succeed");
        assert!(initial.matches("x86_64-unknown-linux-gnu"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Clear cluster_host_snapshots while keeping control_channels cached so no stale grace exists.
        state.invalidate_cluster_status(&coord_url);

        // Call 2 fails with Unavailable on the cached channel -> evicts and immediately retries once
        // on Call 3, returning a fresh snapshot.
        let retried = state
            .resolve_cluster_host_snapshot_with_timeout(&coord_url, Duration::from_secs(2))
            .await
            .expect("1-shot retry after stale channel transport error must succeed");
        assert!(retried.matches("x86_64-unknown-linux-gnu"));
        assert!(retried.capabilities.has_tree_bundle_worker);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "expected call 1 (initial) + call 2 (stale drop) + call 3 (1-shot retry)"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn matching_host_worker_and_cluster_capabilities_wire_unknown_and_legacy_compat() {
        // 1. Legacy JSON without `probe_unavailable` deserializes with `probe_unavailable = false`.
        let legacy_host_json = br#"{"MatchingHostWorker":{"has_worker":false}}"#;
        match serde_json::from_slice::<DaemonResponse>(legacy_host_json).unwrap() {
            DaemonResponse::MatchingHostWorker {
                has_worker,
                probe_unavailable,
            } => {
                assert!(!has_worker);
                assert!(!probe_unavailable);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let legacy_caps_json = br#"{"TreeBundleWorker":{"supported":true}}"#;
        match serde_json::from_slice::<DaemonResponse>(legacy_caps_json).unwrap() {
            DaemonResponse::TreeBundleWorker {
                supported,
                probe_unavailable,
                ..
            } => {
                assert!(supported);
                assert!(!probe_unavailable);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        // 2. UDS round-trip over handle_connection when coordinator is unreachable emits probe_unavailable = true -> Ok(None).
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = uds_listener.accept().await else {
                    break;
                };
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });

        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_coord_url = format!("http://{dead_addr}");

        let client = DaemonClient {
            socket_path: sock_path,
        };
        assert_eq!(
            client
                .has_matching_host_worker(&dead_coord_url, "x86_64-unknown-linux-gnu")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            client.cluster_capabilities(&dead_coord_url).await.unwrap(),
            None
        );
        assert!(!client.has_tree_bundle_worker(&dead_coord_url).await.unwrap());

        accept_task.abort();

        // 3. Raw UDS round-trip serving legacy JSON without `probe_unavailable` returns Ok(Some(...)).
        let legacy_sock_path = dir.path().join("legacy-daemon.sock");
        let legacy_listener = UnixListener::bind(&legacy_sock_path).unwrap();
        let legacy_task = tokio::spawn(async move {
            for idx in 0..2 {
                let (stream, _) = legacy_listener.accept().await.unwrap();
                let (mut read_half, mut write_half) = stream.into_split();
                let _req: DaemonRequest = read_json_frame(&mut read_half).await.unwrap();
                let raw_resp = if idx == 0 {
                    br#"{"MatchingHostWorker":{"has_worker":false}}"#.as_slice()
                } else {
                    br#"{"TreeBundleWorker":{"supported":true}}"#.as_slice()
                };
                let len = (raw_resp.len() as u32).to_be_bytes();
                write_half.write_all(&len).await.unwrap();
                write_half.write_all(raw_resp).await.unwrap();
                write_half.flush().await.unwrap();
            }
        });

        let legacy_client = DaemonClient {
            socket_path: legacy_sock_path,
        };
        assert_eq!(
            legacy_client
                .has_matching_host_worker(&dead_coord_url, "x86_64-unknown-linux-gnu")
                .await
                .unwrap(),
            Some(false)
        );
        assert_eq!(
            legacy_client
                .cluster_capabilities(&dead_coord_url)
                .await
                .unwrap(),
            Some(ClusterCapabilities {
                has_tree_bundle_worker: true,
                ..ClusterCapabilities::default()
            })
        );

        legacy_task.await.unwrap();
    }

    #[tokio::test]
    async fn daemon_resolve_shadow_host_and_negative_cache_roundtrip_and_ttl() {
        use tonic::transport::Server;

        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ClusterStatus, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest,
            GetActionResultRequest, GetActionResultResponse, GetClusterStatusRequest, GlibcVersion,
            ToolchainInfo, WorkerSummary,
        };

        #[derive(Clone)]
        struct ShadowMockExec;

        #[tonic::async_trait]
        impl ExecutionService for ShadowMockExec {
            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;
            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute(
                &self,
                _req: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn execute_shards(
                &self,
                _req: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_cluster_status(
                &self,
                _req: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                let make_tc = |host: &str| ToolchainInfo {
                    rustc_release: "1.99.1".to_string(),
                    commit_hash: "abc123".to_string(),
                    commit_date: "2026-10-01".to_string(),
                    host_triple: host.to_string(),
                    llvm_version: "22.1".to_string(),
                    target_triples: vec![host.to_string(), "aarch64-apple-darwin".to_string()],
                    cgu_sharding_supported: false,
                    supports_sysroot_lld_linking: true,
                    bitcode_sharding_supported: false,
                    llvm_targets: Vec::new(),
                    parallel_frontend_supported: false,
                    cranelift_supported: false,
                    supports_darwin_lld_linking: false,
                };
                let make_w = |id: &str, host: &str, minor: u32| WorkerSummary {
                    worker_id: id.to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![make_tc(host)],
                    glibc_version: Some(GlibcVersion { major: 2, minor }),
                    speed_score: 5.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: true,
                    supports_native_linking: true,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                };
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![
                        make_w("w-arm", "aarch64-unknown-linux-gnu", 31),
                        make_w("w-x86-new", "x86_64-unknown-linux-gnu", 39),
                        make_w("w-x86-old", "x86_64-unknown-linux-gnu", 35),
                    ],
                    cluster_cores: 24,
                    total_active_jobs: 0,
                    cas_blob_count: 0,
                    cas_total_bytes: 0,
                    action_cache_entries: 0,
                    action_cache_hits: 0,
                    action_cache_misses: 0,
                    supports_crates_io_fetch: true,
                }))
            }

            async fn get_action_result(
                &self,
                _req: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_task = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(ExecutionServiceServer::new(ShadowMockExec))
                .serve_with_incoming(incoming)
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = uds_listener.accept().await else {
                    break;
                };
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient::for_socket(&sock_path);

        // 1. ResolveShadowHost UDS roundtrip prefers x86_64 and computes min glibc (2, 35).
        let sel = client
            .resolve_shadow_host(&coord_url, "1.99.1", "abc123", "22.1", "aarch64-apple-darwin")
            .await
            .unwrap()
            .expect("shadow host should be selected");
        assert_eq!(sel.worker_host_triple, "x86_64-unknown-linux-gnu");
        assert_eq!(sel.min_native_linking_glibc, (2, 35));

        // Unsupported target triple returns Ok(None).
        assert_eq!(
            client
                .resolve_shadow_host(&coord_url, "1.99.1", "abc123", "22.1", "riscv64-unknown-linux-gnu")
                .await
                .unwrap(),
            None
        );

        // 2. Negative cache UDS roundtrip (miss -> record -> hit -> TTL expiry).
        let macos_digest = blake3::hash(b"proc-macro-dylib").to_hex().to_string();
        assert_eq!(
            client
                .check_shadow_negative(&coord_url, &macos_digest, "x86_64-unknown-linux-gnu")
                .await
                .unwrap(),
            None
        );
        client
            .record_shadow_negative(
                &coord_url,
                &macos_digest,
                "x86_64-unknown-linux-gnu",
                "darwin_specific_cfg_or_link_arg",
            )
            .await
            .unwrap();
        assert_eq!(
            client
                .check_shadow_negative(&coord_url, &macos_digest, "x86_64-unknown-linux-gnu")
                .await
                .unwrap()
                .as_deref(),
            Some("darwin_specific_cfg_or_link_arg")
        );

        // Backdate timestamp beyond 600s TTL -> expired entry returns None and is purged.
        {
            let mut guard = state.shadow_negative_cache.lock().unwrap();
            let key = (
                coord_url.clone(),
                macos_digest.clone(),
                "x86_64-unknown-linux-gnu".to_string(),
            );
            let (_, ts) = guard.get_mut(&key).unwrap();
            *ts = Instant::now() - SHADOW_NEGATIVE_CACHE_TTL - Duration::from_secs(1);
        }
        assert_eq!(
            client
                .check_shadow_negative(&coord_url, &macos_digest, "x86_64-unknown-linux-gnu")
                .await
                .unwrap(),
            None
        );
        assert!(state.shadow_negative_cache.lock().unwrap().is_empty());

        // 3. Max-entry (4096) oldest-eviction on insert.
        let now = Instant::now();
        {
            let mut guard = state.shadow_negative_cache.lock().unwrap();
            for i in 0..SHADOW_NEGATIVE_CACHE_MAX_ENTRIES {
                guard.insert(
                    (
                        coord_url.clone(),
                        format!("digest-{i:04}"),
                        "x86_64-unknown-linux-gnu".to_string(),
                    ),
                    (
                        format!("reason-{i}"),
                        now - Duration::from_millis((SHADOW_NEGATIVE_CACHE_MAX_ENTRIES - i) as u64),
                    ),
                );
            }
        }
        client
            .record_shadow_negative(
                &coord_url,
                "digest-overflow",
                "x86_64-unknown-linux-gnu",
                "overflow",
            )
            .await
            .unwrap();
        {
            let guard = state.shadow_negative_cache.lock().unwrap();
            assert_eq!(guard.len(), SHADOW_NEGATIVE_CACHE_MAX_ENTRIES);
            assert!(
                !guard.contains_key(&(
                    coord_url.clone(),
                    "digest-0000".to_string(),
                    "x86_64-unknown-linux-gnu".to_string(),
                )),
                "oldest entry must be evicted"
            );
            assert!(guard.contains_key(&(
                coord_url.clone(),
                "digest-0001".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
            )));
            assert!(guard.contains_key(&(
                coord_url.clone(),
                "digest-overflow".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
            )));
        }

        accept_task.abort();
        server_task.abort();
    }

    #[test]
    fn remote_daemon_outcome_wire_legacy_json_defaults_stats() {
        let completed_legacy = br#"{"ExecuteRemoteResult":{"outcome":{"Completed":{"result":{"prost_bytes":[]},"output_blob_count":0,"from_action_cache":true}}}}"#;
        match serde_json::from_slice::<DaemonResponse>(completed_legacy).unwrap() {
            DaemonResponse::ExecuteRemoteResult {
                outcome:
                    RemoteDaemonOutcomeWire::Completed {
                        output_blob_count,
                        from_action_cache,
                        was_sharded,
                        stats,
                        ..
                    },
            } => {
                assert_eq!(output_blob_count, 0);
                assert!(from_action_cache);
                assert!(!was_sharded);
                assert_eq!(stats, RemoteTraceStats::default());
            }
            other => panic!("unexpected completed legacy response: {other:?}"),
        }

        let fallback_legacy = br#"{"ExecuteRemoteResult":{"outcome":{"Fallback":{"reason":"old","retry_without_tree_bundles":false}}}}"#;
        match serde_json::from_slice::<DaemonResponse>(fallback_legacy).unwrap() {
            DaemonResponse::ExecuteRemoteResult {
                outcome:
                    RemoteDaemonOutcomeWire::Fallback {
                        reason,
                        stats,
                        ..
                    },
            } => {
                assert_eq!(reason, "old");
                assert_eq!(stats, RemoteTraceStats::default());
            }
            other => panic!("unexpected fallback legacy response: {other:?}"),
        }

        let stubs_legacy = br#"{"ExecuteRemoteResult":{"outcome":{"MissingStubs":{"missing_stubs":[["abc","/tmp/liba.rlib"]]}}}}"#;
        match serde_json::from_slice::<DaemonResponse>(stubs_legacy).unwrap() {
            DaemonResponse::ExecuteRemoteResult {
                outcome:
                    RemoteDaemonOutcomeWire::MissingStubs {
                        missing_stubs,
                        stats,
                    },
            } => {
                assert_eq!(missing_stubs.len(), 1);
                assert_eq!(stats, RemoteTraceStats::default());
            }
            other => panic!("unexpected missing_stubs legacy response: {other:?}"),
        }

        let shards_done_empty_stats = br#"{"ExecuteShardsDone":{}}"#;
        match serde_json::from_slice::<DaemonResponse>(shards_done_empty_stats).unwrap() {
            DaemonResponse::ExecuteShardsDone { stats } => {
                assert_eq!(stats, RemoteTraceStats::default());
            }
            other => panic!("unexpected ExecuteShardsDone response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn execute_remote_pipeline_populates_trace_stats_on_miss_hit_and_bwob() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, InputFile, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::ReceiverStream;
        use tonic::transport::server::TcpIncoming;

        let dir = tempfile::tempdir().unwrap();
        let cas_blobs: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));

        // Large enough (> MAX_INLINE_INPUT_FILE_BYTES) to exercise FindMissingBlobs + UploadBlob.
        let src_bytes = vec![b'a'; MAX_INLINE_INPUT_FILE_BYTES + 64];
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
        let src_path = dir.path().join("lib.rs");
        std::fs::write(&src_path, &src_bytes).unwrap();

        let dep_bytes = b"libfoo.d: src/lib.rs\n".to_vec();
        let dep_digest = blake3::hash(&dep_bytes).to_hex().to_string();
        cas_blobs
            .lock()
            .unwrap()
            .insert(dep_digest.clone(), dep_bytes.clone());

        let rlib_bytes = vec![b'r'; 2048];
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        let rmeta_bytes = vec![b'm'; 512];
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();

        let action_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "out/libfoo.d".to_string(),
                    digest: dep_digest.clone(),
                    size_bytes: dep_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "out/libfoo.rlib".to_string(),
                    digest: rlib_digest.clone(),
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "out/libfoo.rmeta".to_string(),
                    digest: rmeta_digest.clone(),
                    size_bytes: rmeta_bytes.len() as u64,
                    is_executable: false,
                },
                // Duplicate skipped digest must not be double-counted in bwob_bytes_avoided.
                OutputFile {
                    rel_path: "out/libfoo_dup.rmeta".to_string(),
                    digest: rmeta_digest.clone(),
                    size_bytes: rmeta_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        struct TraceMockCas {
            blobs: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
        }

        #[tonic::async_trait]
        impl CasService for TraceMockCas {
            async fn find_missing_blobs(
                &self,
                request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                let req = request.into_inner();
                let map = self.blobs.lock().unwrap();
                let missing = req
                    .digests
                    .into_iter()
                    .filter(|d| !map.contains_key(d))
                    .collect();
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: missing,
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut bytes = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    if digest.is_empty() {
                        digest = chunk.digest;
                    }
                    let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                        .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                    bytes.extend_from_slice(&raw);
                }
                let committed = bytes.len() as u64;
                self.blobs.lock().unwrap().insert(digest.clone(), bytes);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: committed,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("use upload_blob"))
            }

            type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let req = request.into_inner();
                let data = self
                    .blobs
                    .lock()
                    .unwrap()
                    .get(&req.digest)
                    .cloned()
                    .ok_or_else(|| tonic::Status::not_found(req.digest.clone()))?;
                let chunks = encode_blob_chunks(&req.digest, &data)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    for chunk in chunks {
                        let _ = tx.send(Ok(chunk)).await;
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            type BatchDownloadBlobsStream =
                ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        #[derive(Clone, Copy)]
        enum MockExecMode {
            Miss,
            GarHit,
            ExecuteStreamAcHit,
        }

        struct TraceMockExec {
            mode: Arc<std::sync::Mutex<MockExecMode>>,
            result: ActionResult,
        }

        #[tonic::async_trait]
        impl ExecutionService for TraceMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                let mode = *self.mode.lock().unwrap();
                match mode {
                    MockExecMode::GarHit => Ok(tonic::Response::new(GetActionResultResponse {
                        hit: true,
                        result: Some(self.result.clone()),
                        inline_blobs: Vec::new(),
                    })),
                    MockExecMode::Miss | MockExecMode::ExecuteStreamAcHit => {
                        Ok(tonic::Response::new(GetActionResultResponse {
                            hit: false,
                            result: None,
                            inline_blobs: Vec::new(),
                        }))
                    }
                }
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream = ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                let mode = *self.mode.lock().unwrap();
                let res = self.result.clone();
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    match mode {
                        MockExecMode::Miss => {
                            let _ = tx
                                .send(Ok(ExecuteEvent {
                                    event: Some(execute_event::Event::AcceptedJobId(
                                        "job-1".to_string(),
                                    )),
                                    inline_blobs: Vec::new(),
                                    slow_spillover: false,
                                    remote_duration_ms: 0,
                                    is_sharded: false,
                                    was_sharded: false,
                                    executed_speed_score: 0.0,
                                    direct_blob_hints: Vec::new(),
                                }))
                                .await;
                            let _ = tx
                                .send(Ok(ExecuteEvent {
                                    event: Some(execute_event::Event::Completed(res)),
                                    inline_blobs: Vec::new(),
                                    slow_spillover: false,
                                    remote_duration_ms: 42,
                                    is_sharded: false,
                                    was_sharded: false,
                                    executed_speed_score: 1.0,
                                    direct_blob_hints: Vec::new(),
                                }))
                                .await;
                        }
                        MockExecMode::ExecuteStreamAcHit => {
                            let _ = tx
                                .send(Ok(ExecuteEvent {
                                    event: Some(execute_event::Event::Completed(res)),
                                    inline_blobs: Vec::new(),
                                    slow_spillover: false,
                                    remote_duration_ms: 0,
                                    is_sharded: false,
                                    was_sharded: false,
                                    executed_speed_score: 0.0,
                                    direct_blob_hints: Vec::new(),
                                }))
                                .await;
                        }
                        MockExecMode::GarHit => panic!("execute should not be called on GAR hit"),
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let mode = Arc::new(std::sync::Mutex::new(MockExecMode::Miss));
        let mock_cas = TraceMockCas {
            blobs: Arc::clone(&cas_blobs),
        };
        let mock_exec = TraceMockExec {
            mode: Arc::clone(&mode),
            result: action_result.clone(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let state = make_daemon_state_for_test(dir.path());
        let mut req = make_client_test_request("1.88.0", false);
        req.omit_output_blobs = true;
        req.input_manifest = vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest.clone(),
            symlink_target: String::new(),
        }];
        let mut input_paths = HashMap::new();
        input_paths.insert(src_digest, src_path);
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();
        let action_key = compute_action_key(&req);
        let expected_bwob_avoided = (rlib_bytes.len() + rmeta_bytes.len()) as u64;

        // 1. Remote miss with non-inline upload + BwoB skipped outputs.
        match execute_remote_pipeline(
            &state,
            &coord_url,
            req.clone(),
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await
        {
            RemotePipelineOutcome::Completed {
                from_action_cache,
                stats,
                ..
            } => {
                assert!(!from_action_cache);
                assert!(!stats.from_action_cache);
                assert_eq!(stats.bytes_uploaded, src_bytes.len() as u64);
                assert_eq!(stats.bytes_downloaded, dep_bytes.len() as u64);
                assert_eq!(stats.bwob_bytes_avoided, expected_bwob_avoided);
                assert_eq!(stats.output_files, 4);
                assert_eq!(stats.remote_exec_ms, 42);
                assert!(!stats.was_sharded);
            }
            other => panic!("expected Completed on miss, got {other:?}"),
        }

        // 2. GetActionResult cache hit with BwoB skipped outputs (fresh daemon state so
        //    the large input is not skipped as known and Step 2 GetActionResult runs).
        *mode.lock().unwrap() = MockExecMode::GarHit;
        let state_gar = make_daemon_state_for_test(dir.path());
        match execute_remote_pipeline(
            &state_gar,
            &coord_url,
            req.clone(),
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await
        {
            RemotePipelineOutcome::Completed {
                from_action_cache,
                stats,
                ..
            } => {
                assert!(from_action_cache);
                assert!(stats.from_action_cache);
                assert_eq!(stats.bytes_uploaded, 0);
                assert_eq!(stats.bytes_downloaded, dep_bytes.len() as u64);
                assert_eq!(stats.bwob_bytes_avoided, expected_bwob_avoided);
                assert_eq!(stats.output_files, 4);
                assert_eq!(stats.remote_exec_ms, 0);
            }
            other => panic!("expected Completed on GAR hit, got {other:?}"),
        }

        // 3. Execute-stream action cache hit (no AcceptedJobId, remote_duration_ms == 0).
        *mode.lock().unwrap() = MockExecMode::ExecuteStreamAcHit;
        match execute_remote_pipeline(
            &state,
            &coord_url,
            req,
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await
        {
            RemotePipelineOutcome::Completed {
                from_action_cache,
                stats,
                ..
            } => {
                assert!(from_action_cache);
                assert!(stats.from_action_cache);
                assert_eq!(stats.bytes_uploaded, 0);
                assert_eq!(stats.bytes_downloaded, dep_bytes.len() as u64);
                assert_eq!(stats.bwob_bytes_avoided, expected_bwob_avoided);
                assert_eq!(stats.remote_exec_ms, 0);
            }
            other => panic!("expected Completed on Execute-stream AC hit, got {other:?}"),
        }

        server_task.abort();
    }

    #[tokio::test]
    async fn cas_channel_pool_round_robins_and_evicts_independently_of_main_channel() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            BlobChunk, FindMissingBlobsResponse, RenewSessionLeaseRequest,
            RenewSessionLeaseResponse, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct PoolMockCas;

        #[tonic::async_trait]
        impl CasService for PoolMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
                Ok(tonic::Response::new(RenewSessionLeaseResponse { ttl_secs: 60 }))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Ok(tonic::Response::new(
                    crate::proto::ReleaseSessionLeaseResponse {},
                ))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut state = make_daemon_state_for_test(dir.path());
        Arc::get_mut(&mut state).unwrap().cas_pool_size = 3;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(PoolMockCas))
                .serve_with_incoming(incoming)
                .await;
        });

        let (main_gen, main_ch) = state.get_or_connect_channel(&coord_url).await.unwrap();
        let lease_client = CasServiceClient::new(main_ch);
        let session_id = state
            .ensure_session_lease(&coord_url, main_gen, &lease_client)
            .await;
        assert!(!session_id.is_empty());

        let pool = state.get_or_connect_cas_pool(&coord_url).await.unwrap();
        assert_eq!(pool.channels.len(), 3);
        assert_ne!(pool.channel_gen, main_gen);
        let pool_cached = state.get_or_connect_cas_pool(&coord_url).await.unwrap();
        assert!(Arc::ptr_eq(&pool, &pool_cached));

        // next_client round-robins across all 3 pool channels and executes RPCs cleanly.
        assert_eq!(pool.next_idx.load(Ordering::Relaxed), 0);
        for expected_next in 1..=4usize {
            let mut client = pool.next_client();
            assert_eq!(pool.next_idx.load(Ordering::Relaxed), expected_next);
            client
                .find_missing_blobs(FindMissingBlobsRequest {
                    digests: Vec::new(),
                    crates_io_hints: Vec::new(),
                    session_id: session_id.clone(),
                })
                .await
                .unwrap();
        }

        // Seed batch_cas_unsupported + known_remote_digests for this coordinator.
        state.mark_remote_digests_known(&coord_url, std::iter::once("deadbeef".to_string()));
        state
            .batch_cas_unsupported
            .lock()
            .unwrap()
            .insert(coord_url.clone(), pool.channel_gen);

        let key = state.channel_cache_key(&coord_url);

        // Wrong generation is a no-op.
        state
            .evict_cas_pool(&coord_url, pool.channel_gen + 99)
            .await;
        assert!(state.cas_channels.lock().await.contains_key(&key));
        assert!(state.is_remote_digest_known(&coord_url, "deadbeef"));
        assert_eq!(
            state
                .batch_cas_unsupported
                .lock()
                .unwrap()
                .get(&coord_url)
                .copied(),
            Some(pool.channel_gen)
        );

        // Matching evict_cas_pool clears pool, batch_cas_unsupported, and known_remote_digests
        // WITHOUT evicting self.channels or invalidating the main session lease.
        state.evict_cas_pool(&coord_url, pool.channel_gen).await;
        assert!(!state.cas_channels.lock().await.contains_key(&key));
        assert!(!state.is_remote_digest_known(&coord_url, "deadbeef"));
        assert!(!state.batch_cas_unsupported.lock().unwrap().contains_key(&coord_url));
        assert_eq!(
            state.channels.lock().await.get(&key).map(|(g, _)| *g),
            Some(main_gen)
        );
        assert_eq!(
            state
                .session_leases
                .lock()
                .await
                .get(&coord_url)
                .map(|l| l.session_id.as_str()),
            Some(session_id.as_str())
        );

        // Reconnect pool, then evict main channel -> evict_channel evicts cas_channels too.
        let pool2 = state.get_or_connect_cas_pool(&coord_url).await.unwrap();
        assert_ne!(pool2.channel_gen, pool.channel_gen);
        state.evict_channel(&coord_url, main_gen).await;
        assert!(!state.channels.lock().await.contains_key(&key));
        assert!(!state.cas_channels.lock().await.contains_key(&key));

        server_task.abort();
    }

    #[tokio::test]
    async fn upload_missing_blobs_streams_large_file_over_8mib_without_batch_buffering() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            BlobChunk, FindMissingBlobsResponse, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone, Debug)]
        struct RecordedChunkMeta {
            digest: String,
            total_size: u64,
            offset: u64,
            raw_len: u32,
            session_id: String,
        }

        #[derive(Clone)]
        struct StreamingUploadMockCas {
            batch_calls: Arc<AtomicUsize>,
            upload_calls: Arc<AtomicUsize>,
            recorded_chunks: Arc<std::sync::Mutex<Vec<RecordedChunkMeta>>>,
            reconstructed: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
        }

        #[tonic::async_trait]
        impl CasService for StreamingUploadMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut total = 0u64;
                let mut buf = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    self.recorded_chunks.lock().unwrap().push(RecordedChunkMeta {
                        digest: chunk.digest.clone(),
                        total_size: chunk.total_size,
                        offset: chunk.offset,
                        raw_len: chunk.raw_len,
                        session_id: chunk.session_id.clone(),
                    });
                    if digest.is_empty() {
                        digest = chunk.digest;
                        total = chunk.total_size;
                    }
                    let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                        .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                    buf.extend_from_slice(&raw);
                }
                self.reconstructed
                    .lock()
                    .unwrap()
                    .insert(digest.clone(), buf);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: total,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                self.batch_calls.fetch_add(1, Ordering::SeqCst);
                Err(tonic::Status::internal(
                    "BatchUploadBlobs must not be called for > 8 MiB files",
                ))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let batch_calls = Arc::new(AtomicUsize::new(0));
        let upload_calls = Arc::new(AtomicUsize::new(0));
        let recorded_chunks = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reconstructed = Arc::new(std::sync::Mutex::new(HashMap::new()));

        let mock_cas = StreamingUploadMockCas {
            batch_calls: Arc::clone(&batch_calls),
            upload_calls: Arc::clone(&upload_calls),
            recorded_chunks: Arc::clone(&recorded_chunks),
            reconstructed: Arc::clone(&reconstructed),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let payload: Vec<u8> = (0..(9 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
        let digest = blake3::hash(&payload).to_hex().to_string();
        let file_path = dir.path().join("large_9mib.bin");
        std::fs::write(&file_path, &payload).unwrap();

        let mut input_paths = HashMap::new();
        input_paths.insert(digest.clone(), file_path);
        let empty_specs = HashMap::new();

        let pool = state.get_or_connect_cas_pool(&coord_url).await.unwrap();
        let uploaded_bytes = upload_missing_blobs_from_paths(
            &state,
            &coord_url,
            &pool,
            &input_paths,
            &empty_specs,
            std::slice::from_ref(&digest),
            "test-session-123",
            UploadPriority::Foreground,
        )
        .await
        .map_err(|e| match e {
            UploadError::Transport(s) => anyhow::anyhow!("transport: {s}"),
            UploadError::Other(s) => anyhow::anyhow!("other: {s}"),
        })
        .unwrap();

        assert_eq!(uploaded_bytes, payload.len() as u64);
        assert_eq!(batch_calls.load(Ordering::SeqCst), 0);
        assert_eq!(upload_calls.load(Ordering::SeqCst), 1);

        let chunks = recorded_chunks.lock().unwrap();
        assert!(chunks.len() > 1, "9 MiB upload should span multiple chunks");
        assert_eq!(chunks[0].digest, digest);
        assert_eq!(chunks[0].total_size, payload.len() as u64);
        assert_eq!(chunks[0].session_id, "test-session-123");
        let mut expected_offset = 0u64;
        for (idx, meta) in chunks.iter().enumerate() {
            assert_eq!(meta.offset, expected_offset);
            assert!(meta.raw_len > 0);
            if idx > 0 {
                assert!(meta.digest.is_empty());
                assert_eq!(meta.total_size, 0);
                assert!(meta.session_id.is_empty());
            }
            expected_offset += meta.raw_len as u64;
        }
        assert_eq!(expected_offset, payload.len() as u64);

        let stored = reconstructed.lock().unwrap();
        let bytes = stored.get(&digest).expect("uploaded blob recorded");
        assert_eq!(bytes.len(), payload.len());
        assert_eq!(blake3::hash(bytes).to_hex().as_str(), digest.as_str());

        server_task.abort();
    }

    #[test]
    fn sweep_stale_staging_files_removes_dead_pid_and_preserves_live_pid() {
        let dir = tempfile::tempdir().unwrap();
        let dead_path = dir.path().join(".mr-stage-99999999-dead");
        let live_path = dir
            .path()
            .join(format!(".mr-stage-{}-live", std::process::id()));
        let unrelated_path = dir.path().join("unrelated.rlib");

        std::fs::write(&dead_path, b"stale").unwrap();
        std::fs::write(&live_path, b"live").unwrap();
        std::fs::write(&unrelated_path, b"keep").unwrap();

        let removed = sweep_stale_staging_files(dir.path());
        assert_eq!(removed, 1);
        assert!(!dead_path.exists());
        assert!(live_path.exists());
        assert!(unrelated_path.exists());
    }

    #[test]
    fn shared_staged_tracker_unlinks_late_recording_after_guard_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path1 = dir.path().join("staged_1");
        let path2 = dir.path().join("staged_2");
        std::fs::write(&path1, b"one").unwrap();
        std::fs::write(&path2, b"two").unwrap();

        let tracker = SharedStagedTracker::new();
        let guard = StagedFilesGuard {
            tracker: tracker.clone(),
        };
        assert!(tracker.record(path1.clone()));
        drop(guard);

        assert!(!path1.exists(), "StagedFilesGuard::drop must unlink tracked files");
        assert!(
            !tracker.record(path2),
            "late record after StagedFilesGuard::drop must return false"
        );
    }

    #[tokio::test]
    async fn download_verified_blob_to_file_streams_and_cleans_up_on_digest_mismatch() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            FindMissingBlobsResponse, ReleaseSessionLeaseResponse, RenewSessionLeaseResponse,
            UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct DownloadTestCas {
            streams: Arc<HashMap<String, Vec<BlobChunk>>>,
        }

        #[tonic::async_trait]
        impl CasService for DownloadTestCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let digest = request.into_inner().digest;
                let Some(chunks) = self.streams.get(&digest).cloned() else {
                    return Err(tonic::Status::not_found(digest));
                };
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    for chunk in chunks {
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let valid_payload: Vec<u8> = (0..(CHUNK_SIZE_BYTES + 256 * 1024))
            .map(|i| (i % 251) as u8)
            .collect();
        let valid_digest = blake3::hash(&valid_payload).to_hex().to_string();
        let valid_chunks = encode_blob_chunks(&valid_digest, &valid_payload).unwrap();

        // Corrupt digest case: stream valid chunks for wrong_payload under corrupt_digest.
        let expected_bad = vec![b'A'; 64 * 1024];
        let corrupt_digest = blake3::hash(&expected_bad).to_hex().to_string();
        let wrong_payload = vec![b'B'; 64 * 1024];
        let corrupt_chunks = encode_blob_chunks(&corrupt_digest, &wrong_payload).unwrap();

        // Truncated stream case: multi-chunk payload missing final chunk.
        let trunc_payload = vec![b'C'; CHUNK_SIZE_BYTES + 4096];
        let trunc_digest = blake3::hash(&trunc_payload).to_hex().to_string();
        let mut trunc_chunks = encode_blob_chunks(&trunc_digest, &trunc_payload).unwrap();
        assert!(trunc_chunks.len() >= 2);
        trunc_chunks.pop();

        let mut streams = HashMap::new();
        streams.insert(valid_digest.clone(), valid_chunks);
        streams.insert(corrupt_digest.clone(), corrupt_chunks);
        streams.insert(trunc_digest.clone(), trunc_chunks);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let mock_cas = DownloadTestCas {
            streams: Arc::new(streams),
        };
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let channel = Endpoint::from_shared(coord_url)
            .unwrap()
            .connect()
            .await
            .unwrap();
        let cas_client = CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(channel))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join("staging");
        let tracker = SharedStagedTracker::new();
        let guard = StagedFilesGuard {
            tracker: tracker.clone(),
        };

        // 1. Valid multi-chunk stream writes exact bytes and registers in tracker.
        let staged_path = download_verified_blob_to_file(
            &cas_client,
            &valid_digest,
            valid_payload.len() as u64,
            &staging_dir,
            Some(&tracker),
            0,
        )
        .await
        .expect("valid download should succeed");
        assert!(
            staged_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(STAGING_FILE_PREFIX))
        );
        assert_eq!(std::fs::read(&staged_path).unwrap(), valid_payload);
        drop(guard);
        assert!(!staged_path.exists());

        // 2. Corrupt digest stream fails and leaves no temp staging files behind.
        let corrupt_res = download_verified_blob_to_file(
            &cas_client,
            &corrupt_digest,
            expected_bad.len() as u64,
            &staging_dir,
            None,
            0,
        )
        .await;
        assert!(matches!(corrupt_res, Err(OutputDownloadError::Other(_))));

        // 3. Truncated stream fails and leaves no temp staging files behind.
        let trunc_res = download_verified_blob_to_file(
            &cas_client,
            &trunc_digest,
            trunc_payload.len() as u64,
            &staging_dir,
            None,
            0,
        )
        .await;
        assert!(matches!(trunc_res, Err(OutputDownloadError::Other(_))));

        let remaining: Vec<_> = std::fs::read_dir(&staging_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            remaining.is_empty(),
            "failed downloads must unlink all staging files: {remaining:?}"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn execute_remote_with_staging_dir_delivers_file_paths_and_cleans_unclaimed_on_guard_drop()
    {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, ReleaseSessionLeaseResponse, RenewSessionLeaseResponse,
            UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct StagedMockCas {
            digest: String,
            bytes: Arc<Vec<u8>>,
        }

        #[tonic::async_trait]
        impl CasService for StagedMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let d = request.into_inner().digest;
                if d != self.digest {
                    return Err(tonic::Status::not_found(d));
                }
                let chunks = encode_blob_chunks(&self.digest, &self.bytes).unwrap();
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    for chunk in chunks {
                        let _ = tx.send(Ok(chunk)).await;
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        #[derive(Clone)]
        struct StagedMockExec {
            digest: String,
            size_bytes: u64,
        }

        #[tonic::async_trait]
        impl ExecutionService for StagedMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                let (tx, rx) = mpsc::channel(4);
                let digest = self.digest.clone();
                let size_bytes = self.size_bytes;
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs: vec![OutputFile {
                                    rel_path: "liblarge_staged.rlib".to_string(),
                                    digest,
                                    size_bytes,
                                    is_executable: false,
                                }],
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 5,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 1.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let large_bytes: Vec<u8> = (0..(320 * 1024)).map(|i| (i % 241) as u8).collect();
        let large_digest = blake3::hash(&large_bytes).to_hex().to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let mock_cas = StagedMockCas {
            digest: large_digest.clone(),
            bytes: Arc::new(large_bytes.clone()),
        };
        let mock_exec = StagedMockExec {
            digest: large_digest.clone(),
            size_bytes: large_bytes.len() as u64,
        };
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = uds_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });

        let client = DaemonClient {
            socket_path: sock_path,
        };
        let staging_dir = dir.path().join("target_staging");
        let mut req = make_client_test_request("1.88.0", false);
        req.omit_output_blobs = false;

        let outcome = client
            .execute_remote_streaming(
                &coord_url,
                &req,
                &HashMap::new(),
                &HashMap::new(),
                &HashMap::new(),
                false,
                None,
                None,
                Some(&staging_dir),
            )
            .await
            .unwrap();

        let (staged_path, guard) = match outcome {
            RemoteDaemonOutcome::Completed {
                result,
                output_blobs,
                staged_output_files,
                uds_claim_guard,
                ..
            } => {
                assert_eq!(result.exit_code, 0);
                assert!(
                    !output_blobs.contains_key(&large_digest),
                    "large CAS output must not be buffered in output_blobs when staged"
                );
                let path = staged_output_files
                    .get(&large_digest)
                    .expect("staged_output_files should contain large output")
                    .clone();
                assert_eq!(path.parent(), Some(staging_dir.as_path()));
                assert_eq!(std::fs::read(&path).unwrap(), large_bytes);
                let guard = uds_claim_guard.expect("uds_claim_guard should be present");
                (path, guard)
            }
            other => panic!("expected Completed, got {other:?}"),
        };

        assert!(staged_path.exists());
        drop(guard);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while staged_path.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "unclaimed staged file was not unlinked after dropping UdsClaimGuard"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        accept_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn hydrate_targets_via_cas_streams_batch_and_fallback_with_zero_leaked_staging_files() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            FindMissingBlobsResponse, ReleaseSessionLeaseResponse, RenewSessionLeaseResponse,
            UploadBlobResponse,
        };
        use crate::stub::{StubArtifactKind, write_stub_atomic};
        use std::sync::atomic::AtomicU8;
        use std::time::{Duration as StdDuration, SystemTime};
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        const MODE_NORMAL: u8 = 0;
        const MODE_CORRUPT_CHUNK: u8 = 1;
        const MODE_MID_BLOB_EOF: u8 = 2;

        #[derive(Clone)]
        struct StreamingHydrateMockCas {
            blobs: Arc<HashMap<String, Vec<u8>>>,
            mode: Arc<AtomicU8>,
        }

        #[tonic::async_trait]
        impl CasService for StreamingHydrateMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let digest = request.into_inner().digest;
                let Some(bytes) = self.blobs.get(&digest) else {
                    return Err(tonic::Status::not_found(digest));
                };
                let chunks = encode_blob_chunks(&digest, bytes)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    for c in chunks {
                        let _ = tx.send(Ok(c)).await;
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                let digests = request.into_inner().digests;
                let mode = self.mode.load(Ordering::Acquire);
                let blobs = Arc::clone(&self.blobs);
                let (tx, rx) = mpsc::channel(16);
                tokio::spawn(async move {
                    for digest in digests {
                        let Some(bytes) = blobs.get(&digest) else {
                            let _ = tx
                                .send(Ok(BatchDownloadBlobEvent {
                                    event: Some(
                                        batch_download_blob_event::Event::NotFoundDigest(digest),
                                    ),
                                }))
                                .await;
                            continue;
                        };
                        let mut chunks = encode_blob_chunks(&digest, bytes).unwrap();
                        if mode == MODE_CORRUPT_CHUNK {
                            if let Some(first) = chunks.first_mut() {
                                first.zstd_data = vec![0xff, 0x00, 0xaa, 0x55];
                            }
                            let _ = tx
                                .send(Ok(BatchDownloadBlobEvent {
                                    event: Some(batch_download_blob_event::Event::Chunk(
                                        chunks.remove(0),
                                    )),
                                }))
                                .await;
                            break;
                        }
                        if mode == MODE_MID_BLOB_EOF {
                            if let Some(first) = chunks.into_iter().next() {
                                let _ = tx
                                    .send(Ok(BatchDownloadBlobEvent {
                                        event: Some(batch_download_blob_event::Event::Chunk(first)),
                                    }))
                                    .await;
                            }
                            break;
                        }
                        for c in chunks {
                            let _ = tx
                                .send(Ok(BatchDownloadBlobEvent {
                                    event: Some(batch_download_blob_event::Event::Chunk(c)),
                                }))
                                .await;
                        }
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let big_len = CHUNK_SIZE_BYTES + 256 * 1024;
        let big_bytes: Vec<u8> = (0..big_len).map(|i| (i % 251) as u8).collect();
        let big_digest = blake3::hash(&big_bytes).to_hex().to_string();

        let shared_bytes = b"shared-streaming-hydration-proc-macro-bytes".to_vec();
        let shared_digest = blake3::hash(&shared_bytes).to_hex().to_string();

        let mut blob_map = HashMap::new();
        blob_map.insert(big_digest.clone(), big_bytes.clone());
        blob_map.insert(shared_digest.clone(), shared_bytes.clone());

        let mode = Arc::new(AtomicU8::new(MODE_NORMAL));
        let mock_cas = StreamingHydrateMockCas {
            blobs: Arc::new(blob_map),
            mode: Arc::clone(&mode),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let channel = Endpoint::from_shared(coord_url)
            .unwrap()
            .connect()
            .await
            .unwrap();
        let cas_pool = CasChannelPool::from_single_channel(
            1,
            crate::transport::wrap_unauthenticated_channel(channel),
        );

        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join("staging");
        let tracker = SharedStagedTracker::new();
        let _guard = StagedFilesGuard {
            tracker: tracker.clone(),
        };

        let t_base = SystemTime::UNIX_EPOCH + StdDuration::from_secs(1_700_000_000);
        let t1 = t_base + StdDuration::from_secs(11);
        let t2 = t_base + StdDuration::from_secs(22);
        let t3 = t_base + StdDuration::from_secs(33);

        let big_meta = StubMetadata {
            digest: big_digest.clone(),
            size_bytes: big_bytes.len() as u64,
            is_executable: false,
            artifact_kind: StubArtifactKind::Rlib,
            linked_glibc: None,
        };
        let shared_meta = StubMetadata {
            digest: shared_digest.clone(),
            size_bytes: shared_bytes.len() as u64,
            is_executable: true,
            artifact_kind: StubArtifactKind::So,
            linked_glibc: None,
        };

        let make_stub = |name: &str, meta: &StubMetadata, mtime: SystemTime| {
            let p = dir.path().join(name);
            write_stub_atomic(&p, meta).unwrap();
            let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.set_times(std::fs::FileTimes::new().set_modified(mtime))
                .unwrap();
            p
        };

        let assert_no_staging_files = |staging: &Path| {
            let entries: Vec<_> = std::fs::read_dir(staging)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with(STAGING_FILE_PREFIX))
                })
                .collect();
            assert!(
                entries.is_empty(),
                "expected zero staging files remaining, found {entries:?}"
            );
        };

        // 1. BatchDownloadBlobs happy path across >1 MiB stub and two stubs sharing one digest.
        let p_big_batch = make_stub("batch_big.rlib", &big_meta, t1);
        let p_s1_batch = make_stub("batch_s1.so", &shared_meta, t2);
        let p_s2_batch = make_stub("batch_s2.so", &shared_meta, t3);
        let batch_targets = vec![
            HydrateTarget {
                path: p_big_batch.clone(),
                stub: big_meta.clone(),
            },
            HydrateTarget {
                path: p_s1_batch.clone(),
                stub: shared_meta.clone(),
            },
            HydrateTarget {
                path: p_s2_batch.clone(),
                stub: shared_meta.clone(),
            },
        ];
        let (batch_outcome, batch_unsup) = hydrate_targets_via_cas(
            &cas_pool,
            false,
            &staging_dir,
            Some(&tracker),
            &batch_targets,
            0,
        )
        .await
        .unwrap();
        assert!(!batch_unsup);
        assert_eq!(
            batch_outcome,
            HydrateOutcome::Ok {
                hydrated_count: 3,
                hydrated_bytes: (big_bytes.len() + shared_bytes.len() * 2) as u64,
            }
        );
        assert_eq!(std::fs::read(&p_big_batch).unwrap(), big_bytes);
        assert_eq!(std::fs::read(&p_s1_batch).unwrap(), shared_bytes);
        assert_eq!(std::fs::read(&p_s2_batch).unwrap(), shared_bytes);
        assert_eq!(std::fs::metadata(&p_big_batch).unwrap().modified().unwrap(), t1);
        assert_eq!(std::fs::metadata(&p_s1_batch).unwrap().modified().unwrap(), t2);
        assert_eq!(std::fs::metadata(&p_s2_batch).unwrap().modified().unwrap(), t3);
        assert_no_staging_files(&staging_dir);

        // 2. DownloadBlob fallback path (batch_unsupported = true).
        let p_big_fb = make_stub("fb_big.rlib", &big_meta, t1);
        let p_s1_fb = make_stub("fb_s1.so", &shared_meta, t2);
        let p_s2_fb = make_stub("fb_s2.so", &shared_meta, t3);
        let fb_targets = vec![
            HydrateTarget {
                path: p_big_fb.clone(),
                stub: big_meta.clone(),
            },
            HydrateTarget {
                path: p_s1_fb.clone(),
                stub: shared_meta.clone(),
            },
            HydrateTarget {
                path: p_s2_fb.clone(),
                stub: shared_meta.clone(),
            },
        ];
        let (fb_outcome, fb_unsup) = hydrate_targets_via_cas(
            &cas_pool,
            true,
            &staging_dir,
            Some(&tracker),
            &fb_targets,
            0,
        )
        .await
        .unwrap();
        assert!(!fb_unsup);
        assert_eq!(
            fb_outcome,
            HydrateOutcome::Ok {
                hydrated_count: 3,
                hydrated_bytes: (big_bytes.len() + shared_bytes.len() * 2) as u64,
            }
        );
        assert_eq!(std::fs::read(&p_big_fb).unwrap(), big_bytes);
        assert_eq!(std::fs::read(&p_s1_fb).unwrap(), shared_bytes);
        assert_eq!(std::fs::read(&p_s2_fb).unwrap(), shared_bytes);
        assert_eq!(std::fs::metadata(&p_big_fb).unwrap().modified().unwrap(), t1);
        assert_eq!(std::fs::metadata(&p_s1_fb).unwrap().modified().unwrap(), t2);
        assert_eq!(std::fs::metadata(&p_s2_fb).unwrap().modified().unwrap(), t3);
        assert_no_staging_files(&staging_dir);

        // 3. Corrupt chunk on BatchDownloadBlobs surfaces writer error and leaks zero staging files.
        mode.store(MODE_CORRUPT_CHUNK, Ordering::Release);
        let p_corrupt = make_stub("corrupt_big.rlib", &big_meta, t1);
        let corrupt_res = hydrate_targets_via_cas(
            &cas_pool,
            false,
            &staging_dir,
            Some(&tracker),
            &[HydrateTarget {
                path: p_corrupt,
                stub: big_meta.clone(),
            }],
            0,
        )
        .await;
        assert!(matches!(corrupt_res, Err(OutputDownloadError::Other(_))));
        assert_no_staging_files(&staging_dir);

        // 4. Mid-blob EOF on BatchDownloadBlobs surfaces error and leaks zero staging files.
        mode.store(MODE_MID_BLOB_EOF, Ordering::Release);
        let p_eof = make_stub("eof_big.rlib", &big_meta, t1);
        let eof_res = hydrate_targets_via_cas(
            &cas_pool,
            false,
            &staging_dir,
            Some(&tracker),
            &[HydrateTarget {
                path: p_eof,
                stub: big_meta,
            }],
            0,
        )
        .await;
        match eof_res {
            Err(OutputDownloadError::Other(err)) => {
                assert!(
                    err.to_string().contains("mid-blob"),
                    "unexpected error message: {err:#}"
                );
            }
            other => panic!("expected mid-blob OutputDownloadError::Other, got {other:?}"),
        }
        assert_no_staging_files(&staging_dir);

        server_task.abort();
    }

    #[tokio::test]
    async fn daemon_direct_fetch_uses_worker_hint_and_falls_back_on_error_without_evicting_coord_pool()
    {
        use crate::direct_fetch::{mint_direct_fetch_token, verify_direct_fetch_token};
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, FindMissingBlobsResponse, GetActionResultResponse,
            InputFile, OutputFile, ReleaseSessionLeaseResponse, RenewSessionLeaseResponse,
            UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct CountingMockCas {
            blobs: Arc<HashMap<String, Vec<u8>>>,
            downloads: Arc<AtomicUsize>,
            required_secret: Option<[u8; 32]>,
            worker_id: String,
        }

        #[tonic::async_trait]
        impl CasService for CountingMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type UploadBlobLiveStream =
                ReceiverStream<Result<crate::proto::UploadBlobLiveAck, tonic::Status>>;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                self.downloads.fetch_add(1, Ordering::SeqCst);
                let auth_header = request
                    .metadata()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let digest = request.into_inner().digest;

                if let Some(secret) = self.required_secret {
                    let Some(token) = auth_header
                        .as_deref()
                        .and_then(|s| s.strip_prefix("Bearer "))
                    else {
                        return Err(tonic::Status::unauthenticated("missing bearer token"));
                    };
                    if !verify_direct_fetch_token(
                        &secret,
                        &self.worker_id,
                        &digest,
                        token,
                        current_unix_secs(),
                    ) {
                        return Err(tonic::Status::unauthenticated("invalid or expired token"));
                    }
                }

                let Some(data) = self.blobs.get(&digest) else {
                    return Err(tonic::Status::not_found(digest));
                };
                let chunks = encode_blob_chunks(&digest, data).unwrap();
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    for chunk in chunks {
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream =
                ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        struct ScriptedHintExec {
            result: ActionResult,
            hints_queue: Arc<std::sync::Mutex<VecDeque<Vec<DirectBlobHint>>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for ScriptedHintExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream = ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                let hints = self
                    .hints_queue
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_default();
                let res = self.result.clone();
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::AcceptedJobId(
                                "job-direct-1".to_string(),
                            )),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 0,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(res)),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 15,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 1.0,
                            direct_blob_hints: hints,
                        }))
                        .await;
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let src_bytes = b"fn main() {}".to_vec();
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
        let src_path = dir.path().join("lib.rs");
        std::fs::write(&src_path, &src_bytes).unwrap();

        let out_bytes: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        let out_digest = blake3::hash(&out_bytes).to_hex().to_string();

        let mut blobs = HashMap::new();
        blobs.insert(out_digest.clone(), out_bytes.clone());
        let blobs = Arc::new(blobs);

        let coord_downloads = Arc::new(AtomicUsize::new(0));
        let worker_downloads = Arc::new(AtomicUsize::new(0));
        let worker_secret = [0x42u8; 32];
        let worker_id = "worker-lan-1";

        let action_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "out/libdemo.rlib".to_string(),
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

        let hints_queue = Arc::new(std::sync::Mutex::new(VecDeque::new()));

        let coord_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", coord_listener.local_addr().unwrap());
        let coord_incoming = TcpIncoming::from(coord_listener).with_nodelay(Some(true));
        let coord_cas = CountingMockCas {
            blobs: Arc::clone(&blobs),
            downloads: Arc::clone(&coord_downloads),
            required_secret: None,
            worker_id: String::new(),
        };
        let coord_exec = ScriptedHintExec {
            result: action_result,
            hints_queue: Arc::clone(&hints_queue),
        };
        let coord_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(coord_cas))
                .add_service(ExecutionServiceServer::new(coord_exec))
                .serve_with_incoming(coord_incoming)
                .await
                .unwrap();
        });

        let worker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let worker_url = format!("http://{}", worker_listener.local_addr().unwrap());
        let worker_incoming = TcpIncoming::from(worker_listener).with_nodelay(Some(true));
        let worker_cas = CountingMockCas {
            blobs: Arc::clone(&blobs),
            downloads: Arc::clone(&worker_downloads),
            required_secret: Some(worker_secret),
            worker_id: worker_id.to_string(),
        };
        let worker_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(worker_cas))
                .serve_with_incoming(worker_incoming)
                .await
                .unwrap();
        });

        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_url = format!("http://{}", closed_listener.local_addr().unwrap());
        drop(closed_listener);

        let mut state = make_daemon_state_for_test(dir.path());
        Arc::get_mut(&mut state).unwrap().direct_cas_pool = DirectCasPool::new(true, 150, None);

        let initial_pool = state.get_or_connect_cas_pool(&coord_url).await.unwrap();
        let initial_pool_gen = initial_pool.channel_gen;

        let mut req = make_client_test_request("1.88.0", false);
        req.no_cache = true;
        req.input_manifest = vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest.clone(),
            symlink_target: String::new(),
        }];
        let mut input_paths = HashMap::new();
        input_paths.insert(src_digest, src_path);
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();
        let action_key = compute_action_key(&req);

        let now = current_unix_secs();
        let valid_exp = now + 120;
        let valid_token = mint_direct_fetch_token(&worker_secret, worker_id, &out_digest, valid_exp);

        // Queue hints for:
        // 1. Valid hint (buffered)
        // 2. Valid hint (staged)
        // 3. Bad token (worker rejects Unauthenticated -> fallback to Coordinator CAS)
        // 4. Unreachable closed port (fast timeout -> fallback to Coordinator CAS, staged)
        // 5. SSRF-invalid URL (ignored locally -> 0 worker dials -> Coordinator CAS)
        // 6. Expired hint timestamp (ignored locally -> 0 worker dials -> Coordinator CAS)
        {
            let mut q = hints_queue.lock().unwrap();
            q.push_back(vec![DirectBlobHint {
                digest: out_digest.clone(),
                url: format!("{worker_url}/"),
                token: valid_token.clone(),
                expires_at_unix_secs: valid_exp,
            }]);
            q.push_back(vec![DirectBlobHint {
                digest: out_digest.clone(),
                url: worker_url.clone(),
                token: valid_token.clone(),
                expires_at_unix_secs: valid_exp,
            }]);
            q.push_back(vec![DirectBlobHint {
                digest: out_digest.clone(),
                url: worker_url.clone(),
                token: format!("{valid_exp}.{}", "0".repeat(64)),
                expires_at_unix_secs: valid_exp,
            }]);
            q.push_back(vec![DirectBlobHint {
                digest: out_digest.clone(),
                url: closed_url,
                token: valid_token.clone(),
                expires_at_unix_secs: valid_exp,
            }]);
            q.push_back(vec![DirectBlobHint {
                digest: out_digest.clone(),
                url: "http://user:pass@127.0.0.1:9999".to_string(),
                token: valid_token.clone(),
                expires_at_unix_secs: valid_exp,
            }]);
            q.push_back(vec![DirectBlobHint {
                digest: out_digest.clone(),
                url: worker_url.clone(),
                token: valid_token,
                expires_at_unix_secs: now.saturating_sub(1),
            }]);
        }

        // (a1) Valid hint in buffered mode -> fetched from worker, 0 Coordinator DownloadBlob calls.
        match execute_remote_pipeline(
            &state,
            &coord_url,
            req.clone(),
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await
        {
            RemotePipelineOutcome::Completed { output_blobs, .. } => {
                assert_eq!(output_blobs.get(&out_digest), Some(&out_bytes));
            }
            other => panic!("expected Completed on buffered direct fetch, got {other:?}"),
        }
        assert_eq!(worker_downloads.load(Ordering::SeqCst), 1);
        assert_eq!(coord_downloads.load(Ordering::SeqCst), 0);
        assert!(
            state
                .direct_cas_pool
                .channels
                .lock()
                .await
                .contains_key(&worker_url)
        );

        // (a2) Valid hint in staged mode -> fetched from worker via cached channel, 0 Coordinator calls.
        let staging_dir = dir.path().join("staging");
        let tracker = SharedStagedTracker::new();
        let _staged_guard = StagedFilesGuard {
            tracker: tracker.clone(),
        };
        match execute_remote_pipeline(
            &state,
            &coord_url,
            req.clone(),
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            Some((&staging_dir, &tracker)),
        )
        .await
        {
            RemotePipelineOutcome::Completed {
                staged_output_files,
                ..
            } => {
                let staged_path = staged_output_files.get(&out_digest).unwrap();
                assert_eq!(std::fs::read(staged_path).unwrap(), out_bytes);
            }
            other => panic!("expected Completed on staged direct fetch, got {other:?}"),
        }
        assert_eq!(worker_downloads.load(Ordering::SeqCst), 2);
        assert_eq!(coord_downloads.load(Ordering::SeqCst), 0);

        // (b1) Bad token -> worker rejects Unauthenticated, channel evicted, falls back to Coordinator CAS
        //      without evicting Coordinator's cas_pool.
        match execute_remote_pipeline(
            &state,
            &coord_url,
            req.clone(),
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await
        {
            RemotePipelineOutcome::Completed { output_blobs, .. } => {
                assert_eq!(output_blobs.get(&out_digest), Some(&out_bytes));
            }
            other => panic!("expected Completed on bad-token fallback, got {other:?}"),
        }
        assert_eq!(worker_downloads.load(Ordering::SeqCst), 3);
        assert_eq!(coord_downloads.load(Ordering::SeqCst), 1);
        assert!(
            !state
                .direct_cas_pool
                .channels
                .lock()
                .await
                .contains_key(&worker_url),
            "failing direct worker channel must be evicted"
        );
        assert_eq!(
            state
                .get_or_connect_cas_pool(&coord_url)
                .await
                .unwrap()
                .channel_gen,
            initial_pool_gen,
            "Coordinator CAS pool must NOT be evicted on direct fetch fallback"
        );

        // (b2) Unreachable port in staged mode -> fast fallback to Coordinator CAS, Coordinator pool intact.
        match execute_remote_pipeline(
            &state,
            &coord_url,
            req.clone(),
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            Some((&staging_dir, &tracker)),
        )
        .await
        {
            RemotePipelineOutcome::Completed {
                staged_output_files,
                ..
            } => {
                let staged_path = staged_output_files.get(&out_digest).unwrap();
                assert_eq!(std::fs::read(staged_path).unwrap(), out_bytes);
            }
            other => panic!("expected Completed on unreachable-port fallback, got {other:?}"),
        }
        assert_eq!(worker_downloads.load(Ordering::SeqCst), 3);
        assert_eq!(coord_downloads.load(Ordering::SeqCst), 2);
        assert_eq!(
            state
                .get_or_connect_cas_pool(&coord_url)
                .await
                .unwrap()
                .channel_gen,
            initial_pool_gen
        );

        // (c1) SSRF-invalid hint URL is ignored locally -> 0 worker requests, Coordinator CAS used.
        match execute_remote_pipeline(
            &state,
            &coord_url,
            req.clone(),
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await
        {
            RemotePipelineOutcome::Completed { output_blobs, .. } => {
                assert_eq!(output_blobs.get(&out_digest), Some(&out_bytes));
            }
            other => panic!("expected Completed on SSRF-invalid hint fallback, got {other:?}"),
        }
        assert_eq!(worker_downloads.load(Ordering::SeqCst), 3);
        assert_eq!(coord_downloads.load(Ordering::SeqCst), 3);

        // (c2) Expired hint timestamp is ignored locally -> 0 worker requests, Coordinator CAS used.
        match execute_remote_pipeline(
            &state,
            &coord_url,
            req,
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await
        {
            RemotePipelineOutcome::Completed { output_blobs, .. } => {
                assert_eq!(output_blobs.get(&out_digest), Some(&out_bytes));
            }
            other => panic!("expected Completed on expired hint fallback, got {other:?}"),
        }
        assert_eq!(worker_downloads.load(Ordering::SeqCst), 3);
        assert_eq!(coord_downloads.load(Ordering::SeqCst), 4);
        assert_eq!(
            state
                .get_or_connect_cas_pool(&coord_url)
                .await
                .unwrap()
                .channel_gen,
            initial_pool_gen
        );

        coord_task.abort();
        worker_task.abort();
    }

    #[tokio::test]
    async fn execute_remote_pipeline_sets_is_linked_binary_on_get_action_result() {
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        let g235 = crate::proto::GlibcVersion {
            major: 2,
            minor: 35,
        };

        #[derive(Clone)]
        struct GarRecordingExec {
            recorded_get_action_results: Arc<std::sync::Mutex<Vec<GetActionResultRequest>>>,
            linked_glibc: Option<crate::proto::GlibcVersion>,
        }

        #[tonic::async_trait]
        impl crate::proto::execution_service_server::ExecutionService for GarRecordingExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetActionResultResponse>, tonic::Status> {
                self.recorded_get_action_results
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                Ok(tonic::Response::new(crate::proto::GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteEvent, tonic::Status>,
            >;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                let (tx, rx) = mpsc::channel(4);
                let linked_glibc = self.linked_glibc;
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(crate::proto::ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 1,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteShardsEvent, tonic::Status>,
            >;

            async fn execute_shards(
                &self,
                _request: tonic::Request<crate::proto::ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let recorded_get_action_results = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock_exec = GarRecordingExec {
            recorded_get_action_results: Arc::clone(&recorded_get_action_results),
            linked_glibc: Some(g235),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(crate::proto::cas_service_server::CasServiceServer::new(
                    MockCoordCas,
                ))
                .add_service(
                    crate::proto::execution_service_server::ExecutionServiceServer::new(mock_exec),
                )
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());

        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();

        let cases = [
            (b'a', "bin", crate::proto::LinkMode::ClientVirtualSysroot, true),
            (b'b', "rlib", crate::proto::LinkMode::None, false),
            (
                b'c',
                "proc-macro",
                crate::proto::LinkMode::ClientVirtualSysroot,
                false,
            ),
        ];

        for (idx, (fill, crate_type, link_mode, expected_is_linked_binary)) in
            cases.into_iter().enumerate()
        {
            // Distinct input > MAX_INLINE_INPUT_FILE_BYTES per case so known-remote cache
            // does not skip non_inlined_digests and bypass GetActionResult.
            let big_bytes = vec![fill; MAX_INLINE_INPUT_FILE_BYTES + 64];
            let big_digest = blake3::hash(&big_bytes).to_hex().to_string();
            let big_path = dir.path().join(format!("big_{idx}.rlib"));
            std::fs::write(&big_path, &big_bytes).unwrap();
            let mut input_paths = HashMap::new();
            input_paths.insert(big_digest.clone(), big_path);
            let manifest = vec![crate::proto::InputFile {
                canonical_path: "deps/libbig.rlib".to_string(),
                kind: crate::proto::InputKind::Regular as i32,
                is_executable: false,
                digest: big_digest,
                symlink_target: String::new(),
            }];

            let mut req = make_client_test_request("1.88.0", false);
            req.link_mode = link_mode as i32;
            req.client_glibc = Some(g235);
            req.input_manifest = manifest;
            req.normalized_args = vec![
                "--crate-name".to_string(),
                "demo_crate".to_string(),
                "--crate-type".to_string(),
                crate_type.to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ];
            let action_key = crate::action_key::compute_action_key(&req);
            let out = execute_remote_pipeline(
                &state,
                &coord_url,
                req,
                &action_key,
                &input_paths,
                &empty_specs,
                &empty_stubs,
                None,
                None,
                None,
            )
            .await;
            assert!(
                matches!(out, RemotePipelineOutcome::Completed { .. }),
                "expected Completed for {crate_type}, got {out:?}"
            );

            let recorded = recorded_get_action_results.lock().unwrap();
            assert_eq!(
                recorded.len(),
                idx + 1,
                "expected GetActionResult for case {idx} ({crate_type})"
            );
            assert_eq!(
                recorded[idx].is_linked_binary, expected_is_linked_binary,
                "unexpected GetActionResultRequest.is_linked_binary for {crate_type} ({link_mode:?})"
            );
        }

        server_task.abort();
    }

    #[tokio::test]
    async fn coordinator_rtt_ewma_and_preferred_zstd_level() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = Arc::try_unwrap(make_daemon_state_for_test(dir.path())).ok().unwrap();
        let coord = "http://coord.example:9876";

        // No RTT recorded yet -> threshold gating yields 0.
        assert_eq!(state.preferred_download_zstd_level(coord), 0);

        // Non-finite and negative samples are ignored.
        state.record_coordinator_rtt(coord, f64::NAN);
        state.record_coordinator_rtt(coord, f64::INFINITY);
        state.record_coordinator_rtt(coord, -5.0);
        assert_eq!(state.preferred_download_zstd_level(coord), 0);

        // Sub-threshold LAN RTT stays 0.
        state.record_coordinator_rtt(coord, 4.0);
        assert_eq!(state.preferred_download_zstd_level(coord), 0);

        // EWMA with alpha = 0.25: 0.75 * 4.0 + 0.25 * 40.0 = 13.0 >= 10 -> level 5.
        state.record_coordinator_rtt(coord, 40.0);
        let ewma = *state
            .coordinator_rtt_ms
            .lock()
            .unwrap()
            .get(coord)
            .unwrap();
        assert!((ewma - 13.0).abs() < 1e-6, "unexpected ewma: {ewma}");
        assert_eq!(state.preferred_download_zstd_level(coord), 5);

        // Next sample 0.0 -> 0.75 * 13.0 + 0.25 * 0.0 = 9.75 < 10 -> drops back to 0.
        state.record_coordinator_rtt(coord, 0.0);
        let ewma2 = *state
            .coordinator_rtt_ms
            .lock()
            .unwrap()
            .get(coord)
            .unwrap();
        assert!((ewma2 - 9.75).abs() < 1e-6, "unexpected ewma2: {ewma2}");
        assert_eq!(state.preferred_download_zstd_level(coord), 0);

        // Samples > 60_000 ms are clamped to 60_000 ms.
        let coord_clamp = "http://clamp.example:9876";
        state.record_coordinator_rtt(coord_clamp, 999_999.0);
        assert_eq!(
            *state
                .coordinator_rtt_ms
                .lock()
                .unwrap()
                .get(coord_clamp)
                .unwrap(),
            60_000.0
        );

        // wan_rtt_threshold_ms == 0 always enables wan_zstd_level even without samples.
        state.wan_rtt_threshold_ms = 0;
        assert_eq!(
            state.preferred_download_zstd_level("http://unmeasured.example:9876"),
            5
        );

        // wan_zstd_level == 0 disables WAN zstd even when wan_rtt_threshold_ms == 0.
        state.wan_zstd_level = 0;
        assert_eq!(state.preferred_download_zstd_level(coord_clamp), 0);
        assert_eq!(
            state.preferred_download_zstd_level("http://unmeasured.example:9876"),
            0
        );
    }

    #[derive(Clone, Copy)]
    enum M8aPrepareMode {
        MissThenHit,
        IncompatibleHit,
        Unimplemented,
    }

    struct M8aMockHarness {
        coord_url: String,
        server_task: tokio::task::JoinHandle<()>,
        prepare_calls: Arc<AtomicUsize>,
        get_action_result_calls: Arc<AtomicUsize>,
        find_missing_calls: Arc<AtomicUsize>,
        upload_calls: Arc<AtomicUsize>,
        execute_calls: Arc<AtomicUsize>,
        download_levels: Arc<std::sync::Mutex<Vec<u32>>>,
    }

    async fn spawn_m8a_mock_harness(
        mode: M8aPrepareMode,
        delay_ms: u64,
        cached_result: ActionResult,
        blobs: HashMap<String, Vec<u8>>,
        find_missing_override: Vec<String>,
    ) -> M8aMockHarness {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, PrepareActionResponse, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::ReceiverStream;
        use tonic::transport::server::TcpIncoming;

        struct MockCas {
            blobs: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
            find_missing_calls: Arc<AtomicUsize>,
            upload_calls: Arc<AtomicUsize>,
            download_levels: Arc<std::sync::Mutex<Vec<u32>>>,
            find_missing_override: Vec<String>,
        }

        #[tonic::async_trait]
        impl CasService for MockCas {
            async fn find_missing_blobs(
                &self,
                request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                self.find_missing_calls.fetch_add(1, Ordering::SeqCst);
                let req = request.into_inner();
                let missing = if !self.find_missing_override.is_empty() {
                    self.find_missing_override.clone()
                } else {
                    let map = self.blobs.lock().unwrap();
                    req.digests
                        .into_iter()
                        .filter(|d| !map.contains_key(d))
                        .collect()
                };
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: missing,
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut bytes = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    if digest.is_empty() {
                        digest = chunk.digest;
                    }
                    let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                        .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                    bytes.extend_from_slice(&raw);
                }
                let committed = bytes.len() as u64;
                self.blobs.lock().unwrap().insert(digest.clone(), bytes);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: committed,
                }))
            }

            type UploadBlobLiveStream =
                ReceiverStream<Result<crate::proto::UploadBlobLiveAck, tonic::Status>>;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let req = request.into_inner();
                self.download_levels
                    .lock()
                    .unwrap()
                    .push(req.preferred_zstd_level);
                let data = self
                    .blobs
                    .lock()
                    .unwrap()
                    .get(&req.digest)
                    .cloned()
                    .ok_or_else(|| tonic::Status::not_found(req.digest.clone()))?;
                let chunks = encode_blob_chunks(&req.digest, &data)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    for chunk in chunks {
                        let _ = tx.send(Ok(chunk)).await;
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            type BatchDownloadBlobsStream =
                ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        struct MockExec {
            mode: M8aPrepareMode,
            delay_ms: u64,
            cached_result: ActionResult,
            blobs: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
            prepare_calls: Arc<AtomicUsize>,
            get_action_result_calls: Arc<AtomicUsize>,
            execute_calls: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl ExecutionService for MockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                self.get_action_result_calls.fetch_add(1, Ordering::SeqCst);
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                }))
            }

            async fn prepare_action(
                &self,
                request: tonic::Request<PrepareActionRequest>,
            ) -> Result<tonic::Response<PrepareActionResponse>, tonic::Status> {
                let call_idx = self.prepare_calls.fetch_add(1, Ordering::SeqCst);
                if self.delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
                }
                let req = request.into_inner();
                match self.mode {
                    M8aPrepareMode::Unimplemented => {
                        Err(tonic::Status::unimplemented("PrepareAction not implemented"))
                    }
                    M8aPrepareMode::IncompatibleHit => Ok(tonic::Response::new(PrepareActionResponse {
                        hit: true,
                        result: Some(self.cached_result.clone()),
                        inline_blobs: Vec::new(),
                        missing_digests: Vec::new(),
                        ac_lookup_ms: 2,
                        find_missing_ms: 0,
                    })),
                    M8aPrepareMode::MissThenHit => {
                        if call_idx == 0 {
                            let map = self.blobs.lock().unwrap();
                            let missing = req
                                .digests
                                .into_iter()
                                .filter(|d| !map.contains_key(d))
                                .collect();
                            Ok(tonic::Response::new(PrepareActionResponse {
                                hit: false,
                                result: None,
                                inline_blobs: Vec::new(),
                                missing_digests: missing,
                                ac_lookup_ms: 5,
                                find_missing_ms: 3,
                            }))
                        } else {
                            Ok(tonic::Response::new(PrepareActionResponse {
                                hit: true,
                                result: Some(self.cached_result.clone()),
                                inline_blobs: Vec::new(),
                                missing_digests: Vec::new(),
                                ac_lookup_ms: 4,
                                find_missing_ms: 0,
                            }))
                        }
                    }
                }
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            type ExecuteStream = ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.execute_calls.fetch_add(1, Ordering::SeqCst);
                let res = self.cached_result.clone();
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::AcceptedJobId(
                                "m8a-job".to_string(),
                            )),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 0,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(res)),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 10,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 1.0,
                            direct_blob_hints: Vec::new(),
                        }))
                        .await;
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let blobs_arc = Arc::new(std::sync::Mutex::new(blobs));
        let prepare_calls = Arc::new(AtomicUsize::new(0));
        let get_action_result_calls = Arc::new(AtomicUsize::new(0));
        let find_missing_calls = Arc::new(AtomicUsize::new(0));
        let upload_calls = Arc::new(AtomicUsize::new(0));
        let execute_calls = Arc::new(AtomicUsize::new(0));
        let download_levels = Arc::new(std::sync::Mutex::new(Vec::new()));

        let mock_cas = MockCas {
            blobs: Arc::clone(&blobs_arc),
            find_missing_calls: Arc::clone(&find_missing_calls),
            upload_calls: Arc::clone(&upload_calls),
            download_levels: Arc::clone(&download_levels),
            find_missing_override,
        };
        let mock_exec = MockExec {
            mode,
            delay_ms,
            cached_result,
            blobs: Arc::clone(&blobs_arc),
            prepare_calls: Arc::clone(&prepare_calls),
            get_action_result_calls: Arc::clone(&get_action_result_calls),
            execute_calls: Arc::clone(&execute_calls),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        M8aMockHarness {
            coord_url,
            server_task,
            prepare_calls,
            get_action_result_calls,
            find_missing_calls,
            upload_calls,
            execute_calls,
            download_levels,
        }
    }

    fn make_large_input_fixture(
        dir: &Path,
        name: &str,
        fill: u8,
    ) -> (ExecuteRequest, HashMap<String, PathBuf>, String) {
        use crate::proto::InputFile;

        let src_bytes = vec![fill; MAX_INLINE_INPUT_FILE_BYTES + 64];
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
        let src_path = dir.join(name);
        std::fs::write(&src_path, &src_bytes).unwrap();
        let mut input_paths = HashMap::new();
        input_paths.insert(src_digest.clone(), src_path);

        let mut req = make_client_test_request("1.88.0", false);
        req.input_manifest = vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest.clone(),
            symlink_target: String::new(),
        }];
        (req, input_paths, src_digest)
    }

    #[tokio::test]
    async fn execute_remote_pipeline_uses_prepare_action_1rtt_on_miss_and_hit() {
        let dir = tempfile::tempdir().unwrap();
        let out_bytes = vec![b'o'; 2048];
        let out_digest = blake3::hash(&out_bytes).to_hex().to_string();
        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "out/libfoo.rlib".to_string(),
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
        let mut blobs = HashMap::new();
        blobs.insert(out_digest, out_bytes);

        let harness =
            spawn_m8a_mock_harness(M8aPrepareMode::MissThenHit, 15, result, blobs, Vec::new())
                .await;
        let (req, input_paths, _) = make_large_input_fixture(dir.path(), "lib.rs", b'm');
        let action_key = compute_action_key(&req);
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();

        // 1. Cold miss uses 1-RTT PrepareAction (0 GetActionResult, 0 FindMissingBlobs).
        let state_miss = make_daemon_state_for_test(dir.path());
        let miss_wall = Instant::now();
        let miss_out = execute_remote_pipeline(
            &state_miss,
            &harness.coord_url,
            req.clone(),
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        let miss_wall_ms = miss_wall.elapsed().as_millis() as u64;
        match miss_out {
            RemotePipelineOutcome::Completed {
                from_action_cache,
                stats,
                ..
            } => {
                assert!(!from_action_cache);
                assert_eq!(stats.ac_lookup_ms, 5);
                assert!(stats.find_missing_ms >= 5);
                let combined = stats.ac_lookup_ms + stats.find_missing_ms;
                assert!(combined >= 10 && combined <= miss_wall_ms);
            }
            other => panic!("expected Completed on miss, got {other:?}"),
        }
        assert_eq!(harness.prepare_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.get_action_result_calls.load(Ordering::SeqCst), 0);
        assert_eq!(harness.find_missing_calls.load(Ordering::SeqCst), 0);
        assert_eq!(harness.execute_calls.load(Ordering::SeqCst), 1);

        // 2. Warm hit (fresh DaemonState so input stays non-inlined) short-circuits in PrepareAction.
        let state_hit = make_daemon_state_for_test(dir.path());
        let hit_out = execute_remote_pipeline(
            &state_hit,
            &harness.coord_url,
            req,
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        match hit_out {
            RemotePipelineOutcome::Completed {
                from_action_cache,
                stats,
                ..
            } => {
                assert!(from_action_cache);
                assert!(stats.from_action_cache);
                assert!(stats.ac_lookup_ms >= 10);
                assert_eq!(stats.find_missing_ms, 0);
            }
            other => panic!("expected Completed on hit, got {other:?}"),
        }
        assert_eq!(harness.prepare_calls.load(Ordering::SeqCst), 2);
        assert_eq!(harness.get_action_result_calls.load(Ordering::SeqCst), 0);
        assert_eq!(harness.find_missing_calls.load(Ordering::SeqCst), 0);
        assert_eq!(harness.execute_calls.load(Ordering::SeqCst), 1);

        harness.server_task.abort();
    }

    #[tokio::test]
    async fn execute_remote_pipeline_incompatible_prepare_hit_falls_through_to_find_missing() {
        let dir = tempfile::tempdir().unwrap();
        let g235 = GlibcVersion {
            major: 2,
            minor: 35,
        };
        let g239 = GlibcVersion {
            major: 2,
            minor: 39,
        };
        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: Vec::new(),
            linked_glibc: Some(g239),
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let (mut req, input_paths, input_digest) =
            make_large_input_fixture(dir.path(), "incompat.rs", b'i');
        req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        req.client_glibc = Some(g235);
        let action_key = compute_action_key(&req);

        let harness = spawn_m8a_mock_harness(
            M8aPrepareMode::IncompatibleHit,
            0,
            result,
            HashMap::new(),
            vec![input_digest.clone()],
        )
        .await;
        let state = make_daemon_state_for_test(dir.path());
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();

        // Incompatible hit yields Fallback on Execute because mock Execute also returns g239;
        // what matters is that FindMissingBlobs and UploadBlob ran before Execute!
        let _out = execute_remote_pipeline(
            &state,
            &harness.coord_url,
            req,
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;

        assert_eq!(harness.prepare_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.get_action_result_calls.load(Ordering::SeqCst), 0);
        assert_eq!(harness.find_missing_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.upload_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.execute_calls.load(Ordering::SeqCst), 1);

        harness.server_task.abort();
    }

    #[tokio::test]
    async fn execute_remote_pipeline_falls_back_on_prepare_action_unimplemented() {
        let dir = tempfile::tempdir().unwrap();
        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: Vec::new(),
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let harness = spawn_m8a_mock_harness(
            M8aPrepareMode::Unimplemented,
            0,
            result,
            HashMap::new(),
            Vec::new(),
        )
        .await;
        let state = make_daemon_state_for_test(dir.path());
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();

        // First call tries PrepareAction, gets UNIMPLEMENTED, caches flag, falls back to GAR+FindMissing.
        let (req1, paths1, _) = make_large_input_fixture(dir.path(), "legacy1.rs", b'1');
        let key1 = compute_action_key(&req1);
        let out1 = execute_remote_pipeline(
            &state,
            &harness.coord_url,
            req1,
            &key1,
            &paths1,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        assert!(matches!(out1, RemotePipelineOutcome::Completed { .. }));
        assert_eq!(harness.prepare_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.get_action_result_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.find_missing_calls.load(Ordering::SeqCst), 1);

        // Second call on the same channel_gen skips PrepareAction completely.
        let (req2, paths2, _) = make_large_input_fixture(dir.path(), "legacy2.rs", b'2');
        let key2 = compute_action_key(&req2);
        let out2 = execute_remote_pipeline(
            &state,
            &harness.coord_url,
            req2,
            &key2,
            &paths2,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        assert!(matches!(out2, RemotePipelineOutcome::Completed { .. }));
        assert_eq!(harness.prepare_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.get_action_result_calls.load(Ordering::SeqCst), 2);
        assert_eq!(harness.find_missing_calls.load(Ordering::SeqCst), 2);

        harness.server_task.abort();
    }

    #[tokio::test]
    async fn execute_remote_pipeline_sends_preferred_zstd_level_when_wan_rtt_exceeds_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let out_bytes = vec![b'z'; 4096];
        let out_digest = blake3::hash(&out_bytes).to_hex().to_string();
        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "out/libz.rlib".to_string(),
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
        let mut blobs = HashMap::new();
        blobs.insert(out_digest, out_bytes);

        let harness =
            spawn_m8a_mock_harness(M8aPrepareMode::MissThenHit, 0, result, blobs, Vec::new()).await;
        let state = make_daemon_state_for_test(dir.path());
        // Seed WAN RTT above default 10ms threshold.
        state.record_coordinator_rtt(&harness.coord_url, 25.0);

        let (req, input_paths, _) = make_large_input_fixture(dir.path(), "zstd.rs", b'z');
        let action_key = compute_action_key(&req);
        let empty_specs = HashMap::new();
        let empty_stubs = HashMap::new();

        let out = execute_remote_pipeline(
            &state,
            &harness.coord_url,
            req,
            &action_key,
            &input_paths,
            &empty_specs,
            &empty_stubs,
            None,
            None,
            None,
        )
        .await;
        assert!(matches!(out, RemotePipelineOutcome::Completed { .. }));
        assert_eq!(*harness.download_levels.lock().unwrap(), vec![5]);

        harness.server_task.abort();
    }

    #[tokio::test]
    async fn prewarm_sysroot_ipc_acks_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let sock_path = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = handle_connection(accept_state, stream).await;
        });

        let client = DaemonClient::for_socket(sock_path);
        client
            .prewarm_sysroot("http://127.0.0.1:9876", "aarch64-apple-darwin")
            .await
            .expect("PrewarmSysroot IPC should ack immediately");
        assert!(state.sysroot_prewarm_started.lock().unwrap().is_empty());

        accept_task.abort();
    }

    #[tokio::test]
    async fn daemon_c_object_inline_and_large_streaming_roundtrip_and_unimplemented_fallback() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsResponse,
            GetActionResultResponse, GetCObjectResultResponse, PutCObjectResultResponse,
            ReleaseSessionLeaseResponse, RenewSessionLeaseResponse, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        type MockCEntriesMap =
            Arc<std::sync::Mutex<HashMap<String, (CObjectResult, Option<InlineBlob>)>>>;

        #[derive(Clone, Default)]
        struct MockCCacheCoord {
            cas_blobs: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
            c_entries: MockCEntriesMap,
            find_missing_calls: Arc<AtomicUsize>,
            upload_calls: Arc<AtomicUsize>,
            download_calls: Arc<AtomicUsize>,
            get_c_calls: Arc<AtomicUsize>,
            put_c_calls: Arc<AtomicUsize>,
            unimplemented_mode: bool,
        }

        #[tonic::async_trait]
        impl CasService for MockCCacheCoord {
            async fn find_missing_blobs(
                &self,
                request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                self.find_missing_calls.fetch_add(1, Ordering::SeqCst);
                let blobs = self.cas_blobs.lock().unwrap();
                let missing_digests = request
                    .into_inner()
                    .digests
                    .into_iter()
                    .filter(|d| !blobs.contains_key(d))
                    .collect();
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests,
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut expected_total = 0u64;
                let mut raw = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    if digest.is_empty() {
                        digest = chunk.digest;
                        expected_total = chunk.total_size;
                    }
                    let part = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                        .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                    raw.extend_from_slice(&part);
                }
                assert_eq!(raw.len() as u64, expected_total);
                let actual = blake3::hash(&raw).to_hex().to_string();
                assert_eq!(actual, digest);
                self.cas_blobs
                    .lock()
                    .unwrap()
                    .insert(digest.clone(), raw);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: expected_total,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                self.download_calls.fetch_add(1, Ordering::SeqCst);
                let d = request.into_inner().digest;
                let bytes = self
                    .cas_blobs
                    .lock()
                    .unwrap()
                    .get(&d)
                    .cloned()
                    .ok_or_else(|| tonic::Status::not_found(d.clone()))?;
                let chunks = encode_blob_chunks(&d, &bytes).unwrap();
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    for chunk in chunks {
                        let _ = tx.send(Ok(chunk)).await;
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
                Ok(tonic::Response::new(RenewSessionLeaseResponse {
                    ttl_secs: 60,
                }))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
                Ok(tonic::Response::new(ReleaseSessionLeaseResponse {}))
            }
        }

        #[tonic::async_trait]
        impl ExecutionService for MockCCacheCoord {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_c_object_result(
                &self,
                request: tonic::Request<GetCObjectResultRequest>,
            ) -> Result<tonic::Response<GetCObjectResultResponse>, tonic::Status> {
                self.get_c_calls.fetch_add(1, Ordering::SeqCst);
                if self.unimplemented_mode {
                    return Err(tonic::Status::unimplemented(
                        "GetCObjectResult not implemented",
                    ));
                }
                let key = request.into_inner().cache_key;
                if let Some((result, inline_object)) =
                    self.c_entries.lock().unwrap().get(&key).cloned()
                {
                    Ok(tonic::Response::new(GetCObjectResultResponse {
                        hit: true,
                        result: Some(result),
                        inline_object,
                    }))
                } else {
                    Ok(tonic::Response::new(GetCObjectResultResponse {
                        hit: false,
                        result: None,
                        inline_object: None,
                    }))
                }
            }

            async fn put_c_object_result(
                &self,
                request: tonic::Request<PutCObjectResultRequest>,
            ) -> Result<tonic::Response<PutCObjectResultResponse>, tonic::Status> {
                self.put_c_calls.fetch_add(1, Ordering::SeqCst);
                if self.unimplemented_mode {
                    return Err(tonic::Status::unimplemented(
                        "PutCObjectResult not implemented",
                    ));
                }
                let req = request.into_inner();
                let result = req.result.expect("result");
                self.c_entries
                    .lock()
                    .unwrap()
                    .insert(req.cache_key, (result, req.inline_object));
                Ok(tonic::Response::new(PutCObjectResultResponse {
                    stored: true,
                }))
            }
        }

        let coord = MockCCacheCoord::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let coord_server = tonic::transport::Server::builder()
            .add_service(CasServiceServer::new(coord.clone()))
            .add_service(ExecutionServiceServer::new(coord.clone()))
            .serve_with_incoming(incoming);
        let coord_task = tokio::spawn(coord_server);

        let dir = tempfile::tempdir().unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let initial_free_slots = state.jobserver.free_slots_estimate();
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = uds_listener.accept().await.unwrap();
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });

        let client = DaemonClient::for_socket(sock_path);
        let staging_dir = dir.path().join("staging_out");
        std::fs::create_dir_all(&staging_dir).unwrap();

        // 1. Inline round-trip (<= 256 KiB): skip CAS upload/download.
        let small_key = blake3::hash(b"c-key-small").to_hex().to_string();
        let small_obj_path = dir.path().join("small.o");
        let small_bytes = vec![0x42u8; 4096];
        std::fs::write(&small_obj_path, &small_bytes).unwrap();
        let small_digest = blake3::hash(&small_bytes).to_hex().to_string();

        assert!(
            client
                .get_c_object(&coord_url, &small_key, &staging_dir)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            client
                .put_c_object(
                    &coord_url,
                    &small_key,
                    0,
                    b"out".to_vec(),
                    b"warn".to_vec(),
                    &small_obj_path,
                    "small.o",
                )
                .await
                .unwrap()
        );
        assert_eq!(coord.find_missing_calls.load(Ordering::SeqCst), 0);
        assert_eq!(coord.upload_calls.load(Ordering::SeqCst), 0);

        let hit = client
            .get_c_object(&coord_url, &small_key, &staging_dir)
            .await
            .unwrap()
            .expect("small C object should hit");
        assert_eq!(hit.exit_code, 0);
        assert_eq!(hit.stdout, b"out");
        assert_eq!(hit.stderr, b"warn");
        assert_eq!(hit.digest, small_digest);
        assert_eq!(hit.size_bytes, small_bytes.len() as u64);
        assert_eq!(hit.staged_path.parent(), Some(staging_dir.as_path()));
        assert_eq!(std::fs::read(&hit.staged_path).unwrap(), small_bytes);
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&hit.staged_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(coord.download_calls.load(Ordering::SeqCst), 0);

        let claimed_dest = dir.path().join("claimed_small.o");
        std::fs::rename(&hit.staged_path, &claimed_dest).unwrap();
        drop(hit.uds_claim_guard);
        assert_eq!(std::fs::read(&claimed_dest).unwrap(), small_bytes);

        // 2. Large (> 256 KiB) CAS-streamed round-trip + UdsClaimGuard orphan cleanup.
        let large_key = blake3::hash(b"c-key-large").to_hex().to_string();
        let large_obj_path = dir.path().join("large.o");
        let large_bytes: Vec<u8> = (0..(320 * 1024)).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        std::fs::write(&large_obj_path, &large_bytes).unwrap();
        let large_digest = blake3::hash(&large_bytes).to_hex().to_string();

        assert!(
            client
                .put_c_object(
                    &coord_url,
                    &large_key,
                    0,
                    Vec::new(),
                    Vec::new(),
                    &large_obj_path,
                    "large.o",
                )
                .await
                .unwrap()
        );
        assert_eq!(coord.find_missing_calls.load(Ordering::SeqCst), 1);
        assert_eq!(coord.upload_calls.load(Ordering::SeqCst), 1);
        assert!(
            coord
                .c_entries
                .lock()
                .unwrap()
                .get(&large_key)
                .unwrap()
                .1
                .is_none(),
            "large object must not attach inline_object"
        );

        let large_hit = client
            .get_c_object(&coord_url, &large_key, &staging_dir)
            .await
            .unwrap()
            .expect("large C object should hit");
        assert_eq!(coord.download_calls.load(Ordering::SeqCst), 1);
        assert_eq!(large_hit.digest, large_digest);
        assert_eq!(large_hit.size_bytes, large_bytes.len() as u64);
        assert_eq!(large_hit.staged_path.parent(), Some(staging_dir.as_path()));
        assert_eq!(std::fs::read(&large_hit.staged_path).unwrap(), large_bytes);

        // Drop UdsClaimGuard without renaming/claiming -> staged file is unlinked!
        let unclaimed_path = large_hit.staged_path.clone();
        assert!(unclaimed_path.exists());
        drop(large_hit.uds_claim_guard);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while unclaimed_path.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "unclaimed C object staged file was not unlinked after UdsClaimGuard drop"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // 3. Generation-keyed UNIMPLEMENTED fallback.
        let unimpl_coord = MockCCacheCoord {
            unimplemented_mode: true,
            ..Default::default()
        };
        let unimpl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unimpl_url = format!("http://{}", unimpl_listener.local_addr().unwrap());
        let unimpl_incoming = TcpIncoming::from(unimpl_listener).with_nodelay(Some(true));
        let unimpl_task = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(unimpl_coord.clone()))
                .add_service(ExecutionServiceServer::new(unimpl_coord.clone()))
                .serve_with_incoming(unimpl_incoming),
        );

        // First call probes GetCObjectResult -> UNIMPLEMENTED -> cached per channel_gen.
        assert!(
            client
                .get_c_object(&unimpl_url, &small_key, &staging_dir)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(unimpl_coord.get_c_calls.load(Ordering::SeqCst), 1);

        // Second get + put on same channel_gen short-circuit locally without RPCs.
        assert!(
            client
                .get_c_object(&unimpl_url, &small_key, &staging_dir)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !client
                .put_c_object(
                    &unimpl_url,
                    &small_key,
                    0,
                    Vec::new(),
                    Vec::new(),
                    &small_obj_path,
                    "small.o",
                )
                .await
                .unwrap()
        );
        assert_eq!(unimpl_coord.get_c_calls.load(Ordering::SeqCst), 1);
        assert_eq!(unimpl_coord.put_c_calls.load(Ordering::SeqCst), 0);

        // Evicting channel clears c_object_cache_unsupported for that generation.
        let (unimpl_gen, _) = state.get_or_connect_channel(&unimpl_url).await.unwrap();
        state.evict_channel(&unimpl_url, unimpl_gen).await;
        assert!(
            !client
                .put_c_object(
                    &unimpl_url,
                    &small_key,
                    0,
                    Vec::new(),
                    Vec::new(),
                    &small_obj_path,
                    "small.o",
                )
                .await
                .unwrap()
        );
        assert_eq!(unimpl_coord.put_c_calls.load(Ordering::SeqCst), 1);

        // Neither GetCObject nor PutCObject ever touched local jobserver permits.
        assert_eq!(state.jobserver.free_slots_estimate(), initial_free_slots);

        unimpl_task.abort();
        accept_task.abort();
        coord_task.abort();
    }

    #[tokio::test]
    async fn upload_scheduler_enforces_three_tier_priority() {
        let scheduler = UploadScheduler::new(4, 2);

        // 1. Hold Foreground; spawn Prewarm + BackgroundCacheWrite waiters and wait until both
        //    have deterministically entered their wait loops.
        let fg = scheduler
            .acquire(UploadPriority::Foreground)
            .await
            .expect("foreground acquire");

        let s_pre = Arc::clone(&scheduler);
        let mut prewarm_task =
            tokio::spawn(async move { s_pre.acquire(UploadPriority::Prewarm).await.unwrap() });
        let s_bg = Arc::clone(&scheduler);
        let mut bg_task = tokio::spawn(async move {
            s_bg.acquire(UploadPriority::BackgroundCacheWrite)
                .await
                .unwrap()
        });

        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while scheduler.prewarm_active.load(Ordering::Acquire) != 1
            || scheduler.bg_c_put_sem.available_permits() != 1
        {
            assert!(
                tokio::time::Instant::now() < wait_deadline,
                "timed out waiting for Prewarm and BackgroundCacheWrite tasks to enter wait loops"
            );
            tokio::task::yield_now().await;
        }

        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut prewarm_task)
                .await
                .is_err(),
            "Prewarm must wait while Foreground is active"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut bg_task)
                .await
                .is_err(),
            "BackgroundCacheWrite must wait while Foreground is active"
        );

        // 2. Drop Foreground: Prewarm acquires, while BackgroundCacheWrite still waits.
        drop(fg);
        let prewarm_permit = tokio::time::timeout(Duration::from_millis(500), prewarm_task)
            .await
            .expect("Prewarm must acquire once Foreground drops")
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut bg_task)
                .await
                .is_err(),
            "BackgroundCacheWrite must wait while Prewarm is active"
        );

        // 3. Drop Prewarm: BackgroundCacheWrite acquires.
        drop(prewarm_permit);
        let bg_permit = tokio::time::timeout(Duration::from_millis(500), bg_task)
            .await
            .expect("BackgroundCacheWrite must acquire once Prewarm drops")
            .unwrap();
        drop(bg_permit);

        // 4. Hold 2 BackgroundCacheWrite permits: 3rd waits even though upload_sem has 4 slots,
        //    while Foreground still acquires immediately.
        let bg1 = scheduler
            .acquire(UploadPriority::BackgroundCacheWrite)
            .await
            .unwrap();
        let bg2 = scheduler
            .acquire(UploadPriority::BackgroundCacheWrite)
            .await
            .unwrap();
        let s_bg3 = Arc::clone(&scheduler);
        let mut bg3_task = tokio::spawn(async move {
            s_bg3
                .acquire(UploadPriority::BackgroundCacheWrite)
                .await
                .unwrap()
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut bg3_task)
                .await
                .is_err(),
            "3rd BackgroundCacheWrite must wait on bg_c_put_sem(2)"
        );

        let fg2 = tokio::time::timeout(
            Duration::from_millis(200),
            scheduler.acquire(UploadPriority::Foreground),
        )
        .await
        .expect("Foreground must acquire immediately when upload_sem has free slots")
        .unwrap();
        drop(fg2);
        drop(bg1);
        let bg3 = tokio::time::timeout(Duration::from_millis(500), bg3_task)
            .await
            .expect("3rd BackgroundCacheWrite should acquire after bg1 drops")
            .unwrap();
        drop(bg3);
        drop(bg2);
    }

    #[tokio::test]
    async fn upload_missing_blobs_orders_small_batches_before_large_streaming_files() {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            DownloadBlobRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
            ReleaseSessionLeaseRequest, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        struct OrderRecordingMockCas {
            arrivals: Arc<std::sync::Mutex<Vec<String>>>,
        }

        #[tonic::async_trait]
        impl CasService for OrderRecordingMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                let mut stream = request.into_inner();
                let mut digest = String::new();
                let mut total = 0u64;
                while let Some(chunk) = stream.message().await? {
                    if digest.is_empty() {
                        digest = chunk.digest.clone();
                        total = chunk.total_size;
                        self.arrivals
                            .lock()
                            .unwrap()
                            .push(format!("stream:{digest}"));
                    }
                }
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: total,
                }))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                let mut stream = request.into_inner();
                let mut uploaded = Vec::new();
                let mut digests = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    if !digests.contains(&chunk.digest) {
                        digests.push(chunk.digest.clone());
                        uploaded.push(UploadBlobResponse {
                            digest: chunk.digest,
                            committed_bytes: chunk.total_size,
                        });
                    }
                }
                let mut guard = self.arrivals.lock().unwrap();
                for d in &digests {
                    guard.push(format!("batch:{d}"));
                }
                Ok(tonic::Response::new(BatchUploadBlobsResponse { uploaded }))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut state = make_daemon_state_for_test(dir.path());
        Arc::get_mut(&mut state).unwrap().upload_scheduler = UploadScheduler::new(1, 1);

        let arrivals = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock_cas = OrderRecordingMockCas {
            arrivals: Arc::clone(&arrivals),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let large_bytes =
            vec![0x5Au8; (ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES + 4096) as usize];
        let large_digest = blake3::hash(&large_bytes).to_hex().to_string();
        let large_path = dir.path().join("large.bin");
        std::fs::write(&large_path, &large_bytes).unwrap();

        let small1_bytes = vec![0x11u8; 1024];
        let small1_digest = blake3::hash(&small1_bytes).to_hex().to_string();
        let small1_path = dir.path().join("small1.bin");
        std::fs::write(&small1_path, &small1_bytes).unwrap();

        let small2_bytes = vec![0x22u8; 4096];
        let small2_digest = blake3::hash(&small2_bytes).to_hex().to_string();
        let small2_path = dir.path().join("small2.bin");
        std::fs::write(&small2_path, &small2_bytes).unwrap();

        let mut input_paths = HashMap::new();
        input_paths.insert(large_digest.clone(), large_path);
        input_paths.insert(small1_digest.clone(), small1_path);
        input_paths.insert(small2_digest.clone(), small2_path);
        let empty_specs = HashMap::new();

        // List the large > 8 MiB file FIRST in `missing_digests`.
        let missing_digests = vec![
            large_digest.clone(),
            small1_digest.clone(),
            small2_digest.clone(),
        ];
        let pool = state.get_or_connect_cas_pool(&coord_url).await.unwrap();
        upload_missing_blobs_from_paths(
            &state,
            &coord_url,
            &pool,
            &input_paths,
            &empty_specs,
            &missing_digests,
            "",
            UploadPriority::Foreground,
        )
        .await
        .map_err(|e| match e {
            UploadError::Transport(s) => anyhow::anyhow!("transport: {s}"),
            UploadError::Other(s) => anyhow::anyhow!("other: {s}"),
        })
        .unwrap();

        let recorded = arrivals.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                format!("batch:{small1_digest}"),
                format!("batch:{small2_digest}"),
                format!("stream:{large_digest}"),
            ],
            "expected small batch (ordered smallest-first) to upload before > 8 MiB streaming file"
        );

        server_task.abort();
    }

    #[test]
    fn snapshot_c_object_protects_against_source_overwrite_and_unlinks_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let orig_path = dir.path().join("unit.o");
        let staging_dir = dir.path().join("staging");
        let original_bytes = b"ELF-object-original-content-1234567890";
        std::fs::write(&orig_path, original_bytes).unwrap();

        let snapshot = snapshot_c_object_for_background(&orig_path, &staging_dir).unwrap();
        let snapshot_path = snapshot.0.clone();
        assert!(snapshot_path.exists());

        // Overwrite original in-place (simulating O_TRUNC by subsequent `cc`) and then delete it.
        std::fs::write(&orig_path, b"corrupted").unwrap();
        std::fs::remove_file(&orig_path).unwrap();

        assert_eq!(std::fs::read(&snapshot_path).unwrap(), original_bytes);

        drop(snapshot);
        assert!(
            !snapshot_path.exists(),
            "dropping UnlinkOnDrop must remove snapshot file"
        );
    }

    #[test]
    fn direct_hints_reject_http_when_coordinator_is_https() {
        let d_http = blake3::hash(b"http-blob").to_hex().to_string();
        let d_https = blake3::hash(b"https-blob").to_hex().to_string();
        let expires = current_unix_secs() + 60;
        let hints = vec![
            DirectBlobHint {
                digest: d_http.clone(),
                url: "http://10.0.0.2:9880".to_string(),
                token: "12345.abcdef".to_string(),
                expires_at_unix_secs: expires,
            },
            DirectBlobHint {
                digest: d_https.clone(),
                url: "https://10.0.0.2:9880".to_string(),
                token: "12345.fedcba".to_string(),
                expires_at_unix_secs: expires,
            },
        ];

        let https_map = build_validated_direct_hints(&hints, true);
        assert!(
            !https_map.contains_key(&d_http),
            "http:// hint must be dropped when coordinator uses https://"
        );
        assert!(
            https_map.contains_key(&d_https),
            "https:// hint must be kept when coordinator uses https://"
        );

        let http_map = build_validated_direct_hints(&hints, false);
        assert!(
            http_map.contains_key(&d_http),
            "http:// hint must be kept when coordinator uses http://"
        );
        assert!(http_map.contains_key(&d_https));
    }

    #[tokio::test]
    async fn channel_cache_key_includes_transport_fingerprint() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let state_default = make_daemon_state_for_test(dir_a.path());
        let mut state_with_token = make_daemon_state_for_test(dir_b.path());
        let secret = crate::transport::AuthTokenSecret::new("cluster-secret-token".to_string())
            .unwrap();
        Arc::get_mut(&mut state_with_token).unwrap().transport =
            CoordinatorClientTransport::new(None, None, Some(&secret), false).unwrap();

        let url = "https://coord.example.com:9876";
        let key_default = state_default.channel_cache_key(url);
        let key_token = state_with_token.channel_cache_key(url);
        assert_eq!(key_default.0, url);
        assert_eq!(key_token.0, url);
        assert_ne!(
            key_default, key_token,
            "channel cache key must vary with transport fingerprint for identical coordinator_url"
        );
    }

    #[test]
    fn coordinator_connect_timeout_uses_10s_for_https_and_2s_for_http() {
        assert_eq!(
            coordinator_connect_timeout("https://1.2.3.4:9876"),
            Duration::from_secs(10)
        );
        assert_eq!(
            coordinator_connect_timeout("http://127.0.0.1:9876"),
            Duration::from_secs(2)
        );
    }

    #[tokio::test]
    async fn daemon_get_and_record_learned_env_persists_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("daemon.sock");
        let cfg = test_config(dir.path(), Some(2));
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();

        let daemon_sock = socket_path.clone();
        let daemon_cfg = cfg.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&daemon_cfg, daemon_sock, Duration::from_secs(30), shutdown_rx)
                .await
        });
        wait_socket_ready(&socket_path).await;

        let client = DaemonClient::for_socket(&socket_path);
        let key = "proj|src/main.rs|app|bin";
        assert!(client.get_learned_env(key).await.unwrap().is_empty());

        client
            .record_learned_env(key, &["M8G_B".to_string(), "M8G_A".to_string()])
            .await
            .unwrap();
        assert_eq!(
            client.get_learned_env(key).await.unwrap(),
            vec!["M8G_A".to_string(), "M8G_B".to_string()]
        );

        // Shutdown via UDS RPC so both Shutdown handler and post-loop exit flush learned_env.json.
        client.shutdown().await.unwrap();
        daemon_task.await.unwrap().unwrap();

        let reloaded = LearnedEnvStore::open(cfg.client_learned_env_path());
        assert_eq!(
            reloaded.get_keys(key),
            vec!["M8G_A".to_string(), "M8G_B".to_string()]
        );
    }

    #[test]
    fn telemetry_aggregator_computes_peak_cores_and_estimated_local_ms() {
        use crate::proto::CrateKindProto;

        let mut agg = BuildTelemetryAggregator::default();
        let ws = PathBuf::from("/tmp/ws-telemetry");

        // 1. Explicit build: sweep-line peak_cores handles equal-timestamp -1 before +1,
        //    excludes LocalFallback, calibrates estimated_local_ms, and clamps start_ms.
        agg.start_build(
            "bld-1".to_string(),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            "my-repo".to_string(),
            "main".to_string(),
            "abc123".to_string(),
            "cargo build".to_string(),
            BuildSourceProto::BuildSourceLaptop as i32,
            1_000,
            4,
        );

        let make_span = |name: &str,
                         kind: CrateKindProto,
                         outcome: CrateOutcomeProto,
                         start_unix_ms: u64,
                         duration_ms: u64,
                         orig_compile_ms: u64,
                         orig_worker_speed_score: f64,
                         bwob_bytes_avoided: u64,
                         stderr_snippet: String| CrateSpanWire {
            crate_name: name.to_string(),
            kind: kind as i32,
            outcome: outcome as i32,
            start_unix_ms,
            duration_ms,
            orig_compile_ms,
            orig_worker_speed_score,
            bwob_bytes_avoided,
            fallback_reason: String::new(),
            stderr_snippet,
            local_cores: 4,
        };

        // [0..100] and [100..200] back-to-back => peak 1 at t=100 (-1 before +1).
        // [50..150] and [50..250] overlap => peak 3 during [100..150).
        // LocalFallback [0..300] must NOT count toward remote peak_cores.
        agg.record_crate_span(
            Some("bld-1".to_string()),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            BuildSourceProto::BuildSourceLaptop as i32,
            make_span(
                "dep_a",
                CrateKindProto::CrateKindLib,
                CrateOutcomeProto::CrateOutcomeRemoteHit,
                1_000,
                100,
                1_000,
                2.0,
                4096,
                String::new(),
            ),
        );
        agg.record_crate_span(
            Some("bld-1".to_string()),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            BuildSourceProto::BuildSourceLaptop as i32,
            make_span(
                "dep_b",
                CrateKindProto::CrateKindProcMacro,
                CrateOutcomeProto::CrateOutcomeRemoteMiss,
                1_100,
                100,
                2_000,
                2.0,
                0,
                String::new(),
            ),
        );
        agg.record_crate_span(
            Some("bld-1".to_string()),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            BuildSourceProto::BuildSourceLaptop as i32,
            make_span(
                "app",
                CrateKindProto::CrateKindBin,
                CrateOutcomeProto::CrateOutcomeSharded,
                1_050,
                100,
                4_000,
                2.0,
                1024,
                String::new(),
            ),
        );
        agg.record_crate_span(
            Some("bld-1".to_string()),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            BuildSourceProto::BuildSourceLaptop as i32,
            make_span(
                "helper",
                CrateKindProto::CrateKindLib,
                CrateOutcomeProto::CrateOutcomeRemoteMiss,
                1_050,
                200,
                3_000,
                2.0,
                0,
                String::new(),
            ),
        );
        agg.record_crate_span(
            Some("bld-1".to_string()),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            BuildSourceProto::BuildSourceLaptop as i32,
            make_span(
                "local_only_crate",
                CrateKindProto::CrateKindTest,
                CrateOutcomeProto::CrateOutcomeLocalFallback,
                1_000,
                500,
                0,
                0.0,
                0,
                String::new(),
            ),
        );

        // local_speed_score = 1.0 => ratio 2.0/1.0 = 2.0 for remote crates, 500ms unscaled for local.
        // Estimates: [2000, 4000, 8000, 6000, 500] => sum=20500, sum/4=5125, max=8000 => 8000.
        let (url, req) = agg.finish_build("bld-1", 0, 300, 1.0).unwrap();
        assert_eq!(url, "https://coord.example:9876");
        assert_eq!(req.status, BuildStatusProto::BuildStatusPassed as i32);
        assert_eq!(req.total_crates, 5);
        assert_eq!(req.cache_hits, 1);
        assert_eq!(req.bwob_bytes_skipped, 5120);
        assert_eq!(req.peak_cores, 3);
        assert_eq!(req.estimated_local_ms, 8_000);
        // start_ms is clamped to wall_ms = 300
        assert!(req.spans.iter().all(|s| s.start_ms <= 300));
        assert_eq!(req.spans[0].estimated_local_ms, 2_000);
        assert_eq!(req.spans[4].estimated_local_ms, 500);

        // 2. Span cap (MAX_BUILD_SPANS) and 64 KiB cumulative stderr_snippet budget.
        agg.start_build(
            "bld-big".to_string(),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            "my-repo".to_string(),
            "main".to_string(),
            "def456".to_string(),
            "cargo test".to_string(),
            BuildSourceProto::BuildSourceGithubActions as i32,
            2_000,
            8,
        );
        let big_err = "e".repeat(4096);
        for idx in 0..600u64 {
            let is_last = idx == 599;
            agg.record_crate_span(
                Some("bld-big".to_string()),
                "https://coord.example:9876".to_string(),
                ws.clone(),
                BuildSourceProto::BuildSourceGithubActions as i32,
                make_span(
                    &format!("c_{idx}"),
                    CrateKindProto::CrateKindLib,
                    if is_last || idx < 20 {
                        CrateOutcomeProto::CrateOutcomeCompileError
                    } else {
                        CrateOutcomeProto::CrateOutcomeRemoteMiss
                    },
                    2_000 + idx,
                    10,
                    10,
                    1.0,
                    0,
                    if idx < 20 || is_last {
                        big_err.clone()
                    } else {
                        String::new()
                    },
                ),
            );
        }
        let (_, big_req) = agg.finish_build("bld-big", 1, 1000, 1.0).unwrap();
        assert_eq!(big_req.total_crates, 600);
        assert_eq!(big_req.spans.len(), crate::telemetry::MAX_BUILD_SPANS);
        assert!(
            big_req
                .spans
                .iter()
                .any(|s| s.crate_name == "c_599"
                    && s.outcome == CrateOutcomeProto::CrateOutcomeCompileError as i32),
            "late compile-error span must be preserved when capping to MAX_BUILD_SPANS"
        );
        let total_stderr_bytes: usize = big_req.spans.iter().map(|s| s.stderr_snippet.len()).sum();
        assert_eq!(total_stderr_bytes, MAX_BUILD_STDERR_BYTES);

        // 3. Implicit bare RUSTC_WRAPPER build aggregation and idle drain.
        agg.record_crate_span(
            None,
            "https://coord.example:9876".to_string(),
            ws.clone(),
            BuildSourceProto::BuildSourceGithubActions as i32,
            make_span(
                "imp_a",
                CrateKindProto::CrateKindLib,
                CrateOutcomeProto::CrateOutcomeRemoteHit,
                5_000,
                50,
                500,
                1.0,
                0,
                String::new(),
            ),
        );
        agg.record_crate_span(
            None,
            "https://coord.example:9876".to_string(),
            ws.clone(),
            BuildSourceProto::BuildSourceGithubActions as i32,
            make_span(
                "imp_b",
                CrateKindProto::CrateKindBin,
                CrateOutcomeProto::CrateOutcomeCompileError,
                5_020,
                80,
                0,
                0.0,
                0,
                "error[E0425]: nope\n".to_string(),
            ),
        );
        assert!(
            agg.drain_idle_implicit_builds(Duration::from_secs(5))
                .is_empty()
        );
        let drained = agg.drain_idle_implicit_builds(Duration::ZERO);
        assert_eq!(drained.len(), 1);
        let (_, imp_req) = finalize_implicit_build(
            drained.into_iter().next().unwrap(),
            "ws-telemetry".to_string(),
            "main".to_string(),
            "deadbeef".to_string(),
            1.0,
        );
        assert_eq!(imp_req.command, "cargo (RUSTC_WRAPPER)");
        assert_eq!(imp_req.started_at_unix_ms, 5_000);
        assert_eq!(imp_req.wall_ms, 100);
        assert_eq!(imp_req.status, BuildStatusProto::BuildStatusFailed as i32);
        assert_eq!(
            imp_req.source,
            BuildSourceProto::BuildSourceGithubActions as i32
        );
        assert_eq!(imp_req.cache_hits, 1);
        assert_eq!(imp_req.total_crates, 2);
        assert_eq!(imp_req.spans[0].start_ms, 0);
        assert_eq!(imp_req.spans[1].start_ms, 20);

        // 4. Stale explicit build reaping and unfinished explicit build shutdown finalization.
        agg.start_build(
            "bld-stale".to_string(),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            "my-repo".to_string(),
            "main".to_string(),
            "deadbeef".to_string(),
            "cargo check".to_string(),
            BuildSourceProto::BuildSourceLaptop as i32,
            10_000,
            4,
        );
        agg.record_crate_span(
            Some("bld-stale".to_string()),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            BuildSourceProto::BuildSourceLaptop as i32,
            make_span(
                "ok_crate",
                CrateKindProto::CrateKindLib,
                CrateOutcomeProto::CrateOutcomeRemoteHit,
                10_050,
                250,
                1_000,
                1.0,
                0,
                String::new(),
            ),
        );
        // Non-stale explicit build is retained.
        agg.reap_stale_explicit_builds(Duration::from_secs(600));
        assert!(agg.explicit_builds.contains_key("bld-stale"));

        // Unfinished explicit build drained at shutdown computes wall_ms from span timestamps
        // and always reports BuildStatusFailed even with no CompileError spans.
        let (pending_explicit, _) = agg.drain_all_pending();
        assert_eq!(pending_explicit.len(), 1);
        let (_, unfinished_req) =
            finalize_unfinished_explicit_build(pending_explicit.into_iter().next().unwrap(), 1.0);
        assert_eq!(
            unfinished_req.status,
            BuildStatusProto::BuildStatusFailed as i32
        );
        assert_eq!(unfinished_req.wall_ms, 300);

        // Stale explicit build is dropped when last_span_at elapsed exceeds stale_after.
        agg.start_build(
            "bld-abandoned".to_string(),
            "https://coord.example:9876".to_string(),
            ws.clone(),
            "my-repo".to_string(),
            "main".to_string(),
            "deadbeef".to_string(),
            "cargo build".to_string(),
            BuildSourceProto::BuildSourceLaptop as i32,
            20_000,
            4,
        );
        agg.reap_stale_explicit_builds(Duration::ZERO);
        assert!(!agg.explicit_builds.contains_key("bld-abandoned"));
    }

    #[test]
    fn cluster_capabilities_and_best_speed_respect_supports_manifest_dir_mount() {
        use crate::proto::{EnvVar, ToolchainInfo, WorkerSummary};

        let base_req = make_client_test_request("1.101.0-nightly", false);
        let tc = ToolchainInfo {
            rustc_release: base_req.rustc_release.clone(),
            commit_hash: base_req.rustc_commit_hash.clone(),
            commit_date: base_req.rustc_commit_date.clone(),
            host_triple: base_req.host_triple.clone(),
            llvm_version: base_req.llvm_version.clone(),
            target_triples: vec![base_req.target_triple.clone()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
        };
        let make_worker = |id: &str, speed: f64, supports_manifest_dir_mount: bool| WorkerSummary {
            worker_id: id.to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            active_jobs: 0,
            toolchains: vec![tc.clone()],
            glibc_version: None,
            speed_score: speed,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: true,
            supports_native_linking: false,
            supports_manifest_dir_mount,
            supports_workspace_layout: false,
        };

        let no_mount_status = ClusterStatus {
            workers: vec![make_worker("w-fast-no-mount", 12.0, false)],
            ..Default::default()
        };
        assert!(!ClusterCapabilities::from_status(&no_mount_status).has_manifest_dir_mount_worker);

        let mixed_status = ClusterStatus {
            workers: vec![
                make_worker("w-fast-no-mount", 12.0, false),
                make_worker("w-slow-mount", 2.5, true),
            ],
            ..Default::default()
        };
        assert!(ClusterCapabilities::from_status(&mixed_status).has_manifest_dir_mount_worker);

        let snap_no_mount = ClusterHostSnapshot::from_status(&no_mount_status);
        let snap_mixed = ClusterHostSnapshot::from_status(&mixed_status);

        let mut canonical_req = base_req.clone();
        canonical_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        }];
        assert_eq!(
            snap_mixed.best_eligible_worker_speed(&canonical_req, None, false),
            Some(12.0)
        );

        let mut real_req = base_req;
        real_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/home/alice/repo/crates/demo".to_string(),
        }];
        assert_eq!(
            snap_no_mount.best_eligible_worker_speed(&real_req, None, false),
            None
        );
        assert_eq!(
            snap_mixed.best_eligible_worker_speed(&real_req, None, false),
            Some(2.5)
        );
    }

    #[test]
    fn cluster_capabilities_and_best_speed_respect_supports_workspace_layout() {
        use crate::proto::{EnvVar, ToolchainInfo, WorkerSummary};

        let base_req = make_client_test_request("1.101.0-nightly", false);
        let tc = ToolchainInfo {
            rustc_release: base_req.rustc_release.clone(),
            commit_hash: base_req.rustc_commit_hash.clone(),
            commit_date: base_req.rustc_commit_date.clone(),
            host_triple: base_req.host_triple.clone(),
            llvm_version: base_req.llvm_version.clone(),
            target_triples: vec![base_req.target_triple.clone()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
        };
        let make_worker = |id: &str, speed: f64, supports_workspace_layout: bool| WorkerSummary {
            worker_id: id.to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            active_jobs: 0,
            toolchains: vec![tc.clone()],
            glibc_version: None,
            speed_score: speed,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: true,
            supports_native_linking: false,
            supports_manifest_dir_mount: false,
            supports_workspace_layout,
        };

        let no_ws_status = ClusterStatus {
            workers: vec![make_worker("w-fast-no-ws", 12.0, false)],
            ..Default::default()
        };
        assert!(!ClusterCapabilities::from_status(&no_ws_status).has_workspace_layout_worker);

        let mixed_status = ClusterStatus {
            workers: vec![
                make_worker("w-fast-no-ws", 12.0, false),
                make_worker("w-slow-ws", 2.5, true),
            ],
            ..Default::default()
        };
        assert!(ClusterCapabilities::from_status(&mixed_status).has_workspace_layout_worker);

        let snap_no_ws = ClusterHostSnapshot::from_status(&no_ws_status);
        let snap_mixed = ClusterHostSnapshot::from_status(&mixed_status);

        let mut canonical_req = base_req.clone();
        canonical_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        }];
        assert_eq!(
            snap_mixed.best_eligible_worker_speed(&canonical_req, None, false),
            Some(12.0)
        );

        let mut ws_req = base_req;
        ws_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws/crates/demo".to_string(),
        }];
        assert_eq!(
            snap_no_ws.best_eligible_worker_speed(&ws_req, None, false),
            None
        );
        assert_eq!(
            snap_mixed.best_eligible_worker_speed(&ws_req, None, false),
            Some(2.5)
        );
    }

    #[tokio::test]
    async fn cluster_capabilities_propagates_has_darwin_lld_worker_independently_of_gnu_lld() {
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest, GetActionResultResponse,
            ToolchainInfo, WorkerSummary,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        fn make_tc(gnu_lld: bool, darwin_lld: bool) -> ToolchainInfo {
            ToolchainInfo {
                rustc_release: "1.99.1".to_string(),
                commit_hash: "deadbeef".to_string(),
                commit_date: "2026-11-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "23.1.5".to_string(),
                target_triples: vec![
                    "x86_64-unknown-linux-gnu".to_string(),
                    "aarch64-apple-darwin".to_string(),
                ],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: gnu_lld,
                supports_darwin_lld_linking: darwin_lld,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
            }
        }

        let make_worker =
            |id: &str, speed: f64, tree_bundles: bool, gnu_lld: bool, darwin_lld: bool| {
                WorkerSummary {
                    worker_id: id.to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![make_tc(gnu_lld, darwin_lld)],
                    glibc_version: None,
                    speed_score: speed,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: tree_bundles,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                }
            };

        // 1. GNU-only worker sets has_sysroot_lld_worker=true, has_darwin_lld_worker=false.
        let gnu_only_status = ClusterStatus {
            workers: vec![make_worker("w-gnu", 9.0, true, true, false)],
            ..Default::default()
        };
        let caps_gnu = ClusterCapabilities::from_status(&gnu_only_status);
        assert!(caps_gnu.has_sysroot_lld_worker);
        assert!(!caps_gnu.has_darwin_lld_worker);

        // 2. Worker with supports_darwin_lld_linking=true but supports_tree_bundles=false does NOT enable has_darwin_lld_worker.
        let gated_status = ClusterStatus {
            workers: vec![make_worker("w-no-bundle", 9.0, false, false, true)],
            ..Default::default()
        };
        let caps_gated = ClusterCapabilities::from_status(&gated_status);
        assert!(!caps_gated.has_darwin_lld_worker);
        assert!(!caps_gated.has_sysroot_lld_worker);

        // 3. Darwin-only lld worker (gnu=false, darwin=true) sets has_darwin_lld_worker=true, has_sysroot_lld_worker=false.
        let darwin_only_status = ClusterStatus {
            workers: vec![make_worker("w-darwin", 3.5, true, false, true)],
            ..Default::default()
        };
        let caps_darwin = ClusterCapabilities::from_status(&darwin_only_status);
        assert!(caps_darwin.has_darwin_lld_worker);
        assert!(!caps_darwin.has_sysroot_lld_worker);

        // 4. ClusterHostSnapshot::best_eligible_worker_speed routes Darwin ClientVirtualSysroot only to darwin_lld workers.
        let mixed_status = ClusterStatus {
            workers: vec![
                make_worker("w-gnu-fast", 10.0, true, true, false),
                make_worker("w-darwin-slow", 4.0, true, false, true),
            ],
            ..Default::default()
        };
        let snap = ClusterHostSnapshot::from_status(&mixed_status);
        let mut darwin_req = make_client_test_request("1.99.1", false);
        darwin_req.rustc_commit_hash = "deadbeef".to_string();
        darwin_req.llvm_version = "23.1.5".to_string();
        darwin_req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        darwin_req.target_triple = "aarch64-apple-darwin".to_string();
        darwin_req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        assert_eq!(
            snap.best_eligible_worker_speed(&darwin_req, None, false),
            Some(4.0)
        );

        let mut linux_req = darwin_req.clone();
        linux_req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        assert_eq!(
            snap.best_eligible_worker_speed(&linux_req, None, false),
            Some(10.0)
        );

        // 5. UDS round-trip through DaemonClient::cluster_capabilities propagates has_darwin_lld_worker.
        #[derive(Clone)]
        struct DynamicCapsExec {
            status: Arc<std::sync::Mutex<ClusterStatus>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for DynamicCapsExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(self.status.lock().unwrap().clone()))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;
            async fn execute(
                &self,
                _request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;
            async fn execute_shards(
                &self,
                _request: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let shared_status = Arc::new(std::sync::Mutex::new(darwin_only_status));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(ExecutionServiceServer::new(DynamicCapsExec {
                    status: shared_status,
                }))
                .serve_with_incoming(incoming)
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = uds_listener.accept().await else {
                    break;
                };
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });

        let client = DaemonClient {
            socket_path: sock_path,
        };
        let roundtrip_caps = client
            .cluster_capabilities(&coord_url)
            .await
            .unwrap()
            .expect("known capabilities");
        assert!(roundtrip_caps.has_darwin_lld_worker);
        assert!(!roundtrip_caps.has_sysroot_lld_worker);

        accept_task.abort();
        server_task.abort();
    }

    #[test]
    fn daemon_darwin_should_prewarm_sysroot_for_host_gates_os_and_target() {
        assert!(should_prewarm_sysroot_for_host(
            "linux",
            "x86_64-unknown-linux-gnu"
        ));
        assert!(!should_prewarm_sysroot_for_host(
            "linux",
            "aarch64-apple-darwin"
        ));
        assert!(should_prewarm_sysroot_for_host(
            "macos",
            "aarch64-apple-darwin"
        ));
        assert!(!should_prewarm_sysroot_for_host(
            "macos",
            "x86_64-apple-darwin"
        ));
        assert!(!should_prewarm_sysroot_for_host(
            "macos",
            "x86_64-unknown-linux-gnu"
        ));
    }

    #[tokio::test]
    async fn daemon_darwin_two_mount_sysroot_rpc_caches_metadata_and_ext_blobs() {
        use crate::client::sysroot::{
            ExternalLibKind, ExternalLibRequest, SysrootFlavor, darwin,
        };

        let dir = tempfile::tempdir().unwrap();
        let sdk_dir = dir.path().join("MacOSX.sdk");
        std::fs::create_dir_all(sdk_dir.join("usr/lib")).unwrap();
        std::fs::write(
            sdk_dir.join("usr/lib/libSystem.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\n...\n",
        )
        .unwrap();
        let cf_dir = sdk_dir.join("System/Library/Frameworks/CoreFoundation.framework");
        std::fs::create_dir_all(&cf_dir).unwrap();
        std::fs::write(
            cf_dir.join("CoreFoundation.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation'\n...\n",
        )
        .unwrap();

        let base_data = darwin::build_darwin_base_sysroot_from_sdk_dir(
            &sdk_dir,
            "14.5",
            "13.0",
            "aarch64-apple-darwin",
        )
        .expect("build synthetic Darwin base sysroot");
        let base_digest = base_data.bundle.digest.clone();
        let base_meta_digest = base_data
            .bundle
            .metadata_digest
            .clone()
            .expect("Darwin metadata_digest");

        let state = make_daemon_state_for_test(dir.path());
        state.pin_base_sysroot_bytes(&base_data.bundle);
        state
            .base_sysroots
            .lock()
            .await
            .insert("aarch64-apple-darwin".to_string(), Some(Arc::new(base_data)));

        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = uds_listener.accept().await else {
                    break;
                };
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient::for_socket(&sock_path);

        // 1. Default GetBaseSysroot returns pinned sdk + base metadata.json.
        let base_meta = client
            .get_base_sysroot_with_options("aarch64-apple-darwin", None)
            .await
            .unwrap()
            .expect("base Darwin sysroot meta");
        assert_eq!(base_meta.digest, base_digest);
        assert_eq!(base_meta.metadata.flavor, SysrootFlavor::Darwin);
        assert_eq!(base_meta.metadata.min_macos_version.as_deref(), Some("13.0"));
        assert_eq!(
            base_meta.metadata_digest.as_deref(),
            Some(base_meta_digest.as_str())
        );
        assert!(base_meta.ext_digest.is_none());
        assert!(state.get_base_sysroot_bytes(&base_digest).is_some());
        assert!(state.get_base_sysroot_bytes(&base_meta_digest).is_some());

        // 2. Overridden min_macos_version = "14.0" caches updated metadata.json without copying sdk.
        let override_meta = client
            .get_base_sysroot_with_options("aarch64-apple-darwin", Some("14.0".to_string()))
            .await
            .unwrap()
            .expect("overridden Darwin sysroot meta");
        assert_eq!(override_meta.digest, base_digest);
        assert_eq!(
            override_meta.metadata.min_macos_version.as_deref(),
            Some("14.0")
        );
        let override_meta_digest = override_meta
            .metadata_digest
            .as_ref()
            .expect("overridden metadata_digest");
        assert_ne!(override_meta_digest, &base_meta_digest);
        assert!(state.get_base_sysroot_bytes(&base_digest).is_some());
        assert!(
            state
                .in_memory_blobs
                .read()
                .unwrap()
                .get(&base_digest)
                .is_none()
        );
        assert!(
            state
                .get_in_memory_blob_bytes(override_meta_digest)
                .is_some()
        );

        // 3. Invalid min_macos_version = "10.15" fails validation -> None.
        assert_eq!(
            client
                .get_base_sysroot_with_options("aarch64-apple-darwin", Some("10.15".to_string()))
                .await
                .unwrap(),
            None
        );

        // 4. BuildAugmentedSysroot with external .a and .framework caches sysroot/ext & metadata.json.
        let ext_dir = dir.path().join("ext");
        let fw_dir = dir.path().join("fw");
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::create_dir_all(fw_dir.join("MyExt.framework")).unwrap();
        std::fs::write(ext_dir.join("libstat.a"), b"!<arch>\n0123456789abcdef").unwrap();
        std::fs::write(
            fw_dir.join("MyExt.framework/MyExt.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '@rpath/MyExt.framework/MyExt'\n...\n",
        )
        .unwrap();

        let aug_meta = client
            .build_augmented_sysroot_with_options(
                "aarch64-apple-darwin",
                vec![ext_dir],
                vec![fw_dir],
                vec![],
                vec![
                    ExternalLibRequest {
                        kind: ExternalLibKind::Static,
                        name: "stat".to_string(),
                        verbatim: false,
                    },
                    ExternalLibRequest {
                        kind: ExternalLibKind::Framework,
                        name: "MyExt".to_string(),
                        verbatim: false,
                    },
                ],
                true,
                1024 * 1024,
                Some("14.0".to_string()),
            )
            .await
            .unwrap()
            .expect("Darwin augmented sysroot");
        assert_eq!(aug_meta.digest, base_digest);
        assert_eq!(aug_meta.metadata.min_macos_version.as_deref(), Some("14.0"));
        assert_eq!(aug_meta.metadata.ext_dirs, vec!["ext/0".to_string()]);
        assert_eq!(
            aug_meta.metadata.framework_dirs,
            vec!["ext/frameworks/0".to_string()]
        );
        let aug_meta_digest = aug_meta
            .metadata_digest
            .as_ref()
            .expect("augmented metadata_digest");
        let aug_ext_digest = aug_meta
            .ext_digest
            .as_ref()
            .expect("augmented ext_digest");
        let aug_ext_byte_len = aug_meta.ext_byte_len.expect("augmented ext_byte_len");
        assert!(state.get_base_sysroot_bytes(&base_digest).is_some());
        assert!(state.get_in_memory_blob_bytes(aug_meta_digest).is_some());
        let ext_bytes = state
            .get_in_memory_blob_bytes(aug_ext_digest)
            .expect("sysroot/ext cached in in_memory_blobs");
        assert_eq!(ext_bytes.len() as u64, aug_ext_byte_len);

        accept_task.abort();
    }

    #[tokio::test]
    async fn daemon_resolve_shadow_host_for_link_honors_require_darwin_lld() {
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ClusterStatus, ExecuteEvent, ExecuteShardsEvent, ExecuteShardsRequest,
            GetActionResultRequest, GetActionResultResponse, GetClusterStatusRequest,
            GlibcVersion, ToolchainInfo, WorkerSummary,
        };
        use tonic::transport::Server;

        struct DarwinShadowMockExec;

        #[tonic::async_trait]
        impl ExecutionService for DarwinShadowMockExec {
            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;
            async fn execute(
                &self,
                _req: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;
            async fn execute_shards(
                &self,
                _req: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_cluster_status(
                &self,
                _req: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                let make_tc = |host: &str, darwin_lld: bool| ToolchainInfo {
                    rustc_release: "1.99.1".to_string(),
                    commit_hash: "abc123".to_string(),
                    commit_date: "2026-10-01".to_string(),
                    host_triple: host.to_string(),
                    llvm_version: "22.1".to_string(),
                    target_triples: vec![host.to_string(), "aarch64-apple-darwin".to_string()],
                    cgu_sharding_supported: false,
                    supports_sysroot_lld_linking: true,
                    bitcode_sharding_supported: false,
                    llvm_targets: Vec::new(),
                    parallel_frontend_supported: false,
                    cranelift_supported: false,
                    supports_darwin_lld_linking: darwin_lld,
                };
                let make_w = |id: &str, host: &str, minor: u32, darwin_lld: bool| WorkerSummary {
                    worker_id: id.to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![make_tc(host, darwin_lld)],
                    glibc_version: Some(GlibcVersion { major: 2, minor }),
                    speed_score: 5.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: true,
                    supports_native_linking: true,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                };
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![
                        make_w("w-x86-no-darwin-lld", "x86_64-unknown-linux-gnu", 35, false),
                        make_w("w-arm-darwin-lld", "aarch64-unknown-linux-gnu", 31, true),
                    ],
                    cluster_cores: 16,
                    total_active_jobs: 0,
                    cas_blob_count: 0,
                    cas_total_bytes: 0,
                    action_cache_entries: 0,
                    action_cache_hits: 0,
                    action_cache_misses: 0,
                    supports_crates_io_fetch: true,
                }))
            }

            async fn get_action_result(
                &self,
                _req: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_task = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(ExecutionServiceServer::new(DarwinShadowMockExec))
                .serve_with_incoming(incoming)
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("daemon.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let state = make_daemon_state_for_test(dir.path());
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = uds_listener.accept().await else {
                    break;
                };
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(conn_state, stream).await;
                });
            }
        });
        let client = DaemonClient::for_socket(&sock_path);

        let without_darwin_lld = client
            .resolve_shadow_host_for_link(
                &coord_url,
                "1.99.1",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                false,
            )
            .await
            .unwrap()
            .expect("x86_64 selected when require_darwin_lld = false");
        assert_eq!(
            without_darwin_lld.worker_host_triple,
            "x86_64-unknown-linux-gnu"
        );
        assert_eq!(without_darwin_lld.min_native_linking_glibc, (2, 35));

        let with_darwin_lld = client
            .resolve_shadow_host_for_link(
                &coord_url,
                "1.99.1",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                true,
            )
            .await
            .unwrap()
            .expect("aarch64 selected when require_darwin_lld = true");
        assert_eq!(
            with_darwin_lld.worker_host_triple,
            "aarch64-unknown-linux-gnu"
        );
        assert_eq!(with_darwin_lld.min_native_linking_glibc, (2, 31));

        accept_task.abort();
        server_task.abort();
    }
}
