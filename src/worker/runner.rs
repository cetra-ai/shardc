use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;
use uuid::Uuid;

use crate::action_key::{request_link_mode, request_requires_host_abi};
use crate::cas::{
    CasBlobKey, CasError, CasStore, CasWriter, PinGuard, adaptive_zstd_level,
    compress_chunk_level, decode_inline_blob, decode_inline_blobs_bounded, decompress_chunk,
    encode_blob_chunks, encode_inline_blob, resolve_download_zstd_level,
    spawn_stream_encode_file_chunks, spawn_stream_encode_file_chunks_with_level,
};
use crate::config::{
    Config, SANDBOX_MODE_LINUX_NS, is_microvm_mode, is_sandboxed_mode,
    normalize_and_validate_sandbox_mode,
};
use crate::direct_fetch::{
    DIRECT_FETCH_SECRET_LEN, DIRECT_FETCH_WORKER_CAS_GRACE_SECS, DirectFetchSecret,
    current_unix_secs, validate_worker_direct_cas_config, verify_direct_fetch_token,
};
use crate::guest_proto::{GuestCapabilities, GuestRustDriver};
use crate::jobserver::{EpochJobserver, JobserverLease};
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::dtlto_service_client::DtltoServiceClient;
use crate::proto::worker_service_client::WorkerServiceClient;
use crate::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BitcodeCguDone, BitcodeCguEmit,
    BitcodeCguResult, BitcodeCguTask, BitcodeShardSpec, BlobChunk, CANONICAL_PREFIX,
    CHUNK_SIZE_BYTES, CJobCompleted, CObjectResult, ConfirmDtltoOutputUploadRequest,
    ConfirmPresignedUploadsRequest, DeliverShardObjects,
    DownloadBlobRequest, DtltoLeaderParkRequest, DtltoLeaderResumeRequest, DtltoS3DownloadPlan,
    DtltoS3UploadPlan, DtltoTransientChunk, ExecuteCRequest, ExecuteRequest,
    GetPresignedDownloadUrlsRequest, GlibcVersion, HTTP2_CONN_WINDOW_BYTES,
    HTTP2_STREAM_WINDOW_BYTES, InlineBlob, InputFile, InputKind, JobCompleted, JobExecutionError,
    JobLinkFallback, JobPipelinedMetadata, JobSlotsReleased, JobSlotsRequest, LinkMode,
    MAX_CONCURRENT_CAS_TRANSFERS, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_INPUT_BLOBS,
    MAX_INLINE_INPUT_FILE_BYTES, MAX_INLINE_INPUT_TOTAL_BYTES, MAX_INLINE_OUTPUT_BLOBS,
    MAX_INLINE_OUTPUT_FILE_BYTES, MAX_INLINE_OUTPUT_TOTAL_BYTES, OutputFile, PresignedUploadItem,
    RequestDtltoOutputUploadUrlRequest, RequestPresignedUploadUrlsRequest, ShardCompileError,
    ShardCompleted, ShardRole, ShardSpec, ThinLtoBackendDone, ThinLtoBackendTask,
    ThinLtoBatchCancel, ThinLtoBatchInputsReady, ThinLtoBatchSubmit, ThinLtoJobResult,
    ThinLtoRequestBlobs, ToolchainInfo, UpdateToolchains, UploadBlobLiveAck, UploadBlobLiveStage,
    WorkerDraining, WorkerHeartbeat, WorkerRegister, WorkerToCoordinator,
    batch_download_blob_event, coordinator_to_worker, worker_to_coordinator,
};
use crate::s3_cas::MAX_PRESIGNED_RPC_ITEMS;
use crate::transport::{CoordinatorChannel, CoordinatorClientTransport};
use crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES;
use crate::worker::bwrap::{BwrapDtltoError, WorkerSandboxMode, probe_bwrap_sandbox_with_seccomp};
use crate::worker::clang::{DiscoveredClang, DiscoveredDtltoClang, run_direct_clang_compile};
use crate::worker::codegen_plugin::{
    AssembleIpcBarrier, BarrierDecision, IMPORTED_MANIFEST_FILENAME, ShardManifestModule,
    cached_plugin_path, ensure_plugin_built, ensure_plugin_built_async, failed_marker_path,
    format_imported_manifest, is_nightly_release, is_safe_filename, lookup_cached_plugin,
    sysroot_has_rustc_dev,
};
use crate::worker::executor::{
    BitcodeShardExecutionConfig, ConfinedHostFile, DtltoBatchExecutionOutcome, DtltoHostBridge,
    DtltoLinkLeaderConfig, ExecutionContext, ExecutionOutcome, Executor, LocalProcessExecutor,
    MAX_CONCURRENT_BITCODE_CGU_READS, OutputUploadEntry, OutputUploadPayload, OutputUploader,
    PipelinedMetadataEmit, ShardExecutionConfig, ShardExecutionRole, SlotControlMsg,
};
use crate::worker::guest_client::{HostGuestDtltoBridge, HostResolvedDtltoResult};
use crate::worker::imds::{DEFAULT_IMDS_BASE_URL, DEFAULT_IMDS_POLL_INTERVAL};
use crate::worker::erofs_store::{
    ErofsGcAction, ErofsPackOutcome, ErofsReconcileReport, ErofsToolchainStore,
    canonical_toolchain_key,
};
use crate::worker::kvm_probe::KvmHostProbeConfig;
use crate::worker::sandbox::SandboxManager;
use crate::worker::toolchain::{
    DiscoveredToolchain, detect_glibc_version, install_toolchain_blocking,
    merge_toolchain_into, probe_native_linker_available, try_install_rustc_dev_component,
    uninstall_toolchain_blocking, validate_install_toolchain_request,
};
use crate::worker::tree_cache::{TreePinGuard, WorkerTreeCache};
use crate::worker::vm_driver::{MicroVmDriverConfig, SingleVmFirecrackerDriver};
use crate::worker::vm_exec::{
    KvmBitcodeJobParams, KvmClangJobParams, KvmDtltoBackendJobParams, KvmRustcJobParams,
};
use crate::worker::vm_pool::{FirecrackerVmBackend, MicroVmPool, MicroVmPoolConfig, VmBackend};

struct ActiveJobGuard {
    counter: Arc<AtomicU32>,
}

impl ActiveJobGuard {
    fn new(counter: Arc<AtomicU32>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EvictionDecision {
    NotNeeded,
    Evict(String),
    AllBusy,
}

struct DynamicToolchainTracker {
    max_dynamic: usize,
    baked_names: HashSet<String>,
    lru: HashMap<String, Instant>,
    active_uses: HashMap<String, usize>,
}

impl DynamicToolchainTracker {
    fn new(max_dynamic: usize, initial_toolchains: &[DiscoveredToolchain]) -> Self {
        let baked_names = initial_toolchains
            .iter()
            .filter_map(|tc| tc.rustup_toolchain_name.clone())
            .collect();
        Self {
            max_dynamic,
            baked_names,
            lru: HashMap::new(),
            active_uses: HashMap::new(),
        }
    }

    fn record_dynamic_installed(&mut self, name: &str, now: Instant) {
        if !self.baked_names.contains(name) {
            self.lru.insert(name.to_string(), now);
        }
    }

    fn touch_and_acquire(&mut self, name: Option<&str>, now: Instant) -> Option<String> {
        let name = name?;
        if self.lru.contains_key(name) {
            self.lru.insert(name.to_string(), now);
        }
        *self.active_uses.entry(name.to_string()).or_insert(0) += 1;
        Some(name.to_string())
    }

    fn release(&mut self, name: &str) {
        if let Some(count) = self.active_uses.get_mut(name) {
            if *count <= 1 {
                self.active_uses.remove(name);
            } else {
                *count -= 1;
            }
        }
    }

    fn select_eviction_victim(&self) -> EvictionDecision {
        if self.max_dynamic == 0 || self.lru.len() < self.max_dynamic {
            return EvictionDecision::NotNeeded;
        }
        self.lru
            .iter()
            .filter(|(name, _)| {
                !self.baked_names.contains(name.as_str())
                    && self.active_uses.get(name.as_str()).copied().unwrap_or(0) == 0
            })
            .min_by(|(a_name, a_ts), (b_name, b_ts)| {
                a_ts.cmp(b_ts).then_with(|| a_name.cmp(b_name))
            })
            .map(|(name, _)| EvictionDecision::Evict(name.clone()))
            .unwrap_or(EvictionDecision::AllBusy)
    }

    fn remove_dynamic(&mut self, name: &str) {
        self.lru.remove(name);
    }
}

struct ActiveToolchainUseGuard {
    tracker: Option<Arc<Mutex<DynamicToolchainTracker>>>,
    name: Option<String>,
}

impl ActiveToolchainUseGuard {
    fn acquire(
        tracker: Option<&Arc<Mutex<DynamicToolchainTracker>>>,
        name: Option<&str>,
    ) -> Self {
        let acquired_name = tracker.and_then(|t| {
            let mut guard = t.lock().unwrap_or_else(|e| e.into_inner());
            guard.touch_and_acquire(name, Instant::now())
        });
        Self {
            tracker: tracker.cloned(),
            name: acquired_name,
        }
    }
}

impl Drop for ActiveToolchainUseGuard {
    fn drop(&mut self) {
        if let (Some(tracker), Some(name)) = (&self.tracker, &self.name) {
            let mut guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
            guard.release(name);
        }
    }
}

const WORKER_CAS_POOL_SIZE: usize = 4;
const MAX_WORKER_CONCURRENT_CAS_DOWNLOADS: usize = 16;
const BATCH_DOWNLOAD_MAX_DIGESTS: usize = 64;
const MAX_CONCURRENT_BG_UPLOADS: usize = 4;
const MAX_BG_UPLOAD_STAGED_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const DELTA_DEFER_FULL_UPLOAD_MIN_BYTES: u64 = 64 * 1024 * 1024;
const UPLOAD_STAGING_DIR_NAME: &str = ".upload-staging";

const COMPLETED_DTLTO_PACK_CACHE_CAP: usize = 1024;
const DTLTO_S3_UPLOAD_CONCURRENCY: usize = 16;
const DTLTO_S3_DOWNLOAD_CONCURRENCY: usize = 8;
const DTLTO_S3_STANDALONE_STREAM_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
const DTLTO_S3_ZSTD_WINDOW_LOG_MAX: u32 = 27;
const DTLTO_S3_PUT_MAX_ATTEMPTS: usize = 3;

type DownloadWatchRx = tokio::sync::watch::Receiver<Option<Result<(), String>>>;
type InFlightDownloadMap = Arc<Mutex<HashMap<CasBlobKey, DownloadWatchRx>>>;
type InFlightTreeDownloadMap = Arc<Mutex<HashMap<String, DownloadWatchRx>>>;
type InFlightDtltoPackMap = Arc<Mutex<HashMap<(String, String), DownloadWatchRx>>>;
type CompletedDtltoPackKey = (String, String, String);

struct CompletedDtltoPackCache {
    entries: HashMap<CompletedDtltoPackKey, HashSet<String>>,
    order: VecDeque<CompletedDtltoPackKey>,
}

impl CompletedDtltoPackCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, key: &CompletedDtltoPackKey) -> Option<&HashSet<String>> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: CompletedDtltoPackKey, members: HashSet<String>) {
        if self.entries.contains_key(&key) {
            self.entries.insert(key, members);
            return;
        }
        while self.entries.len() >= COMPLETED_DTLTO_PACK_CACHE_CAP {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, members);
    }

    fn remove(&mut self, key: &CompletedDtltoPackKey) {
        if self.entries.remove(key).is_some() {
            self.order.retain(|k| k != key);
        }
    }
}

pub(crate) struct WorkerCasPool {
    clients: Vec<CasServiceClient<CoordinatorChannel>>,
    next_idx: AtomicUsize,
    download_sem: Arc<Semaphore>,
    in_flight_downloads: InFlightDownloadMap,
    in_flight_tree_downloads: InFlightTreeDownloadMap,
    in_flight_dtlto_packs: InFlightDtltoPackMap,
    completed_dtlto_packs: Arc<Mutex<CompletedDtltoPackCache>>,
    batch_download_supported: AtomicBool,
    live_upload_supported: AtomicBool,
    presigned_download_supported: AtomicBool,
    presigned_upload_supported: AtomicBool,
    dtlto_output_presign_supported: AtomicBool,
    binary_delta_presign_supported: AtomicBool,
    http_client: reqwest::Client,
    shutdown_tx: watch::Sender<bool>,
}

impl WorkerCasPool {
    #[cfg(test)]
    pub(crate) fn from_single(client: CasServiceClient<CoordinatorChannel>) -> Self {
        Self::new(vec![client])
    }

    fn new(clients: Vec<CasServiceClient<CoordinatorChannel>>) -> Self {
        assert!(
            !clients.is_empty(),
            "WorkerCasPool requires at least one CasServiceClient"
        );
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(120))
            .build()
            .expect("failed to build worker S3 HTTP client");
        Self {
            clients,
            next_idx: AtomicUsize::new(0),
            download_sem: Arc::new(Semaphore::new(MAX_WORKER_CONCURRENT_CAS_DOWNLOADS)),
            in_flight_downloads: Arc::new(Mutex::new(HashMap::new())),
            in_flight_tree_downloads: Arc::new(Mutex::new(HashMap::new())),
            in_flight_dtlto_packs: Arc::new(Mutex::new(HashMap::new())),
            completed_dtlto_packs: Arc::new(Mutex::new(CompletedDtltoPackCache::new())),
            batch_download_supported: AtomicBool::new(true),
            live_upload_supported: AtomicBool::new(true),
            presigned_download_supported: AtomicBool::new(true),
            presigned_upload_supported: AtomicBool::new(true),
            dtlto_output_presign_supported: AtomicBool::new(true),
            binary_delta_presign_supported: AtomicBool::new(true),
            http_client,
            shutdown_tx,
        }
    }

    fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    fn cancel_all_downloads(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    fn next_client(&self) -> CasServiceClient<CoordinatorChannel> {
        let idx = self.next_idx.fetch_add(1, Ordering::Relaxed) % self.clients.len();
        self.clients[idx].clone()
    }
}

struct StagedUploadFile {
    path: PathBuf,
    staged_paths: Arc<Mutex<HashSet<PathBuf>>>,
}

impl Drop for StagedUploadFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        self.staged_paths
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.path);
    }
}

struct BgUploadReservation {
    _permit: tokio::sync::OwnedSemaphorePermit,
    staged_bytes: Arc<AtomicU64>,
    bytes: u64,
}

impl Drop for BgUploadReservation {
    fn drop(&mut self) {
        self.staged_bytes.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

struct BackgroundUploadSupervisor {
    staging_dir: PathBuf,
    max_staged_bytes: u64,
    slot_sem: Arc<Semaphore>,
    staged_bytes: Arc<AtomicU64>,
    tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    staged_paths: Arc<Mutex<HashSet<PathBuf>>>,
    #[cfg(test)]
    force_rename: AtomicBool,
}

impl BackgroundUploadSupervisor {
    fn new(staging_dir: PathBuf) -> Self {
        Self {
            staging_dir,
            max_staged_bytes: MAX_BG_UPLOAD_STAGED_BYTES,
            slot_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_BG_UPLOADS)),
            staged_bytes: Arc::new(AtomicU64::new(0)),
            tasks: Arc::new(Mutex::new(Vec::new())),
            staged_paths: Arc::new(Mutex::new(HashSet::new())),
            #[cfg(test)]
            force_rename: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    fn with_limits(staging_dir: PathBuf, max_concurrent: usize, max_staged_bytes: u64) -> Self {
        Self {
            staging_dir,
            max_staged_bytes,
            slot_sem: Arc::new(Semaphore::new(max_concurrent)),
            staged_bytes: Arc::new(AtomicU64::new(0)),
            tasks: Arc::new(Mutex::new(Vec::new())),
            staged_paths: Arc::new(Mutex::new(HashSet::new())),
            force_rename: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    fn staged_bytes(&self) -> u64 {
        self.staged_bytes.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn set_force_rename(&self, enabled: bool) {
        self.force_rename.store(enabled, Ordering::Relaxed);
    }

    fn try_reserve(&self, bytes: u64) -> Option<BgUploadReservation> {
        let permit = self.slot_sem.clone().try_acquire_owned().ok()?;
        let mut cur = self.staged_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.checked_add(bytes).filter(|&n| n <= self.max_staged_bytes)?;
            match self.staged_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(BgUploadReservation {
                        _permit: permit,
                        staged_bytes: Arc::clone(&self.staged_bytes),
                        bytes,
                    });
                }
                Err(observed) => cur = observed,
            }
        }
    }

    fn stage_file(&self, src_path: &Path, digest: &str) -> anyhow::Result<Arc<StagedUploadFile>> {
        use anyhow::Context as _;

        std::fs::create_dir_all(&self.staging_dir).with_context(|| {
            format!(
                "failed creating background upload staging dir {}",
                self.staging_dir.display()
            )
        })?;
        let dst = self
            .staging_dir
            .join(format!("{}-{}.stage", Uuid::new_v4(), digest));

        #[cfg(test)]
        let force_rename = self.force_rename.load(Ordering::Relaxed);
        #[cfg(not(test))]
        let force_rename = false;

        if force_rename {
            std::fs::rename(src_path, &dst).with_context(|| {
                format!(
                    "failed moving {} to staging path {}",
                    src_path.display(),
                    dst.display()
                )
            })?;
        } else if let Err(link_err) = std::fs::hard_link(src_path, &dst) {
            std::fs::rename(src_path, &dst).with_context(|| {
                format!(
                    "failed hardlinking ({link_err}) or renaming {} to staging path {}",
                    src_path.display(),
                    dst.display()
                )
            })?;
        }

        self.staged_paths
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(dst.clone());

        Ok(Arc::new(StagedUploadFile {
            path: dst,
            staged_paths: Arc::clone(&self.staged_paths),
        }))
    }

    fn spawn_task(&self, fut: impl Future<Output = ()> + Send + 'static) {
        let mut guard = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        guard.retain(|h| !h.is_finished());
        guard.push(tokio::spawn(fut));
    }

    /// Awaits all currently spawned background upload tasks until `deadline`.
    /// Returns `true` if all tasks finished before `deadline`, `false` on timeout
    /// (leaving any unfinished tasks for `shutdown()` to abort).
    async fn wait_drained_until(&self, deadline: tokio::time::Instant) -> bool {
        struct RestoreTasksOnDrop<'a> {
            tasks: &'a Mutex<Vec<tokio::task::JoinHandle<()>>>,
            taken: Vec<tokio::task::JoinHandle<()>>,
        }

        impl Drop for RestoreTasksOnDrop<'_> {
            fn drop(&mut self) {
                if self.taken.is_empty() {
                    return;
                }
                let mut guard = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
                for h in self.taken.drain(..) {
                    if !h.is_finished() {
                        guard.push(h);
                    }
                }
            }
        }

        loop {
            let taken = {
                let mut guard = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
                std::mem::take(&mut *guard)
                    .into_iter()
                    .filter(|h| !h.is_finished())
                    .collect::<Vec<_>>()
            };
            if taken.is_empty() {
                return true;
            }
            let mut restore_guard = RestoreTasksOnDrop {
                tasks: &self.tasks,
                taken,
            };
            let res = tokio::time::timeout_at(deadline, async {
                for h in &mut restore_guard.taken {
                    let _ = h.await;
                }
            })
            .await;
            match res {
                Ok(()) => {
                    restore_guard.taken.clear();
                    drop(restore_guard);
                }
                Err(_elapsed) => {
                    drop(restore_guard);
                    return false;
                }
            }
        }
    }

    async fn shutdown(&self) {
        let handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut guard = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *guard)
        };
        for h in &handles {
            h.abort();
        }
        for h in handles {
            let _ = h.await;
        }
        let remaining: Vec<PathBuf> = {
            let mut guard = self.staged_paths.lock().unwrap_or_else(|p| p.into_inner());
            guard.drain().collect()
        };
        for path in remaining {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for BackgroundUploadSupervisor {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            for h in tasks.drain(..) {
                h.abort();
            }
        }
        if let Ok(mut paths) = self.staged_paths.lock() {
            for path in paths.drain() {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

fn spawn_file_chunk_stream(
    digest: String,
    path: PathBuf,
    size_bytes: u64,
) -> (
    mpsc::Receiver<BlobChunk>,
    Arc<Mutex<Option<String>>>,
    AbortOnDrop,
    AbortOnDrop,
) {
    let (res_tx, mut res_rx) = mpsc::channel::<Result<BlobChunk, CasError>>(8);
    let (chunk_tx, chunk_rx) = mpsc::channel::<BlobChunk>(8);
    let enc_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let enc_guard = AbortOnDrop(spawn_stream_encode_file_chunks(
        digest,
        path,
        size_bytes,
        String::new(),
        None,
        res_tx,
    ));
    let enc_err_c = Arc::clone(&enc_err);
    let bridge_guard = AbortOnDrop(tokio::spawn(async move {
        while let Some(res) = res_rx.recv().await {
            match res {
                Ok(chunk) => {
                    if chunk_tx.send(chunk).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    *enc_err_c.lock().unwrap_or_else(|p| p.into_inner()) = Some(e.to_string());
                    break;
                }
            }
        }
        drop(chunk_tx);
    }));
    (chunk_rx, enc_err, enc_guard, bridge_guard)
}

fn staged_to_upload_entries(
    staged: &[(String, bool, u64, Arc<StagedUploadFile>)],
) -> Vec<OutputUploadEntry> {
    staged
        .iter()
        .map(|(digest, is_executable, size_bytes, sf)| OutputUploadEntry {
            digest: digest.clone(),
            is_executable: *is_executable,
            is_linked_binary: false,
            rel_path: String::new(),
            payload: OutputUploadPayload::File {
                path: sf.path.clone(),
                size_bytes: *size_bytes,
            },
        })
        .collect()
}

struct RegisteredLiveUpload {
    digest: String,
    staged_file: Arc<StagedUploadFile>,
    resp_stream: tonic::Streaming<UploadBlobLiveAck>,
    enc_guard: AbortOnDrop,
    bridge_guard: AbortOnDrop,
    enc_err: Arc<Mutex<Option<String>>>,
}

enum LiveRegisterOutcome {
    Registered(Box<RegisteredLiveUpload>),
    Unimplemented,
    Failed(anyhow::Error),
}

struct DirectCasAuthState {
    worker_id: String,
    secret: Mutex<Option<DirectFetchSecret>>,
}

struct SessionSecretGuard {
    auth: Arc<DirectCasAuthState>,
}

impl Drop for SessionSecretGuard {
    fn drop(&mut self) {
        *self.auth.secret.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

struct DirectCasListenerGuard {
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for DirectCasListenerGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.handle.abort();
    }
}

fn cas_err_to_status(err: CasError) -> tonic::Status {
    match err {
        CasError::InvalidDigest(msg) | CasError::Codec(msg) => tonic::Status::invalid_argument(msg),
        CasError::ChunkTooLarge { actual, max } => {
            tonic::Status::invalid_argument(format!("chunk size {actual} exceeds limit {max}"))
        }
        CasError::DigestMismatch { expected, actual } => {
            tonic::Status::invalid_argument(format!(
                "digest mismatch: expected {expected}, got {actual}"
            ))
        }
        CasError::NotFound(msg) => tonic::Status::not_found(msg),
        CasError::Io(e) => tonic::Status::internal(format!("cas io error: {e}")),
    }
}

struct DirectCasServiceImpl {
    cas: Arc<CasStore>,
    auth: Arc<DirectCasAuthState>,
}

#[tonic::async_trait]
impl crate::proto::cas_service_server::CasService for DirectCasServiceImpl {
    async fn find_missing_blobs(
        &self,
        _request: tonic::Request<crate::proto::FindMissingBlobsRequest>,
    ) -> Result<tonic::Response<crate::proto::FindMissingBlobsResponse>, tonic::Status> {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }

    async fn upload_blob(
        &self,
        _request: tonic::Request<tonic::Streaming<BlobChunk>>,
    ) -> Result<tonic::Response<crate::proto::UploadBlobResponse>, tonic::Status> {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, tonic::Status>>;

    async fn upload_blob_live(
        &self,
        _request: tonic::Request<tonic::Streaming<BlobChunk>>,
    ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;

    async fn download_blob(
        &self,
        request: tonic::Request<DownloadBlobRequest>,
    ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .filter(|t| !t.is_empty())
            .ok_or_else(|| tonic::Status::unauthenticated("missing bearer token"))?
            .to_string();

        let secret = self
            .auth
            .secret
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .ok_or_else(|| tonic::Status::unauthenticated("direct fetch inactive"))?;

        let inner = request.into_inner();
        let digest = inner.digest;
        let preferred_zstd_level = inner.preferred_zstd_level;
        CasStore::validate_digest(&digest).map_err(cas_err_to_status)?;

        if !verify_direct_fetch_token(
            secret.as_bytes(),
            &self.auth.worker_id,
            &digest,
            &token,
            current_unix_secs(),
        ) {
            return Err(tonic::Status::unauthenticated("invalid or expired token"));
        }

        let mut found: Option<(CasBlobKey, PinGuard, u64)> = None;
        for is_exec in [false, true] {
            let key = CasBlobKey::new(digest.clone(), is_exec);
            match self.cas.pin_with_size(&key, Duration::ZERO) {
                Ok((pin, size_bytes)) => {
                    found = Some((key, pin, size_bytes));
                    break;
                }
                Err(CasError::NotFound(_)) => continue,
                Err(err) => return Err(cas_err_to_status(err)),
            }
        }
        let Some((key, pin, size_bytes)) = found else {
            return Err(tonic::Status::not_found(format!("blob {digest} not found")));
        };
        let blob_path = self.cas.blob_path(&key).map_err(cas_err_to_status)?;

        let level = resolve_download_zstd_level(size_bytes, preferred_zstd_level);
        let (enc_tx, mut enc_rx) = mpsc::channel::<Result<BlobChunk, CasError>>(8);
        let enc_handle = spawn_stream_encode_file_chunks_with_level(
            digest,
            blob_path,
            size_bytes,
            String::new(),
            Some(pin),
            Some(level),
            enc_tx,
        );
        let (out_tx, out_rx) = mpsc::channel::<Result<BlobChunk, tonic::Status>>(16);
        tokio::spawn(async move {
            while let Some(res) = enc_rx.recv().await {
                match res {
                    Ok(chunk) => {
                        if out_tx.send(Ok(chunk)).await.is_err() {
                            drop(enc_rx);
                            let _ = enc_handle.await;
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = out_tx.send(Err(cas_err_to_status(err))).await;
                        break;
                    }
                }
            }
            drop(enc_rx);
            let _ = enc_handle.await;
        });

        Ok(tonic::Response::new(ReceiverStream::new(out_rx)))
    }

    async fn batch_upload_blobs(
        &self,
        _request: tonic::Request<tonic::Streaming<BlobChunk>>,
    ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status> {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

    async fn batch_download_blobs(
        &self,
        _request: tonic::Request<BatchDownloadBlobsRequest>,
    ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }

    async fn renew_session_lease(
        &self,
        _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
    ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status> {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }

    async fn release_session_lease(
        &self,
        _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
    ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status> {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }

    async fn get_presigned_download_urls(
        &self,
        _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
    ) -> Result<tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>, tonic::Status>
    {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }

    async fn request_presigned_upload_urls(
        &self,
        _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
    ) -> Result<tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>, tonic::Status>
    {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }

    async fn confirm_presigned_uploads(
        &self,
        _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
    ) -> Result<tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>, tonic::Status>
    {
        Err(tonic::Status::permission_denied(
            "worker CAS is read-only DownloadBlob",
        ))
    }
}

fn validate_presigned_url(raw: &str) -> anyhow::Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw)
        .map_err(|e| anyhow::anyhow!("invalid pre-signed URL: {e}"))?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "pre-signed URL must use http or https scheme"
    );
    anyhow::ensure!(url.has_host(), "pre-signed URL missing host");
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "pre-signed URL must not contain userinfo"
    );
    anyhow::ensure!(
        url.fragment().is_none(),
        "pre-signed URL must not contain fragment"
    );
    Ok(url)
}

struct CountingWriter<W> {
    inner: W,
    bytes_written: u64,
}

impl<W: std::io::Write> std::io::Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes_written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct BinaryDeltaJobContext {
    job_id: String,
    tenant_id: String,
    delta_base_digest: Option<String>,
    delta_base_cache: Arc<crate::worker::delta_base_cache::DeltaBaseCache>,
    worker_client: Option<WorkerServiceClient<CoordinatorChannel>>,
    cpu_budget: usize,
}

/// Static early-abort budget during overlapped delta encoding: `min(target_size / 4, MAX_DELTA_PAYLOAD_BYTES)`.
fn static_binary_delta_budget(target_size: u64) -> u64 {
    (target_size / 4).min(crate::proto::MAX_DELTA_PAYLOAD_BYTES)
}

/// Final delivery gate once full upload finishes (if `full_zstd_bytes` is known):
/// requires `delta_size <= full_zstd_bytes / 2` when `Some(z)` and `delta_size <= static_budget`.
fn passes_binary_delta_delivery_gate(
    delta_size: u64,
    target_size: u64,
    full_zstd_bytes: Option<u64>,
) -> bool {
    if delta_size == 0 || delta_size > static_binary_delta_budget(target_size) {
        return false;
    }
    match full_zstd_bytes {
        Some(full_zstd) => delta_size <= full_zstd / 2,
        None => true,
    }
}

/// Guarantees `base_pin` is ALWAYS dropped before `target_pin` on every exit path
/// (normal return, upload error `?`, or `tokio::select!` cancellation), preventing
/// eviction of the newly built target when `2 * target_size > delta_base_cache_max_bytes`.
struct DeltaPinGuard {
    base_pin: Option<crate::worker::delta_base_cache::DeltaBasePin>,
    target_pin: Option<crate::worker::delta_base_cache::DeltaBasePin>,
}

impl Drop for DeltaPinGuard {
    fn drop(&mut self) {
        drop(self.base_pin.take());
        drop(self.target_pin.take());
    }
}

#[derive(Clone)]
struct ProactiveRlibUploadContext {
    extract_embedded_llvmbc: bool,
    llvm_major: u32,
    local_clang_bin: Option<PathBuf>,
    min_bytes: u64,
    prewarmer: Arc<crate::worker::rlib_unpack::ProactiveRlibPrewarmer>,
}

struct GrpcOutputUploader {
    cas_pool: Arc<WorkerCasPool>,
    cas: Arc<CasStore>,
    bg_uploads: Option<Arc<BackgroundUploadSupervisor>>,
    allow_overlapped_upload: bool,
    conditional_overlapped_upload_cap: Option<u64>,
    local_cas_for_direct_fetch: Option<Arc<CasStore>>,
    binary_delta_ctx: Option<BinaryDeltaJobContext>,
    produced_binary_delta: std::sync::Mutex<Option<crate::proto::BinaryDeltaDelivery>>,
    proactive_rlib_ctx: Option<ProactiveRlibUploadContext>,
    produced_rlibs_for_prewarm: std::sync::Mutex<Vec<(PinGuard, PathBuf, String)>>,
}

impl GrpcOutputUploader {
    fn take_binary_delta(&self) -> Option<crate::proto::BinaryDeltaDelivery> {
        self.produced_binary_delta
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    fn take_produced_rlibs_for_prewarm(
        &self,
    ) -> Option<(ProactiveRlibUploadContext, Vec<(PinGuard, PathBuf, String)>)> {
        let rlibs = std::mem::take(
            &mut *self
                .produced_rlibs_for_prewarm
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        let ctx = self.proactive_rlib_ctx.as_ref()?;
        if rlibs.is_empty() {
            None
        } else {
            Some((ctx.clone(), rlibs))
        }
    }

    async fn try_upload_entries_presigned(
        &self,
        entries: Vec<OutputUploadEntry>,
    ) -> anyhow::Result<(Vec<OutputUploadEntry>, HashMap<String, u64>)> {
        if !self
            .cas_pool
            .presigned_upload_supported
            .load(Ordering::Relaxed)
            || entries.is_empty()
        {
            return Ok((entries, HashMap::new()));
        }

        let mut deduped: Vec<OutputUploadEntry> = Vec::with_capacity(entries.len());
        let mut seen: HashSet<String> = HashSet::with_capacity(entries.len());
        for entry in entries {
            if seen.insert(entry.digest.clone()) {
                deduped.push(entry);
            }
        }

        let items: Vec<PresignedUploadItem> = deduped
            .iter()
            .map(|entry| PresignedUploadItem {
                digest: entry.digest.clone(),
                raw_size_bytes: match &entry.payload {
                    OutputUploadPayload::Bytes(data) => data.len() as u64,
                    OutputUploadPayload::File { size_bytes, .. } => *size_bytes,
                },
            })
            .collect();

        let mut upload_url_map: HashMap<String, reqwest::Url> = HashMap::new();
        let mut already_present: HashSet<String> = HashSet::new();
        for chunk in items.chunks(MAX_PRESIGNED_RPC_ITEMS) {
            let mut client = self.cas_pool.next_client();
            match client
                .request_presigned_upload_urls(RequestPresignedUploadUrlsRequest {
                    items: chunk.to_vec(),
                })
                .await
            {
                Ok(resp) => {
                    let inner = resp.into_inner();
                    for digest in inner.already_present_digests {
                        already_present.insert(digest);
                    }
                    for item in inner.upload_urls {
                        match validate_presigned_url(&item.url) {
                            Ok(parsed) => {
                                upload_url_map.insert(item.digest, parsed);
                            }
                            Err(err) => {
                                tracing::debug!(
                                    digest = %item.digest,
                                    error = %err,
                                    "ignoring invalid pre-signed PUT URL; falling back to gRPC"
                                );
                            }
                        }
                    }
                }
                Err(status) if status.code() == tonic::Code::Unimplemented => {
                    self.cas_pool
                        .presigned_upload_supported
                        .store(false, Ordering::Relaxed);
                    return Ok((deduped, HashMap::new()));
                }
                Err(status) => {
                    tracing::debug!(
                        %status,
                        "RequestPresignedUploadUrls failed; falling back to gRPC"
                    );
                    break;
                }
            }
        }

        let mut to_upload: Vec<(OutputUploadEntry, reqwest::Url)> = Vec::new();
        let mut remaining_for_grpc: Vec<OutputUploadEntry> = Vec::new();
        let mut local_cas_entries: Vec<OutputUploadEntry> = Vec::new();
        for entry in deduped {
            if already_present.contains(&entry.digest) {
                local_cas_entries.push(entry);
            } else if let Some(url) = upload_url_map.remove(&entry.digest) {
                to_upload.push((entry, url));
            } else {
                remaining_for_grpc.push(entry);
            }
        }

        let mut uploaded_entries: Vec<OutputUploadEntry> = Vec::with_capacity(to_upload.len());
        let mut uploaded_zstd_sizes: HashMap<String, u64> = HashMap::new();
        if !to_upload.is_empty() {
            let mut join_set: JoinSet<anyhow::Result<(OutputUploadEntry, bool, Option<u64>)>> =
                JoinSet::new();
            for (entry, url) in to_upload {
                while join_set.len() >= MAX_CONCURRENT_CAS_TRANSFERS {
                    match join_set.join_next().await.expect("join_set non-empty") {
                        Ok(Ok((entry, true, maybe_zst))) => {
                            if let Some(sz) = maybe_zst {
                                uploaded_zstd_sizes.insert(entry.digest.clone(), sz);
                            }
                            uploaded_entries.push(entry);
                        }
                        Ok(Ok((entry, false, _))) => remaining_for_grpc.push(entry),
                        Ok(Err(err)) => return Err(err),
                        Err(err) => {
                            return Err(anyhow::Error::from(err)
                                .context("pre-signed PUT task panicked"));
                        }
                    }
                }

                let http_client = self.cas_pool.http_client.clone();
                let cas_tmp_dir = self.cas.temp_dir();
                join_set.spawn(async move {
                    let digest = entry.digest;
                    let is_executable = entry.is_executable;
                    let is_linked_binary = entry.is_linked_binary;
                    let rel_path = entry.rel_path;
                    match entry.payload {
                        OutputUploadPayload::Bytes(data) => {
                            let (data, zst_res) = tokio::task::spawn_blocking(move || {
                                let level = adaptive_zstd_level(data.len() as u64);
                                let zst_res = zstd::bulk::compress(&data, level);
                                (data, zst_res)
                            })
                            .await
                            .map_err(|err| {
                                anyhow::Error::from(err).context(format!(
                                    "zstd compress task panicked during pre-signed PUT for {digest}"
                                ))
                            })?;
                            let zst = match zst_res {
                                Ok(z) => z,
                                Err(err) => {
                                    tracing::warn!(
                                        %digest,
                                        error = %err,
                                        "zstd compress failed for pre-signed PUT; falling back to gRPC"
                                    );
                                    return Ok((
                                        OutputUploadEntry {
                                            digest,
                                            is_executable,
                                            is_linked_binary,
                                            rel_path,
                                            payload: OutputUploadPayload::Bytes(data),
                                        },
                                        false,
                                        None,
                                    ));
                                }
                            };
                            let zst_len = zst.len() as u64;
                            let put_ok = match http_client
                                .put(url)
                                .header(reqwest::header::CONTENT_LENGTH, zst.len())
                                .body(zst)
                                .send()
                                .await
                            {
                                Ok(resp) => {
                                    if resp.status().is_success() {
                                        true
                                    } else {
                                        tracing::debug!(
                                            %digest,
                                            status = %resp.status(),
                                            "pre-signed S3 PUT returned non-success status; falling back to gRPC"
                                        );
                                        false
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        %digest,
                                        error = %err.without_url(),
                                        "S3 pre-signed PUT failed; falling back to gRPC"
                                    );
                                    false
                                }
                            };
                            Ok((
                                OutputUploadEntry {
                                    digest,
                                    is_executable,
                                    is_linked_binary,
                                    rel_path,
                                    payload: OutputUploadPayload::Bytes(data),
                                },
                                put_ok,
                                put_ok.then_some(zst_len),
                            ))
                        }
                        OutputUploadPayload::File { path, size_bytes } => {
                            let src_path = path.clone();
                            let compress_res = tokio::task::spawn_blocking(
                                move || -> anyhow::Result<(tempfile::TempPath, u64)> {
                                    use std::io::Write as _;
                                    std::fs::create_dir_all(&cas_tmp_dir)?;
                                    let tmp = tempfile::NamedTempFile::new_in(&cas_tmp_dir)?;
                                    let counting = CountingWriter {
                                        inner: std::io::BufWriter::with_capacity(
                                            crate::cas::LARGE_IO_BUF_BYTES,
                                            tmp,
                                        ),
                                        bytes_written: 0,
                                    };
                                    let level = adaptive_zstd_level(size_bytes);
                                    let mut encoder =
                                        zstd::stream::write::Encoder::new(counting, level)?;
                                    crate::cas::configure_zstd_encoder_for_size(
                                        &mut encoder,
                                        size_bytes,
                                    )?;
                                    let mut src = std::io::BufReader::with_capacity(
                                        crate::cas::LARGE_IO_BUF_BYTES,
                                        std::fs::File::open(&src_path)?,
                                    );
                                    let bytes_copied = std::io::copy(&mut src, &mut encoder)?;
                                    anyhow::ensure!(
                                        bytes_copied == size_bytes,
                                        "output file {} size mismatch: copied {bytes_copied} != expected {size_bytes}",
                                        src_path.display()
                                    );
                                    let mut counting = encoder.finish()?;
                                    counting.flush()?;
                                    let zst_size = counting.bytes_written;
                                    let tmp = counting.inner.into_inner().map_err(|e| {
                                        anyhow::anyhow!(
                                            "failed to flush zstd temp file: {}",
                                            e.error()
                                        )
                                    })?;
                                    Ok((tmp.into_temp_path(), zst_size))
                                },
                            )
                            .await;
                            let (temp_path, zst_size) = match compress_res {
                                Ok(Ok(pair)) => pair,
                                Ok(Err(err)) => {
                                    tracing::debug!(
                                        %digest,
                                        error = %err,
                                        "S3 PUT file compression failed; falling back to gRPC"
                                    );
                                    return Ok((
                                        OutputUploadEntry {
                                            digest,
                                            is_executable,
                                            is_linked_binary,
                                            rel_path,
                                            payload: OutputUploadPayload::File { path, size_bytes },
                                        },
                                        false,
                                        None,
                                    ));
                                }
                                Err(err) => {
                                    return Err(anyhow::Error::from(err).context(format!(
                                        "S3 PUT file compression task panicked for {digest}"
                                    )));
                                }
                            };
                            let put_ok = match tokio::fs::File::open(&temp_path).await {
                                Ok(file) => match http_client
                                    .put(url)
                                    .header(reqwest::header::CONTENT_LENGTH, zst_size)
                                    .body(reqwest::Body::from(file))
                                    .send()
                                    .await
                                {
                                    Ok(resp) => {
                                        if resp.status().is_success() {
                                            true
                                        } else {
                                            tracing::debug!(
                                                %digest,
                                                status = %resp.status(),
                                                "pre-signed S3 PUT returned non-success status; falling back to gRPC"
                                            );
                                            false
                                        }
                                    }
                                    Err(err) => {
                                        tracing::debug!(
                                            %digest,
                                            error = %err.without_url(),
                                            "S3 pre-signed PUT failed; falling back to gRPC"
                                        );
                                        false
                                    }
                                },
                                Err(err) => {
                                    tracing::debug!(
                                        %digest,
                                        error = %err,
                                        "failed opening compressed temp file for S3 PUT"
                                    );
                                    false
                                }
                            };
                            drop(temp_path);
                            Ok((
                                OutputUploadEntry {
                                    digest,
                                    is_executable,
                                    is_linked_binary,
                                    rel_path,
                                    payload: OutputUploadPayload::File { path, size_bytes },
                                },
                                put_ok,
                                put_ok.then_some(zst_size),
                            ))
                        }
                    }
                });
            }

            while let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok(Ok((entry, true, maybe_zst))) => {
                        if let Some(sz) = maybe_zst {
                            uploaded_zstd_sizes.insert(entry.digest.clone(), sz);
                        }
                        uploaded_entries.push(entry);
                    }
                    Ok(Ok((entry, false, _))) => remaining_for_grpc.push(entry),
                    Ok(Err(err)) => return Err(err),
                    Err(err) => {
                        return Err(anyhow::Error::from(err)
                            .context("pre-signed PUT task panicked"));
                    }
                }
            }
        }

        if !uploaded_entries.is_empty() {
            let confirm_items: Vec<PresignedUploadItem> = uploaded_entries
                .iter()
                .map(|entry| PresignedUploadItem {
                    digest: entry.digest.clone(),
                    raw_size_bytes: match &entry.payload {
                        OutputUploadPayload::Bytes(data) => data.len() as u64,
                        OutputUploadPayload::File { size_bytes, .. } => *size_bytes,
                    },
                })
                .collect();
            let mut confirmed: HashSet<String> = HashSet::with_capacity(uploaded_entries.len());
            for chunk in confirm_items.chunks(MAX_PRESIGNED_RPC_ITEMS) {
                let mut client = self.cas_pool.next_client();
                match client
                    .confirm_presigned_uploads(ConfirmPresignedUploadsRequest {
                        items: chunk.to_vec(),
                    })
                    .await
                {
                    Ok(resp) => {
                        for digest in resp.into_inner().confirmed_digests {
                            confirmed.insert(digest);
                        }
                    }
                    Err(status) if status.code() == tonic::Code::Unimplemented => {
                        self.cas_pool
                            .presigned_upload_supported
                            .store(false, Ordering::Relaxed);
                        break;
                    }
                    Err(status) => {
                        tracing::debug!(
                            %status,
                            "ConfirmPresignedUploads failed; falling back to gRPC"
                        );
                    }
                }
            }
            for entry in uploaded_entries {
                if confirmed.contains(&entry.digest) {
                    local_cas_entries.push(entry);
                } else {
                    uploaded_zstd_sizes.remove(&entry.digest);
                    remaining_for_grpc.push(entry);
                }
            }
        }

        if !local_cas_entries.is_empty()
            && let Some(local_cas) = self.local_cas_for_direct_fetch.as_ref()
        {
            let cas_c = Arc::clone(local_cas);
            let grace = Duration::from_secs(DIRECT_FETCH_WORKER_CAS_GRACE_SECS);
            if let Err(err) = tokio::task::spawn_blocking(move || {
                for entry in local_cas_entries {
                    match entry.payload {
                        OutputUploadPayload::Bytes(data) => {
                            if let Err(e) = cas_c.put_bytes(
                                Some(&entry.digest),
                                entry.is_executable,
                                &data,
                                grace,
                            ) {
                                tracing::warn!(
                                    digest = %entry.digest,
                                    error = %e,
                                    "best-effort local CAS put_bytes after S3 upload failed"
                                );
                            }
                        }
                        OutputUploadPayload::File { path, .. } => {
                            if let Err(e) = cas_c.put_verified_file(
                                &entry.digest,
                                entry.is_executable,
                                &path,
                                grace,
                            ) {
                                tracing::warn!(
                                    digest = %entry.digest,
                                    path = %path.display(),
                                    error = %e,
                                    "best-effort local CAS put_verified_file after S3 upload failed"
                                );
                            }
                        }
                    }
                }
            })
            .await
            {
                tracing::warn!(
                    error = %err,
                    "best-effort local CAS population after S3 upload panicked"
                );
            }
        }

        Ok((remaining_for_grpc, uploaded_zstd_sizes))
    }

    async fn upload_blob_entries_grpc(
        &self,
        entries: Vec<OutputUploadEntry>,
    ) -> anyhow::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut entry_map: HashMap<String, (bool, OutputUploadPayload)> =
            HashMap::with_capacity(entries.len());
        for entry in entries {
            entry_map
                .entry(entry.digest)
                .or_insert((entry.is_executable, entry.payload));
        }

        let mut join_set: JoinSet<anyhow::Result<()>> = JoinSet::new();
        for (digest, (is_executable, payload)) in entry_map {
            while join_set.len() >= MAX_CONCURRENT_CAS_TRANSFERS {
                join_set
                    .join_next()
                    .await
                    .expect("join_set non-empty")
                    .map_err(|e| anyhow::anyhow!("output upload task failed: {e}"))??;
            }
            let mut task_client = self.cas_pool.next_client();
            let local_cas = self.local_cas_for_direct_fetch.clone();
            join_set.spawn(async move {
                match payload {
                    OutputUploadPayload::Bytes(data) => {
                        let d = digest.clone();
                        let chunks = tokio::task::spawn_blocking(move || {
                            if let Some(cas) = local_cas {
                                let grace =
                                    Duration::from_secs(DIRECT_FETCH_WORKER_CAS_GRACE_SECS);
                                if let Err(err) = cas.put_bytes(Some(&d), is_executable, &data, grace)
                                {
                                    tracing::warn!(
                                        digest = %d,
                                        error = %err,
                                        "best-effort local CAS put_bytes for direct fetch failed"
                                    );
                                }
                            }
                            encode_blob_chunks(&d, &data)
                        })
                        .await
                        .map_err(|e| {
                            anyhow::anyhow!("encode_blob_chunks task failed for {digest}: {e}")
                        })??;
                        task_client
                            .upload_blob(tokio_stream::iter(chunks))
                            .await
                            .map_err(|status| {
                                anyhow::anyhow!("UploadBlob failed for {digest}: {status}")
                            })?;
                        Ok(())
                    }
                    OutputUploadPayload::File { path, size_bytes } => {
                        if let Some(cas) = local_cas {
                            let d = digest.clone();
                            let p = path.clone();
                            let grace = Duration::from_secs(DIRECT_FETCH_WORKER_CAS_GRACE_SECS);
                            match tokio::task::spawn_blocking(move || {
                                cas.put_verified_file(&d, is_executable, &p, grace)
                            })
                            .await
                            {
                                Ok(Ok(_)) => {}
                                Ok(Err(err)) => {
                                    tracing::warn!(
                                        %digest,
                                        path = %path.display(),
                                        error = %err,
                                        "best-effort local CAS put_verified_file for direct fetch failed"
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        %digest,
                                        path = %path.display(),
                                        error = %err,
                                        "best-effort local CAS put_verified_file task panicked"
                                    );
                                }
                            }
                        }
                        let (chunk_rx, enc_err, mut enc_guard, mut bridge_guard) =
                            spawn_file_chunk_stream(digest.clone(), path, size_bytes);

                        let rpc_res = task_client
                            .upload_blob(ReceiverStream::new(chunk_rx))
                            .await;
                        if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone()
                        {
                            anyhow::bail!("stream encode failed for {digest}: {err}");
                        }
                        rpc_res.map_err(|status| {
                            anyhow::anyhow!("UploadBlob failed for {digest}: {status}")
                        })?;
                        let _ = (&mut bridge_guard.0).await;
                        let _ = (&mut enc_guard.0).await;
                        if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone()
                        {
                            anyhow::bail!("stream encode failed for {digest}: {err}");
                        }
                        Ok(())
                    }
                }
            });
        }

        while let Some(joined) = join_set.join_next().await {
            joined.map_err(|e| anyhow::anyhow!("output upload task failed: {e}"))??;
        }
        Ok(())
    }

    async fn upload_blob_entries_sync_inner(
        &self,
        entries: Vec<OutputUploadEntry>,
    ) -> anyhow::Result<HashMap<String, u64>> {
        if entries.is_empty() {
            return Ok(HashMap::new());
        }
        let (remaining, zstd_sizes) = self.try_upload_entries_presigned(entries).await?;
        if remaining.is_empty() {
            return Ok(zstd_sizes);
        }
        self.upload_blob_entries_grpc(remaining).await?;
        Ok(zstd_sizes)
    }

    async fn upload_blob_entries_live_inner(
        &self,
        entries: Vec<OutputUploadEntry>,
        force_live_for_delta: bool,
    ) -> anyhow::Result<HashMap<String, u64>> {
        if !(force_live_for_delta
            || self.allow_overlapped_upload
            || self.conditional_overlapped_upload_cap.is_some())
            || !self.cas_pool.live_upload_supported.load(Ordering::Relaxed)
        {
            return self.upload_blob_entries_sync_inner(entries).await;
        }
        let Some(supervisor) = self.bg_uploads.as_ref() else {
            return self.upload_blob_entries_sync_inner(entries).await;
        };
        if entries.is_empty() {
            return Ok(HashMap::new());
        }
        let (entries, zstd_sizes) = if force_live_for_delta {
            (entries, HashMap::new())
        } else {
            self.try_upload_entries_presigned(entries).await?
        };
        if entries.is_empty() {
            return Ok(zstd_sizes);
        }

        let mut seen_digests = HashSet::with_capacity(entries.len());
        let mut live_files: Vec<(String, bool, PathBuf, u64)> = Vec::new();
        let mut sync_entries: Vec<OutputUploadEntry> = Vec::new();
        for entry in entries {
            if !seen_digests.insert(entry.digest.clone()) {
                continue;
            }
            match entry.payload {
                OutputUploadPayload::File { path, size_bytes }
                    if size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64 =>
                {
                    live_files.push((entry.digest, entry.is_executable, path, size_bytes));
                }
                payload => {
                    sync_entries.push(OutputUploadEntry {
                        digest: entry.digest,
                        is_executable: entry.is_executable,
                        is_linked_binary: false,
                        rel_path: String::new(),
                        payload,
                    });
                }
            }
        }

        if live_files.is_empty() {
            self.upload_blob_entries_grpc(sync_entries).await?;
            return Ok(zstd_sizes);
        }

        if !sync_entries.is_empty() {
            self.upload_blob_entries_grpc(sync_entries).await?;
        }

        let total_staged_bytes = live_files
            .iter()
            .try_fold(0u64, |acc, (_, _, _, size_bytes)| acc.checked_add(*size_bytes));
        let Some(reservation) = total_staged_bytes.and_then(|bytes| supervisor.try_reserve(bytes))
        else {
            let fallback: Vec<OutputUploadEntry> = live_files
                .into_iter()
                .map(|(digest, is_executable, path, size_bytes)| OutputUploadEntry {
                    digest,
                    is_executable,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::File { path, size_bytes },
                })
                .collect();
            self.upload_blob_entries_grpc(fallback).await?;
            return Ok(zstd_sizes);
        };

        if let Some(local_cas) = self.local_cas_for_direct_fetch.as_ref() {
            let cas_c = Arc::clone(local_cas);
            let to_persist: Vec<(String, bool, PathBuf)> = live_files
                .iter()
                .map(|(digest, is_exec, path, _)| (digest.clone(), *is_exec, path.clone()))
                .collect();
            let grace = Duration::from_secs(DIRECT_FETCH_WORKER_CAS_GRACE_SECS);
            if let Err(err) = tokio::task::spawn_blocking(move || {
                for (digest, is_exec, path) in to_persist {
                    if let Err(e) = cas_c.put_verified_file(&digest, is_exec, &path, grace) {
                        tracing::warn!(
                            %digest,
                            path = %path.display(),
                            error = %e,
                            "best-effort local CAS put_verified_file before live staging failed"
                        );
                    }
                }
            })
            .await
            {
                tracing::warn!(
                    error = %err,
                    "best-effort local CAS live-staging task panicked"
                );
            }
        }

        let mut staged: Vec<(String, bool, u64, Arc<StagedUploadFile>)> =
            Vec::with_capacity(live_files.len());
        let mut staging_failed = false;
        let mut fallback_entries: Vec<OutputUploadEntry> = Vec::new();
        let mut live_iter = live_files.into_iter();
        while let Some((digest, is_executable, src_path, size_bytes)) = live_iter.next() {
            match supervisor.stage_file(&src_path, &digest) {
                Ok(staged_file) => staged.push((digest, is_executable, size_bytes, staged_file)),
                Err(err) => {
                    tracing::warn!(
                        %digest,
                        src = %src_path.display(),
                        error = %err,
                        "failed staging output for live upload; falling back to synchronous upload"
                    );
                    staging_failed = true;
                    fallback_entries.extend(staged_to_upload_entries(&staged));
                    fallback_entries.push(OutputUploadEntry {
                        digest,
                        is_executable,
                        is_linked_binary: false,
                        rel_path: String::new(),
                        payload: OutputUploadPayload::File {
                            path: src_path,
                            size_bytes,
                        },
                    });
                    for (d, is_exec, src, sz) in live_iter {
                        fallback_entries.push(OutputUploadEntry {
                            digest: d,
                            is_executable: is_exec,
                            is_linked_binary: false,
                            rel_path: String::new(),
                            payload: OutputUploadPayload::File {
                                path: src,
                                size_bytes: sz,
                            },
                        });
                    }
                    break;
                }
            }
        }
        if staging_failed {
            drop(reservation);
            let res = self.upload_blob_entries_grpc(fallback_entries).await;
            drop(staged);
            res?;
            return Ok(zstd_sizes);
        }

        let mut join_set: JoinSet<LiveRegisterOutcome> = JoinSet::new();
        let mut registered: Vec<RegisteredLiveUpload> = Vec::with_capacity(staged.len());

        for (digest, _, size_bytes, staged_file) in &staged {
            while join_set.len() >= MAX_CONCURRENT_CAS_TRANSFERS {
                match join_set.join_next().await.expect("join_set non-empty") {
                    Ok(LiveRegisterOutcome::Registered(reg)) => registered.push(*reg),
                    Ok(LiveRegisterOutcome::Unimplemented) => {
                        join_set.abort_all();
                        while join_set.join_next().await.is_some() {}
                        drop(registered);
                        drop(reservation);
                        self.cas_pool
                            .live_upload_supported
                            .store(false, Ordering::Relaxed);
                        let fallback = staged_to_upload_entries(&staged);
                        let res = self.upload_blob_entries_grpc(fallback).await;
                        drop(staged);
                        res?;
                        return Ok(zstd_sizes);
                    }
                    Ok(LiveRegisterOutcome::Failed(err)) => {
                        join_set.abort_all();
                        while join_set.join_next().await.is_some() {}
                        drop(registered);
                        drop(staged);
                        drop(reservation);
                        return Err(err);
                    }
                    Err(err) => {
                        join_set.abort_all();
                        while join_set.join_next().await.is_some() {}
                        drop(registered);
                        drop(staged);
                        drop(reservation);
                        return Err(anyhow::anyhow!("live upload registration task failed: {err}"));
                    }
                }
            }

            let mut task_client = self.cas_pool.next_client();
            let digest_c = digest.clone();
            let size_bytes_c = *size_bytes;
            let staged_file_c = Arc::clone(staged_file);

            join_set.spawn(async move {
                let (chunk_rx, enc_err, enc_guard, bridge_guard) = spawn_file_chunk_stream(
                    digest_c.clone(),
                    staged_file_c.path.clone(),
                    size_bytes_c,
                );

                let resp = match task_client
                    .upload_blob_live(ReceiverStream::new(chunk_rx))
                    .await
                {
                    Ok(resp) => resp,
                    Err(status) => {
                        if status.code() == tonic::Code::Unimplemented {
                            return LiveRegisterOutcome::Unimplemented;
                        }
                        if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone()
                        {
                            return LiveRegisterOutcome::Failed(anyhow::anyhow!(
                                "stream encode failed for {digest_c}: {err}"
                            ));
                        }
                        return LiveRegisterOutcome::Failed(anyhow::anyhow!(
                            "UploadBlobLive failed for {digest_c}: {status}"
                        ));
                    }
                };

                let mut resp_stream = resp.into_inner();
                match resp_stream.message().await {
                    Ok(Some(ack)) => {
                        if ack.stage != UploadBlobLiveStage::Registered as i32
                            || ack.digest != digest_c
                        {
                            return LiveRegisterOutcome::Failed(anyhow::anyhow!(
                                "unexpected UploadBlobLive first ack for {digest_c}: stage={}, digest={}",
                                ack.stage,
                                ack.digest
                            ));
                        }
                        LiveRegisterOutcome::Registered(Box::new(RegisteredLiveUpload {
                            digest: digest_c,
                            staged_file: staged_file_c,
                            resp_stream,
                            enc_guard,
                            bridge_guard,
                            enc_err,
                        }))
                    }
                    Ok(None) => {
                        if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone()
                        {
                            return LiveRegisterOutcome::Failed(anyhow::anyhow!(
                                "stream encode failed for {digest_c}: {err}"
                            ));
                        }
                        LiveRegisterOutcome::Failed(anyhow::anyhow!(
                            "UploadBlobLive stream closed before REGISTERED ack for {digest_c}"
                        ))
                    }
                    Err(status) => {
                        if status.code() == tonic::Code::Unimplemented {
                            return LiveRegisterOutcome::Unimplemented;
                        }
                        if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone()
                        {
                            return LiveRegisterOutcome::Failed(anyhow::anyhow!(
                                "stream encode failed for {digest_c}: {err}"
                            ));
                        }
                        LiveRegisterOutcome::Failed(anyhow::anyhow!(
                            "UploadBlobLive ack failed for {digest_c}: {status}"
                        ))
                    }
                }
            });
        }

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(LiveRegisterOutcome::Registered(reg)) => registered.push(*reg),
                Ok(LiveRegisterOutcome::Unimplemented) => {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    drop(registered);
                    drop(reservation);
                    self.cas_pool
                        .live_upload_supported
                        .store(false, Ordering::Relaxed);
                    let fallback = staged_to_upload_entries(&staged);
                    let res = self.upload_blob_entries_grpc(fallback).await;
                    drop(staged);
                    res?;
                    return Ok(zstd_sizes);
                }
                Ok(LiveRegisterOutcome::Failed(err)) => {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    drop(registered);
                    drop(staged);
                    drop(reservation);
                    return Err(err);
                }
                Err(err) => {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    drop(registered);
                    drop(staged);
                    drop(reservation);
                    return Err(anyhow::anyhow!("live upload registration task failed: {err}"));
                }
            }
        }

        // Release parent's staged handles before spawning background tasks so only the
        // background tasks own Arc<StagedUploadFile> refs.
        drop(staged);

        let reservation = Arc::new(reservation);
        for reg in registered {
            let reservation = Arc::clone(&reservation);
            supervisor.spawn_task(async move {
                // Strict drop-reverse order: stream/bridge/enc abort before unlinking staged_file,
                // and reservation drops last so staged_bytes decrements after unlink.
                let _reservation = reservation;
                let _staged_file = reg.staged_file;
                let (mut enc_guard, mut bridge_guard, mut resp_stream) =
                    (reg.enc_guard, reg.bridge_guard, reg.resp_stream);
                let enc_err = reg.enc_err;
                let digest = reg.digest;

                let mut committed = false;
                loop {
                    match resp_stream.message().await {
                        Ok(Some(ack)) => {
                            if ack.stage == UploadBlobLiveStage::Committed as i32
                                && ack.digest == digest
                            {
                                committed = true;
                                break;
                            }
                            tracing::warn!(
                                %digest,
                                stage = ack.stage,
                                ack_digest = %ack.digest,
                                "unexpected UploadBlobLiveAck while awaiting COMMITTED"
                            );
                        }
                        Ok(None) => break,
                        Err(status) => {
                            let enc_msg = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone();
                            tracing::warn!(
                                %digest,
                                %status,
                                enc_err = ?enc_msg,
                                "background UploadBlobLive failed before COMMITTED"
                            );
                            break;
                        }
                    }
                }
                if committed {
                    let _ = (&mut bridge_guard.0).await;
                    let _ = (&mut enc_guard.0).await;
                } else {
                    tracing::warn!(%digest, "background UploadBlobLive ended without COMMITTED ack");
                }
            });
        }

        Ok(zstd_sizes)
    }

    async fn upload_entries_with_binary_delta(
        &self,
        entries: Vec<OutputUploadEntry>,
        live: bool,
    ) -> anyhow::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }

        if let Some(ref pctx) = self.proactive_rlib_ctx {
            let cas_max_bytes = self.cas.max_bytes();
            let candidates: Vec<(String, bool, PathBuf)> = entries
                .iter()
                .filter_map(|entry| {
                    if !entry.is_linked_binary
                        && entry.rel_path.ends_with(".rlib")
                        && let OutputUploadPayload::File { path, size_bytes } = &entry.payload
                        && *size_bytes >= pctx.min_bytes
                        && *size_bytes <= cas_max_bytes
                    {
                        Some((entry.digest.clone(), entry.is_executable, path.clone()))
                    } else {
                        None
                    }
                })
                .collect();
            if !candidates.is_empty() {
                let cas = Arc::clone(&self.cas);
                match tokio::task::spawn_blocking(move || {
                    let mut pinned = Vec::with_capacity(candidates.len());
                    for (digest, is_exec, path) in candidates {
                        match cas.put_verified_file_and_pin(
                            &digest,
                            is_exec,
                            &path,
                            Duration::from_secs(600),
                        ) {
                            Ok((pin, cas_path, _)) => pinned.push((pin, cas_path, digest)),
                            Err(err) => {
                                tracing::warn!(
                                    digest = %digest,
                                    path = %path.display(),
                                    error = %err,
                                    "failed pinning compiled rlib into local CAS for proactive prewarm"
                                );
                            }
                        }
                    }
                    pinned
                })
                .await
                {
                    Ok(pinned) => {
                        if !pinned.is_empty() {
                            self.produced_rlibs_for_prewarm
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .extend(pinned);
                        }
                    }
                    Err(join_err) => {
                        tracing::warn!(
                            error = %join_err,
                            "proactive rlib CAS pin blocking task panicked; skipping prewarm"
                        );
                    }
                }
            }
        }

        let Some(ctx) = self.binary_delta_ctx.as_ref() else {
            if live {
                self.upload_blob_entries_live_inner(entries, false).await?;
            } else {
                self.upload_blob_entries_sync_inner(entries).await?;
            }
            return Ok(());
        };

        struct EligibleDeltaTarget {
            digest: String,
            rel_path: String,
            path: PathBuf,
            size_bytes: u64,
        }

        let max_cache_bytes = ctx.delta_base_cache.max_bytes();
        let mut eligible: Vec<EligibleDeltaTarget> = Vec::new();
        for entry in &entries {
            if entry.is_linked_binary
                && let OutputUploadPayload::File { path, size_bytes } = &entry.payload
                && *size_bytes >= crate::proto::MIN_BINARY_DELTA_BYTES
                && *size_bytes <= max_cache_bytes
            {
                eligible.push(EligibleDeltaTarget {
                    digest: entry.digest.clone(),
                    rel_path: entry.rel_path.clone(),
                    path: path.clone(),
                    size_bytes: *size_bytes,
                });
            }
        }

        if eligible.is_empty() {
            if live {
                self.upload_blob_entries_live_inner(entries, false).await?;
            } else {
                self.upload_blob_entries_sync_inner(entries).await?;
            }
            return Ok(());
        }

        eligible.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.rel_path.cmp(&b.rel_path))
                .then_with(|| a.digest.cmp(&b.digest))
        });

        let tenant_id = ctx.tenant_id.clone();
        let base_digest_opt = ctx.delta_base_digest.clone();
        let cache = Arc::clone(&ctx.delta_base_cache);

        let pin_guard = match tokio::task::spawn_blocking(move || {
            let base_pin = if let Some(ref base_digest) = base_digest_opt {
                match cache.pin(&tenant_id, base_digest) {
                    Ok(pin) => pin,
                    Err(err) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            base_digest = %base_digest,
                            error = %err,
                            "failed pinning delta base in DeltaBaseCache"
                        );
                        None
                    }
                }
            } else {
                None
            };

            let primary = &eligible[0];
            let target_pin = match cache.ingest_and_pin(
                &tenant_id,
                &primary.digest,
                &primary.path,
                primary.size_bytes,
            ) {
                Ok(pin) => pin,
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        target_digest = %primary.digest,
                        path = %primary.path.display(),
                        error = %err,
                        "failed ingesting primary linked binary into DeltaBaseCache"
                    );
                    None
                }
            };

            let mut seen_digests = HashSet::with_capacity(eligible.len());
            seen_digests.insert(primary.digest.clone());
            for sec in &eligible[1..] {
                if !seen_digests.insert(sec.digest.clone()) {
                    continue;
                }
                if sec.size_bytes <= cache.max_bytes() {
                    match cache.ingest_and_pin(&tenant_id, &sec.digest, &sec.path, sec.size_bytes) {
                        Ok(pin) => drop(pin),
                        Err(err) => {
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                target_digest = %sec.digest,
                                path = %sec.path.display(),
                                error = %err,
                                "failed ingesting secondary linked binary into DeltaBaseCache"
                            );
                        }
                    }
                }
            }

            DeltaPinGuard {
                base_pin,
                target_pin,
            }
        })
        .await
        {
            Ok(guard) => guard,
            Err(join_err) => {
                tracing::warn!(
                    error = %join_err,
                    "delta pin/ingest blocking task panicked; omitting binary_delta"
                );
                DeltaPinGuard {
                    base_pin: None,
                    target_pin: None,
                }
            }
        };

        let encode_params = match (&pin_guard.base_pin, &pin_guard.target_pin) {
            (Some(base_pin_ref), Some(target_pin_ref))
                if base_pin_ref.digest() != target_pin_ref.digest() =>
            {
                Some((
                    base_pin_ref.digest().to_string(),
                    target_pin_ref.digest().to_string(),
                    target_pin_ref.size_bytes(),
                ))
            }
            _ => None,
        };

        if let Some((base_digest, target_digest, target_size)) = encode_params {
            let cpu_budget = ctx.cpu_budget;
            let tmp_dir = ctx.delta_base_cache.root().join("tmp");
            let can_defer_full_upload = target_size >= DELTA_DEFER_FULL_UPLOAD_MIN_BYTES
                && self.bg_uploads.is_some()
                && self.cas_pool.live_upload_supported.load(Ordering::Relaxed);
            let encode_task = tokio::task::spawn_blocking(
                move || -> anyhow::Result<(tempfile::NamedTempFile, crate::binary_delta::DeltaEncodeOutcome)> {
                    let _pin_guard = pin_guard;
                    let base_pin = _pin_guard.base_pin.as_ref().expect("base_pin checked Some");
                    let target_pin = _pin_guard.target_pin.as_ref().expect("target_pin checked Some");
                    std::fs::create_dir_all(&tmp_dir)?;
                    let tmp_delta = tempfile::NamedTempFile::new_in(&tmp_dir)?;
                    let opts = crate::binary_delta::DeltaEncodeOptions {
                        max_threads: cpu_budget,
                        max_delta_bytes: static_binary_delta_budget(target_size),
                        ..Default::default()
                    };
                    let outcome = crate::binary_delta::encode_delta_to_file_with_subtrees(
                        base_pin.path(),
                        base_pin.digest(),
                        target_pin.path(),
                        target_pin.digest(),
                        base_pin.subtree_cvs(),
                        target_pin.subtree_cvs(),
                        &opts,
                        tmp_delta.path(),
                    )?;
                    Ok((tmp_delta, outcome))
                },
            );

            let (encode_res, uploaded_zstd_sizes, full_upload_ms, deferred_entries) =
                if can_defer_full_upload {
                    let encode_res = encode_task.await;
                    (encode_res, HashMap::new(), 0u64, Some(entries))
                } else {
                    let full_upload_started = Instant::now();
                    let full_upload_fut = async {
                        let res = if live {
                            self.upload_blob_entries_live_inner(entries, false).await
                        } else {
                            self.upload_blob_entries_sync_inner(entries).await
                        };
                        (res, full_upload_started.elapsed().as_millis() as u64)
                    };
                    let ((upload_res, full_upload_ms), encode_res) =
                        tokio::join!(full_upload_fut, encode_task);
                    let uploaded_zstd_sizes = upload_res?;
                    (encode_res, uploaded_zstd_sizes, full_upload_ms, None)
                };
            let (delta_size_opt, encode_ms_opt) = match &encode_res {
                Ok(Ok((_, crate::binary_delta::DeltaEncodeOutcome::Encoded(enc)))) => {
                    (Some(enc.delta_size), Some(enc.encode_ms))
                }
                _ => (None, None),
            };
            tracing::debug!(
                job_id = %ctx.job_id,
                target_size,
                live,
                can_defer_full_upload,
                cpu_budget,
                full_upload_ms,
                delta_size = ?delta_size_opt,
                encode_ms = ?encode_ms_opt,
                encode_ok = matches!(&encode_res, Ok(Ok(_))),
                "worker binary delta overlap timing"
            );

            match encode_res {
                Ok(Ok((tmp_delta, crate::binary_delta::DeltaEncodeOutcome::Encoded(enc)))) => {
                    let full_zstd_bytes = uploaded_zstd_sizes.get(&target_digest).copied();
                    if passes_binary_delta_delivery_gate(
                        enc.delta_size,
                        target_size,
                        full_zstd_bytes,
                    ) {
                        if enc.delta_size <= crate::proto::MAX_INLINE_DELTA_BYTES as u64 {
                            match tokio::fs::read(tmp_delta.path()).await {
                                Ok(bytes) if bytes.len() as u64 == enc.delta_size => {
                                    let delivery = crate::proto::BinaryDeltaDelivery {
                                        target_digest,
                                        base_digest,
                                        delta_digest: enc.delta_digest,
                                        delta_size: enc.delta_size,
                                        encode_ms: enc.encode_ms,
                                        payload: Some(
                                            crate::proto::binary_delta_delivery::Payload::InlineBytes(
                                                bytes,
                                            ),
                                        ),
                                    };
                                    *self
                                        .produced_binary_delta
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner()) = Some(delivery);
                                }
                                Ok(bytes) => {
                                    tracing::warn!(
                                        delta_digest = %enc.delta_digest,
                                        actual = bytes.len(),
                                        expected = enc.delta_size,
                                        "encoded inline delta file length mismatch; omitting binary_delta"
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        delta_digest = %enc.delta_digest,
                                        error = %err,
                                        "failed reading encoded inline delta temp file; omitting binary_delta"
                                    );
                                }
                            }
                        } else if enc.delta_size <= crate::proto::MAX_DELTA_PAYLOAD_BYTES {
                            let mut try_cas_fallback = !self
                                .cas_pool
                                .binary_delta_presign_supported
                                .load(Ordering::Relaxed);
                            if !try_cas_fallback
                                && let Some(mut wc) = ctx.worker_client.clone()
                            {
                                match wc
                                    .request_binary_delta_upload_url(
                                        crate::proto::RequestBinaryDeltaUploadUrlRequest {
                                            job_id: ctx.job_id.clone(),
                                            delta_digest: enc.delta_digest.clone(),
                                            delta_size: enc.delta_size,
                                        },
                                    )
                                    .await
                                {
                                    Ok(resp) => {
                                        let inner = resp.into_inner();
                                        match validate_presigned_url(&inner.presigned_put_url) {
                                            Ok(url) => {
                                                let label =
                                                    format!("binary delta {}", enc.delta_digest);
                                                match put_presigned_with_retry(
                                                    &self.cas_pool.http_client,
                                                    &url,
                                                    PresignedPutSource::TempFile {
                                                        path: tmp_delta.path(),
                                                        size_bytes: enc.delta_size,
                                                    },
                                                    &label,
                                                )
                                                .await
                                                {
                                                    Ok(()) => {
                                                        let delivery = crate::proto::BinaryDeltaDelivery {
                                                            target_digest: target_digest.clone(),
                                                            base_digest: base_digest.clone(),
                                                            delta_digest: enc.delta_digest.clone(),
                                                            delta_size: enc.delta_size,
                                                            encode_ms: enc.encode_ms,
                                                            payload: Some(
                                                                crate::proto::binary_delta_delivery::Payload::TransientUploaded(
                                                                    true,
                                                                ),
                                                            ),
                                                        };
                                                        *self
                                                            .produced_binary_delta
                                                            .lock()
                                                            .unwrap_or_else(|e| e.into_inner()) =
                                                            Some(delivery);
                                                    }
                                                    Err(err) => {
                                                        tracing::warn!(
                                                            delta_digest = %enc.delta_digest,
                                                            error = %err,
                                                            "transient S3 PUT for binary delta failed; omitting binary_delta"
                                                        );
                                                    }
                                                }
                                            }
                                            Err(err) => {
                                                tracing::warn!(
                                                    delta_digest = %enc.delta_digest,
                                                    error = %err,
                                                    "invalid binary delta pre-signed PUT URL; omitting binary_delta"
                                                );
                                            }
                                        }
                                    }
                                    Err(status) if status.code() == tonic::Code::Unimplemented => {
                                        self.cas_pool
                                            .binary_delta_presign_supported
                                            .store(false, Ordering::Relaxed);
                                        try_cas_fallback = true;
                                    }
                                    Err(status) => {
                                        tracing::warn!(
                                            delta_digest = %enc.delta_digest,
                                            %status,
                                            "RequestBinaryDeltaUploadUrl failed; omitting binary_delta"
                                        );
                                    }
                                }
                            }
                            if try_cas_fallback {
                                let cas_entry = OutputUploadEntry {
                                    digest: enc.delta_digest.clone(),
                                    is_executable: false,
                                    is_linked_binary: false,
                                    rel_path: "binary_delta".to_string(),
                                    payload: OutputUploadPayload::File {
                                        path: tmp_delta.path().to_path_buf(),
                                        size_bytes: enc.delta_size,
                                    },
                                };
                                // Upload non-S3 fallback delta directly to coordinator local CAS
                                // via gRPC (never S3 presign, so coordinator `self.cas` holds it).
                                match self.upload_blob_entries_grpc(vec![cas_entry]).await {
                                    Ok(()) => {
                                        let delivery = crate::proto::BinaryDeltaDelivery {
                                            target_digest,
                                            base_digest,
                                            delta_digest: enc.delta_digest.clone(),
                                            delta_size: enc.delta_size,
                                            encode_ms: enc.encode_ms,
                                            payload: Some(
                                                crate::proto::binary_delta_delivery::Payload::CasBlobDigest(
                                                    enc.delta_digest,
                                                ),
                                            ),
                                        };
                                        *self
                                            .produced_binary_delta
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner()) = Some(delivery);
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            delta_digest = %enc.delta_digest,
                                            error = %err,
                                            "CAS upload for non-S3 binary delta failed; omitting binary_delta"
                                        );
                                    }
                                }
                            }
                        }
                    } else {
                        tracing::debug!(
                            target_digest = %target_digest,
                            delta_size = enc.delta_size,
                            target_size,
                            ?full_zstd_bytes,
                            "binary delta failed delivery ratio gate; omitting binary_delta"
                        );
                    }
                }
                Ok(Ok((
                    _tmp_delta,
                    crate::binary_delta::DeltaEncodeOutcome::AbortedBudgetExceeded,
                ))) => {
                    tracing::debug!(
                        target_digest = %target_digest,
                        base_digest = %base_digest,
                        target_size,
                        "binary delta encode aborted on static size budget"
                    );
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        target_digest = %target_digest,
                        base_digest = %base_digest,
                        error = %err,
                        "binary delta encode failed; omitting binary_delta"
                    );
                }
                Err(join_err) => {
                    tracing::warn!(
                        target_digest = %target_digest,
                        base_digest = %base_digest,
                        error = %join_err,
                        "binary delta encode task panicked; omitting binary_delta"
                    );
                }
            }

            if let Some(entries) = deferred_entries {
                let has_delta = self
                    .produced_binary_delta
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some();
                let deferred_started = Instant::now();
                if has_delta {
                    self.upload_blob_entries_live_inner(entries, true).await?;
                } else if live {
                    self.upload_blob_entries_live_inner(entries, false).await?;
                } else {
                    self.upload_blob_entries_sync_inner(entries).await?;
                }
                tracing::debug!(
                    job_id = %ctx.job_id,
                    has_delta,
                    deferred_upload_ms = deferred_started.elapsed().as_millis() as u64,
                    "worker deferred full upload after delta timing"
                );
            }
        } else {
            let target_size = pin_guard.target_pin.as_ref().map(|p| p.size_bytes()).unwrap_or(0);
            drop(pin_guard);
            let full_upload_started = Instant::now();
            if live {
                self.upload_blob_entries_live_inner(entries, false).await?;
            } else {
                self.upload_blob_entries_sync_inner(entries).await?;
            }
            tracing::debug!(
                job_id = %ctx.job_id,
                target_size,
                live,
                full_upload_ms = full_upload_started.elapsed().as_millis() as u64,
                "worker full upload without delta timing"
            );
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl OutputUploader for GrpcOutputUploader {
    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
        let mut client = self.cas_pool.next_client();
        let d = digest.to_string();
        let chunks = tokio::task::spawn_blocking(move || encode_blob_chunks(&d, &data))
            .await
            .map_err(|e| anyhow::anyhow!("encode_blob_chunks task failed for {digest}: {e}"))??;
        client.upload_blob(tokio_stream::iter(chunks)).await?;
        Ok(())
    }

    async fn download_blob_bytes(
        &self,
        digest: &str,
        expected_size: u64,
    ) -> anyhow::Result<Vec<u8>> {
        CasStore::validate_digest(digest)?;
        let key = CasBlobKey::new(digest.to_string(), false);
        let _pin = ensure_blob_in_cas_singleflight(&self.cas_pool, &self.cas, &key).await?;
        let cas = Arc::clone(&self.cas);
        let bytes = tokio::task::spawn_blocking(move || cas.read_bytes(&key))
            .await
            .map_err(|e| anyhow::anyhow!("CAS read_bytes task failed for {digest}: {e}"))??;
        anyhow::ensure!(
            bytes.len() as u64 == expected_size,
            "downloaded CAS blob {digest} length {} != expected {expected_size}",
            bytes.len()
        );
        Ok(bytes)
    }

    async fn upload_blobs(&self, blobs: Vec<(String, Vec<u8>)>) -> anyhow::Result<()> {
        let entries = blobs
            .into_iter()
            .map(|(digest, data)| OutputUploadEntry {
                digest,
                is_executable: false,
                is_linked_binary: false,
                rel_path: String::new(),
                payload: OutputUploadPayload::Bytes(data),
            })
            .collect();
        self.upload_blob_entries(entries).await
    }

    async fn upload_blob_entries(&self, entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
        self.upload_entries_with_binary_delta(entries, false).await
    }

    fn supports_overlapped_upload(&self) -> bool {
        self.allow_overlapped_upload
            && self.bg_uploads.is_some()
            && self.cas_pool.live_upload_supported.load(Ordering::Relaxed)
    }

    fn should_use_overlapped_upload(&self, total_output_bytes: u64) -> bool {
        if self.bg_uploads.is_none()
            || !self.cas_pool.live_upload_supported.load(Ordering::Relaxed)
        {
            return false;
        }
        if self.allow_overlapped_upload {
            return true;
        }
        if let Some(cap) = self.conditional_overlapped_upload_cap {
            return cap == 0 || total_output_bytes > cap;
        }
        false
    }

    async fn upload_blob_entries_live(&self, entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
        self.upload_entries_with_binary_delta(entries, true).await
    }

    fn record_large_output_subtree_cvs(&self, digest: &str, cvs: Arc<[[u8; 32]]>) {
        if let Some(ref ctx) = self.binary_delta_ctx {
            ctx.delta_base_cache
                .record_subtree_cvs(&ctx.tenant_id, digest, cvs);
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type AssembleMailboxMap =
    Arc<Mutex<HashMap<String, mpsc::UnboundedSender<DeliverShardObjects>>>>;

struct AssembleMailboxGuard {
    mailboxes: AssembleMailboxMap,
    parent_job_id: String,
}

impl Drop for AssembleMailboxGuard {
    fn drop(&mut self) {
        self.mailboxes
            .lock()
            .expect("assemble_mailboxes mutex poisoned")
            .remove(&self.parent_job_id);
    }
}

type BitcodeResultMailboxMap =
    Arc<Mutex<HashMap<String, mpsc::UnboundedSender<BitcodeCguResult>>>>;

struct BitcodeMailboxGuard {
    mailboxes: BitcodeResultMailboxMap,
    parent_job_id: String,
}

impl Drop for BitcodeMailboxGuard {
    fn drop(&mut self) {
        self.mailboxes
            .lock()
            .expect("bitcode_result_mailboxes mutex poisoned")
            .remove(&self.parent_job_id);
    }
}

type SlotGrantMailboxMap = Arc<Mutex<HashMap<String, oneshot::Sender<u32>>>>;

struct SlotGrantMailboxGuard {
    mailboxes: SlotGrantMailboxMap,
    job_id: String,
}

impl Drop for SlotGrantMailboxGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.mailboxes.lock() {
            map.remove(&self.job_id);
        }
    }
}

async fn send_job_slots_released(
    out_tx: &mpsc::Sender<WorkerToCoordinator>,
    job_id: &str,
    released_slots: u32,
) -> bool {
    out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobSlotsReleased(
                JobSlotsReleased {
                    job_id: job_id.to_string(),
                    released_slots,
                },
            )),
        })
        .await
        .is_ok()
}

enum DtltoBatchEvent {
    RequestBlobs(ThinLtoRequestBlobs),
    JobResult(ThinLtoJobResult),
}

type DtltoBatchMailboxMap = Arc<Mutex<HashMap<String, mpsc::UnboundedSender<DtltoBatchEvent>>>>;
type DtltoParkMailboxMap = Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>>;
type DtltoResumeMailboxMap = Arc<Mutex<HashMap<String, oneshot::Sender<u32>>>>;
type PendingS3UploadPlansMap = Arc<Mutex<HashMap<String, Vec<DtltoS3UploadPlan>>>>;

struct DtltoBatchMailboxGuard {
    mailboxes: DtltoBatchMailboxMap,
    pending_s3_upload_plans: PendingS3UploadPlansMap,
    batch_id: String,
    disarmed: bool,
}

impl DtltoBatchMailboxGuard {
    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for DtltoBatchMailboxGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            if let Ok(mut map) = self.mailboxes.lock() {
                map.remove(&self.batch_id);
            }
            if let Ok(mut plans) = self.pending_s3_upload_plans.lock() {
                plans.remove(&self.batch_id);
            }
        }
    }
}

struct DtltoParkMailboxGuard {
    mailboxes: DtltoParkMailboxMap,
    job_id: String,
}

impl Drop for DtltoParkMailboxGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.mailboxes.lock() {
            map.remove(&self.job_id);
        }
    }
}

struct DtltoResumeMailboxGuard {
    mailboxes: DtltoResumeMailboxMap,
    job_id: String,
}

impl Drop for DtltoResumeMailboxGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.mailboxes.lock() {
            map.remove(&self.job_id);
        }
    }
}

async fn send_dtlto_leader_resume_request(
    out_tx: &mpsc::Sender<WorkerToCoordinator>,
    job_id: &str,
    desired_extra_slots: u32,
) -> bool {
    out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::DtltoLeaderResume(
                DtltoLeaderResumeRequest {
                    job_id: job_id.to_string(),
                    desired_extra_slots,
                },
            )),
        })
        .await
        .is_ok()
}

#[allow(clippy::too_many_arguments)]
fn spawn_slot_control_task(
    job_id: String,
    resident_permit: tokio::sync::OwnedSemaphorePermit,
    mut extra_permits: Option<tokio::sync::OwnedSemaphorePermit>,
    semaphore: Arc<Semaphore>,
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    slot_grant_mailboxes: SlotGrantMailboxMap,
    dtlto_park_mailboxes: DtltoParkMailboxMap,
    dtlto_resume_mailboxes: DtltoResumeMailboxMap,
) -> (
    mpsc::UnboundedSender<SlotControlMsg>,
    tokio::task::JoinHandle<(
        Option<tokio::sync::OwnedSemaphorePermit>,
        Option<tokio::sync::OwnedSemaphorePermit>,
    )>,
) {
    let (tx, mut rx) = mpsc::unbounded_channel::<SlotControlMsg>();
    let handle = tokio::spawn(async move {
        let mut resident_permit = Some(resident_permit);
        while let Some(msg) = rx.recv().await {
            match msg {
                SlotControlMsg::Release(n) => {
                    let to_drop = extra_permits
                        .as_ref()
                        .map_or(0, |p| (n as usize).min(p.num_permits()));
                    if to_drop > 0 {
                        if let Some(ref mut p) = extra_permits {
                            drop(p.split(to_drop));
                        }
                        if !send_job_slots_released(&out_tx, &job_id, to_drop as u32).await {
                            break;
                        }
                    }
                }
                SlotControlMsg::RequestBoost {
                    desired_extra,
                    mut reply_tx,
                } => {
                    if resident_permit.is_none() || desired_extra == 0 {
                        let _ = reply_tx.send(0);
                        continue;
                    }
                    let (grant_tx, mut grant_rx) = oneshot::channel::<u32>();
                    slot_grant_mailboxes
                        .lock()
                        .expect("slot_grant_mailboxes mutex poisoned")
                        .insert(job_id.clone(), grant_tx);
                    let mailbox_guard = SlotGrantMailboxGuard {
                        mailboxes: Arc::clone(&slot_grant_mailboxes),
                        job_id: job_id.clone(),
                    };
                    if out_tx
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::JobSlotsRequest(
                                JobSlotsRequest {
                                    job_id: job_id.clone(),
                                    desired_extra_slots: desired_extra,
                                },
                            )),
                        })
                        .await
                        .is_err()
                    {
                        drop(mailbox_guard);
                        let _ = reply_tx.send(0);
                        break;
                    }

                    let wait_res = tokio::select! {
                        biased;
                        _ = reply_tx.closed() => None,
                        res = tokio::time::timeout(Duration::from_millis(500), &mut grant_rx) => Some(res),
                    };
                    drop(mailbox_guard);

                    let granted = match wait_res {
                        None => {
                            grant_rx.close();
                            if let Ok(late_g) = grant_rx.try_recv()
                                && late_g > 0
                            {
                                let _ = send_job_slots_released(&out_tx, &job_id, late_g).await;
                            }
                            continue;
                        }
                        Some(Err(_elapsed)) => {
                            grant_rx.close();
                            if let Ok(late_g) = grant_rx.try_recv()
                                && late_g > 0
                            {
                                let _ = send_job_slots_released(&out_tx, &job_id, late_g).await;
                            }
                            let _ = reply_tx.send(0);
                            continue;
                        }
                        Some(Ok(Err(_closed))) => {
                            let _ = reply_tx.send(0);
                            continue;
                        }
                        Some(Ok(Ok(g))) => g,
                    };

                    if granted == 0 {
                        let _ = reply_tx.send(0);
                        continue;
                    }

                    let acquired = match Arc::clone(&semaphore).try_acquire_many_owned(granted) {
                        Ok(p) => Some(p),
                        Err(_) => tokio::time::timeout(
                            Duration::from_millis(50),
                            Arc::clone(&semaphore).acquire_many_owned(granted),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok),
                    };

                    if let Some(p) = acquired {
                        if reply_tx.send(granted).is_ok() {
                            if let Some(ref mut existing) = extra_permits {
                                existing.merge(p);
                            } else {
                                extra_permits = Some(p);
                            }
                        } else {
                            drop(p);
                            let _ = send_job_slots_released(&out_tx, &job_id, granted).await;
                        }
                    } else {
                        let _ = send_job_slots_released(&out_tx, &job_id, granted).await;
                        let _ = reply_tx.send(0);
                    }
                }
                SlotControlMsg::ParkDtlto { mut reply_tx } => {
                    if resident_permit.is_none() {
                        let _ = reply_tx.send(false);
                        continue;
                    }
                    let (park_tx, mut park_rx) = oneshot::channel::<bool>();
                    dtlto_park_mailboxes
                        .lock()
                        .expect("dtlto_park_mailboxes mutex poisoned")
                        .insert(job_id.clone(), park_tx);
                    let mailbox_guard = DtltoParkMailboxGuard {
                        mailboxes: Arc::clone(&dtlto_park_mailboxes),
                        job_id: job_id.clone(),
                    };
                    if out_tx
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::DtltoLeaderPark(
                                DtltoLeaderParkRequest {
                                    job_id: job_id.clone(),
                                },
                            )),
                        })
                        .await
                        .is_err()
                    {
                        drop(mailbox_guard);
                        let _ = reply_tx.send(false);
                        break;
                    }

                    let wait_res = tokio::select! {
                        biased;
                        _ = reply_tx.closed() => None,
                        res = tokio::time::timeout(Duration::from_secs(5), &mut park_rx) => Some(res),
                    };
                    drop(mailbox_guard);

                    match wait_res {
                        None => {
                            park_rx.close();
                            if matches!(park_rx.try_recv(), Ok(true)) {
                                drop(extra_permits.take());
                                let _ =
                                    send_dtlto_leader_resume_request(&out_tx, &job_id, 0).await;
                            }
                            continue;
                        }
                        Some(Err(_elapsed)) => {
                            park_rx.close();
                            if matches!(park_rx.try_recv(), Ok(true)) {
                                drop(extra_permits.take());
                                drop(resident_permit.take());
                                let _ = reply_tx.send(true);
                            } else {
                                let _ = reply_tx.send(false);
                            }
                            continue;
                        }
                        Some(Ok(Err(_))) | Some(Ok(Ok(false))) => {
                            let _ = reply_tx.send(false);
                            continue;
                        }
                        Some(Ok(Ok(true))) => {
                            drop(extra_permits.take());
                            drop(resident_permit.take());
                            let _ = reply_tx.send(true);
                        }
                    }
                }
                SlotControlMsg::ResumeDtlto {
                    desired_extra,
                    mut reply_tx,
                } => {
                    if let Some(ref res) = resident_permit {
                        let held = (res.num_permits()
                            + extra_permits.as_ref().map_or(0, |p| p.num_permits()))
                            as u32;
                        let _ = reply_tx.send(held);
                        continue;
                    }
                    let (grant_tx, mut grant_rx) = oneshot::channel::<u32>();
                    dtlto_resume_mailboxes
                        .lock()
                        .expect("dtlto_resume_mailboxes mutex poisoned")
                        .insert(job_id.clone(), grant_tx);
                    let mailbox_guard = DtltoResumeMailboxGuard {
                        mailboxes: Arc::clone(&dtlto_resume_mailboxes),
                        job_id: job_id.clone(),
                    };
                    if !send_dtlto_leader_resume_request(&out_tx, &job_id, desired_extra).await {
                        drop(mailbox_guard);
                        let _ = reply_tx.send(0);
                        break;
                    }

                    let wait_res = tokio::select! {
                        biased;
                        _ = reply_tx.closed() => None,
                        res = &mut grant_rx => Some(res),
                    };
                    drop(mailbox_guard);

                    let granted_slots = match wait_res {
                        None => continue,
                        Some(Err(_closed)) => {
                            let _ = reply_tx.send(0);
                            continue;
                        }
                        Some(Ok(g)) => g,
                    };
                    if granted_slots == 0 {
                        let _ = reply_tx.send(0);
                        continue;
                    }

                    let acq_res = tokio::select! {
                        biased;
                        _ = reply_tx.closed() => {
                            break;
                        }
                        res = Arc::clone(&semaphore).acquire_many_owned(granted_slots) => res,
                    };
                    let Ok(mut acquired) = acq_res else {
                        let _ = reply_tx.send(0);
                        break;
                    };
                    let extra = if granted_slots > 1 {
                        acquired.split((granted_slots - 1) as usize)
                    } else {
                        None
                    };
                    resident_permit = Some(acquired);
                    extra_permits = extra;
                    let _ = reply_tx.send(granted_slots);
                }
            }
        }
        (resident_permit, extra_permits)
    });
    (tx, handle)
}

struct CancellableReader<R> {
    inner: R,
    cancel: crate::worker::executor::DtltoCancelToken,
}

impl<R: std::io::Read> std::io::Read for CancellableReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "DTLTO materialization cancelled",
            ));
        }
        self.inner.read(buf)
    }
}

struct GrpcDtltoHostBridge {
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    dtlto_client: DtltoServiceClient<CoordinatorChannel>,
    cas_pool: Arc<WorkerCasPool>,
    sandbox_mgr: Arc<SandboxManager>,
    batch_mailboxes: DtltoBatchMailboxMap,
    active_rxs: Mutex<HashMap<String, mpsc::UnboundedReceiver<DtltoBatchEvent>>>,
    pending_s3_upload_plans: PendingS3UploadPlansMap,
}

impl GrpcDtltoHostBridge {
    async fn cancel_batch_inner(&self, batch_id: &str, parent_job_id: &str, reason: &str) {
        self.batch_mailboxes
            .lock()
            .expect("dtlto_batch_mailboxes mutex poisoned")
            .remove(batch_id);
        self.active_rxs
            .lock()
            .expect("dtlto active_rxs mutex poisoned")
            .remove(batch_id);
        self.pending_s3_upload_plans
            .lock()
            .expect("pending_s3_upload_plans mutex poisoned")
            .remove(batch_id);
        let _ = self
            .out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ThinLtoBatchCancel(
                    ThinLtoBatchCancel {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        reason: reason.to_string(),
                    },
                )),
            })
            .await;
    }
}

/// Adapts an async `mpsc::Receiver<Option<Vec<u8>>>` into a blocking `std::io::Read` for
/// streaming S3 GET bodies directly into Zstd decoders inside `spawn_blocking`.
struct ChannelReader {
    rx: mpsc::Receiver<Option<Vec<u8>>>,
    cur: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Option<Vec<u8>>>) -> Self {
        Self {
            rx,
            cur: Vec::new(),
            pos: 0,
            eof: false,
        }
    }
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.eof {
            return Ok(0);
        }
        while self.pos >= self.cur.len() {
            match self.rx.blocking_recv() {
                Some(Some(chunk)) => {
                    if !chunk.is_empty() {
                        self.cur = chunk;
                        self.pos = 0;
                    }
                }
                Some(None) => {
                    self.eof = true;
                    return Ok(0);
                }
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "S3 HTTP stream aborted before EOF",
                    ));
                }
            }
        }
        let avail = &self.cur[self.pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        if self.pos >= self.cur.len() {
            self.cur.clear();
            self.pos = 0;
        }
        Ok(n)
    }
}

fn new_dtlto_zstd_decoder(
    reader: ChannelReader,
) -> anyhow::Result<zstd::stream::read::Decoder<'static, std::io::BufReader<ChannelReader>>> {
    use anyhow::Context as _;
    let mut decoder = zstd::stream::read::Decoder::new(reader)
        .context("failed initializing zstd decoder for DTLTO S3 object")?;
    decoder
        .window_log_max(DTLTO_S3_ZSTD_WINDOW_LOG_MAX)
        .context("failed setting zstd window_log_max for DTLTO S3 object")?;
    Ok(decoder)
}

fn stream_zstd_exact<W: std::io::Write>(
    reader: ChannelReader,
    expected_raw_size: u64,
    label: &str,
    sink: &mut W,
) -> anyhow::Result<()> {
    use std::io::Read as _;
    let decoder = new_dtlto_zstd_decoder(reader)?;
    let mut limited = decoder.take(expected_raw_size.saturating_add(1));
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(anyhow::Error::from(e).context(format!("{label} zstd decode failed"))),
        };
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| anyhow::anyhow!("{label} decoded size overflow"))?;
        anyhow::ensure!(
            total <= expected_raw_size,
            "{label} exceeded expected raw_size {expected_raw_size}"
        );
        sink.write_all(&buf[..n])?;
    }
    anyhow::ensure!(
        total == expected_raw_size,
        "{label} size mismatch: expected {expected_raw_size}, got {total}"
    );
    Ok(())
}

async fn wait_dtlto_cancel(cancel: Option<&crate::worker::executor::DtltoCancelToken>) {
    if let Some(c) = cancel {
        c.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn stream_presigned_get_to_blocking<F, T>(
    http: &reqwest::Client,
    url: &str,
    mut shutdown_rx: watch::Receiver<bool>,
    cancel: Option<&crate::worker::executor::DtltoCancelToken>,
    worker_fn: F,
) -> anyhow::Result<T>
where
    F: FnOnce(ChannelReader) -> anyhow::Result<T> + Send + 'static,
    T: Send + 'static,
{
    let parsed_url = validate_presigned_url(url)?;
    if cancel.is_some_and(|c| c.is_cancelled()) {
        anyhow::bail!("DTLTO materialization cancelled");
    }
    if *shutdown_rx.borrow() {
        anyhow::bail!("worker CAS pool shutting down");
    }

    let mut resp = tokio::select! {
        biased;
        _ = wait_dtlto_cancel(cancel) => anyhow::bail!("DTLTO materialization cancelled"),
        _ = shutdown_rx.wait_for(|v| *v) => anyhow::bail!("worker CAS pool shutting down"),
        res = http.get(parsed_url).send() => {
            res.map_err(|e| anyhow::anyhow!("S3 pre-signed GET request failed: {}", e.without_url()))?
        }
    };
    anyhow::ensure!(
        resp.status() == reqwest::StatusCode::OK,
        "S3 pre-signed GET returned unexpected status {}",
        resp.status()
    );

    let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>(8);
    let blocking_handle = tokio::task::spawn_blocking(move || worker_fn(ChannelReader::new(rx)));

    enum StreamEv {
        Cancelled,
        Shutdown,
        ConsumerClosed,
        Chunk(reqwest::Result<Option<Vec<u8>>>),
    }

    loop {
        let ev = tokio::select! {
            biased;
            _ = wait_dtlto_cancel(cancel) => StreamEv::Cancelled,
            _ = shutdown_rx.wait_for(|v| *v) => StreamEv::Shutdown,
            _ = tx.closed() => StreamEv::ConsumerClosed,
            res = resp.chunk() => StreamEv::Chunk(res.map(|opt| opt.map(|b| b.to_vec()))),
        };
        match ev {
            StreamEv::Cancelled => {
                drop(tx);
                let _ = blocking_handle.await;
                anyhow::bail!("DTLTO materialization cancelled");
            }
            StreamEv::Shutdown => {
                drop(tx);
                let _ = blocking_handle.await;
                anyhow::bail!("worker CAS pool shutting down");
            }
            StreamEv::ConsumerClosed => {
                break;
            }
            StreamEv::Chunk(Ok(Some(chunk))) => {
                if chunk.is_empty() {
                    continue;
                }
                if tx.send(Some(chunk)).await.is_err() {
                    break;
                }
            }
            StreamEv::Chunk(Ok(None)) => {
                let _ = tx.send(None).await;
                break;
            }
            StreamEv::Chunk(Err(err)) => {
                drop(tx);
                let _ = blocking_handle.await;
                return Err(anyhow::anyhow!(
                    "S3 pre-signed GET stream error: {}",
                    err.without_url()
                ));
            }
        }
    }

    drop(tx);
    blocking_handle
        .await
        .map_err(|e| anyhow::anyhow!("S3 pre-signed GET blocking task failed: {e}"))?
}

enum PresignedPutSource<'a> {
    Bytes(tonic::codegen::Bytes),
    TempFile { path: &'a Path, size_bytes: u64 },
}

fn is_transient_http_put_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
}

async fn put_presigned_with_retry(
    http: &reqwest::Client,
    url: &reqwest::Url,
    source: PresignedPutSource<'_>,
    label: &str,
) -> Result<(), String> {
    let mut last_err = String::new();
    for attempt in 0..DTLTO_S3_PUT_MAX_ATTEMPTS {
        let (content_len, body) = match &source {
            PresignedPutSource::Bytes(bytes) => {
                (bytes.len() as u64, reqwest::Body::from(bytes.clone()))
            }
            PresignedPutSource::TempFile { path, size_bytes } => {
                let file = tokio::fs::File::open(*path).await.map_err(|e| {
                    format!("{label} failed opening staged S3 PUT temp file: {e}")
                })?;
                (*size_bytes, reqwest::Body::from(file))
            }
        };
        match http
            .put(url.clone())
            .header(reqwest::header::CONTENT_LENGTH, content_len)
            .body(body)
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    return Ok(());
                }
                last_err = format!("{label} S3 PUT returned HTTP {status}");
                if !is_transient_http_put_status(status) {
                    return Err(last_err);
                }
            }
            Err(err) => {
                last_err = format!("{label} S3 PUT request failed: {}", err.without_url());
            }
        }
        if attempt + 1 < DTLTO_S3_PUT_MAX_ATTEMPTS {
            tokio::time::sleep(Duration::from_millis(50u64 << attempt)).await;
        }
    }
    Err(last_err)
}

fn validate_dtlto_s3_upload_plan(plan: &DtltoS3UploadPlan) -> Result<reqwest::Url, String> {
    let parsed_url = validate_presigned_url(&plan.presigned_put_url)
        .map_err(|e| format!("invalid DTLTO S3 upload plan {} URL: {e}", plan.item_id))?;
    if plan.is_pack {
        if plan.member_digests.is_empty() {
            return Err(format!(
                "DTLTO S3 pack upload plan {} has empty member_digests",
                plan.item_id
            ));
        }
    } else if plan.member_digests.len() != 1 {
        return Err(format!(
            "DTLTO S3 standalone upload plan {} must have 1 member_digest, got {}",
            plan.item_id,
            plan.member_digests.len()
        ));
    }
    Ok(parsed_url)
}

fn encode_standalone_dtlto_s3_zstd(
    digest: &str,
    host_file: &ConfinedHostFile,
    work_dir: &Path,
) -> anyhow::Result<Result<Vec<u8>, (tempfile::TempPath, u64)>> {
    use anyhow::Context as _;
    use std::io::{Read as _, Write as _};

    let mut file =
        crate::worker::safe_fs::open_confined_regular_file(&host_file.root_dir, &host_file.rel_path)
            .with_context(|| format!("failed opening confined DTLTO blob {digest}"))?;
    let meta_len = file
        .metadata()
        .with_context(|| format!("failed stat on confined DTLTO blob {digest}"))?
        .len();
    anyhow::ensure!(
        meta_len == host_file.size_bytes,
        "DTLTO blob {digest} size changed: expected {}, got {meta_len}",
        host_file.size_bytes
    );

    if host_file.size_bytes <= DTLTO_S3_STANDALONE_STREAM_THRESHOLD_BYTES {
        let raw = crate::worker::safe_fs::read_opened_file_bounded(
            &mut file,
            DTLTO_S3_STANDALONE_STREAM_THRESHOLD_BYTES as usize,
        )
        .with_context(|| format!("failed reading confined DTLTO blob {digest}"))?;
        anyhow::ensure!(
            raw.len() as u64 == host_file.size_bytes,
            "DTLTO blob {digest} size mismatch: expected {}, got {}",
            host_file.size_bytes,
            raw.len()
        );
        let actual_digest = blake3::hash(&raw).to_hex().to_string();
        anyhow::ensure!(
            actual_digest == digest,
            "DTLTO blob {digest} BLAKE3 mismatch: got {actual_digest}"
        );
        let compressed = zstd::bulk::compress(&raw, crate::worker::bitcode::BITCODE_ZSTD_LEVEL)
            .with_context(|| format!("failed compressing DTLTO blob {digest}"))?;
        return Ok(Ok(compressed));
    }

    let tmp = tempfile::NamedTempFile::new_in(work_dir).with_context(|| {
        format!(
            "failed creating DTLTO S3 staging temp file in {}",
            work_dir.display()
        )
    })?;
    let counting = CountingWriter {
        inner: std::io::BufWriter::new(tmp),
        bytes_written: 0,
    };
    let mut encoder = zstd::stream::write::Encoder::new(
        counting,
        crate::worker::bitcode::BITCODE_ZSTD_LEVEL,
    )
    .with_context(|| format!("failed initializing zstd encoder for DTLTO blob {digest}"))?;
    crate::cas::configure_zstd_encoder_for_size(&mut encoder, host_file.size_bytes).with_context(
        || format!("failed configuring zstd multithread encoder for DTLTO blob {digest}"),
    )?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = host_file.size_bytes;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = match file.read(&mut buf[..want]) {
            Ok(0) => {
                anyhow::bail!(
                    "DTLTO blob {digest} truncated before expected {} bytes",
                    host_file.size_bytes
                );
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(anyhow::Error::from(e)
                    .context(format!("failed reading confined DTLTO blob {digest}")));
            }
        };
        hasher.update(&buf[..n]);
        encoder.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    let mut extra = [0u8; 1];
    loop {
        match file.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => {
                anyhow::bail!("DTLTO blob {digest} grew past {}", host_file.size_bytes);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(anyhow::Error::from(e)
                    .context(format!("failed verifying DTLTO blob {digest} EOF")));
            }
        }
    }
    let actual_digest = hasher.finalize().to_hex().to_string();
    anyhow::ensure!(
        actual_digest == digest,
        "DTLTO blob {digest} BLAKE3 mismatch: got {actual_digest}"
    );
    let mut counting = encoder.finish()?;
    counting.flush()?;
    let zst_size = counting.bytes_written;
    let tmp = counting
        .inner
        .into_inner()
        .map_err(|e| anyhow::anyhow!("failed flushing DTLTO S3 zstd temp file: {}", e.error()))?;
    Ok(Err((tmp.into_temp_path(), zst_size)))
}

async fn upload_dtlto_s3_plans(
    cas_pool: &Arc<WorkerCasPool>,
    sandbox_mgr: &Arc<SandboxManager>,
    plans: &[DtltoS3UploadPlan],
    files: &HashMap<String, ConfinedHostFile>,
) -> Result<(), String> {
    if plans.is_empty() {
        return Ok(());
    }

    let sem = Arc::new(Semaphore::new(DTLTO_S3_UPLOAD_CONCURRENCY));
    let mut join_set: JoinSet<Result<(), String>> = JoinSet::new();

    for plan in plans {
        let parsed_url = match validate_dtlto_s3_upload_plan(plan) {
            Ok(u) => u,
            Err(e) => {
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                return Err(e);
            }
        };

        let mut member_files = Vec::with_capacity(plan.member_digests.len());
        for digest in &plan.member_digests {
            let Some(host_file) = files.get(digest).cloned() else {
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                return Err(format!(
                    "missing ConfinedHostFile for DTLTO S3 upload plan {} member {digest}",
                    plan.item_id
                ));
            };
            member_files.push((digest.clone(), host_file));
        }

        let item_id = plan.item_id.clone();
        let is_pack = plan.is_pack;
        let http = cas_pool.http_client.clone();
        let work_dir = sandbox_mgr.work_dir.clone();
        let sem_c = Arc::clone(&sem);

        join_set.spawn(async move {
            let _permit = sem_c
                .acquire_owned()
                .await
                .map_err(|_| "DTLTO S3 upload semaphore closed".to_string())?;
            if is_pack {
                let pack_item_id = item_id.clone();
                let zstd_pack = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
                    let member_digests: Vec<String> =
                        member_files.iter().map(|(d, _)| d.clone()).collect();
                    let file_map: HashMap<String, ConfinedHostFile> =
                        member_files.into_iter().collect();
                    crate::dtlto_pack::encode_dtlto_pack_zstd_from_readers(
                        &member_digests,
                        |digest| {
                            let hf = file_map.get(digest).ok_or_else(|| {
                                anyhow::anyhow!("missing file for pack member {digest}")
                            })?;
                            let file = crate::worker::safe_fs::open_confined_regular_file(
                                &hf.root_dir,
                                &hf.rel_path,
                            )?;
                            let meta_len = file.metadata()?.len();
                            anyhow::ensure!(
                                meta_len == hf.size_bytes,
                                "DTLTO pack member {digest} size changed: expected {}, got {meta_len}",
                                hf.size_bytes
                            );
                            Ok((
                                Box::new(std::io::BufReader::new(file)) as Box<dyn std::io::Read>,
                                hf.size_bytes,
                            ))
                        },
                    )
                })
                .await
                .map_err(|e| format!("DTLTO pack {item_id} encode task panicked: {e}"))?
                .map_err(|e| format!("DTLTO pack {item_id} encode failed: {e:#}"))?;

                put_presigned_with_retry(
                    &http,
                    &parsed_url,
                    PresignedPutSource::Bytes(zstd_pack.into()),
                    &format!("DTLTO pack {pack_item_id}"),
                )
                .await
            } else {
                let (digest, host_file) = member_files
                    .into_iter()
                    .next()
                    .expect("validated single standalone member");
                let digest_c = digest.clone();
                let encoded = tokio::task::spawn_blocking(move || {
                    encode_standalone_dtlto_s3_zstd(&digest_c, &host_file, &work_dir)
                })
                .await
                .map_err(|e| format!("DTLTO blob {digest} encode task panicked: {e}"))?
                .map_err(|e| format!("DTLTO blob {digest} encode failed: {e:#}"))?;

                match encoded {
                    Ok(zstd_bytes) => {
                        put_presigned_with_retry(
                            &http,
                            &parsed_url,
                            PresignedPutSource::Bytes(zstd_bytes.into()),
                            &format!("DTLTO blob {digest}"),
                        )
                        .await
                    }
                    Err((temp_path, zst_size)) => {
                        let res = put_presigned_with_retry(
                            &http,
                            &parsed_url,
                            PresignedPutSource::TempFile {
                                path: temp_path.as_ref(),
                                size_bytes: zst_size,
                            },
                            &format!("DTLTO blob {digest}"),
                        )
                        .await;
                        drop(temp_path);
                        res
                    }
                }
            }
        });
    }

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                return Err(err);
            }
            Err(err) => {
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                return Err(format!("DTLTO S3 upload task panicked: {err}"));
            }
        }
    }

    Ok(())
}

async fn upload_dtlto_transient_files(
    dtlto_client: &DtltoServiceClient<CoordinatorChannel>,
    batch_id: &str,
    upload_items: Vec<(String, ConfinedHostFile)>,
) -> Result<(), String> {
    if upload_items.is_empty() {
        return Ok(());
    }
    let expected_blobs = upload_items.len();
    let (chunk_tx, chunk_rx) = mpsc::channel::<DtltoTransientChunk>(8);
    let batch_id_c = batch_id.to_string();
    let prod_handle = tokio::task::spawn_blocking(move || -> Result<(), String> {
        use std::io::Read as _;

        for (digest, host_file) in upload_items {
            let mut file = crate::worker::safe_fs::open_confined_regular_file(
                &host_file.root_dir,
                &host_file.rel_path,
            )
            .map_err(|e| format!("failed opening confined DTLTO blob {digest}: {e}"))?;
            let meta_len = file
                .metadata()
                .map_err(|e| format!("failed stat on confined DTLTO blob {digest}: {e}"))?
                .len();
            if meta_len != host_file.size_bytes {
                return Err(format!(
                    "DTLTO blob {digest} size changed: expected {}, got {meta_len}",
                    host_file.size_bytes
                ));
            }
            let level = adaptive_zstd_level(host_file.size_bytes);
            if host_file.size_bytes == 0 {
                let mut extra = [0u8; 1];
                let n = file.read(&mut extra).map_err(|e| {
                    format!("failed verifying empty DTLTO blob {digest} EOF: {e}")
                })?;
                if n != 0 {
                    return Err(format!("DTLTO blob {digest} grew past 0 bytes"));
                }
                let chunk = DtltoTransientChunk {
                    batch_id: batch_id_c.clone(),
                    digest,
                    total_size: 0,
                    offset: 0,
                    zstd_data: Vec::new(),
                    raw_len: 0,
                };
                if chunk_tx.blocking_send(chunk).is_err() {
                    return Err("DTLTO transient upload stream closed early".to_string());
                }
                continue;
            }

            let mut offset: u64 = 0;
            let mut chunk_idx: usize = 0;
            let mut buf = vec![0u8; CHUNK_SIZE_BYTES];
            while offset < host_file.size_bytes {
                let want = (host_file.size_bytes - offset).min(CHUNK_SIZE_BYTES as u64) as usize;
                let mut filled = 0usize;
                while filled < want {
                    match file.read(&mut buf[filled..want]) {
                        Ok(0) => {
                            return Err(format!(
                                "DTLTO blob {digest} truncated before expected {} bytes (got {})",
                                host_file.size_bytes,
                                offset + filled as u64
                            ));
                        }
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            return Err(format!(
                                "failed reading confined DTLTO blob {digest}: {e}"
                            ));
                        }
                    }
                }
                let zstd_data = compress_chunk_level(&buf[..filled], level)
                    .map_err(|e| format!("failed compressing DTLTO blob {digest} chunk: {e}"))?;
                let chunk = DtltoTransientChunk {
                    batch_id: if chunk_idx == 0 {
                        batch_id_c.clone()
                    } else {
                        String::new()
                    },
                    digest: if chunk_idx == 0 {
                        digest.clone()
                    } else {
                        String::new()
                    },
                    total_size: if chunk_idx == 0 {
                        host_file.size_bytes
                    } else {
                        0
                    },
                    offset,
                    zstd_data,
                    raw_len: filled as u64,
                };
                if chunk_tx.blocking_send(chunk).is_err() {
                    return Err("DTLTO transient upload stream closed early".to_string());
                }
                offset += filled as u64;
                chunk_idx += 1;
            }
            let mut extra = [0u8; 1];
            loop {
                match file.read(&mut extra) {
                    Ok(0) => break,
                    Ok(_) => {
                        return Err(format!(
                            "DTLTO blob {digest} grew past {}",
                            host_file.size_bytes
                        ));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(format!("failed verifying DTLTO blob {digest} EOF: {e}"));
                    }
                }
            }
        }
        Ok(())
    });

    let mut client = dtlto_client.clone();
    let (rpc_res, prod_res) = tokio::join!(
        client.upload_transient_blobs(ReceiverStream::new(chunk_rx)),
        prod_handle
    );
    match (prod_res, rpc_res) {
        (Ok(Ok(())), Ok(resp)) => {
            let uploaded = resp.into_inner().blobs_uploaded as usize;
            if uploaded == expected_blobs {
                Ok(())
            } else {
                Err(format!(
                    "DTLTO transient upload count mismatch: uploaded {uploaded}, expected {expected_blobs}"
                ))
            }
        }
        (Ok(Err(prod_err)), _) => Err(prod_err),
        (Err(join_err), _) => Err(format!(
            "DTLTO transient upload producer panicked: {join_err}"
        )),
        (Ok(Ok(())), Err(status)) => {
            Err(format!("DTLTO UploadTransientBlobs RPC failed: {status}"))
        }
    }
}

async fn fetch_dtlto_output_object_from_cas(
    cas_pool: &Arc<WorkerCasPool>,
    sandbox_mgr: &Arc<SandboxManager>,
    digest: &str,
    expected_raw_size: u64,
) -> Result<Vec<u8>, String> {
    if !crate::dtlto_validate::is_valid_blake3_hex(digest) {
        return Err(format!("invalid DTLTO output digest {digest:?}"));
    }
    if expected_raw_size == 0
        || expected_raw_size > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
    {
        return Err(format!(
            "invalid DTLTO output expected_raw_size {expected_raw_size}"
        ));
    }
    let pins = pull_digests_into_cas_singleflight(cas_pool, sandbox_mgr, [digest.to_string()])
        .await
        .map_err(|e| format!("failed downloading DTLTO output {digest}: {e:#}"))?;
    let sandbox_mgr_c = Arc::clone(sandbox_mgr);
    let digest_owned = digest.to_string();
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let _keep_pins = pins;
        let key = CasBlobKey::new(&digest_owned, false);
        let path = sandbox_mgr_c.cas.blob_path(&key).map_err(|e| {
            format!("missing CAS blob path for DTLTO output {digest_owned}: {e}")
        })?;
        let parent = path
            .parent()
            .ok_or_else(|| format!("invalid CAS blob path for {digest_owned}"))?;
        let file_name = path
            .file_name()
            .ok_or_else(|| format!("invalid CAS blob filename for {digest_owned}"))?;
        let mut file =
            crate::worker::safe_fs::open_confined_regular_file(parent, Path::new(file_name))
                .map_err(|e| {
                    format!("failed opening confined CAS blob for {digest_owned}: {e}")
                })?;
        let bytes = crate::worker::safe_fs::read_opened_file_bounded(
            &mut file,
            crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES,
        )
        .map_err(|e| format!("failed reading CAS blob for {digest_owned}: {e}"))?;
        if bytes.len() as u64 != expected_raw_size {
            return Err(format!(
                "DTLTO output {digest_owned} size mismatch: expected {expected_raw_size}, got {}",
                bytes.len()
            ));
        }
        Ok(bytes)
    })
    .await
    .map_err(|e| format!("DTLTO output read task panicked: {e}"))?
}

async fn fetch_dtlto_transient_s3_object_bytes(
    cas_pool: &Arc<WorkerCasPool>,
    presigned_url: &str,
    digest: &str,
    expected_raw_size: u64,
) -> Result<Vec<u8>, String> {
    if !crate::dtlto_validate::is_valid_blake3_hex(digest) {
        return Err(format!("invalid DTLTO output digest {digest:?}"));
    }
    if expected_raw_size == 0
        || expected_raw_size > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
    {
        return Err(format!(
            "invalid DTLTO output expected_raw_size {expected_raw_size}"
        ));
    }
    let shutdown_rx = cas_pool.subscribe_shutdown();
    let digest_owned = digest.to_string();
    stream_presigned_get_to_blocking(
        &cas_pool.http_client,
        presigned_url,
        shutdown_rx,
        None,
        move |reader| {
            let cap = usize::try_from(expected_raw_size)
                .unwrap_or(0)
                .min(4 * 1024 * 1024);
            let mut out = Vec::with_capacity(cap);
            stream_zstd_exact(
                reader,
                expected_raw_size,
                &format!("transient DTLTO .o {digest_owned}"),
                &mut out,
            )?;
            let actual_digest = blake3::hash(&out).to_hex().to_string();
            anyhow::ensure!(
                actual_digest == digest_owned,
                "transient DTLTO .o digest mismatch: expected {digest_owned}, got {actual_digest}"
            );
            Ok(out)
        },
    )
    .await
    .map_err(|e| format!("{e:#}"))
}

async fn resolve_dtlto_job_result(
    cas_pool: &Arc<WorkerCasPool>,
    sandbox_mgr: &Arc<SandboxManager>,
    res: ThinLtoJobResult,
) -> Result<HostResolvedDtltoResult, String> {
    if res.compile_locally {
        return Ok(HostResolvedDtltoResult {
            batch_id: res.batch_id,
            job_index: res.job_index,
            compile_locally: true,
            obj_digest: String::new(),
            obj_bytes: Vec::new(),
            error: res.error,
            from_cache: res.from_cache,
        });
    }
    if res.obj_raw_size == 0
        || res.obj_raw_size > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
    {
        return Err(format!(
            "DTLTO job {} invalid obj_raw_size {}",
            res.job_index, res.obj_raw_size
        ));
    }
    if !crate::dtlto_validate::is_valid_blake3_hex(&res.obj_digest) {
        return Err(format!(
            "DTLTO job {} invalid obj_digest {:?}",
            res.job_index, res.obj_digest
        ));
    }

    let obj_bytes = if !res.obj_zstd_inline.is_empty() {
        let zstd = res.obj_zstd_inline;
        let raw_len = res.obj_raw_size as usize;
        tokio::task::spawn_blocking(move || {
            crate::worker::bitcode::decompress_bitcode_inline(&zstd, raw_len)
                .map_err(|e| format!("DTLTO inline .o decompress failed: {e:#}"))
        })
        .await
        .map_err(|e| format!("DTLTO inline .o decompress task panicked: {e}"))??
    } else if !res.transient_obj_presigned_get_url.is_empty() {
        fetch_dtlto_transient_s3_object_bytes(
            cas_pool,
            &res.transient_obj_presigned_get_url,
            &res.obj_digest,
            res.obj_raw_size,
        )
        .await?
    } else {
        fetch_dtlto_output_object_from_cas(cas_pool, sandbox_mgr, &res.obj_digest, res.obj_raw_size)
            .await?
    };

    let expected_digest = res.obj_digest.clone();
    let expected_size = res.obj_raw_size;
    let job_index = res.job_index;
    let obj_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        if obj_bytes.len() as u64 != expected_size {
            return Err(format!(
                "DTLTO job {job_index} output size mismatch: expected {expected_size}, got {}",
                obj_bytes.len()
            ));
        }
        let actual_digest = blake3::hash(&obj_bytes).to_hex().to_string();
        if actual_digest != expected_digest {
            return Err(format!(
                "DTLTO job {job_index} output digest mismatch: expected {expected_digest}, got {actual_digest}"
            ));
        }
        Ok(obj_bytes)
    })
    .await
    .map_err(|e| format!("DTLTO output verify task panicked: {e}"))??;

    Ok(HostResolvedDtltoResult {
        batch_id: res.batch_id,
        job_index: res.job_index,
        compile_locally: false,
        obj_digest: res.obj_digest,
        obj_bytes,
        error: res.error,
        from_cache: res.from_cache,
    })
}

#[async_trait::async_trait]
impl HostGuestDtltoBridge for GrpcDtltoHostBridge {
    async fn submit_batch(
        &self,
        submit: ThinLtoBatchSubmit,
    ) -> Result<ThinLtoRequestBlobs, String> {
        let batch_id = submit.batch_id.clone();
        let parent_job_id = submit.parent_job_id.clone();
        let (tx, mut rx) = mpsc::unbounded_channel::<DtltoBatchEvent>();
        self.batch_mailboxes
            .lock()
            .expect("dtlto_batch_mailboxes mutex poisoned")
            .insert(batch_id.clone(), tx);
        let mut mb_guard = DtltoBatchMailboxGuard {
            mailboxes: Arc::clone(&self.batch_mailboxes),
            pending_s3_upload_plans: Arc::clone(&self.pending_s3_upload_plans),
            batch_id: batch_id.clone(),
            disarmed: false,
        };

        if self
            .out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(submit)),
            })
            .await
            .is_err()
        {
            return Err("coordinator session closed sending ThinLtoBatchSubmit".to_string());
        }

        let mut req_blobs = loop {
            match rx.recv().await {
                Some(DtltoBatchEvent::RequestBlobs(req)) => break req,
                Some(DtltoBatchEvent::JobResult(_)) => {
                    return Err(
                        "unexpected ThinLtoJobResult before ThinLtoRequestBlobs".to_string(),
                    );
                }
                None => {
                    return Err(
                        "coordinator session closed waiting for ThinLtoRequestBlobs".to_string(),
                    );
                }
            }
        };

        if req_blobs.batch_id != batch_id || req_blobs.parent_job_id != parent_job_id {
            return Err(format!(
                "ThinLtoRequestBlobs mismatch: got ({}, {}), expected ({batch_id}, {parent_job_id})",
                req_blobs.batch_id, req_blobs.parent_job_id
            ));
        }

        if req_blobs.rejected_reason.is_empty() {
            if !req_blobs.s3_upload_plans.is_empty() {
                let mut union_digests = BTreeSet::new();
                for plan in &req_blobs.s3_upload_plans {
                    if let Err(err) = validate_dtlto_s3_upload_plan(plan) {
                        drop(mb_guard);
                        self.cancel_batch_inner(&batch_id, &parent_job_id, &err)
                            .await;
                        return Err(err);
                    }
                    for digest in &plan.member_digests {
                        union_digests.insert(digest.clone());
                    }
                }
                let plans = std::mem::take(&mut req_blobs.s3_upload_plans);
                self.pending_s3_upload_plans
                    .lock()
                    .expect("pending_s3_upload_plans mutex poisoned")
                    .insert(batch_id.clone(), plans);
                req_blobs.missing_digests = union_digests.into_iter().collect();
            }
            self.active_rxs
                .lock()
                .expect("dtlto active_rxs mutex poisoned")
                .insert(batch_id, rx);
            mb_guard.disarm();
        } else {
            req_blobs.s3_upload_plans.clear();
        }
        Ok(req_blobs)
    }

    async fn upload_missing_blobs(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        missing_files: HashMap<String, ConfinedHostFile>,
    ) -> Result<(), String> {
        let pending_plans = self
            .pending_s3_upload_plans
            .lock()
            .expect("pending_s3_upload_plans mutex poisoned")
            .remove(batch_id);
        if let Some(plans) = pending_plans {
            if let Err(err) =
                upload_dtlto_s3_plans(&self.cas_pool, &self.sandbox_mgr, &plans, &missing_files)
                    .await
            {
                self.cancel_batch_inner(batch_id, parent_job_id, "S3 transient upload failed")
                    .await;
                return Err(err);
            }
            return Ok(());
        }
        if missing_files.is_empty() {
            return Ok(());
        }
        let upload_items: Vec<(String, ConfinedHostFile)> = missing_files.into_iter().collect();
        if let Err(err) =
            upload_dtlto_transient_files(&self.dtlto_client, batch_id, upload_items).await
        {
            self.cancel_batch_inner(batch_id, parent_job_id, "transient upload failed")
                .await;
            return Err(err);
        }
        Ok(())
    }

    async fn run_batch_and_stream_results(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        job_count: usize,
        result_tx: mpsc::Sender<HostResolvedDtltoResult>,
    ) -> Result<(), String> {
        let _mb_guard = DtltoBatchMailboxGuard {
            mailboxes: Arc::clone(&self.batch_mailboxes),
            pending_s3_upload_plans: Arc::clone(&self.pending_s3_upload_plans),
            batch_id: batch_id.to_string(),
            disarmed: false,
        };
        let rx_opt = self
            .active_rxs
            .lock()
            .expect("dtlto active_rxs mutex poisoned")
            .remove(batch_id);
        let Some(mut rx) = rx_opt else {
            self.cancel_batch_inner(batch_id, parent_job_id, "missing DTLTO batch receiver")
                .await;
            return Err("missing DTLTO batch receiver".to_string());
        };

        if self
            .out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                    ThinLtoBatchInputsReady {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                    },
                )),
            })
            .await
            .is_err()
        {
            self.cancel_batch_inner(
                batch_id,
                parent_job_id,
                "coordinator session closed sending ThinLtoBatchInputsReady",
            )
            .await;
            return Err("coordinator session closed sending ThinLtoBatchInputsReady".to_string());
        }

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_BITCODE_CGU_READS));
        let mut tasks: JoinSet<Result<HostResolvedDtltoResult, String>> = JoinSet::new();
        let mut received_count = 0usize;

        while received_count < job_count || !tasks.is_empty() {
            tokio::select! {
                biased;
                maybe_msg = rx.recv(), if received_count < job_count && tasks.len() < MAX_CONCURRENT_BITCODE_CGU_READS => match maybe_msg {
                    Some(DtltoBatchEvent::JobResult(res)) => {
                        if res.batch_id != batch_id || res.parent_job_id != parent_job_id {
                            tasks.abort_all();
                            self.cancel_batch_inner(batch_id, parent_job_id, "ThinLtoJobResult mismatch")
                                .await;
                            return Err(format!(
                                "ThinLtoJobResult mismatch: got ({}, {}), expected ({batch_id}, {parent_job_id})",
                                res.batch_id, res.parent_job_id
                            ));
                        }
                        received_count += 1;
                        let cas_pool = Arc::clone(&self.cas_pool);
                        let sandbox_mgr = Arc::clone(&self.sandbox_mgr);
                        let sem_c = Arc::clone(&sem);
                        tasks.spawn(async move {
                            let _permit = sem_c
                                .acquire_owned()
                                .await
                                .map_err(|_| "DTLTO result resolve semaphore closed".to_string())?;
                            resolve_dtlto_job_result(&cas_pool, &sandbox_mgr, res).await
                        });
                    }
                    Some(DtltoBatchEvent::RequestBlobs(late)) => {
                        tasks.abort_all();
                        let reason = if late.rejected_reason.is_empty() {
                            "DTLTO batch rejected at inputs-ready".to_string()
                        } else {
                            late.rejected_reason
                        };
                        self.cancel_batch_inner(batch_id, parent_job_id, &reason).await;
                        return Err(reason);
                    }
                    None => {
                        tasks.abort_all();
                        self.cancel_batch_inner(
                            batch_id,
                            parent_job_id,
                            "coordinator session closed during DTLTO batch",
                        )
                        .await;
                        return Err("coordinator session closed during DTLTO batch".to_string());
                    }
                },
                maybe_done = tasks.join_next(), if !tasks.is_empty() => match maybe_done {
                    Some(Ok(Ok(resolved))) => {
                        if result_tx.send(resolved).await.is_err() {
                            tasks.abort_all();
                            self.cancel_batch_inner(
                                batch_id,
                                parent_job_id,
                                "guest DTLTO result receiver closed",
                            )
                            .await;
                            return Err("guest DTLTO result receiver closed".to_string());
                        }
                    }
                    Some(Ok(Err(err))) => {
                        tasks.abort_all();
                        self.cancel_batch_inner(batch_id, parent_job_id, &err).await;
                        return Err(err);
                    }
                    Some(Err(join_err)) => {
                        tasks.abort_all();
                        let msg = format!("DTLTO result resolve task panicked: {join_err}");
                        self.cancel_batch_inner(batch_id, parent_job_id, &msg).await;
                        return Err(msg);
                    }
                    None => {}
                }
            }
        }

        Ok(())
    }

    async fn cancel_batch(&self, batch_id: &str, parent_job_id: &str, reason: &str) {
        self.cancel_batch_inner(batch_id, parent_job_id, reason).await;
    }
}

#[async_trait::async_trait]
impl DtltoHostBridge for GrpcDtltoHostBridge {
    async fn submit_and_upload_missing(
        &self,
        submit: ThinLtoBatchSubmit,
        digest_to_host_file: HashMap<String, ConfinedHostFile>,
    ) -> Result<(), String> {
        let batch_id = submit.batch_id.clone();
        let parent_job_id = submit.parent_job_id.clone();
        let req_blobs = self.submit_batch(submit).await?;
        if !req_blobs.rejected_reason.is_empty() {
            return Err(req_blobs.rejected_reason);
        }

        let mut missing_files = HashMap::with_capacity(req_blobs.missing_digests.len());
        for digest in req_blobs.missing_digests {
            let Some(host_file) = digest_to_host_file.get(&digest).cloned() else {
                self.cancel_batch_inner(
                    &batch_id,
                    &parent_job_id,
                    "missing ConfinedHostFile for requested DTLTO digest",
                )
                .await;
                return Err(format!(
                    "missing ConfinedHostFile for requested DTLTO digest {digest}"
                ));
            };
            missing_files.insert(digest, host_file);
        }

        self.upload_missing_blobs(&batch_id, &parent_job_id, missing_files)
            .await
    }

    async fn run_batch_and_stream_job_results(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        job_count: usize,
        result_tx: mpsc::Sender<ThinLtoJobResult>,
    ) -> Result<(), String> {
        let _mb_guard = DtltoBatchMailboxGuard {
            mailboxes: Arc::clone(&self.batch_mailboxes),
            pending_s3_upload_plans: Arc::clone(&self.pending_s3_upload_plans),
            batch_id: batch_id.to_string(),
            disarmed: false,
        };
        let rx_opt = self
            .active_rxs
            .lock()
            .expect("dtlto active_rxs mutex poisoned")
            .remove(batch_id);
        let Some(mut rx) = rx_opt else {
            self.cancel_batch_inner(batch_id, parent_job_id, "missing DTLTO batch receiver")
                .await;
            return Err("missing DTLTO batch receiver".to_string());
        };

        if self
            .out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                    ThinLtoBatchInputsReady {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                    },
                )),
            })
            .await
            .is_err()
        {
            self.cancel_batch_inner(
                batch_id,
                parent_job_id,
                "coordinator session closed sending ThinLtoBatchInputsReady",
            )
            .await;
            return Err("coordinator session closed sending ThinLtoBatchInputsReady".to_string());
        }

        let mut received = 0usize;
        while received < job_count {
            tokio::select! {
                biased;
                _ = result_tx.closed() => {
                    self.cancel_batch_inner(
                        batch_id,
                        parent_job_id,
                        "DTLTO result receiver dropped",
                    )
                    .await;
                    return Err("DTLTO result receiver dropped".to_string());
                }
                ev = rx.recv() => {
                    match ev {
                        Some(DtltoBatchEvent::JobResult(res)) => {
                            if res.batch_id != batch_id || res.parent_job_id != parent_job_id {
                                self.cancel_batch_inner(
                                    batch_id,
                                    parent_job_id,
                                    "ThinLtoJobResult mismatch",
                                )
                                .await;
                                return Err(format!(
                                    "ThinLtoJobResult mismatch: got ({}, {}), expected ({batch_id}, {parent_job_id})",
                                    res.batch_id, res.parent_job_id
                                ));
                            }
                            if result_tx.send(res).await.is_err() {
                                self.cancel_batch_inner(
                                    batch_id,
                                    parent_job_id,
                                    "DTLTO result receiver dropped",
                                )
                                .await;
                                return Err("DTLTO result receiver dropped".to_string());
                            }
                            received += 1;
                        }
                        Some(DtltoBatchEvent::RequestBlobs(late)) => {
                            let reason = if late.rejected_reason.is_empty() {
                                "DTLTO batch rejected at inputs-ready".to_string()
                            } else {
                                late.rejected_reason
                            };
                            self.cancel_batch_inner(batch_id, parent_job_id, &reason).await;
                            return Err(reason);
                        }
                        None => {
                            self.cancel_batch_inner(
                                batch_id,
                                parent_job_id,
                                "coordinator session closed during DTLTO batch",
                            )
                            .await;
                            return Err("coordinator session closed during DTLTO batch".to_string());
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn run_batch_and_collect_results(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        job_count: usize,
    ) -> Result<DtltoBatchExecutionOutcome, String> {
        let (tx, mut rx) = tokio::sync::mpsc::channel(job_count.max(1));
        self.run_batch_and_stream_job_results(batch_id, parent_job_id, job_count, tx)
            .await?;
        let mut results = Vec::with_capacity(job_count);
        while let Some(res) = rx.recv().await {
            results.push(res);
        }
        Ok(DtltoBatchExecutionOutcome { results })
    }

    async fn download_output_object(
        &self,
        digest: &str,
        expected_raw_size: u64,
    ) -> Result<Vec<u8>, String> {
        fetch_dtlto_output_object_from_cas(&self.cas_pool, &self.sandbox_mgr, digest, expected_raw_size)
            .await
    }

    async fn materialize_output_object_to_file(
        &self,
        digest: &str,
        expected_raw_size: u64,
        emit_dir: &Path,
        out_rel: &Path,
        target_triple: &str,
        cancel: crate::worker::executor::DtltoCancelToken,
    ) -> Result<(), String> {
        if cancel.is_cancelled() {
            return Err("DTLTO materialization cancelled".to_string());
        }
        if !crate::dtlto_validate::is_valid_blake3_hex(digest) {
            return Err(format!("invalid DTLTO output digest {digest:?}"));
        }
        if expected_raw_size == 0
            || expected_raw_size > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
        {
            return Err(format!(
                "invalid DTLTO output expected_raw_size {expected_raw_size}"
            ));
        }
        // Streaming 64-byte header validation relies on DTLTO supporting Linux ELF64 targets only,
        // where `clang::is_valid_object_for_target` inspects bytes `0..64`.
        if !crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&target_triple) {
            return Err(format!(
                "unsupported DTLTO target triple for streaming materialization: {target_triple:?}"
            ));
        }
        let pins = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err("DTLTO materialization cancelled".to_string());
            }
            res = pull_digests_into_cas_singleflight(
                &self.cas_pool,
                &self.sandbox_mgr,
                [digest.to_string()],
            ) => {
                res.map_err(|e| format!("failed downloading DTLTO output {digest}: {e:#}"))?
            }
        };
        if cancel.is_cancelled() {
            return Err("DTLTO materialization cancelled".to_string());
        }
        let sandbox_mgr_c = Arc::clone(&self.sandbox_mgr);
        let digest_owned = digest.to_string();
        let emit_dir_c = emit_dir.to_path_buf();
        let out_rel_c = out_rel.to_path_buf();
        let target_c = target_triple.to_string();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let _keep_pins = pins;
            if cancel.is_cancelled() {
                return Err("DTLTO materialization cancelled".to_string());
            }
            let key = CasBlobKey::new(&digest_owned, false);
            let path = sandbox_mgr_c.cas.blob_path(&key).map_err(|e| {
                format!("missing CAS blob path for DTLTO output {digest_owned}: {e}")
            })?;
            let parent = path
                .parent()
                .ok_or_else(|| format!("invalid CAS blob path for {digest_owned}"))?;
            let file_name = path
                .file_name()
                .ok_or_else(|| format!("invalid CAS blob filename for {digest_owned}"))?;
            let file =
                crate::worker::safe_fs::open_confined_regular_file(parent, Path::new(file_name))
                    .map_err(|e| {
                        format!("failed opening confined CAS blob for {digest_owned}: {e}")
                    })?;
            let mut reader = CancellableReader {
                inner: file,
                cancel,
            };
            crate::worker::safe_fs::write_confined_regular_file_atomic_from_reader(
                &emit_dir_c,
                &out_rel_c,
                &mut reader,
                expected_raw_size,
                &digest_owned,
                0o644,
                |hdr| {
                    if crate::worker::clang::is_valid_object_for_target(hdr, &target_c) {
                        Ok(())
                    } else {
                        Err(format!(
                            "DTLTO output {digest_owned} is not a valid object for target {target_c}"
                        ))
                    }
                },
            )
            .map_err(|e| {
                format!(
                    "DTLTO failed streaming atomic write to {}: {e}",
                    out_rel_c.display()
                )
            })
        })
        .await
        .map_err(|e| format!("DTLTO streaming materialize task panicked: {e}"))?
    }

    async fn materialize_transient_s3_object_to_file(
        &self,
        presigned_url: &str,
        digest: &str,
        expected_raw_size: u64,
        emit_dir: &Path,
        out_rel: &Path,
        target_triple: &str,
        cancel: crate::worker::executor::DtltoCancelToken,
    ) -> Result<(), String> {
        if cancel.is_cancelled() {
            return Err("DTLTO materialization cancelled".to_string());
        }
        validate_presigned_url(presigned_url)
            .map_err(|e| format!("invalid DTLTO transient output URL: {e}"))?;
        if !crate::dtlto_validate::is_valid_blake3_hex(digest) {
            return Err(format!("invalid DTLTO output digest {digest:?}"));
        }
        if expected_raw_size == 0
            || expected_raw_size > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
        {
            return Err(format!(
                "invalid DTLTO output expected_raw_size {expected_raw_size}"
            ));
        }
        if !crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&target_triple) {
            return Err(format!(
                "unsupported DTLTO target triple for streaming materialization: {target_triple:?}"
            ));
        }

        let shutdown_rx = self.cas_pool.subscribe_shutdown();
        let digest_owned = digest.to_string();
        let emit_dir_c = emit_dir.to_path_buf();
        let out_rel_c = out_rel.to_path_buf();
        let target_c = target_triple.to_string();
        let cancel_c = cancel.clone();

        stream_presigned_get_to_blocking(
            &self.cas_pool.http_client,
            presigned_url,
            shutdown_rx,
            Some(&cancel),
            move |channel_reader| {
                let decoder = new_dtlto_zstd_decoder(channel_reader)?;
                let mut reader = CancellableReader {
                    inner: decoder,
                    cancel: cancel_c,
                };
                crate::worker::safe_fs::write_confined_regular_file_atomic_from_reader(
                    &emit_dir_c,
                    &out_rel_c,
                    &mut reader,
                    expected_raw_size,
                    &digest_owned,
                    0o644,
                    |hdr| {
                        if crate::worker::clang::is_valid_object_for_target(hdr, &target_c) {
                            Ok(())
                        } else {
                            Err(format!(
                                "DTLTO output {digest_owned} is not a valid object for target {target_c}"
                            ))
                        }
                    },
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "DTLTO failed streaming atomic write to {}: {e}",
                        out_rel_c.display()
                    )
                })
            },
        )
        .await
        .map_err(|e| format!("{e:#}"))
    }

    async fn cancel_batch(&self, batch_id: &str, parent_job_id: &str, reason: &str) {
        self.cancel_batch_inner(batch_id, parent_job_id, reason).await;
    }
}

struct CancelKeyGuard {
    active_cancels: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
    key: String,
}

impl Drop for CancelKeyGuard {
    fn drop(&mut self) {
        self.active_cancels
            .lock()
            .expect("active_cancels mutex poisoned")
            .remove(&self.key);
    }
}

struct AssembleTasksGuard {
    handles: [Option<tokio::task::JoinHandle<()>>; 3],
}

impl AssembleTasksGuard {
    fn new(
        cancel_bridge: tokio::task::JoinHandle<()>,
        mailbox_collector: tokio::task::JoinHandle<()>,
        barrier_task: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            handles: [
                Some(cancel_bridge),
                Some(mailbox_collector),
                Some(barrier_task),
            ],
        }
    }

    async fn abort_and_await(mut self) {
        for handle in self.handles.iter().flatten() {
            handle.abort();
        }
        for slot in &mut self.handles {
            if let Some(handle) = slot.take() {
                let _ = handle.await;
            }
        }
    }
}

impl Drop for AssembleTasksGuard {
    fn drop(&mut self) {
        for handle in self.handles.iter().flatten() {
            handle.abort();
        }
    }
}

type InFlightInstallKey = (String, String, bool, bool);

struct InFlightInstallGuard {
    in_flight: Arc<Mutex<HashSet<InFlightInstallKey>>>,
    key: InFlightInstallKey,
}

impl Drop for InFlightInstallGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.in_flight.lock() {
            set.remove(&self.key);
        }
    }
}

pub use crate::toolchain::measure_cpu_speed_score;

fn load_speed_score(score: &AtomicU64) -> f64 {
    f64::from_bits(score.load(Ordering::Relaxed))
}

fn update_speed_score_completed(score: &AtomicU64, base_score: f64) {
    let _ = score.try_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
        let current = f64::from_bits(bits);
        let next = if current.is_finite() {
            (current * 0.7 + base_score * 0.3).clamp(0.1, 20.0)
        } else {
            base_score.clamp(0.1, 20.0)
        };
        Some(next.to_bits())
    });
}

fn update_speed_score_error(score: &AtomicU64) {
    let _ = score.try_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
        let current = f64::from_bits(bits);
        let next = if current.is_finite() {
            (current * 0.85).clamp(0.1, 20.0)
        } else {
            1.0
        };
        Some(next.to_bits())
    });
}

async fn send_install_toolchain_failed(
    active_out_tx: &Arc<Mutex<Option<mpsc::Sender<WorkerToCoordinator>>>>,
    req: &crate::proto::InstallToolchain,
    reason: impl Into<String>,
) {
    let maybe_tx = active_out_tx
        .lock()
        .expect("active_out_tx mutex poisoned")
        .clone();
    if let Some(tx) = maybe_tx {
        let _ = tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::InstallToolchainFailed(
                    crate::proto::InstallToolchainFailed {
                        commit_hash: req.commit_hash.clone(),
                        target_triple: req.target_triple.clone(),
                        require_cranelift: req.require_cranelift,
                        require_clippy: req.require_clippy,
                        reason: reason.into(),
                    },
                )),
            })
            .await;
    }
}

fn format_install_toolchain_failed(
    req: &crate::proto::InstallToolchain,
    reason: impl Into<String>,
) -> WorkerToCoordinator {
    WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::InstallToolchainFailed(
            crate::proto::InstallToolchainFailed {
                commit_hash: req.commit_hash.clone(),
                target_triple: req.target_triple.clone(),
                require_cranelift: req.require_cranelift,
                require_clippy: req.require_clippy,
                reason: reason.into(),
            },
        )),
    }
}

fn update_rtt_ewma(prev_ms: f64, sample_ms: f64) -> f64 {
    let clamped = sample_ms.clamp(0.05, 60_000.0);
    if prev_ms.is_finite() && prev_ms > 0.0 {
        0.7 * prev_ms + 0.3 * clamped
    } else {
        clamped
    }
}

fn aggregate_toolchain_infos(
    toolchains: &[DiscoveredToolchain],
    allow_sysroot_lld: bool,
    allow_dtlto_leader: bool,
    allow_rustdoc: bool,
) -> Vec<ToolchainInfo> {
    let mut aggregated: Vec<ToolchainInfo> = Vec::new();
    let mut index: HashMap<(String, String, String, String), usize> = HashMap::new();
    for tc in toolchains {
        let key = (
            tc.info.rustc_release.clone(),
            tc.info.commit_hash.clone(),
            tc.info.host_triple.clone(),
            tc.info.llvm_version.clone(),
        );
        if let Some(&idx) = index.get(&key) {
            let bundled_lld = allow_sysroot_lld && tc.info.supports_bundled_rust_lld;
            aggregated[idx].cgu_sharding_supported |= tc.info.cgu_sharding_supported;
            aggregated[idx].supports_sysroot_lld_linking |=
                allow_sysroot_lld && tc.info.supports_sysroot_lld_linking;
            aggregated[idx].supports_darwin_lld_linking |=
                allow_sysroot_lld && tc.info.supports_darwin_lld_linking;
            aggregated[idx].supports_msvc_lld_linking |=
                allow_sysroot_lld && tc.info.supports_msvc_lld_linking;
            aggregated[idx].supports_bundled_rust_lld |= bundled_lld;
            aggregated[idx].supports_dtlto_leader |=
                allow_dtlto_leader && bundled_lld && tc.info.supports_dtlto_leader;
            aggregated[idx].bitcode_sharding_supported |= tc.info.bitcode_sharding_supported;
            aggregated[idx].parallel_frontend_supported |= tc.info.parallel_frontend_supported;
            aggregated[idx].cranelift_supported |= tc.info.cranelift_supported;
            aggregated[idx].clippy_supported |= tc.info.clippy_supported;
            aggregated[idx].rustdoc_supported |= allow_rustdoc && tc.info.rustdoc_supported;
            let existing = &mut aggregated[idx].target_triples;
            for triple in &tc.info.target_triples {
                if !existing.contains(triple) {
                    existing.push(triple.clone());
                }
            }
            let existing_llvm = &mut aggregated[idx].llvm_targets;
            for target in &tc.info.llvm_targets {
                if !existing_llvm.contains(target) {
                    existing_llvm.push(target.clone());
                }
            }
        } else {
            let mut info = tc.info.clone();
            info.supports_sysroot_lld_linking =
                allow_sysroot_lld && info.supports_sysroot_lld_linking;
            info.supports_darwin_lld_linking =
                allow_sysroot_lld && info.supports_darwin_lld_linking;
            info.supports_msvc_lld_linking =
                allow_sysroot_lld && info.supports_msvc_lld_linking;
            info.supports_bundled_rust_lld = allow_sysroot_lld && info.supports_bundled_rust_lld;
            info.supports_dtlto_leader =
                allow_dtlto_leader && info.supports_bundled_rust_lld && info.supports_dtlto_leader;
            info.rustdoc_supported = allow_rustdoc && info.rustdoc_supported;
            let mut dedup_targets = Vec::with_capacity(info.target_triples.len());
            for triple in info.target_triples {
                if !dedup_targets.contains(&triple) {
                    dedup_targets.push(triple);
                }
            }
            info.target_triples = dedup_targets;
            let mut dedup_llvm_targets = Vec::with_capacity(info.llvm_targets.len());
            for target in info.llvm_targets {
                if !dedup_llvm_targets.contains(&target) {
                    dedup_llvm_targets.push(target);
                }
            }
            info.llvm_targets = dedup_llvm_targets;
            index.insert(key, aggregated.len());
            aggregated.push(info);
        }
    }
    aggregated
}

fn snapshot_toolchain_infos(
    toolchains: &RwLock<Vec<DiscoveredToolchain>>,
    allow_sysroot_lld: bool,
    allow_dtlto_leader: bool,
    allow_rustdoc: bool,
) -> Vec<ToolchainInfo> {
    let guard = toolchains.read().expect("toolchains rwlock poisoned");
    aggregate_toolchain_infos(&guard, allow_sysroot_lld, allow_dtlto_leader, allow_rustdoc)
}

fn hydrate_cached_cgu_plugins(toolchains: &mut [DiscoveredToolchain], plugins_dir: &Path) {
    for tc in toolchains {
        if let Some(plugin_path) = lookup_cached_plugin(
            plugins_dir,
            &tc.info.rustc_release,
            &tc.info.commit_hash,
            &tc.info.host_triple,
        ) {
            tc.cgu_plugin_path = Some(plugin_path);
            tc.info.cgu_sharding_supported = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_plugin_warmup_task(
    plugins_dir: PathBuf,
    auto_install_toolchains: bool,
    allow_sysroot_lld: bool,
    allow_dtlto_leader: bool,
    allow_rustdoc: bool,
    install_lock: Arc<tokio::sync::Mutex<()>>,
    toolchains: Arc<RwLock<Vec<DiscoveredToolchain>>>,
    toolchain_gen: Arc<AtomicU64>,
    active_out_tx: Arc<Mutex<Option<mpsc::Sender<WorkerToCoordinator>>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut candidates = {
            let guard = toolchains.read().expect("toolchains rwlock poisoned");
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for tc in guard.iter() {
                if is_nightly_release(&tc.info.rustc_release) && tc.cgu_plugin_path.is_none() {
                    let key = (
                        tc.info.commit_hash.clone(),
                        tc.info.host_triple.clone(),
                        tc.rustc_bin.clone(),
                    );
                    if seen.insert(key) {
                        let has_dev = sysroot_has_rustc_dev(&tc.rustc_bin, &tc.info.host_triple);
                        out.push((tc.clone(), has_dev));
                    }
                }
            }
            out
        };
        candidates.sort_by_key(|(_, has_dev)| !*has_dev);

        for (tc, _) in candidates {
            let cached_path = cached_plugin_path(
                &plugins_dir,
                &tc.info.commit_hash,
                &tc.info.host_triple,
            );
            let failed_path = failed_marker_path(
                &plugins_dir,
                &tc.info.commit_hash,
                &tc.info.host_triple,
            );
            if failed_path.is_file() {
                continue;
            }
            if !cached_path.is_file()
                && auto_install_toolchains
                && !sysroot_has_rustc_dev(&tc.rustc_bin, &tc.info.host_triple)
                && let Some(tc_name) = tc.rustup_toolchain_name.clone()
            {
                let _lock = install_lock.lock().await;
                if !cached_path.is_file()
                    && !failed_path.is_file()
                    && !sysroot_has_rustc_dev(&tc.rustc_bin, &tc.info.host_triple)
                {
                    let _ = tokio::task::spawn_blocking(move || {
                        try_install_rustc_dev_component(&tc_name)
                    })
                    .await;
                }
            }

            match ensure_plugin_built_async(
                plugins_dir.clone(),
                tc.rustc_bin.clone(),
                tc.info.rustc_release.clone(),
                tc.info.commit_hash.clone(),
                tc.info.host_triple.clone(),
            )
            .await
            {
                Ok(Some(plugin_path)) => {
                    let maybe_infos = {
                        let mut guard = toolchains.write().expect("toolchains rwlock poisoned");
                        let mut transitioned = false;
                        for entry in guard.iter_mut() {
                            if entry.info.commit_hash == tc.info.commit_hash
                                && entry.info.host_triple == tc.info.host_triple
                            {
                                let was_supported = entry.info.cgu_sharding_supported;
                                entry.cgu_plugin_path = Some(plugin_path.clone());
                                entry.info.cgu_sharding_supported = true;
                                if !was_supported {
                                    transitioned = true;
                                }
                            }
                        }
                        if transitioned {
                            toolchain_gen.fetch_add(1, Ordering::SeqCst);
                            Some(aggregate_toolchain_infos(
                                &guard,
                                allow_sysroot_lld,
                                allow_dtlto_leader,
                                allow_rustdoc,
                            ))
                        } else {
                            None
                        }
                    };
                    if let Some(infos) = maybe_infos {
                        let maybe_tx = active_out_tx
                            .lock()
                            .expect("active_out_tx mutex poisoned")
                            .clone();
                        if let Some(tx) = maybe_tx {
                            let _ = tx
                                .send(WorkerToCoordinator {
                                    msg: Some(worker_to_coordinator::Msg::UpdateToolchains(
                                        UpdateToolchains { toolchains: infos },
                                    )),
                                })
                                .await;
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        commit_hash = %tc.info.commit_hash,
                        host_triple = %tc.info.host_triple,
                        "background CGU plugin build failed"
                    );
                }
            }
        }
    })
}

fn cleanup_stale_jobserver_fifos(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("jobserver-") && name.ends_with(".fifo") {
            let _ = std::fs::remove_file(&path);
        }
    }
}

struct ImdsMonitorGuard {
    stop_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for ImdsMonitorGuard {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.handle.abort();
    }
}

fn try_recv_drain(
    ext: &mut Option<mpsc::UnboundedReceiver<&'static str>>,
    imds: &mut Option<mpsc::UnboundedReceiver<&'static str>>,
) -> Option<&'static str> {
    for slot in [ext, imds] {
        if let Some(rx) = slot.as_mut() {
            match rx.try_recv() {
                Ok(reason) => return Some(reason),
                Err(mpsc::error::TryRecvError::Disconnected) => *slot = None,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
    }
    None
}

async fn recv_drain(
    ext: &mut Option<mpsc::UnboundedReceiver<&'static str>>,
    imds: &mut Option<mpsc::UnboundedReceiver<&'static str>>,
) -> &'static str {
    loop {
        match (ext.as_mut(), imds.as_mut()) {
            (Some(e), Some(i)) => {
                tokio::select! {
                    res = e.recv() => match res {
                        Some(reason) => return reason,
                        None => *ext = None,
                    },
                    res = i.recv() => match res {
                        Some(reason) => return reason,
                        None => *imds = None,
                    },
                }
            }
            (Some(e), None) => match e.recv().await {
                Some(reason) => return reason,
                None => *ext = None,
            },
            (None, Some(i)) => match i.recv().await {
                Some(reason) => return reason,
                None => *imds = None,
            },
            (None, None) => return std::future::pending::<&'static str>().await,
        }
    }
}

async fn enter_worker_drain(
    reason: &str,
    draining: &mut bool,
    should_shutdown: &mut bool,
    drain_deadline: &mut Option<tokio::time::Instant>,
    drain_timeout: Duration,
    active_tasks: usize,
    out_tx: &mpsc::Sender<WorkerToCoordinator>,
) {
    if *draining {
        return;
    }
    *draining = true;
    *should_shutdown = true;
    *drain_deadline = Some(tokio::time::Instant::now() + drain_timeout);
    tracing::info!(
        reason,
        active_tasks,
        drain_timeout_secs = drain_timeout.as_secs(),
        "worker entering graceful drain"
    );
    let _ = out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Draining(WorkerDraining {})),
        })
        .await;
}

#[cfg(unix)]
async fn next_termination_signal(
    sigint: &mut Option<tokio::signal::unix::Signal>,
    sigterm: &mut Option<tokio::signal::unix::Signal>,
) {
    loop {
        if sigint.is_none() && sigterm.is_none() {
            std::future::pending::<()>().await;
        }
        tokio::select! {
            res = async {
                match sigint.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending::<Option<()>>().await,
                }
            }, if sigint.is_some() => {
                if res.is_some() {
                    return;
                }
                *sigint = None;
            }
            res = async {
                match sigterm.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending::<Option<()>>().await,
                }
            }, if sigterm.is_some() => {
                if res.is_some() {
                    return;
                }
                *sigterm = None;
            }
        }
    }
}

#[cfg(not(unix))]
async fn next_termination_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::warn!(error = %err, "failed listening for Ctrl-C; parking signal handler");
        std::future::pending::<()>().await;
    }
}

pub async fn run_worker(config: &Config) -> anyhow::Result<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (drain_tx, drain_rx) = mpsc::unbounded_channel::<&'static str>();

    let _signal_guard = AbortOnDrop(tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut sigint = match tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::interrupt(),
            ) {
                Ok(s) => Some(s),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to register SIGINT handler");
                    None
                }
            };
            let mut sigterm = match tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::terminate(),
            ) {
                Ok(s) => Some(s),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to register SIGTERM handler");
                    None
                }
            };
            next_termination_signal(&mut sigint, &mut sigterm).await;
            tracing::info!("received termination signal; starting graceful worker drain");
            let _ = drain_tx.send("signal");
            next_termination_signal(&mut sigint, &mut sigterm).await;
            tracing::warn!("received second termination signal; forcing immediate worker shutdown");
            let _ = shutdown_tx.send(());
        }
        #[cfg(not(unix))]
        {
            next_termination_signal().await;
            tracing::info!("received termination signal; starting graceful worker drain");
            let _ = drain_tx.send("signal");
            next_termination_signal().await;
            tracing::warn!("received second termination signal; forcing immediate worker shutdown");
            let _ = shutdown_tx.send(());
        }
    }));

    run_worker_inner(
        config,
        shutdown_rx,
        Some(drain_rx),
        std::env::current_exe().ok(),
        None,
        None,
        None,
    )
    .await
}

fn persist_worker_id_file(path: &Path, worker_id: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(worker_id.as_bytes())?;
    tmp.as_file().flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub const WARM_TENANTS_HEARTBEAT_DEBOUNCE: Duration = Duration::from_millis(50);

/// Thread-safe state shared between the worker gRPC session loop and the future
/// microVM pool supervisor (Milestones B4a/B4b): tracks warm tenant namespaces
/// for debounced immediate heartbeats and records the Coordinator's
/// `HeartbeatAck.other_tenants_queued` pressure hint.
#[derive(Debug)]
pub struct WarmTenantsTracker {
    warm_tenants: Mutex<std::collections::BTreeSet<String>>,
    dirty_tx: tokio::sync::watch::Sender<u64>,
    other_tenants_queued: std::sync::atomic::AtomicBool,
    pressure_notify: Arc<tokio::sync::Notify>,
}

impl Default for WarmTenantsTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl WarmTenantsTracker {
    pub fn new() -> Self {
        let (dirty_tx, _) = tokio::sync::watch::channel(0u64);
        Self {
            warm_tenants: Mutex::new(std::collections::BTreeSet::new()),
            dirty_tx,
            other_tenants_queued: std::sync::atomic::AtomicBool::new(false),
            pressure_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Replaces the warm tenant set (filtering empty strings and capping at
    /// `MAX_WARM_TENANTS_PER_HEARTBEAT`). Returns true and notifies watchers iff changed.
    pub fn set_warm_tenants<I, S>(&self, tenants: I) -> bool
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut next = std::collections::BTreeSet::new();
        for t in tenants {
            let s = t.into();
            if s.is_empty() {
                continue;
            }
            if next.len() >= crate::config::MAX_WARM_TENANTS_PER_HEARTBEAT {
                break;
            }
            next.insert(s);
        }
        let mut guard = self
            .warm_tenants
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if *guard == next {
            return false;
        }
        *guard = next;
        drop(guard);
        self.dirty_tx.send_modify(|v| *v = v.wrapping_add(1));
        true
    }

    pub fn add_warm_tenant(&self, tenant: impl Into<String>) -> bool {
        let s = tenant.into();
        if s.is_empty() {
            return false;
        }
        let mut guard = self
            .warm_tenants
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if guard.contains(&s) || guard.len() >= crate::config::MAX_WARM_TENANTS_PER_HEARTBEAT {
            return false;
        }
        guard.insert(s);
        drop(guard);
        self.dirty_tx.send_modify(|v| *v = v.wrapping_add(1));
        true
    }

    pub fn remove_warm_tenant(&self, tenant: &str) -> bool {
        let mut guard = self
            .warm_tenants
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !guard.remove(tenant) {
            return false;
        }
        drop(guard);
        self.dirty_tx.send_modify(|v| *v = v.wrapping_add(1));
        true
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.warm_tenants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.dirty_tx.subscribe()
    }

    pub fn set_other_tenants_queued(&self, queued: bool) {
        let prev = self.other_tenants_queued.swap(queued, Ordering::AcqRel);
        if queued && !prev {
            self.pressure_notify.notify_waiters();
        }
    }

    pub fn other_tenants_queued(&self) -> bool {
        self.other_tenants_queued.load(Ordering::Acquire)
    }

    pub fn pressure_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.pressure_notify)
    }
}

/// Fail-closed tenant guard for worker job assignments.
pub fn validate_assigned_tenant_id(sandbox_mode: &str, tenant_id: &str) -> Result<(), String> {
    if crate::config::is_microvm_mode(sandbox_mode) && tenant_id.trim().is_empty() {
        return Err("missing tenant_id in kvm-microvm sandbox mode".to_string());
    }
    Ok(())
}

struct KvmRuntimeContext {
    pool: Arc<MicroVmPool>,
    erofs_store: Arc<ErofsToolchainStore>,
    guest_caps: GuestCapabilities,
    vm_mem_size_mib: u64,
}

fn apply_guest_capabilities_to_toolchain(
    tc: &mut DiscoveredToolchain,
    caps: &GuestCapabilities,
) {
    let sysroot_dir = tc.sysroot();
    let has_bundled_gnu_lld = sysroot_dir.is_some_and(|s| {
        tc.lld_bin
            .as_ref()
            .is_some_and(|p| crate::worker::toolchain::is_lld_bin_inside_sysroot(p, s))
    });
    let has_bundled_darwin_lld = sysroot_dir
        .is_some_and(|s| tc.darwin_lld_bin.as_ref().is_some_and(|p| p.starts_with(s)));
    let has_bundled_msvc_lld = sysroot_dir
        .is_some_and(|s| tc.msvc_lld_bin.as_ref().is_some_and(|p| p.starts_with(s)));
    tc.info.supports_sysroot_lld_linking = has_bundled_gnu_lld || caps.supports_gnu_lld;
    tc.info.supports_darwin_lld_linking = has_bundled_darwin_lld || caps.supports_darwin_lld;
    tc.info.supports_msvc_lld_linking = has_bundled_msvc_lld || caps.supports_msvc_lld;
    tc.info.supports_bundled_rust_lld = has_bundled_gnu_lld && tc.info.supports_bundled_rust_lld;
    tc.info.supports_dtlto_leader =
        has_bundled_gnu_lld && tc.info.supports_dtlto_leader && caps.supports_dtlto_leader;
    tc.info.rustdoc_supported = false;
    tc.rustdoc_bin = None;
}

pub async fn run_worker_with_shutdown(
    config: &Config,
    shutdown: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    run_worker_with_shutdown_with_driver_exe(config, shutdown, None).await
}

pub async fn run_worker_with_shutdown_with_driver_exe(
    config: &Config,
    shutdown: oneshot::Receiver<()>,
    driver_target_exe: Option<PathBuf>,
) -> anyhow::Result<()> {
    run_worker_inner(config, shutdown, None, driver_target_exe, None, None, None).await
}

pub async fn run_worker_with_drain(
    config: &Config,
    shutdown: oneshot::Receiver<()>,
    drain_rx: mpsc::UnboundedReceiver<&'static str>,
) -> anyhow::Result<()> {
    run_worker_inner(config, shutdown, Some(drain_rx), None, None, None, None).await
}

pub async fn run_worker_with_warm_tenants(
    config: &Config,
    shutdown: oneshot::Receiver<()>,
    warm_tenants: Arc<WarmTenantsTracker>,
) -> anyhow::Result<()> {
    run_worker_inner(
        config,
        shutdown,
        None,
        None,
        Some(warm_tenants),
        None,
        None,
    )
    .await
}

pub async fn run_worker_with_erofs_store(
    config: &Config,
    shutdown: oneshot::Receiver<()>,
    erofs_store: Arc<ErofsToolchainStore>,
) -> anyhow::Result<()> {
    run_worker_inner(config, shutdown, None, None, None, Some(erofs_store), None).await
}

pub async fn run_worker_with_vm_pool(
    config: &Config,
    shutdown: oneshot::Receiver<()>,
    drain_rx: Option<mpsc::UnboundedReceiver<&'static str>>,
    warm_tenants: Option<Arc<WarmTenantsTracker>>,
    erofs_store: Option<Arc<ErofsToolchainStore>>,
    vm_pool: Arc<MicroVmPool>,
) -> anyhow::Result<()> {
    run_worker_inner(
        config,
        shutdown,
        drain_rx,
        None,
        warm_tenants,
        erofs_store,
        Some(vm_pool),
    )
    .await
}

async fn reconcile_erofs_store_at_startup(
    store: &Arc<ErofsToolchainStore>,
    discovered: &[DiscoveredToolchain],
) -> anyhow::Result<ErofsReconcileReport> {
    use anyhow::Context as _;
    let store_bg = Arc::clone(store);
    let discovered_bg = discovered.to_vec();
    let (report, stub_path) = tokio::task::spawn_blocking(move || {
        let report = store_bg.reconcile_discovered_toolchains(&discovered_bg)?;
        let stub_path = store_bg.ensure_stub_erofs()?;
        Ok::<_, anyhow::Error>((report, stub_path))
    })
    .await
    .context("EROFS startup reconciliation task panicked")??;
    tracing::info!(
        toolchains_dir = %store.toolchains_dir().display(),
        packed = report.packed_count,
        reused = report.reused_count,
        orphans_removed = report.unlinked_orphans,
        swept_temps = report.swept_temp_files,
        stub = %stub_path.display(),
        "reconciled worker EROFS toolchain store"
    );
    Ok(report)
}

fn mark_evicted_toolchains_in_erofs_store(
    store: &ErofsToolchainStore,
    evicted_victims: &[String],
) -> Vec<(String, Option<ErofsGcAction>)> {
    let mut actions = Vec::with_capacity(evicted_victims.len());
    for victim in evicted_victims {
        let action = store.mark_toolchain_evicted(victim);
        match &action {
            Some(ErofsGcAction::UnlinkedImmediately { hash }) => {
                tracing::info!(
                    toolchain = %victim,
                    hash = %hash,
                    "unlinked evicted toolchain EROFS image immediately"
                );
            }
            Some(ErofsGcAction::PendingUnmount {
                hash,
                active_mounts,
            }) => {
                tracing::info!(
                    toolchain = %victim,
                    hash = %hash,
                    active_mounts,
                    "marked evicted toolchain EROFS image pending unmount"
                );
            }
            None => {
                tracing::debug!(
                    toolchain = %victim,
                    "evicted toolchain had no active EROFS image binding"
                );
            }
        }
        actions.push((victim.clone(), action));
    }
    actions
}

fn build_post_merge_toolchain_candidate(
    existing_toolchains: &[DiscoveredToolchain],
    incoming: &DiscoveredToolchain,
) -> DiscoveredToolchain {
    let mut tmp = Vec::with_capacity(1);
    if let Some(existing) = existing_toolchains.iter().find(|item| {
        item.info.rustc_release == incoming.info.rustc_release
            && item.info.commit_hash == incoming.info.commit_hash
            && item.info.host_triple == incoming.info.host_triple
            && item.info.llvm_version == incoming.info.llvm_version
            && item.rustc_bin == incoming.rustc_bin
    }) {
        tmp.push(existing.clone());
    }
    merge_toolchain_into(&mut tmp, incoming.clone());
    tmp.into_iter()
        .next()
        .expect("merge_toolchain_into always leaves at least one entry")
}

async fn pack_installed_toolchain_candidate(
    store: &Arc<ErofsToolchainStore>,
    toolchains: &Arc<RwLock<Vec<DiscoveredToolchain>>>,
    incoming: &DiscoveredToolchain,
) -> anyhow::Result<ErofsPackOutcome> {
    use anyhow::Context as _;
    let candidate = {
        let guard = toolchains.read().expect("toolchains rwlock poisoned");
        build_post_merge_toolchain_candidate(&guard, incoming)
    };
    let store_bg = Arc::clone(store);
    let outcome = tokio::task::spawn_blocking(move || store_bg.ensure_packed_toolchain(&candidate))
        .await
        .context("EROFS toolchain pack task panicked")??;
    if outcome.packed {
        tracing::info!(
            toolchain = %outcome.image.canonical_name,
            hash = %outcome.image.hash,
            size_bytes = outcome.image.size_bytes,
            superseded_hash = ?outcome.superseded_hash,
            "packed EROFS image for installed/updated toolchain"
        );
    } else {
        tracing::debug!(
            toolchain = %outcome.image.canonical_name,
            hash = %outcome.image.hash,
            superseded_hash = ?outcome.superseded_hash,
            "reused existing EROFS image for installed/updated toolchain"
        );
    }
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
async fn run_worker_inner(
    config: &Config,
    mut shutdown: oneshot::Receiver<()>,
    mut ext_drain_rx: Option<mpsc::UnboundedReceiver<&'static str>>,
    driver_target_exe: Option<PathBuf>,
    warm_tenants: Option<Arc<WarmTenantsTracker>>,
    erofs_store: Option<Arc<ErofsToolchainStore>>,
    vm_pool: Option<Arc<MicroVmPool>>,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let sandbox_mode = normalize_and_validate_sandbox_mode(&config.worker.sandbox_mode)?;
    let is_microvm = is_microvm_mode(&sandbox_mode);
    let warm_tenants_tracker = warm_tenants
        .or_else(|| vm_pool.as_ref().map(|p| p.warm_tenants()))
        .unwrap_or_else(|| Arc::new(WarmTenantsTracker::new()));
    let mut erofs_store = erofs_store.or_else(|| vm_pool.as_ref().map(|p| p.erofs_store()));
    if is_microvm {
        crate::config::validate_worker_kvm_config(&config.worker)
            .context("invalid kvm-microvm worker configuration")?;
        if vm_pool.is_none() {
            let toolchains_dir = config.worker_erofs_toolchains_dir();
            let base_dir = config.worker_kvm_base_dir();
            let chroot_base_dir = config.worker_kvm_chroot_base_dir();
            let kernel_path = config.worker_kvm_kernel_path();
            let rootfs_path = config.worker_kvm_rootfs_path();
            crate::worker::kvm_probe::probe_kvm_host_prerequisites(&KvmHostProbeConfig {
                toolchains_dir: &toolchains_dir,
                base_dir: &base_dir,
                chroot_base_dir: &chroot_base_dir,
                kernel_path: &kernel_path,
                rootfs_path: &rootfs_path,
                explicit_firecracker: config.worker.firecracker_path.as_deref(),
                explicit_jailer: config.worker.jailer_path.as_deref(),
                explicit_mkfs_erofs: config.worker.mkfs_erofs_path.as_deref(),
                explicit_mkfs_ext4: None,
                check_kvm_device: true,
            })
            .context("failed initializing kvm-microvm host prerequisites")?;
            if erofs_store.is_none() {
                erofs_store = Some(Arc::new(
                    ErofsToolchainStore::open(
                        toolchains_dir,
                        config.worker.mkfs_erofs_path.as_deref(),
                    )
                    .context("failed opening worker EROFS toolchain store for kvm-microvm mode")?,
                ));
            }
        }
    }
    let direct_cas_config = validate_worker_direct_cas_config(
        &config.worker.cas_listen,
        &config.worker.cas_advertise,
    )?;
    anyhow::ensure!(
        !(config.worker.auth_token_ssm_param.is_some()
            && (config.worker.auth_token_file.is_some()
                || config.worker.auth_token_env.is_some())),
        "worker.auth_token_ssm_param cannot be combined with worker.auth_token_file or SHARDC_AUTH_TOKEN"
    );
    let transport = if let Some(ref ssm_param) = config.worker.auth_token_ssm_param {
        let fetched = crate::worker::imds::fetch_ssm_parameter_via_imds(ssm_param).await?;
        tracing::info!(
            ssm_param = %ssm_param,
            "loaded worker bearer token from AWS SSM Parameter Store via IMDSv2"
        );
        let mut worker_cfg = config.worker.clone();
        worker_cfg.auth_token_env = Some(fetched);
        CoordinatorClientTransport::from_worker_config(&worker_cfg)?
    } else {
        CoordinatorClientTransport::from_worker_config(&config.worker)?
    };
    let (endpoint, auth_interceptor) = transport.build_endpoint(
        &config.worker.coordinator_url,
        Duration::from_secs(5),
        Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)),
    )?;
    let worker_id = config
        .worker
        .worker_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let worker_id_path = config.worker_id_file_path();
    if let Err(err) = persist_worker_id_file(&worker_id_path, &worker_id) {
        tracing::warn!(
            worker_id = %worker_id,
            path = %worker_id_path.display(),
            "failed persisting worker_id file: {err}"
        );
    }
    let helper_exe = driver_target_exe
        .as_deref()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .filter(|p| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                p.is_file()
                    && p.metadata()
                        .map(|m| m.permissions().mode() & 0o111 != 0)
                        .unwrap_or(false)
            }
            #[cfg(not(unix))]
            {
                p.is_file()
            }
        });
    let seccomp_mode = crate::worker::seccomp::SeccompMode::parse(&config.worker.seccomp_mode)?;
    let resolved_sandbox_mode = if sandbox_mode == SANDBOX_MODE_LINUX_NS {
        let bwrap_bin = probe_bwrap_sandbox_with_seccomp(
            config.worker.bwrap_path.as_deref(),
            seccomp_mode,
        )?;
        let cgroup_policy =
            crate::worker::cgroup::CgroupResourcePolicy::from_worker_config(&config.worker);
        let cgroup_cpu = crate::worker::cgroup::CgroupCpuController::probe_with_policy(
            &config.worker.cgroup_cpu_mode,
            config.worker.cgroup_root.as_deref(),
            cgroup_policy,
        )?;
        tracing::info!(
            backend = cgroup_cpu.backend_name(),
            mode = %config.worker.cgroup_cpu_mode,
            seccomp_mode = seccomp_mode.as_str(),
            jobs_memory_max_bytes = ?cgroup_cpu.jobs_memory_max_bytes(),
            max_job_memory_bytes = config.worker.max_job_memory_bytes,
            max_job_pids = config.worker.max_job_pids,
            "initialized worker cgroup v2 resource controller"
        );
        WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes: config.worker.max_job_fsize_bytes,
            helper_exe: helper_exe.clone(),
            cgroup_cpu,
            seccomp_mode,
        }
    } else {
        WorkerSandboxMode::None
    };
    let is_sandboxed = is_sandboxed_mode(&sandbox_mode);
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let max_concurrent_jobs = config.worker.max_concurrent_jobs.max(1);

    let plugins_dir = config.worker_codegen_plugins_dir();
    let enable_cgu_sharding = config.worker.enable_cgu_sharding && !is_sandboxed;
    let enable_bitcode_sharding =
        config.worker.enable_cgu_sharding && (!is_sandboxed || is_microvm || helper_exe.is_some());

    let driver_bin = match driver_target_exe.as_deref() {
        Some(exe) => match crate::worker::lld_driver::ensure_lld_driver_symlink(
            &config.worker_bin_dir(),
            exe,
        ) {
            Ok(path) => Some(path),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    bin_dir = %config.worker_bin_dir().display(),
                    "failed to create shardc-lld-driver symlink; disabling ClientVirtualSysroot linking"
                );
                None
            }
        },
        None => None,
    };
    let allow_sysroot_lld = is_microvm || driver_bin.is_some();
    let allow_dtlto_leader_sandbox = allow_sysroot_lld
        && (matches!(resolved_sandbox_mode, WorkerSandboxMode::LinuxNs { .. }) || is_microvm);
    let doctest_capture_bin = match driver_target_exe.as_deref() {
        Some(exe) => match crate::worker::doctest_capture::ensure_doctest_capture_symlink(
            &config.worker_bin_dir(),
            exe,
        ) {
            Ok(path) => Some(path),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    bin_dir = %config.worker_bin_dir().display(),
                    "failed to create shardc-doctest-capture symlink; disabling rustdoc --test"
                );
                None
            }
        },
        None => None,
    };
    let allow_rustdoc = !is_microvm && doctest_capture_bin.is_some();

    let discovery_cache_path = config.worker_discovery_cache_path();
    let discovery_cache_path_bg = discovery_cache_path.clone();
    let clang_path_cfg = config.worker.clang_path.clone();
    let dsymutil_path_cfg = config.worker.dsymutil_path.clone();
    let llvm_ar_path_cfg = config.worker.llvm_ar_path.clone();
    let discovery_start = Instant::now();
    let (discovery_res, glibc_res, native_link_res) = tokio::join!(
        tokio::task::spawn_blocking(move || {
            crate::worker::discovery_cache::discover_worker_capabilities_cached(
                Some(&discovery_cache_path_bg),
                clang_path_cfg.as_deref(),
                dsymutil_path_cfg.as_deref(),
                llvm_ar_path_cfg.as_deref(),
                false,
                false,
            )
        }),
        tokio::task::spawn_blocking(detect_glibc_version),
        tokio::task::spawn_blocking(probe_native_linker_available),
    );
    let discovery = discovery_res.context("worker capability discovery task panicked")??;
    let mut glibc_version = glibc_res.context("glibc detection task panicked")?;
    let mut supports_native_linking =
        native_link_res.context("native linker probe task panicked")?;
    let discovery_elapsed_ms = discovery_start.elapsed().as_millis() as u64;
    tracing::info!(
        cache_hit = discovery.cache_hit,
        cache_miss_reason = discovery.cache_miss_reason.as_deref(),
        elapsed_ms = discovery_elapsed_ms,
        toolchains = discovery.toolchains.len(),
        cache_path = %discovery_cache_path.display(),
        "worker capability discovery finished"
    );

    let mut discovered = discovery.toolchains;
    if discovered.is_empty() {
        tracing::warn!("no rustc toolchains discovered on worker");
    }
    if enable_cgu_sharding {
        hydrate_cached_cgu_plugins(&mut discovered, &plugins_dir);
    }
    if !enable_bitcode_sharding {
        for tc in &mut discovered {
            tc.info.bitcode_sharding_supported = false;
            tc.info.llvm_targets.clear();
            tc.llvm_lib_path = None;
        }
    }
    if !allow_sysroot_lld {
        for tc in &mut discovered {
            tc.info.supports_sysroot_lld_linking = false;
            tc.info.supports_darwin_lld_linking = false;
            tc.info.supports_msvc_lld_linking = false;
            tc.info.supports_bundled_rust_lld = false;
            tc.info.supports_dtlto_leader = false;
            tc.lld_bin = None;
            tc.darwin_lld_bin = None;
            tc.msvc_lld_bin = None;
        }
    }
    if !allow_dtlto_leader_sandbox {
        for tc in &mut discovered {
            tc.info.supports_dtlto_leader = false;
        }
    }
    if !allow_rustdoc {
        for tc in &mut discovered {
            tc.info.rustdoc_supported = false;
            tc.rustdoc_bin = None;
        }
    }
    if let Some(ref store) = erofs_store {
        reconcile_erofs_store_at_startup(store, &discovered).await?;
    }
    let (kvm_ctx, vm_pool_bg_guard) = if is_microvm {
        let store = erofs_store
            .clone()
            .expect("erofs_store must be initialized in kvm-microvm mode");
        let host_total_bytes = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| crate::worker::cgroup::parse_meminfo_total_bytes(&s))
            .unwrap_or(16 * 1024 * 1024 * 1024);
        let mem_size_mib = crate::config::resolve_vm_mem_mib(
            config.worker.vm_max_mem_mib,
            host_total_bytes,
        );
        let pool = match vm_pool {
            Some(p) => p,
            None => {
                let vm_vcpus = cpu_cores.min(config.worker.vm_max_vcpus).clamp(1, 32);
                let vm_staging_dir = config.resolved_data_dir().join("worker").join("vm-staging");
                match std::fs::remove_dir_all(&vm_staging_dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!(
                                "failed cleaning stale KVM staging dir {}",
                                vm_staging_dir.display()
                            )
                        });
                    }
                }
                std::fs::create_dir_all(&vm_staging_dir).with_context(|| {
                    format!(
                        "failed creating KVM staging dir {}",
                        vm_staging_dir.display()
                    )
                })?;
                let driver = SingleVmFirecrackerDriver::new(MicroVmDriverConfig {
                    launcher_socket: config.worker_kvm_launcher_socket(),
                    vcpu_count: vm_vcpus,
                    mem_size_mib,
                    scratch_size_mib: config.worker.vm_scratch_size_mib,
                    scratch_cas_max_bytes: config.worker.vm_scratch_cas_max_bytes,
                    staging_dir: Some(vm_staging_dir),
                    rpc_timeout: Duration::from_secs(30),
                    boot_timeout: Duration::from_secs(30),
                });
                let backend: Arc<dyn VmBackend> = Arc::new(FirecrackerVmBackend::new(driver));
                MicroVmPool::new(
                    MicroVmPoolConfig::from_worker_config(
                        &config.worker,
                        vm_vcpus,
                        max_concurrent_jobs,
                    ),
                    backend,
                    Arc::clone(&store),
                    Arc::clone(&warm_tenants_tracker),
                )
            }
        };
        let base_info = pool
            .initialize_base_snapshot()
            .await
            .context("failed initializing kvm-microvm base snapshot")?;
        let bg_guard = pool.spawn_background_tasks();
        let caps = base_info.capabilities;
        glibc_version = caps.has_glibc.then_some(GlibcVersion {
            major: caps.glibc_major,
            minor: caps.glibc_minor,
        });
        supports_native_linking = caps.supports_native_linking;
        for tc in &mut discovered {
            apply_guest_capabilities_to_toolchain(tc, &caps);
        }
        (
            Some(Arc::new(KvmRuntimeContext {
                pool,
                erofs_store: store,
                guest_caps: caps,
                vm_mem_size_mib: u64::from(mem_size_mib),
            })),
            Some(bg_guard),
        )
    } else {
        (None, None)
    };
    let allow_dtlto_leader = allow_dtlto_leader_sandbox
        && kvm_ctx
            .as_ref()
            .is_none_or(|k| k.guest_caps.supports_dtlto_leader);
    let dynamic_tracker = Arc::new(Mutex::new(DynamicToolchainTracker::new(
        config.worker.max_auto_installed_toolchains,
        &discovered,
    )));
    let toolchains = Arc::new(RwLock::new(discovered));
    let toolchain_gen = Arc::new(AtomicU64::new(0));
    let discovered_clang = Arc::new(discovery.clang);
    let dsymutil_bin = discovery.dsymutil_bin;
    let llvm_ar_bin = discovery.llvm_ar_bin;
    let discovered_dtlto_clangs: Arc<Vec<DiscoveredDtltoClang>> =
        Arc::new(discovery.dtlto_clang_backends);
    if let Some(ref kvm) = kvm_ctx {
        if let Some(ref clang) = kvm.guest_caps.clang {
            tracing::info!(
                clang_version = %clang.clang_version,
                targets = ?clang.supported_targets,
                languages = ?clang.supported_languages,
                "discovered guest remote clang toolchain (kvm-microvm)"
            );
        } else {
            tracing::debug!(
                "no LLVM 19+ clang toolchain in guest rootfs; remote C execution disabled"
            );
        }
        tracing::info!(
            supports_darwin_dsymutil = kvm.guest_caps.supports_darwin_dsymutil,
            supports_darwin_llvm_ar = kvm.guest_caps.supports_darwin_llvm_ar,
            "discovered guest darwin tools (kvm-microvm)"
        );
    } else {
        if let Some(ref clang) = *discovered_clang {
            tracing::info!(
                clang_bin = %clang.clang_bin.display(),
                clang_version = %clang.info.clang_version,
                targets = ?clang.info.supported_targets,
                languages = ?clang.info.supported_languages,
                "discovered remote clang toolchain"
            );
        } else {
            tracing::debug!("no LLVM 19+ clang toolchain discovered; remote C execution disabled");
        }

        if let Some(ref bin) = dsymutil_bin {
            tracing::info!(dsymutil_bin = %bin.display(), "discovered darwin dsymutil");
        } else {
            tracing::debug!(
                "no darwin dsymutil discovered; Darwin packed debuginfo links will fall back"
            );
        }

        if let Some(ref bin) = llvm_ar_bin {
            tracing::info!(llvm_ar_bin = %bin.display(), "discovered darwin llvm-ar");
        } else {
            tracing::debug!(
                "no darwin llvm-ar discovered; Darwin .rlib bitcode sharding disabled"
            );
        }
    }

    let base_score = tokio::task::spawn_blocking(measure_cpu_speed_score)
        .await
        .unwrap_or(1.0);
    let speed_score = Arc::new(AtomicU64::new(base_score.to_bits()));

    let sandbox_mgr = Arc::new(SandboxManager::new_with_delta_base_cache_max(
        config.worker_cas_dir(),
        config.worker_work_dir(),
        config.worker.cas_max_bytes,
        config.worker.allow_root,
        config.worker.resolved_delta_base_cache_max_bytes(),
    )?);

    let jobserver_budget = (max_concurrent_jobs.min(cpu_cores)).max(1) as usize;
    let jobserver_dir = config.resolved_data_dir().join("worker").join("jobserver");
    cleanup_stale_jobserver_fifos(&jobserver_dir);
    let jobserver = EpochJobserver::new(jobserver_dir, jobserver_budget)?;

    let semaphore = Arc::new(Semaphore::new(max_concurrent_jobs as usize));
    let active_jobs = Arc::new(AtomicU32::new(0));
    let job_timeout = Duration::from_secs(config.worker.job_timeout_secs.max(1));
    let executor: Arc<dyn Executor> = Arc::new(
        LocalProcessExecutor::with_sandbox_mode(resolved_sandbox_mode.clone())
            .with_helper_exe(helper_exe.clone()),
    );

    let active_out_tx: Arc<Mutex<Option<mpsc::Sender<WorkerToCoordinator>>>> =
        Arc::new(Mutex::new(None));
    let install_lock = Arc::new(tokio::sync::Mutex::new(()));
    let _plugin_warmup_guard: Option<AbortOnDrop> = if enable_cgu_sharding {
        Some(AbortOnDrop(spawn_plugin_warmup_task(
            plugins_dir.clone(),
            config.worker.auto_install_toolchains,
            allow_sysroot_lld,
            allow_dtlto_leader,
            allow_rustdoc,
            Arc::clone(&install_lock),
            Arc::clone(&toolchains),
            Arc::clone(&toolchain_gen),
            Arc::clone(&active_out_tx),
        )))
    } else {
        None
    };
    let in_flight_installs: Arc<Mutex<HashSet<InFlightInstallKey>>> =
        Arc::new(Mutex::new(HashSet::new()));

    let (direct_cas_auth, cas_advertise_url, _direct_cas_listener_guard) =
        if let Some((listen_addr, canonical_advertise_url)) = direct_cas_config {
            let auth = Arc::new(DirectCasAuthState {
                worker_id: worker_id.clone(),
                secret: Mutex::new(None),
            });
            let listener = tokio::net::TcpListener::bind(listen_addr).await?;
            let local_addr = listener.local_addr()?;
            let incoming = tonic::transport::server::TcpIncoming::from(listener)
                .with_nodelay(Some(true))
                .with_keepalive(Some(crate::transport::GRPC_TCP_KEEPALIVE));
            let (listener_shutdown_tx, listener_shutdown_rx) = oneshot::channel::<()>();
            let service = DirectCasServiceImpl {
                cas: Arc::clone(&sandbox_mgr.cas),
                auth: Arc::clone(&auth),
            };
            let handle = tokio::spawn(async move {
                let res = tonic::transport::Server::builder()
                    .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
                    .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)
                    .http2_keepalive_interval(Some(
                        crate::transport::GRPC_HTTP2_KEEPALIVE_INTERVAL,
                    ))
                    .http2_keepalive_timeout(Some(crate::transport::GRPC_HTTP2_KEEPALIVE_TIMEOUT))
                    .add_service(
                        crate::proto::cas_service_server::CasServiceServer::new(service)
                            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
                    )
                    .serve_with_incoming_shutdown(incoming, async move {
                        let _ = listener_shutdown_rx.await;
                    })
                    .await;
                if let Err(err) = res {
                    tracing::warn!(error = %err, "worker direct CAS gRPC server exited with error");
                }
            });
            tracing::info!(
                listen_addr = %local_addr,
                advertise_url = %canonical_advertise_url,
                "worker read-only direct CAS gRPC listener started"
            );
            (
                Some(auth),
                canonical_advertise_url,
                Some(DirectCasListenerGuard {
                    shutdown_tx: Some(listener_shutdown_tx),
                    handle,
                }),
            )
        } else {
            (None, String::new(), None)
        };

    let drain_timeout = Duration::from_secs(config.worker.drain_timeout_secs.max(1));
    let (mut imds_drain_rx, _imds_guard) = if config.worker.imds_spot_monitor {
        let (imds_stop_tx, imds_stop_rx) = watch::channel(false);
        let (imds_drain_tx, imds_rx) = mpsc::unbounded_channel::<&'static str>();
        let handle = tokio::spawn(crate::worker::imds::run_imds_spot_monitor(
            DEFAULT_IMDS_BASE_URL.to_string(),
            DEFAULT_IMDS_POLL_INTERVAL,
            imds_drain_tx,
            imds_stop_rx,
        ));
        (
            Some(imds_rx),
            Some(ImdsMonitorGuard {
                stop_tx: imds_stop_tx,
                handle,
            }),
        )
    } else {
        (None, None)
    };

    let mut draining = false;
    let mut backoff = Duration::from_millis(500);
    let max_backoff = Duration::from_secs(5);

    let session_res: anyhow::Result<()> = async {
        loop {
        match shutdown.try_recv() {
            Ok(()) | Err(oneshot::error::TryRecvError::Closed) => return Ok(()),
            Err(oneshot::error::TryRecvError::Empty) => {}
        }
        if draining {
            tracing::info!("worker drain active; exiting cleanly without reconnecting");
            return Ok(());
        }
        if let Some(reason) = try_recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) {
            tracing::info!(reason, "drain requested before connecting; exiting cleanly");
            return Ok(());
        }

        let control_channel = tokio::select! {
            res = endpoint.connect() => res,
            reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                return Ok(());
            }
            _ = &mut shutdown => return Ok(()),
        };

        let control_channel = match control_channel {
            Ok(ch) => ch,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    url = %config.worker.coordinator_url,
                    "failed to connect control channel to coordinator; retrying"
                );
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                        tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                        return Ok(());
                    }
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
        };

        let cas_channel = tokio::select! {
            res = endpoint.connect() => res,
            reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                return Ok(());
            }
            _ = &mut shutdown => return Ok(()),
        };

        let first_cas_channel = match cas_channel {
            Ok(ch) => ch,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    url = %config.worker.coordinator_url,
                    "failed to connect CAS channel to coordinator; retrying"
                );
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                        tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                        return Ok(());
                    }
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
        };

        let mut worker_client = WorkerServiceClient::new(InterceptedService::new(
            control_channel,
            auth_interceptor.clone(),
        ))
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let wrap_cas_client = |ch: Channel| {
            CasServiceClient::new(InterceptedService::new(ch, auth_interceptor.clone()))
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        };
        let dtlto_client = DtltoServiceClient::new(InterceptedService::new(
            first_cas_channel.clone(),
            auth_interceptor.clone(),
        ))
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let delta_worker_client = WorkerServiceClient::new(InterceptedService::new(
            first_cas_channel.clone(),
            auth_interceptor.clone(),
        ))
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let mut cas_clients = Vec::with_capacity(WORKER_CAS_POOL_SIZE);
        cas_clients.push(wrap_cas_client(first_cas_channel));

        if WORKER_CAS_POOL_SIZE > 1 {
            let extra_dials = async {
                let mut set = JoinSet::new();
                for _ in 1..WORKER_CAS_POOL_SIZE {
                    let ep = endpoint.clone();
                    set.spawn(async move { ep.connect().await });
                }
                let mut out = Vec::new();
                while let Some(res) = set.join_next().await {
                    out.push(res);
                }
                out
            };
            let extra_results = tokio::select! {
                res = extra_dials => res,
                reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                    tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                    return Ok(());
                }
                _ = &mut shutdown => return Ok(()),
            };
            for joined in extra_results {
                match joined {
                    Ok(Ok(ch)) => cas_clients.push(wrap_cas_client(ch)),
                    Ok(Err(err)) => {
                        tracing::debug!(
                            error = %err,
                            url = %config.worker.coordinator_url,
                            "best-effort extra CAS channel connect failed"
                        );
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "best-effort extra CAS channel dial task failed"
                        );
                    }
                }
            }
        }
        let cas_pool = Arc::new(WorkerCasPool::new(cas_clients));

        let (reg_gen, toolchain_infos) = {
            let guard = toolchains.read().expect("toolchains rwlock poisoned");
            let gen_val = toolchain_gen.load(Ordering::SeqCst);
            let infos = aggregate_toolchain_infos(
                &guard,
                allow_sysroot_lld,
                allow_dtlto_leader,
                allow_rustdoc,
            );
            (gen_val, infos)
        };
        let toolchain_count = toolchain_infos.len();

        let advertised_clang = kvm_ctx
            .as_ref()
            .map(|k| k.guest_caps.clang.clone())
            .unwrap_or_else(|| discovered_clang.as_ref().as_ref().map(|c| c.info.clone()));
        let advertised_darwin_dsymutil = kvm_ctx
            .as_ref()
            .map_or(allow_sysroot_lld && dsymutil_bin.is_some(), |k| {
                k.guest_caps.supports_darwin_dsymutil
            });
        let advertised_darwin_llvm_ar = kvm_ctx
            .as_ref()
            .map_or(llvm_ar_bin.is_some(), |k| k.guest_caps.supports_darwin_llvm_ar);
        let advertised_max_job_memory_bytes = if let Some(ref k) = kvm_ctx {
            let policy = crate::worker::cgroup::CgroupResourcePolicy::default();
            let guest_jobs_max = crate::worker::cgroup::compute_jobs_memory_max_bytes(
                k.vm_mem_size_mib.saturating_mul(1024 * 1024),
                policy.jobs_memory_max_bps,
            );
            policy.effective_max_job_memory_bytes(guest_jobs_max)
        } else if let WorkerSandboxMode::LinuxNs { ref cgroup_cpu, .. } = resolved_sandbox_mode {
            cgroup_cpu.effective_max_job_memory_bytes()
        } else {
            0
        };

        let advertised_dtlto_clang_backends = kvm_ctx.as_ref().map_or_else(
            || {
                discovered_dtlto_clangs
                    .iter()
                    .map(|d| d.info.clone())
                    .collect()
            },
            |k| {
                if k.guest_caps.supports_dtlto_peer {
                    k.guest_caps.dtlto_clang_backends.clone()
                } else {
                    Vec::new()
                }
            },
        );
        let (out_tx, out_rx) = mpsc::channel::<WorkerToCoordinator>(256);
        let reg_msg = WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.clone(),
                cpu_cores,
                max_concurrent_jobs,
                toolchains: toolchain_infos,
                glibc_version,
                auto_install_toolchains: config.worker.auto_install_toolchains,
                speed_score: load_speed_score(&speed_score),
                rtt_ms: 0.0,
                supports_tree_bundles: true,
                supports_native_linking,
                cas_advertise_url: cas_advertise_url.clone(),
                supports_conditional_overlapped_upload: true,
                tenant_pool: config.worker.tenant_pool.clone(),
                sandbox_mode: sandbox_mode.clone(),
                supports_manifest_dir_mount: is_sandboxed,
                supports_out_dir_mount: is_sandboxed,
                supports_workspace_layout: true,
                supports_ws_manifest: true,
                supports_real_ws_manifest: kvm_ctx
                    .as_ref()
                    .map_or(is_sandboxed, |k| k.guest_caps.supports_real_ws_manifest),
                supports_self_contained_linking: kvm_ctx
                    .as_ref()
                    .map_or(true, |k| k.guest_caps.supports_self_contained_linking),
                supports_ws_extra_files: kvm_ctx
                    .as_ref()
                    .map_or(true, |k| k.guest_caps.supports_ws_extra_files),
                clang: advertised_clang,
                supports_darwin_dsymutil: advertised_darwin_dsymutil,
                supports_darwin_llvm_ar: advertised_darwin_llvm_ar,
                max_job_memory_bytes: advertised_max_job_memory_bytes,
                dtlto_clang_backends: advertised_dtlto_clang_backends,
                supports_binary_delta: sandbox_mgr.delta_base_cache.is_enabled(),
            })),
        };
        if out_tx.send(reg_msg).await.is_err() {
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                    tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                    return Ok(());
                }
                _ = &mut shutdown => return Ok(()),
            }
            backoff = (backoff * 2).min(max_backoff);
            continue;
        }

        let reg_started = Instant::now();
        let session_res = tokio::select! {
            res = worker_client.worker_session(ReceiverStream::new(out_rx)) => res,
            reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                return Ok(());
            }
            _ = &mut shutdown => return Ok(()),
        };
        let mut inbound = match session_res {
            Ok(resp) => resp.into_inner(),
            Err(err) => {
                tracing::warn!(error = %err, "WorkerSession RPC failed; retrying");
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                        tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                        return Ok(());
                    }
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
        };

        let first_msg = tokio::select! {
            res = inbound.message() => res,
            reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                return Ok(());
            }
            _ = &mut shutdown => return Ok(()),
        };
        let registered = match first_msg {
            Ok(Some(msg)) => match msg.msg {
                Some(coordinator_to_worker::Msg::Registered(reg)) => reg,
                other => {
                    tracing::warn!("expected WorkerRegistered, got {other:?}; retrying");
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                            tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                            return Ok(());
                        }
                        _ = &mut shutdown => return Ok(()),
                    }
                    backoff = (backoff * 2).min(max_backoff);
                    continue;
                }
            },
            Ok(None) => {
                tracing::warn!("coordinator closed WorkerSession before WorkerRegistered");
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                        tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                        return Ok(());
                    }
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
            Err(err) => {
                tracing::warn!(error = %err, "error reading WorkerRegistered; retrying");
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                        tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                        return Ok(());
                    }
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
        };
        let mut measured_rtt_ms = (reg_started.elapsed().as_secs_f64() * 1000.0).max(0.0);

        let _session_secret_guard = if let Some(auth) = direct_cas_auth.as_ref() {
            if let Ok(secret_bytes) = <[u8; DIRECT_FETCH_SECRET_LEN]>::try_from(
                registered.direct_fetch_hmac_secret.as_slice(),
            ) {
                *auth.secret.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(DirectFetchSecret::new(secret_bytes));
                Some(SessionSecretGuard {
                    auth: Arc::clone(auth),
                })
            } else {
                if !registered.direct_fetch_hmac_secret.is_empty() {
                    tracing::warn!(
                        len = registered.direct_fetch_hmac_secret.len(),
                        "coordinator returned invalid direct_fetch_hmac_secret length; direct fetch disabled for session"
                    );
                } else {
                    tracing::debug!(
                        "coordinator did not issue direct_fetch_hmac_secret; direct fetch inactive for session"
                    );
                }
                *auth.secret.lock().unwrap_or_else(|p| p.into_inner()) = None;
                None
            }
        } else {
            None
        };

        backoff = Duration::from_millis(500);
        *active_out_tx.lock().expect("active_out_tx mutex poisoned") = Some(out_tx.clone());
        let mut warm_tenants_rx = warm_tenants_tracker.subscribe();
        warm_tenants_rx.borrow_and_update();
        if out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                    active_jobs: active_jobs.load(Ordering::Relaxed),
                    speed_score: load_speed_score(&speed_score),
                    rtt_ms: measured_rtt_ms,
                    ping_seq: 0,
                    warm_tenants: warm_tenants_tracker.snapshot(),
                })),
            })
            .await
            .is_err()
        {
            *active_out_tx.lock().expect("active_out_tx mutex poisoned") = None;
            drop(_session_secret_guard);
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                    tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                    return Ok(());
                }
                _ = &mut shutdown => return Ok(()),
            }
            backoff = (backoff * 2).min(max_backoff);
            continue;
        }
        if toolchain_gen.load(Ordering::SeqCst) != reg_gen {
            let infos = snapshot_toolchain_infos(
                &toolchains,
                allow_sysroot_lld,
                allow_dtlto_leader,
                allow_rustdoc,
            );
            if out_tx
                .send(WorkerToCoordinator {
                    msg: Some(worker_to_coordinator::Msg::UpdateToolchains(
                        UpdateToolchains { toolchains: infos },
                    )),
                })
                .await
                .is_err()
            {
                *active_out_tx.lock().expect("active_out_tx mutex poisoned") = None;
                drop(_session_secret_guard);
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                        tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                        return Ok(());
                    }
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
        }

        tracing::info!(
            worker_id = %registered.worker_id,
            toolchains = toolchain_count,
            max_concurrent_jobs,
            jobserver_budget,
            speed_score = load_speed_score(&speed_score),
            rtt_ms = measured_rtt_ms,
            auto_install_toolchains = config.worker.auto_install_toolchains,
            "worker registered with coordinator"
        );

        let hb_ms = registered.heartbeat_interval_ms.max(100);
        let mut hb_interval = tokio::time::interval(Duration::from_millis(hb_ms));
        hb_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        hb_interval.tick().await;

        let active_cancels: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let assemble_mailboxes: AssembleMailboxMap = Arc::new(Mutex::new(HashMap::new()));
        let bitcode_result_mailboxes: BitcodeResultMailboxMap =
            Arc::new(Mutex::new(HashMap::new()));
        let slot_grant_mailboxes: SlotGrantMailboxMap = Arc::new(Mutex::new(HashMap::new()));
        let dtlto_batch_mailboxes: DtltoBatchMailboxMap = Arc::new(Mutex::new(HashMap::new()));
        let dtlto_park_mailboxes: DtltoParkMailboxMap = Arc::new(Mutex::new(HashMap::new()));
        let dtlto_resume_mailboxes: DtltoResumeMailboxMap = Arc::new(Mutex::new(HashMap::new()));
        let bg_uploads = Arc::new(BackgroundUploadSupervisor::new(
            sandbox_mgr.work_dir.join(UPLOAD_STAGING_DIR_NAME),
        ));
        let mut job_tasks: JoinSet<()> = JoinSet::new();
        let mut should_shutdown = false;
        let mut drain_deadline: Option<tokio::time::Instant> = None;
        let mut drain_completed_cleanly = false;
        let mut force_shutdown = false;
        let mut stream_closed = false;
        let mut next_ping_seq: u64 = 1;
        let mut pending_pings: HashMap<u64, Instant> = HashMap::new();
        let mut warm_hb_deadline: Option<tokio::time::Instant> = None;

        loop {
            while job_tasks.try_join_next().is_some() {}
            if draining && job_tasks.is_empty() {
                drain_completed_cleanly = true;
                break;
            }

            tokio::select! {
                _ = &mut shutdown => {
                    should_shutdown = true;
                    force_shutdown = true;
                    break;
                }
                reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx), if !draining => {
                    enter_worker_drain(
                        reason,
                        &mut draining,
                        &mut should_shutdown,
                        &mut drain_deadline,
                        drain_timeout,
                        job_tasks.len(),
                        &out_tx,
                    )
                    .await;
                    if let Some(ref kvm) = kvm_ctx {
                        kvm.pool.begin_drain().await;
                    }
                }
                Some(_) = job_tasks.join_next(), if !job_tasks.is_empty() => {}
                _ = async {
                    if let Some(deadline) = drain_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if drain_deadline.is_some() => {
                    tracing::warn!(
                        remaining_tasks = job_tasks.len(),
                        "worker drain timeout expired; cancelling remaining jobs"
                    );
                    break;
                }
                Ok(()) = warm_tenants_rx.changed(), if warm_hb_deadline.is_none() => {
                    warm_hb_deadline =
                        Some(tokio::time::Instant::now() + WARM_TENANTS_HEARTBEAT_DEBOUNCE);
                }
                _ = async {
                    if let Some(deadline) = warm_hb_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if warm_hb_deadline.is_some() => {
                    warm_hb_deadline = None;
                    warm_tenants_rx.borrow_and_update();
                    let hb = WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                            active_jobs: active_jobs.load(Ordering::Relaxed),
                            speed_score: load_speed_score(&speed_score),
                            rtt_ms: measured_rtt_ms,
                            ping_seq: 0,
                            warm_tenants: warm_tenants_tracker.snapshot(),
                        })),
                    };
                    if out_tx.send(hb).await.is_err() {
                        stream_closed = true;
                        break;
                    }
                }
                _ = hb_interval.tick() => {
                    warm_hb_deadline = None;
                    warm_tenants_rx.borrow_and_update();
                    let now = Instant::now();
                    pending_pings.retain(|_, sent_at| {
                        now.saturating_duration_since(*sent_at) < Duration::from_secs(30)
                    });
                    while pending_pings.len() >= 16 {
                        let Some(oldest_seq) = pending_pings
                            .iter()
                            .min_by_key(|(_, ts)| *ts)
                            .map(|(&seq, _)| seq)
                        else {
                            break;
                        };
                        pending_pings.remove(&oldest_seq);
                    }
                    let seq = next_ping_seq;
                    next_ping_seq = next_ping_seq.wrapping_add(1).max(1);
                    pending_pings.insert(seq, now);
                    let hb = WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                            active_jobs: active_jobs.load(Ordering::Relaxed),
                            speed_score: load_speed_score(&speed_score),
                            rtt_ms: measured_rtt_ms,
                            ping_seq: seq,
                            warm_tenants: warm_tenants_tracker.snapshot(),
                        })),
                    };
                    if out_tx.send(hb).await.is_err() {
                        stream_closed = true;
                        break;
                    }
                }
                inbound_res = inbound.message() => {
                    match inbound_res {
                        Ok(Some(msg)) => match msg.msg {
                            Some(coordinator_to_worker::Msg::Drain(_)) => {
                                enter_worker_drain(
                                    "coordinator_drain",
                                    &mut draining,
                                    &mut should_shutdown,
                                    &mut drain_deadline,
                                    drain_timeout,
                                    job_tasks.len(),
                                    &out_tx,
                                )
                                .await;
                                if let Some(ref kvm) = kvm_ctx {
                                    kvm.pool.begin_drain().await;
                                }
                            }
                            Some(coordinator_to_worker::Msg::AssignJob(assign)) => {
                                if draining {
                                    let _ = out_tx
                                        .send(WorkerToCoordinator {
                                            msg: Some(worker_to_coordinator::Msg::JobError(
                                                JobExecutionError {
                                                    job_id: assign.job_id,
                                                    reason: "worker draining".to_string(),
                                                },
                                            )),
                                        })
                                        .await;
                                    continue;
                                }
                                if let Err(reason) =
                                    validate_assigned_tenant_id(&sandbox_mode, &assign.tenant_id)
                                {
                                    let _ = out_tx
                                        .send(WorkerToCoordinator {
                                            msg: Some(worker_to_coordinator::Msg::JobError(
                                                JobExecutionError {
                                                    job_id: assign.job_id,
                                                    reason,
                                                },
                                            )),
                                        })
                                        .await;
                                    continue;
                                }
                                let job_id = assign.job_id;
                                let tenant_id = assign.tenant_id;
                                let disable_pipelining = assign.disable_pipelining;
                                let shard_spec = assign.shard_spec;
                                let bitcode_shard_spec = assign.bitcode_shard_spec;
                                let max_cached_binary_bytes = assign.max_cached_binary_bytes;
                                let requested_parallel_frontend_threads =
                                    assign.parallel_frontend_threads;
                                let requested_cpu_slots = assign.cpu_slots.max(1);
                                let requested_min_memory_bytes = assign.min_memory_bytes;
                                let Some(req) = assign.request else {
                                    let _ = out_tx.send(WorkerToCoordinator {
                                        msg: Some(worker_to_coordinator::Msg::JobError(
                                            JobExecutionError {
                                                job_id,
                                                reason: "AssignJob missing ExecuteRequest".to_string(),
                                            },
                                        )),
                                    }).await;
                                    continue;
                                };

                                let assemble_mailbox = if shard_spec
                                    .as_ref()
                                    .is_some_and(|s| s.role == ShardRole::Assemble as i32)
                                {
                                    let (mb_tx, mb_rx) = mpsc::unbounded_channel();
                                    assemble_mailboxes
                                        .lock()
                                        .expect("assemble_mailboxes mutex poisoned")
                                        .insert(job_id.clone(), mb_tx);
                                    Some((
                                        mb_rx,
                                        AssembleMailboxGuard {
                                            mailboxes: Arc::clone(&assemble_mailboxes),
                                            parent_job_id: job_id.clone(),
                                        },
                                    ))
                                } else {
                                    None
                                };

                                let bitcode_mailbox =
                                    if bitcode_shard_spec.is_some() && shard_spec.is_none() {
                                        let (mb_tx, mb_rx) = mpsc::unbounded_channel();
                                        bitcode_result_mailboxes
                                            .lock()
                                            .expect("bitcode_result_mailboxes mutex poisoned")
                                            .insert(job_id.clone(), mb_tx);
                                        Some((
                                            mb_rx,
                                            BitcodeMailboxGuard {
                                                mailboxes: Arc::clone(&bitcode_result_mailboxes),
                                                parent_job_id: job_id.clone(),
                                            },
                                        ))
                                    } else {
                                        None
                                    };

                                let (cancel_tx, cancel_rx) = oneshot::channel();
                                active_cancels
                                    .lock()
                                    .expect("active_cancels mutex poisoned")
                                    .insert(job_id.clone(), cancel_tx);

                                let cas_pool_c = Arc::clone(&cas_pool);
                                let sandbox_mgr_c = Arc::clone(&sandbox_mgr);
                                let toolchains_c = Arc::clone(&toolchains);
                                let dynamic_tracker_c = Arc::clone(&dynamic_tracker);
                                let semaphore_c = Arc::clone(&semaphore);
                                let jobserver_c = jobserver.clone();
                                let active_jobs_c = Arc::clone(&active_jobs);
                                let active_cancels_c = Arc::clone(&active_cancels);
                                let executor_c = Arc::clone(&executor);
                                let out_tx_c = out_tx.clone();
                                let speed_score_c = Arc::clone(&speed_score);
                                let driver_bin_c = driver_bin.clone();
                                let doctest_capture_bin_c = doctest_capture_bin.clone();
                                let dsymutil_bin_c = dsymutil_bin.clone();
                                let llvm_ar_bin_c = llvm_ar_bin.clone();
                                let bg_uploads_c = Arc::clone(&bg_uploads);
                                let local_cas_c =
                                    direct_cas_auth.as_ref().map(|_| Arc::clone(&sandbox_mgr.cas));
                                let slot_grant_mailboxes_c = Arc::clone(&slot_grant_mailboxes);
                                let dtlto_batch_mailboxes_c = Arc::clone(&dtlto_batch_mailboxes);
                                let dtlto_park_mailboxes_c = Arc::clone(&dtlto_park_mailboxes);
                                let dtlto_resume_mailboxes_c = Arc::clone(&dtlto_resume_mailboxes);
                                let dtlto_clangs_c = Arc::clone(&discovered_dtlto_clangs);
                                let dtlto_client_c = dtlto_client.clone();
                                let delta_worker_client_c = delta_worker_client.clone();
                                let sandbox_mode_c = resolved_sandbox_mode.clone();
                                let kvm_ctx_c = kvm_ctx.clone();

                                job_tasks.spawn(async move {
                                    run_assigned_job(
                                        job_id,
                                        req,
                                        disable_pipelining,
                                        shard_spec,
                                        assemble_mailbox,
                                        bitcode_shard_spec,
                                        bitcode_mailbox,
                                        cancel_rx,
                                        cas_pool_c,
                                        sandbox_mgr_c,
                                        toolchains_c,
                                        Some(dynamic_tracker_c),
                                        semaphore_c,
                                        jobserver_c,
                                        active_jobs_c,
                                        active_cancels_c,
                                        executor_c,
                                        out_tx_c,
                                        job_timeout,
                                        speed_score_c,
                                        base_score,
                                        glibc_version,
                                        driver_bin_c,
                                        doctest_capture_bin_c,
                                        dsymutil_bin_c,
                                        llvm_ar_bin_c,
                                        Some(bg_uploads_c),
                                        local_cas_c,
                                        max_cached_binary_bytes,
                                        requested_parallel_frontend_threads,
                                        is_sandboxed,
                                        enable_bitcode_sharding,
                                        requested_cpu_slots,
                                        requested_min_memory_bytes,
                                        cpu_cores,
                                        max_concurrent_jobs,
                                        slot_grant_mailboxes_c,
                                        tenant_id,
                                        kvm_ctx_c,
                                        sandbox_mode_c,
                                        dtlto_clangs_c,
                                        Some(dtlto_client_c),
                                        dtlto_batch_mailboxes_c,
                                        dtlto_park_mailboxes_c,
                                        dtlto_resume_mailboxes_c,
                                        Some(delta_worker_client_c),
                                    )
                                    .await;
                                });
                            }
                            Some(coordinator_to_worker::Msg::CancelJob(cancel)) => {
                                let maybe_tx = active_cancels
                                    .lock()
                                    .expect("active_cancels mutex poisoned")
                                    .remove(&cancel.job_id);
                                if let Some(tx) = maybe_tx {
                                    let _ = tx.send(());
                                }
                            }
                            Some(coordinator_to_worker::Msg::InstallToolchain(req)) => {
                                if draining {
                                    tracing::debug!(
                                        commit_hash = %req.commit_hash,
                                        target = %req.target_triple,
                                        "ignoring InstallToolchain while worker is draining"
                                    );
                                    let _ = out_tx
                                        .send(format_install_toolchain_failed(
                                            &req,
                                            "worker is draining",
                                        ))
                                        .await;
                                    continue;
                                }
                                if !config.worker.auto_install_toolchains {
                                    tracing::debug!(
                                        commit_hash = %req.commit_hash,
                                        target = %req.target_triple,
                                        "ignoring InstallToolchain because auto_install_toolchains is disabled"
                                    );
                                    let _ = out_tx
                                        .send(format_install_toolchain_failed(
                                            &req,
                                            "auto_install_toolchains disabled on worker",
                                        ))
                                        .await;
                                    continue;
                                }

                                let existing_infos = {
                                    let guard = toolchains.read().expect("toolchains rwlock poisoned");
                                    let already_installed = guard.iter().any(|tc| {
                                        tc.info.commit_hash == req.commit_hash
                                            && (!req.requires_host_abi
                                                || tc.info.host_triple == req.host_triple)
                                            && tc
                                                .info
                                                .target_triples
                                                .iter()
                                                .any(|t| t == &req.target_triple)
                                            && (!req.require_cranelift
                                                || tc.info.cranelift_supported)
                                            && (!req.require_clippy
                                                || tc.info.clippy_supported)
                                    });
                                    if already_installed {
                                        Some(aggregate_toolchain_infos(
                                            &guard,
                                            allow_sysroot_lld,
                                            allow_dtlto_leader,
                                            allow_rustdoc,
                                        ))
                                    } else {
                                        None
                                    }
                                };
                                if let Some(infos) = existing_infos {
                                    if out_tx
                                        .send(WorkerToCoordinator {
                                            msg: Some(worker_to_coordinator::Msg::UpdateToolchains(
                                                UpdateToolchains { toolchains: infos },
                                            )),
                                        })
                                        .await
                                        .is_err()
                                    {
                                        stream_closed = true;
                                        break;
                                    }
                                    continue;
                                }

                                let key = (
                                    req.commit_hash.clone(),
                                    req.target_triple.clone(),
                                    req.require_cranelift,
                                    req.require_clippy,
                                );
                                let inserted = in_flight_installs
                                    .lock()
                                    .expect("in_flight_installs mutex poisoned")
                                    .insert(key.clone());
                                if !inserted {
                                    continue;
                                }

                                let in_flight_c = Arc::clone(&in_flight_installs);
                                let install_lock_c = Arc::clone(&install_lock);
                                let toolchains_c = Arc::clone(&toolchains);
                                let dynamic_tracker_c = Arc::clone(&dynamic_tracker);
                                let toolchain_gen_c = Arc::clone(&toolchain_gen);
                                let active_out_tx_c = Arc::clone(&active_out_tx);
                                let plugins_dir_c = plugins_dir.clone();
                                let erofs_store_c = erofs_store.clone();
                                let kvm_ctx_c = kvm_ctx.clone();

                                tokio::spawn(async move {
                                    let _guard = InFlightInstallGuard {
                                        in_flight: in_flight_c,
                                        key,
                                    };
                                    let _lock = install_lock_c.lock().await;

                                    let mut invalid_req = false;
                                    let (
                                        preferred_existing_name,
                                        evicted_victims,
                                        evicted_infos,
                                        aborted_all_busy,
                                    ) = {
                                        let mut guard = toolchains_c
                                            .write()
                                            .expect("toolchains rwlock poisoned");
                                        let preferred_existing_name = guard.iter().find_map(|tc| {
                                            (tc.info.commit_hash == req.commit_hash
                                                && (!req.requires_host_abi
                                                    || tc.info.host_triple == req.host_triple))
                                                .then(|| tc.rustup_toolchain_name.clone())
                                                .flatten()
                                        });

                                        if !validate_install_toolchain_request(
                                            &req,
                                            preferred_existing_name.is_some(),
                                        ) {
                                            tracing::debug!(
                                                commit_hash = %req.commit_hash,
                                                target = %req.target_triple,
                                                "ignoring invalid InstallToolchain request"
                                            );
                                            invalid_req = true;
                                            (None, Vec::new(), None, false)
                                        } else {

                                        let mut evicted_victims = Vec::new();
                                        let mut aborted_all_busy = false;
                                        if preferred_existing_name.is_none() {
                                            let mut tracker = dynamic_tracker_c
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            loop {
                                                match tracker.select_eviction_victim() {
                                                    EvictionDecision::NotNeeded => break,
                                                    EvictionDecision::Evict(victim) => {
                                                        tracker.remove_dynamic(&victim);
                                                        guard.retain(|tc| {
                                                            tc.rustup_toolchain_name.as_deref()
                                                                != Some(victim.as_str())
                                                        });
                                                        evicted_victims.push(victim);
                                                    }
                                                    EvictionDecision::AllBusy => {
                                                        aborted_all_busy = true;
                                                        break;
                                                    }
                                                }
                                            }
                                        }

                                        let evicted_infos = if evicted_victims.is_empty() {
                                            None
                                        } else {
                                            toolchain_gen_c.fetch_add(1, Ordering::SeqCst);
                                            Some(aggregate_toolchain_infos(
                                                &guard,
                                                allow_sysroot_lld,
                                                allow_dtlto_leader,
                                                allow_rustdoc,
                                            ))
                                        };

                                        (
                                            preferred_existing_name,
                                            evicted_victims,
                                            evicted_infos,
                                            aborted_all_busy,
                                        )
                                        }
                                    };

                                    if invalid_req {
                                        send_install_toolchain_failed(
                                            &active_out_tx_c,
                                            &req,
                                            "invalid InstallToolchain request",
                                        )
                                        .await;
                                        return;
                                    }

                                    if let Some(infos) = evicted_infos {
                                        let maybe_tx = active_out_tx_c
                                            .lock()
                                            .expect("active_out_tx mutex poisoned")
                                            .clone();
                                        if let Some(tx) = maybe_tx {
                                            let _ = tx
                                                .send(WorkerToCoordinator {
                                                    msg: Some(
                                                        worker_to_coordinator::Msg::UpdateToolchains(
                                                            UpdateToolchains { toolchains: infos },
                                                        ),
                                                    ),
                                                })
                                                .await;
                                        }
                                        if let Some(ref store) = erofs_store_c {
                                            mark_evicted_toolchains_in_erofs_store(
                                                store,
                                                &evicted_victims,
                                            );
                                        }
                                        let uninstall_res = tokio::task::spawn_blocking(move || {
                                            for victim in evicted_victims {
                                                if let Err(err) =
                                                    uninstall_toolchain_blocking(&victim)
                                                {
                                                    tracing::warn!(
                                                        toolchain = %victim,
                                                        error = %err,
                                                        "failed to uninstall evicted dynamic toolchain"
                                                    );
                                                }
                                            }
                                        })
                                        .await;
                                        if let Err(err) = uninstall_res {
                                            tracing::warn!(
                                                error = %err,
                                                "evicted toolchain uninstall task panicked"
                                            );
                                        }
                                    }

                                    if aborted_all_busy {
                                        tracing::warn!(
                                            commit_hash = %req.commit_hash,
                                            target = %req.target_triple,
                                            "skipping InstallToolchain: all dynamic toolchains busy at cap"
                                        );
                                        send_install_toolchain_failed(
                                            &active_out_tx_c,
                                            &req,
                                            "all dynamic toolchains busy at cap",
                                        )
                                        .await;
                                        return;
                                    }

                                    let req_for_fail = req.clone();
                                    let preferred_for_blocking = preferred_existing_name.clone();
                                    let res = tokio::task::spawn_blocking(move || {
                                        let maybe_tc = install_toolchain_blocking(
                                            &req,
                                            preferred_for_blocking.as_deref(),
                                        )?;
                                        let Some(mut tc) = maybe_tc else {
                                            return Ok(None);
                                        };
                                        if enable_cgu_sharding
                                            && is_nightly_release(&tc.info.rustc_release)
                                        {
                                            let already_cached_or_failed = cached_plugin_path(
                                                &plugins_dir_c,
                                                &tc.info.commit_hash,
                                                &tc.info.host_triple,
                                            )
                                            .is_file()
                                                || failed_marker_path(
                                                    &plugins_dir_c,
                                                    &tc.info.commit_hash,
                                                    &tc.info.host_triple,
                                                )
                                                .is_file();
                                            if !already_cached_or_failed
                                                && !sysroot_has_rustc_dev(
                                                    &tc.rustc_bin,
                                                    &tc.info.host_triple,
                                                )
                                                && let Some(tc_name) =
                                                    tc.rustup_toolchain_name.as_deref()
                                            {
                                                let _ = try_install_rustc_dev_component(tc_name);
                                            }
                                            match ensure_plugin_built(
                                                &plugins_dir_c,
                                                &tc.rustc_bin,
                                                &tc.info.rustc_release,
                                                &tc.info.commit_hash,
                                                &tc.info.host_triple,
                                            ) {
                                                Ok(Some(plugin_path)) => {
                                                    tc.cgu_plugin_path = Some(plugin_path);
                                                    tc.info.cgu_sharding_supported = true;
                                                }
                                                Ok(None) => {}
                                                Err(err) => {
                                                    tracing::warn!(
                                                        error = %err,
                                                        commit_hash = %tc.info.commit_hash,
                                                        host_triple = %tc.info.host_triple,
                                                        "CGU plugin build after toolchain auto-install failed"
                                                    );
                                                }
                                            }
                                        }
                                        Ok::<Option<DiscoveredToolchain>, anyhow::Error>(Some(tc))
                                    })
                                    .await;

                                    match res {
                                        Ok(Ok(Some(mut tc))) => {
                                            if !allow_sysroot_lld {
                                                tc.info.supports_sysroot_lld_linking = false;
                                                tc.info.supports_darwin_lld_linking = false;
                                                tc.info.supports_msvc_lld_linking = false;
                                                tc.info.supports_bundled_rust_lld = false;
                                                tc.info.supports_dtlto_leader = false;
                                                tc.lld_bin = None;
                                                tc.darwin_lld_bin = None;
                                                tc.msvc_lld_bin = None;
                                            }
                                            if !allow_dtlto_leader {
                                                tc.info.supports_dtlto_leader = false;
                                            }
                                            if !allow_rustdoc {
                                                tc.info.rustdoc_supported = false;
                                                tc.rustdoc_bin = None;
                                            }
                                            if !enable_bitcode_sharding {
                                                tc.info.bitcode_sharding_supported = false;
                                                tc.info.llvm_targets.clear();
                                                tc.llvm_lib_path = None;
                                            }
                                            if let Some(ref kvm) = kvm_ctx_c {
                                                apply_guest_capabilities_to_toolchain(
                                                    &mut tc,
                                                    &kvm.guest_caps,
                                                );
                                            }
                                            if let Some(ref store) = erofs_store_c
                                                && let Err(err) =
                                                    pack_installed_toolchain_candidate(
                                                        store,
                                                        &toolchains_c,
                                                        &tc,
                                                    )
                                                    .await
                                            {
                                                tracing::warn!(
                                                    commit_hash = %tc.info.commit_hash,
                                                    target_triples = ?tc.info.target_triples,
                                                    error = %err,
                                                    "failed to pack EROFS image for installed toolchain; skipping UpdateToolchains"
                                                );
                                                send_install_toolchain_failed(
                                                    &active_out_tx_c,
                                                    &req_for_fail,
                                                    format!("failed to pack EROFS toolchain image: {err}"),
                                                )
                                                .await;
                                                return;
                                            }
                                            let installed_release = tc.info.rustc_release.clone();
                                            let installed_commit = tc.info.commit_hash.clone();
                                            let installed_targets = tc.info.target_triples.clone();
                                            let infos = {
                                                let mut guard = toolchains_c
                                                    .write()
                                                    .expect("toolchains rwlock poisoned");
                                                let canonical_name =
                                                    merge_toolchain_into(&mut guard, tc);
                                                if let Some(ref name) = canonical_name {
                                                    let mut tracker = dynamic_tracker_c
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner());
                                                    tracker.record_dynamic_installed(
                                                        name,
                                                        Instant::now(),
                                                    );
                                                }
                                                toolchain_gen_c.fetch_add(1, Ordering::SeqCst);
                                                aggregate_toolchain_infos(
                                                    &guard,
                                                    allow_sysroot_lld,
                                                    allow_dtlto_leader,
                                                    allow_rustdoc,
                                                )
                                            };
                                            tracing::info!(
                                                rustc_release = %installed_release,
                                                commit_hash = %installed_commit,
                                                targets = ?installed_targets,
                                                "background toolchain auto-install succeeded; updating coordinator"
                                            );
                                            let maybe_tx = active_out_tx_c
                                                .lock()
                                                .expect("active_out_tx mutex poisoned")
                                                .clone();
                                            if let Some(tx) = maybe_tx {
                                                let _ = tx
                                                    .send(WorkerToCoordinator {
                                                        msg: Some(
                                                            worker_to_coordinator::Msg::UpdateToolchains(
                                                                UpdateToolchains {
                                                                    toolchains: infos,
                                                                },
                                                            ),
                                                        ),
                                                    })
                                                    .await;
                                            }
                                        }
                                        Ok(Ok(None)) => {
                                            tracing::warn!(
                                                commit_hash = %req_for_fail.commit_hash,
                                                target = %req_for_fail.target_triple,
                                                "background toolchain auto-install found no matching candidate"
                                            );
                                            send_install_toolchain_failed(
                                                &active_out_tx_c,
                                                &req_for_fail,
                                                "no matching rustup toolchain candidate found",
                                            )
                                            .await;
                                        }
                                        Ok(Err(err)) => {
                                            tracing::warn!(
                                                error = %err,
                                                commit_hash = %req_for_fail.commit_hash,
                                                target = %req_for_fail.target_triple,
                                                "background toolchain auto-install failed"
                                            );
                                            send_install_toolchain_failed(
                                                &active_out_tx_c,
                                                &req_for_fail,
                                                format!("toolchain auto-install failed: {err}"),
                                            )
                                            .await;
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                error = %err,
                                                commit_hash = %req_for_fail.commit_hash,
                                                target = %req_for_fail.target_triple,
                                                "background toolchain auto-install task panicked"
                                            );
                                            send_install_toolchain_failed(
                                                &active_out_tx_c,
                                                &req_for_fail,
                                                format!("toolchain auto-install task panicked: {err}"),
                                            )
                                            .await;
                                        }
                                    }
                                });
                            }
                            Some(coordinator_to_worker::Msg::HeartbeatAck(ack)) => {
                                warm_tenants_tracker
                                    .set_other_tenants_queued(ack.other_tenants_queued);
                                if let Some(sent_at) = pending_pings.remove(&ack.ping_seq) {
                                    let sample_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                                    measured_rtt_ms = update_rtt_ewma(measured_rtt_ms, sample_ms);
                                }
                            }
                            Some(coordinator_to_worker::Msg::DeliverShardObjects(msg)) => {
                                let maybe_tx = assemble_mailboxes
                                    .lock()
                                    .expect("assemble_mailboxes mutex poisoned")
                                    .get(&msg.parent_job_id)
                                    .cloned();
                                if let Some(tx) = maybe_tx {
                                    let _ = tx.send(msg);
                                }
                            }
                            Some(coordinator_to_worker::Msg::BitcodeCguTask(task)) => {
                                if draining {
                                    send_bitcode_cgu_done_err(
                                        &out_tx,
                                        &task,
                                        "worker draining".to_string(),
                                        Instant::now(),
                                    )
                                    .await;
                                    continue;
                                }
                                if let Err(reason) =
                                    validate_assigned_tenant_id(&sandbox_mode, &task.tenant_id)
                                {
                                    send_bitcode_cgu_done_err(
                                        &out_tx,
                                        &task,
                                        reason,
                                        Instant::now(),
                                    )
                                    .await;
                                    continue;
                                }
                                if !enable_bitcode_sharding {
                                    let out_tx_c = out_tx.clone();
                                    job_tasks.spawn(async move {
                                        send_bitcode_cgu_done_err(
                                            &out_tx_c,
                                            &task,
                                            "bitcode sharding is disabled on this worker"
                                                .to_string(),
                                            Instant::now(),
                                        )
                                        .await;
                                    });
                                } else {
                                    let (cancel_tx, cancel_rx) = oneshot::channel();
                                    active_cancels
                                        .lock()
                                        .expect("active_cancels mutex poisoned")
                                        .insert(task.task_id.clone(), cancel_tx);
                                    let cancel_guard = CancelKeyGuard {
                                        active_cancels: Arc::clone(&active_cancels),
                                        key: task.task_id.clone(),
                                    };
                                    let toolchains_c = Arc::clone(&toolchains);
                                    let dynamic_tracker_c = Arc::clone(&dynamic_tracker);
                                    let cas_pool_c = Arc::clone(&cas_pool);
                                    let cas_c = Arc::clone(&sandbox_mgr.cas);
                                    let semaphore_c = Arc::clone(&semaphore);
                                    let active_jobs_c = Arc::clone(&active_jobs);
                                    let out_tx_c = out_tx.clone();
                                    let sandbox_mode_c = resolved_sandbox_mode.clone();
                                    let kvm_ctx_c = kvm_ctx.clone();
                                    job_tasks.spawn(async move {
                                        run_bitcode_cgu_task(
                                            task,
                                            toolchains_c,
                                            Some(dynamic_tracker_c),
                                            cas_pool_c,
                                            cas_c,
                                            semaphore_c,
                                            active_jobs_c,
                                            out_tx_c,
                                            sandbox_mode_c,
                                            job_timeout,
                                            cancel_rx,
                                            cancel_guard,
                                            kvm_ctx_c,
                                        )
                                        .await;
                                    });
                                }
                            }
                            Some(coordinator_to_worker::Msg::ThinLtoBackendTask(task)) => {
                                if draining {
                                    send_thin_lto_backend_done_err(
                                        &out_tx,
                                        &task,
                                        "worker draining".to_string(),
                                        false,
                                        0,
                                        Instant::now(),
                                    )
                                    .await;
                                    continue;
                                }
                                if let Err(reason) =
                                    validate_assigned_tenant_id(&sandbox_mode, &task.tenant_id)
                                {
                                    send_thin_lto_backend_done_err(
                                        &out_tx,
                                        &task,
                                        reason,
                                        false,
                                        0,
                                        Instant::now(),
                                    )
                                    .await;
                                    continue;
                                }
                                let (cancel_tx, cancel_rx) = oneshot::channel();
                                active_cancels
                                    .lock()
                                    .expect("active_cancels mutex poisoned")
                                    .insert(task.task_id.clone(), cancel_tx);
                                let cancel_guard = CancelKeyGuard {
                                    active_cancels: Arc::clone(&active_cancels),
                                    key: task.task_id.clone(),
                                };
                                let dtlto_clangs_c = Arc::clone(&discovered_dtlto_clangs);
                                let dtlto_client_c = dtlto_client.clone();
                                let cas_pool_c = Arc::clone(&cas_pool);
                                let sandbox_mgr_c = Arc::clone(&sandbox_mgr);
                                let semaphore_c = Arc::clone(&semaphore);
                                let active_jobs_c = Arc::clone(&active_jobs);
                                let out_tx_c = out_tx.clone();
                                let sandbox_mode_c = resolved_sandbox_mode.clone();
                                let kvm_ctx_c = kvm_ctx.clone();
                                let dtlto_timeout = job_timeout.min(Duration::from_secs(
                                    crate::dtlto_validate::DTLTO_TASK_TIMEOUT_SECS,
                                ));
                                job_tasks.spawn(async move {
                                    run_dtlto_backend_task(
                                        task,
                                        dtlto_clangs_c,
                                        dtlto_client_c,
                                        cas_pool_c,
                                        sandbox_mgr_c,
                                        semaphore_c,
                                        active_jobs_c,
                                        out_tx_c,
                                        sandbox_mode_c,
                                        kvm_ctx_c,
                                        dtlto_timeout,
                                        cancel_rx,
                                        cancel_guard,
                                    )
                                    .await;
                                });
                            }
                            Some(coordinator_to_worker::Msg::BitcodeCguResult(res)) => {
                                let maybe_tx = bitcode_result_mailboxes
                                    .lock()
                                    .expect("bitcode_result_mailboxes mutex poisoned")
                                    .get(&res.parent_job_id)
                                    .cloned();
                                if let Some(tx) = maybe_tx {
                                    let _ = tx.send(res);
                                }
                            }
                            Some(coordinator_to_worker::Msg::JobSlotsGrant(grant)) => {
                                let delivered = slot_grant_mailboxes
                                    .lock()
                                    .expect("slot_grant_mailboxes mutex poisoned")
                                    .remove(&grant.job_id)
                                    .is_some_and(|tx| tx.send(grant.granted_extra_slots).is_ok());
                                if !delivered && grant.granted_extra_slots > 0 {
                                    let msg = WorkerToCoordinator {
                                        msg: Some(worker_to_coordinator::Msg::JobSlotsReleased(
                                            JobSlotsReleased {
                                                job_id: grant.job_id,
                                                released_slots: grant.granted_extra_slots,
                                            },
                                        )),
                                    };
                                    if let Err(mpsc::error::TrySendError::Full(msg)) =
                                        out_tx.try_send(msg)
                                    {
                                        let out_tx_c = out_tx.clone();
                                        tokio::spawn(async move {
                                            let _ = out_tx_c.send(msg).await;
                                        });
                                    }
                                }
                            }
                            Some(coordinator_to_worker::Msg::AssignCJob(assign)) => {
                                if draining {
                                    let _ = out_tx
                                        .send(WorkerToCoordinator {
                                            msg: Some(worker_to_coordinator::Msg::JobError(
                                                JobExecutionError {
                                                    job_id: assign.job_id,
                                                    reason: "worker draining".to_string(),
                                                },
                                            )),
                                        })
                                        .await;
                                    continue;
                                }
                                if let Err(reason) =
                                    validate_assigned_tenant_id(&sandbox_mode, &assign.tenant_id)
                                {
                                    let _ = out_tx
                                        .send(WorkerToCoordinator {
                                            msg: Some(worker_to_coordinator::Msg::JobError(
                                                JobExecutionError {
                                                    job_id: assign.job_id,
                                                    reason,
                                                },
                                            )),
                                        })
                                        .await;
                                    continue;
                                }
                                let job_id = assign.job_id;
                                let tenant_id = assign.tenant_id;
                                let Some(req) = assign.request else {
                                    let _ = out_tx
                                        .send(WorkerToCoordinator {
                                            msg: Some(worker_to_coordinator::Msg::JobError(
                                                JobExecutionError {
                                                    job_id,
                                                    reason: "AssignCJob missing request"
                                                        .to_string(),
                                                },
                                            )),
                                        })
                                        .await;
                                    continue;
                                };

                                let (cancel_tx, cancel_rx) = oneshot::channel();
                                active_cancels
                                    .lock()
                                    .expect("active_cancels mutex poisoned")
                                    .insert(job_id.clone(), cancel_tx);
                                let cancel_guard = CancelKeyGuard {
                                    active_cancels: Arc::clone(&active_cancels),
                                    key: job_id.clone(),
                                };

                                let discovered_clang_c = Arc::clone(&discovered_clang);
                                let cas_pool_c = Arc::clone(&cas_pool);
                                let cas_c = Arc::clone(&sandbox_mgr.cas);
                                let semaphore_c = Arc::clone(&semaphore);
                                let active_jobs_c = Arc::clone(&active_jobs);
                                let out_tx_c = out_tx.clone();
                                let sandbox_mode_c = resolved_sandbox_mode.clone();
                                let kvm_ctx_c = kvm_ctx.clone();

                                job_tasks.spawn(async move {
                                    run_assigned_c_job(
                                        job_id,
                                        req,
                                        discovered_clang_c,
                                        cas_pool_c,
                                        cas_c,
                                        semaphore_c,
                                        active_jobs_c,
                                        out_tx_c,
                                        sandbox_mode_c,
                                        job_timeout,
                                        cancel_rx,
                                        cancel_guard,
                                        tenant_id,
                                        kvm_ctx_c,
                                    )
                                    .await;
                                });
                            }
                            Some(coordinator_to_worker::Msg::ThinLtoRequestBlobs(req)) => {
                                let maybe_tx = dtlto_batch_mailboxes
                                    .lock()
                                    .expect("dtlto_batch_mailboxes mutex poisoned")
                                    .get(&req.batch_id)
                                    .cloned();
                                if let Some(tx) = maybe_tx {
                                    let _ = tx.send(DtltoBatchEvent::RequestBlobs(req));
                                }
                            }
                            Some(coordinator_to_worker::Msg::ThinLtoJobResult(res)) => {
                                let maybe_tx = dtlto_batch_mailboxes
                                    .lock()
                                    .expect("dtlto_batch_mailboxes mutex poisoned")
                                    .get(&res.batch_id)
                                    .cloned();
                                if let Some(tx) = maybe_tx {
                                    let _ = tx.send(DtltoBatchEvent::JobResult(res));
                                }
                            }
                            Some(coordinator_to_worker::Msg::DtltoLeaderParkAck(ack)) => {
                                let delivered = dtlto_park_mailboxes
                                    .lock()
                                    .expect("dtlto_park_mailboxes mutex poisoned")
                                    .remove(&ack.job_id)
                                    .is_some_and(|tx| tx.send(ack.parked).is_ok());
                                if !delivered && ack.parked {
                                    tracing::warn!(
                                        job_id = %ack.job_id,
                                        "late DtltoLeaderParkAck(parked=true) arrived with no active waiter; cancelling job to prevent slot desync"
                                    );
                                    let maybe_tx = active_cancels
                                        .lock()
                                        .expect("active_cancels mutex poisoned")
                                        .remove(&ack.job_id);
                                    if let Some(tx) = maybe_tx {
                                        let _ = tx.send(());
                                    }
                                }
                            }
                            Some(coordinator_to_worker::Msg::DtltoLeaderResumeGrant(grant)) => {
                                if let Some(tx) = dtlto_resume_mailboxes
                                    .lock()
                                    .expect("dtlto_resume_mailboxes mutex poisoned")
                                    .remove(&grant.job_id)
                                {
                                    let _ = tx.send(grant.granted_slots);
                                }
                            }
                            Some(coordinator_to_worker::Msg::Registered(_))
                            | None => {}
                        },
                        Ok(None) => {
                            tracing::info!("coordinator closed WorkerSession stream");
                            stream_closed = true;
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "WorkerSession stream error");
                            stream_closed = true;
                            break;
                        }
                    }
                }
            }
        }

        if drain_completed_cleanly
            && !force_shutdown
            && let Some(deadline) = drain_deadline
        {
            {
                let bg_drain = bg_uploads.wait_drained_until(deadline);
                tokio::pin!(bg_drain);
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut shutdown => {
                            force_shutdown = true;
                            break;
                        }
                        all_uploaded = &mut bg_drain => {
                            tracing::info!(all_uploaded, "worker background upload drain finished");
                            break;
                        }
                        _ = hb_interval.tick() => {
                            let hb = WorkerToCoordinator {
                                msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                                    active_jobs: active_jobs.load(Ordering::Relaxed),
                                    speed_score: load_speed_score(&speed_score),
                                    rtt_ms: measured_rtt_ms,
                                    ping_seq: 0,
                                    warm_tenants: warm_tenants_tracker.snapshot(),
                                })),
                            };
                            if out_tx.send(hb).await.is_err() {
                                stream_closed = true;
                                break;
                            }
                        }
                        inbound_res = inbound.message() => {
                            match inbound_res {
                                Ok(Some(msg)) => match msg.msg {
                                    Some(coordinator_to_worker::Msg::AssignJob(assign)) => {
                                        if out_tx
                                            .send(WorkerToCoordinator {
                                                msg: Some(worker_to_coordinator::Msg::JobError(
                                                    JobExecutionError {
                                                        job_id: assign.job_id,
                                                        reason: "worker draining".to_string(),
                                                    },
                                                )),
                                            })
                                            .await
                                            .is_err()
                                        {
                                            stream_closed = true;
                                            break;
                                        }
                                    }
                                    Some(coordinator_to_worker::Msg::AssignCJob(assign)) => {
                                        if out_tx
                                            .send(WorkerToCoordinator {
                                                msg: Some(worker_to_coordinator::Msg::JobError(
                                                    JobExecutionError {
                                                        job_id: assign.job_id,
                                                        reason: "worker draining".to_string(),
                                                    },
                                                )),
                                            })
                                            .await
                                            .is_err()
                                        {
                                            stream_closed = true;
                                            break;
                                        }
                                    }
                                    Some(coordinator_to_worker::Msg::BitcodeCguTask(task)) => {
                                        send_bitcode_cgu_done_err(
                                            &out_tx,
                                            &task,
                                            "worker draining".to_string(),
                                            Instant::now(),
                                        )
                                        .await;
                                    }
                                    Some(coordinator_to_worker::Msg::ThinLtoBackendTask(task)) => {
                                        send_thin_lto_backend_done_err(
                                            &out_tx,
                                            &task,
                                            "worker draining".to_string(),
                                            false,
                                            0,
                                            Instant::now(),
                                        )
                                        .await;
                                    }
                                    _ => {}
                                },
                                Ok(None) | Err(_) => {
                                    stream_closed = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            if !force_shutdown && !stream_closed {
                *active_out_tx.lock().expect("active_out_tx mutex poisoned") = None;
                drop(out_tx);
                let flush_deadline =
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(5));
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut shutdown => {
                            break;
                        }
                        _ = tokio::time::sleep_until(flush_deadline) => {
                            tracing::debug!("worker outbound drain flush wait timed out");
                            break;
                        }
                        res = inbound.message() => match res {
                            Ok(Some(_)) => {}
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
            }
        }

        *active_out_tx.lock().expect("active_out_tx mutex poisoned") = None;
        warm_tenants_tracker.set_other_tenants_queued(false);
        drop(_session_secret_guard);

        // Drain and fire all active cancellations immediately so no orphaned rustc processes survive.
        let pending_cancels: Vec<_> = {
            let mut map = active_cancels
                .lock()
                .expect("active_cancels mutex poisoned");
            map.drain().map(|(_, tx)| tx).collect()
        };
        for tx in pending_cancels {
            let _ = tx.send(());
        }
        cas_pool.cancel_all_downloads();
        assemble_mailboxes
            .lock()
            .expect("assemble_mailboxes mutex poisoned")
            .clear();
        bitcode_result_mailboxes
            .lock()
            .expect("bitcode_result_mailboxes mutex poisoned")
            .clear();
        slot_grant_mailboxes
            .lock()
            .expect("slot_grant_mailboxes mutex poisoned")
            .clear();
        dtlto_batch_mailboxes
            .lock()
            .expect("dtlto_batch_mailboxes mutex poisoned")
            .clear();
        dtlto_park_mailboxes
            .lock()
            .expect("dtlto_park_mailboxes mutex poisoned")
            .clear();
        dtlto_resume_mailboxes
            .lock()
            .expect("dtlto_resume_mailboxes mutex poisoned")
            .clear();
        while job_tasks.join_next().await.is_some() {}
        bg_uploads.shutdown().await;

        if should_shutdown {
            return Ok(());
        }

        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            reason = recv_drain(&mut ext_drain_rx, &mut imds_drain_rx) => {
                tracing::info!(reason, "drain requested while disconnected; exiting cleanly");
                return Ok(());
            }
            _ = &mut shutdown => return Ok(()),
        }
        backoff = (backoff * 2).min(max_backoff);
    }
    }
    .await;

    drop(vm_pool_bg_guard);
    if let Some(ref kvm) = kvm_ctx {
        kvm.pool.shutdown_all().await;
    }
    let prewarmer_c = Arc::clone(&sandbox_mgr.rlib_prewarmer);
    let _ = tokio::task::spawn_blocking(move || prewarmer_c.shutdown()).await;
    session_res
}

async fn recv_cancel(rx: &mut oneshot::Receiver<()>) {
    if rx.await.is_err() {
        std::future::pending::<()>().await;
    }
}

enum ValidatedShardRole {
    Shard,
    Assemble,
}

struct ValidatedShardSpec {
    shard_index: u32,
    shard_total: u32,
    role: ValidatedShardRole,
    inject_lto_off: bool,
    remap_overrides: Vec<(String, String)>,
    collect_env_deps: bool,
}

fn validate_shard_spec(
    job_id: &str,
    spec: ShardSpec,
    has_mailbox: bool,
) -> Result<ValidatedShardSpec, String> {
    if spec.shard_total < 2 {
        return Err(format!(
            "invalid ShardSpec shard_total={} (must be >= 2)",
            spec.shard_total
        ));
    }
    if spec.shard_index >= spec.shard_total {
        return Err(format!(
            "invalid ShardSpec shard_index={} >= shard_total={}",
            spec.shard_index, spec.shard_total
        ));
    }
    let role = match ShardRole::try_from(spec.role) {
        Ok(ShardRole::Shard) => {
            if spec.shard_index == 0 {
                return Err("invalid ShardSpec: SHARD role requires shard_index >= 1".to_string());
            }
            ValidatedShardRole::Shard
        }
        Ok(ShardRole::Assemble) => {
            if spec.shard_index != 0 {
                return Err(format!(
                    "invalid ShardSpec: ASSEMBLE role requires shard_index == 0, got {}",
                    spec.shard_index
                ));
            }
            if spec.parent_job_id != job_id {
                return Err(format!(
                    "invalid ShardSpec: ASSEMBLE parent_job_id {:?} != job_id {:?}",
                    spec.parent_job_id, job_id
                ));
            }
            if !has_mailbox {
                return Err("internal error: ASSEMBLE role missing AssembleMailbox".to_string());
            }
            ValidatedShardRole::Assemble
        }
        Ok(ShardRole::Unspecified) | Err(_) => {
            return Err(format!("invalid ShardSpec role={}", spec.role));
        }
    };
    let mut remap_overrides = Vec::with_capacity(spec.remap_overrides.len());
    for r in spec.remap_overrides {
        if !r.from_canonical.starts_with(CANONICAL_PREFIX) {
            return Err(format!(
                "invalid ShardSpec RemapOverride from_canonical {:?} (must start with {CANONICAL_PREFIX})",
                r.from_canonical
            ));
        }
        if r.from_canonical.contains('=') {
            return Err(format!(
                "invalid ShardSpec RemapOverride from_canonical {:?} (must not contain '=')",
                r.from_canonical
            ));
        }
        remap_overrides.push((r.from_canonical, r.to));
    }
    Ok(ValidatedShardSpec {
        shard_index: spec.shard_index,
        shard_total: spec.shard_total,
        role,
        inject_lto_off: spec.inject_lto_off,
        remap_overrides,
        collect_env_deps: spec.collect_env_deps,
    })
}

fn send_barrier_decision(
    slot: &Mutex<Option<oneshot::Sender<BarrierDecision>>>,
    decision: BarrierDecision,
) {
    if let Some(tx) = slot.lock().expect("decision_tx mutex poisoned").take() {
        let _ = tx.send(decision);
    }
}

fn stage_cas_blob(
    cas: &CasStore,
    digest: &str,
    dest: &Path,
    copy_mode: bool,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let key = CasBlobKey::new(digest, false);
    let blob_path = cas.blob_path(&key)?;
    if copy_mode {
        std::fs::copy(&blob_path, dest).with_context(|| {
            format!(
                "failed copying shard blob {} to {}",
                blob_path.display(),
                dest.display()
            )
        })?;
    } else {
        std::fs::hard_link(&blob_path, dest).with_context(|| {
            format!(
                "failed hardlinking shard blob {} to {}",
                blob_path.display(),
                dest.display()
            )
        })?;
    }
    Ok(())
}

fn try_pin_or_queue_shard_blob(
    digest: &str,
    cas: &Arc<CasStore>,
    pinned_digests: &mut HashSet<String>,
    shard_blob_pins: &mut Vec<PinGuard>,
    missing_seen: &mut HashSet<String>,
    missing_keys: &mut Vec<CasBlobKey>,
) -> Result<(), String> {
    if let Err(err) = CasStore::validate_digest(digest) {
        return Err(format!("invalid shard artifact digest {digest:?}: {err}"));
    }
    if !pinned_digests.contains(digest) && !missing_seen.contains(digest) {
        let key = CasBlobKey::new(digest, false);
        match cas.pin(&key, CAS_PIN_GRACE) {
            Ok(pin) => {
                shard_blob_pins.push(pin);
                pinned_digests.insert(digest.to_string());
            }
            Err(_) => {
                missing_seen.insert(digest.to_string());
                missing_keys.push(key);
            }
        }
    }
    Ok(())
}

async fn run_assemble_mailbox_collector(
    mut mb_rx: mpsc::UnboundedReceiver<DeliverShardObjects>,
    shard_total: u32,
    shard_dir: Arc<tempfile::TempDir>,
    cas_pool: Arc<WorkerCasPool>,
    sandbox_mgr: Arc<SandboxManager>,
    decision_slot: Arc<Mutex<Option<oneshot::Sender<BarrierDecision>>>>,
) {
    struct StagedArtifactSpec {
        cgu_name: String,
        object_digest: String,
        asm_digest: Option<String>,
        dwo_digest: Option<String>,
    }

    let expected_shards = (shard_total - 1) as usize;
    let mut received_shards: HashSet<u32> = HashSet::with_capacity(expected_shards);
    let mut seen_cgu_names: HashSet<String> = HashSet::new();
    let mut modules: Vec<ShardManifestModule> = Vec::new();
    let mut shard_blob_pins: Vec<PinGuard> = Vec::new();
    let mut pinned_digests: HashSet<String> = HashSet::new();

    while received_shards.len() < expected_shards {
        let Some(msg) = mb_rx.recv().await else {
            send_barrier_decision(
                &decision_slot,
                BarrierDecision::Abort("coordinator disconnected".to_string()),
            );
            return;
        };

        if msg.abort {
            let reason = if msg.abort_reason.is_empty() {
                "shard aborted".to_string()
            } else {
                msg.abort_reason
            };
            send_barrier_decision(&decision_slot, BarrierDecision::Abort(reason));
            return;
        }

        if msg.shard_index == 0 || msg.shard_index >= shard_total {
            send_barrier_decision(
                &decision_slot,
                BarrierDecision::Abort(format!(
                    "invalid shard_index {} (expected 1..{})",
                    msg.shard_index, shard_total
                )),
            );
            return;
        }
        if !received_shards.insert(msg.shard_index) {
            send_barrier_decision(
                &decision_slot,
                BarrierDecision::Abort(format!("duplicate shard_index {}", msg.shard_index)),
            );
            return;
        }

        let mut validated_artifacts = Vec::with_capacity(msg.artifacts.len());
        let mut expected_inline_sizes: HashMap<String, u64> =
            HashMap::with_capacity(msg.artifacts.len());

        for art in msg.artifacts {
            if !is_safe_filename(&art.cgu_name) {
                send_barrier_decision(
                    &decision_slot,
                    BarrierDecision::Abort(format!("unsafe CGU name {:?}", art.cgu_name)),
                );
                return;
            }
            if !seen_cgu_names.insert(art.cgu_name.clone()) {
                send_barrier_decision(
                    &decision_slot,
                    BarrierDecision::Abort(format!("duplicate CGU name {:?}", art.cgu_name)),
                );
                return;
            }
            let Some(obj) = art.object else {
                send_barrier_decision(
                    &decision_slot,
                    BarrierDecision::Abort(format!(
                        "missing object in artifact {:?}",
                        art.cgu_name
                    )),
                );
                return;
            };
            for out in [
                Some(&obj),
                art.global_asm_object.as_ref(),
                art.dwarf_object.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if let Err(err) = CasStore::validate_digest(&out.digest) {
                    send_barrier_decision(
                        &decision_slot,
                        BarrierDecision::Abort(format!(
                            "invalid digest {:?} in artifact {:?}: {err}",
                            out.digest, art.cgu_name
                        )),
                    );
                    return;
                }
                if let Some(&prev) = expected_inline_sizes.get(&out.digest) {
                    if prev != out.size_bytes {
                        send_barrier_decision(
                            &decision_slot,
                            BarrierDecision::Abort(format!(
                                "conflicting size_bytes for shard digest {}: {prev} vs {}",
                                out.digest, out.size_bytes
                            )),
                        );
                        return;
                    }
                } else {
                    expected_inline_sizes.insert(out.digest.clone(), out.size_bytes);
                }
            }
            validated_artifacts.push((art.cgu_name, obj, art.global_asm_object, art.dwarf_object));
        }

        if !msg.inline_outputs.is_empty() {
            let cas_c = Arc::clone(&sandbox_mgr.cas);
            let inline_owned = msg.inline_outputs;
            let expected_sizes = expected_inline_sizes;
            let ingest_res = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                anyhow::ensure!(
                    inline_owned.len() <= MAX_INLINE_OUTPUT_BLOBS,
                    "inline shard output count {} exceeds MAX_INLINE_OUTPUT_BLOBS ({MAX_INLINE_OUTPUT_BLOBS})",
                    inline_owned.len()
                );
                for blob in &inline_owned {
                    let Some(&expected_size) = expected_sizes.get(&blob.digest) else {
                        anyhow::bail!(
                            "inline shard output digest {} is not referenced by delivered artifacts",
                            blob.digest
                        );
                    };
                    anyhow::ensure!(
                        expected_size <= MAX_INLINE_OUTPUT_FILE_BYTES as u64,
                        "inline shard output digest {} size {expected_size} exceeds MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
                        blob.digest
                    );
                    anyhow::ensure!(
                        blob.data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES,
                        "inline shard output digest {} wire size {} exceeds MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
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
                        "inline shard output digest {} declared length {declared_len} != expected {expected_size}",
                        blob.digest
                    );
                }
                let decoded = decode_inline_blobs_bounded(
                    inline_owned,
                    MAX_INLINE_OUTPUT_BLOBS,
                    MAX_INLINE_OUTPUT_FILE_BYTES,
                    MAX_INLINE_OUTPUT_TOTAL_BYTES,
                )?;
                for (digest, raw) in &decoded {
                    let expected_size = expected_sizes[digest];
                    anyhow::ensure!(
                        raw.len() as u64 == expected_size,
                        "inline shard output digest {digest} decoded length {} != expected {expected_size}",
                        raw.len()
                    );
                }
                for (digest, raw) in decoded {
                    let key = CasBlobKey::new(&digest, false);
                    if cas_c.pin(&key, CAS_PIN_GRACE).is_err() {
                        cas_c.put_bytes(Some(&digest), false, &raw, CAS_PIN_GRACE)?;
                    }
                }
                Ok(())
            })
            .await;
            match ingest_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    send_barrier_decision(
                        &decision_slot,
                        BarrierDecision::Abort(format!(
                            "failed ingesting inline shard output: {err:#}"
                        )),
                    );
                    return;
                }
                Err(err) => {
                    send_barrier_decision(
                        &decision_slot,
                        BarrierDecision::Abort(format!("inline shard output task failed: {err}")),
                    );
                    return;
                }
            }
        }

        let mut to_stage = Vec::with_capacity(validated_artifacts.len());
        let mut missing_keys: Vec<CasBlobKey> = Vec::new();
        let mut missing_seen: HashSet<String> = HashSet::new();

        for (cgu_name, obj, global_asm_object, dwarf_object) in validated_artifacts {
            if let Err(reason) = try_pin_or_queue_shard_blob(
                &obj.digest,
                &sandbox_mgr.cas,
                &mut pinned_digests,
                &mut shard_blob_pins,
                &mut missing_seen,
                &mut missing_keys,
            ) {
                send_barrier_decision(&decision_slot, BarrierDecision::Abort(reason));
                return;
            }
            let asm_digest = if let Some(asm) = global_asm_object {
                if let Err(reason) = try_pin_or_queue_shard_blob(
                    &asm.digest,
                    &sandbox_mgr.cas,
                    &mut pinned_digests,
                    &mut shard_blob_pins,
                    &mut missing_seen,
                    &mut missing_keys,
                ) {
                    send_barrier_decision(&decision_slot, BarrierDecision::Abort(reason));
                    return;
                }
                Some(asm.digest)
            } else {
                None
            };
            let dwo_digest = if let Some(dwo) = dwarf_object {
                if let Err(reason) = try_pin_or_queue_shard_blob(
                    &dwo.digest,
                    &sandbox_mgr.cas,
                    &mut pinned_digests,
                    &mut shard_blob_pins,
                    &mut missing_seen,
                    &mut missing_keys,
                ) {
                    send_barrier_decision(&decision_slot, BarrierDecision::Abort(reason));
                    return;
                }
                Some(dwo.digest)
            } else {
                None
            };

            to_stage.push(StagedArtifactSpec {
                cgu_name,
                object_digest: obj.digest,
                asm_digest,
                dwo_digest,
            });
        }

        let mut join_set: JoinSet<anyhow::Result<(String, PinGuard)>> = JoinSet::new();
        for key in missing_keys {
            while join_set.len() >= MAX_CONCURRENT_CAS_TRANSFERS {
                let joined = join_set.join_next().await.expect("join_set non-empty");
                match joined {
                    Ok(Ok((digest, pin))) => {
                        pinned_digests.insert(digest);
                        shard_blob_pins.push(pin);
                    }
                    Ok(Err(err)) => {
                        send_barrier_decision(
                            &decision_slot,
                            BarrierDecision::Abort(format!(
                                "failed downloading shard blob: {err:#}"
                            )),
                        );
                        return;
                    }
                    Err(err) => {
                        send_barrier_decision(
                            &decision_slot,
                            BarrierDecision::Abort(format!(
                                "shard blob download task failed: {err}"
                            )),
                        );
                        return;
                    }
                }
            }
            let pool = Arc::clone(&cas_pool);
            let cas_clone = Arc::clone(&sandbox_mgr.cas);
            join_set.spawn(async move {
                let pin = ensure_blob_in_cas_singleflight(&pool, &cas_clone, &key).await?;
                Ok((key.digest, pin))
            });
        }
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok((digest, pin))) => {
                    pinned_digests.insert(digest);
                    shard_blob_pins.push(pin);
                }
                Ok(Err(err)) => {
                    send_barrier_decision(
                        &decision_slot,
                        BarrierDecision::Abort(format!("failed downloading shard blob: {err:#}")),
                    );
                    return;
                }
                Err(err) => {
                    send_barrier_decision(
                        &decision_slot,
                        BarrierDecision::Abort(format!("shard blob download task failed: {err}")),
                    );
                    return;
                }
            }
        }

        if !to_stage.is_empty() {
            let cas_c = Arc::clone(&sandbox_mgr.cas);
            let copy_mode = sandbox_mgr.copy_mode;
            let shard_dir_c = Arc::clone(&shard_dir);
            let stage_res = tokio::task::spawn_blocking(
                move || -> anyhow::Result<Vec<ShardManifestModule>> {
                    let mut staged_modules = Vec::with_capacity(to_stage.len());
                    for spec in to_stage {
                        let obj_filename = format!("{}.o", spec.cgu_name);
                        stage_cas_blob(
                            &cas_c,
                            &spec.object_digest,
                            &shard_dir_c.path().join(&obj_filename),
                            copy_mode,
                        )?;
                        let global_asm_filename = if let Some(asm_digest) = spec.asm_digest {
                            let name = format!("{}.asm.o", spec.cgu_name);
                            stage_cas_blob(
                                &cas_c,
                                &asm_digest,
                                &shard_dir_c.path().join(&name),
                                copy_mode,
                            )?;
                            Some(name)
                        } else {
                            None
                        };
                        let dwarf_filename = if let Some(dwo_digest) = spec.dwo_digest {
                            let name = format!("{}.dwo", spec.cgu_name);
                            stage_cas_blob(
                                &cas_c,
                                &dwo_digest,
                                &shard_dir_c.path().join(&name),
                                copy_mode,
                            )?;
                            Some(name)
                        } else {
                            None
                        };
                        staged_modules.push(ShardManifestModule {
                            cgu_name: spec.cgu_name,
                            object_filename: obj_filename,
                            global_asm_filename,
                            dwarf_filename,
                        });
                    }
                    Ok(staged_modules)
                },
            )
            .await;

            match stage_res {
                Ok(Ok(mut staged)) => modules.append(&mut staged),
                Ok(Err(err)) => {
                    send_barrier_decision(
                        &decision_slot,
                        BarrierDecision::Abort(format!("failed staging shard blobs: {err:#}")),
                    );
                    return;
                }
                Err(err) => {
                    send_barrier_decision(
                        &decision_slot,
                        BarrierDecision::Abort(format!("shard blob staging task failed: {err}")),
                    );
                    return;
                }
            }
        }
    }

    modules.sort_by(|a, b| a.cgu_name.cmp(&b.cgu_name));
    let manifest_body = format_imported_manifest(&modules);
    let shard_dir_c = Arc::clone(&shard_dir);
    let write_res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let tmp_path = shard_dir_c
            .path()
            .join(format!(".{IMPORTED_MANIFEST_FILENAME}.tmp"));
        let final_path = shard_dir_c.path().join(IMPORTED_MANIFEST_FILENAME);
        std::fs::write(&tmp_path, manifest_body.as_bytes())?;
        std::fs::rename(&tmp_path, &final_path)?;
        Ok(())
    })
    .await;

    match write_res {
        Ok(Ok(())) => {
            send_barrier_decision(&decision_slot, BarrierDecision::Ready);
        }
        Ok(Err(err)) => {
            send_barrier_decision(
                &decision_slot,
                BarrierDecision::Abort(format!(
                    "failed writing {IMPORTED_MANIFEST_FILENAME}: {err}"
                )),
            );
        }
        Err(err) => {
            send_barrier_decision(
                &decision_slot,
                BarrierDecision::Abort(format!("manifest write task failed: {err}")),
            );
        }
    }
}

struct ValidatedBitcodeShardSpec {
    codegen_spec: crate::worker::bitcode::BitcodeCodeGenSpec,
    explicit_codegen_units: u32,
}

fn validate_bitcode_shard_spec(
    job_id: &str,
    spec: BitcodeShardSpec,
    has_mailbox: bool,
) -> Result<ValidatedBitcodeShardSpec, String> {
    if spec.parent_job_id != job_id {
        return Err(format!(
            "invalid BitcodeShardSpec: parent_job_id {:?} != job_id {:?}",
            spec.parent_job_id, job_id
        ));
    }
    if !has_mailbox {
        return Err("internal error: BitcodeShardSpec missing BitcodeResultMailbox".to_string());
    }
    let Some(proto_spec) = spec.codegen_spec.as_ref() else {
        return Err("invalid BitcodeShardSpec: missing codegen_spec".to_string());
    };
    let codegen_spec = crate::worker::bitcode::BitcodeCodeGenSpec::try_from_proto(proto_spec)
        .map_err(|e| format!("invalid BitcodeShardSpec codegen_spec: {e:#}"))?;
    Ok(ValidatedBitcodeShardSpec {
        codegen_spec,
        explicit_codegen_units: spec.explicit_codegen_units,
    })
}

async fn send_bitcode_cgu_done_err(
    out_tx: &mpsc::Sender<WorkerToCoordinator>,
    task: &BitcodeCguTask,
    error: String,
    start: Instant,
) {
    let _ = out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                task_id: task.task_id.clone(),
                parent_job_id: task.parent_job_id.clone(),
                cgu_id: task.cgu_id.clone(),
                ok: false,
                error,
                obj_digest: String::new(),
                obj_raw_size: 0,
                obj_zstd_inline: Vec::new(),
                duration_ms: start.elapsed().as_millis() as u64,
            })),
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_bitcode_cgu_task(
    task: BitcodeCguTask,
    toolchains: Arc<RwLock<Vec<DiscoveredToolchain>>>,
    dynamic_tracker: Option<Arc<Mutex<DynamicToolchainTracker>>>,
    cas_pool: Arc<WorkerCasPool>,
    cas: Arc<CasStore>,
    semaphore: Arc<Semaphore>,
    active_jobs: Arc<AtomicU32>,
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    sandbox_mode: WorkerSandboxMode,
    job_timeout: Duration,
    mut cancel_rx: oneshot::Receiver<()>,
    _cancel_guard: CancelKeyGuard,
    kvm_ctx: Option<Arc<KvmRuntimeContext>>,
) {
    let start = Instant::now();

    let _permit = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => return,
        res = semaphore.acquire() => match res {
            Ok(p) => p,
            Err(_) => {
                send_bitcode_cgu_done_err(
                    &out_tx,
                    &task,
                    "worker semaphore closed".to_string(),
                    start,
                )
                .await;
                return;
            }
        },
    };
    let _active_guard = ActiveJobGuard::new(active_jobs);

    let target_arch = crate::worker::bitcode::target_arch_from_triple(&task.target_triple);
    let (llvm_lib_path, canonical_tc_key, _tc_use_guard) = {
        let guard = toolchains.read().expect("toolchains rwlock poisoned");
        let found = find_llvm_lib_and_key_for_bitcode_task(
            &guard,
            &task.rustc_commit_hash,
            &task.llvm_version,
            target_arch,
        );
        let use_guard = ActiveToolchainUseGuard::acquire(
            dynamic_tracker.as_ref(),
            found.as_ref().and_then(|(_, name, _)| name.as_deref()),
        );
        match found {
            Some((path, _, key)) => (Some(path), Some(key), use_guard),
            None => (None, None, use_guard),
        }
    };
    let Some(llvm_lib_path) = llvm_lib_path else {
        send_bitcode_cgu_done_err(
            &out_tx,
            &task,
            format!(
                "no bitcode-capable toolchain for commit={} llvm={} target_arch={}",
                task.rustc_commit_hash, task.llvm_version, target_arch
            ),
            start,
        )
        .await;
        return;
    };

    let Some(proto_spec) = task.codegen_spec.as_ref() else {
        send_bitcode_cgu_done_err(
            &out_tx,
            &task,
            "BitcodeCguTask missing codegen_spec".to_string(),
            start,
        )
        .await;
        return;
    };
    let spec = match crate::worker::bitcode::BitcodeCodeGenSpec::try_from_proto(proto_spec) {
        Ok(s) => s,
        Err(err) => {
            send_bitcode_cgu_done_err(
                &out_tx,
                &task,
                format!("invalid BitcodeCodeGenSpec: {err:#}"),
                start,
            )
            .await;
            return;
        }
    };

    let bc_bytes = if !task.bc_zstd_inline.is_empty() {
        let raw_len = match usize::try_from(task.bc_raw_size) {
            Ok(n) => n,
            Err(_) => {
                send_bitcode_cgu_done_err(
                    &out_tx,
                    &task,
                    format!("bc_raw_size {} overflows usize", task.bc_raw_size),
                    start,
                )
                .await;
                return;
            }
        };
        let zstd_data = task.bc_zstd_inline.clone();
        let decomp_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = tokio::task::spawn_blocking(move || {
                crate::worker::bitcode::decompress_bitcode_inline(&zstd_data, raw_len)
            }) => res,
        };
        match decomp_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => {
                send_bitcode_cgu_done_err(
                    &out_tx,
                    &task,
                    format!("failed decompressing inline .bc: {err:#}"),
                    start,
                )
                .await;
                return;
            }
            Err(err) => {
                send_bitcode_cgu_done_err(
                    &out_tx,
                    &task,
                    format!("inline .bc decompress task failed: {err}"),
                    start,
                )
                .await;
                return;
            }
        }
    } else {
        if let Err(err) = CasStore::validate_digest(&task.bc_digest) {
            send_bitcode_cgu_done_err(
                &out_tx,
                &task,
                format!("invalid bc_digest {:?}: {err}", task.bc_digest),
                start,
            )
            .await;
            return;
        }
        let key = CasBlobKey::new(task.bc_digest.clone(), false);
        let pin_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = ensure_blob_in_cas_singleflight(&cas_pool, &cas, &key) => res,
        };
        let _pin = match pin_res {
            Ok(p) => p,
            Err(err) => {
                send_bitcode_cgu_done_err(
                    &out_tx,
                    &task,
                    format!("failed fetching .bc {} from CAS: {err:#}", task.bc_digest),
                    start,
                )
                .await;
                return;
            }
        };
        let cas_c = Arc::clone(&cas);
        let read_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = tokio::task::spawn_blocking(move || cas_c.read_bytes(&key)) => res,
        };
        let bytes = match read_res {
            Ok(Ok(b)) => b,
            Ok(Err(err)) => {
                send_bitcode_cgu_done_err(
                    &out_tx,
                    &task,
                    format!("failed reading .bc {} from CAS: {err}", task.bc_digest),
                    start,
                )
                .await;
                return;
            }
            Err(err) => {
                send_bitcode_cgu_done_err(
                    &out_tx,
                    &task,
                    format!("CAS .bc read task failed: {err}"),
                    start,
                )
                .await;
                return;
            }
        };
        if bytes.len() as u64 != task.bc_raw_size {
            send_bitcode_cgu_done_err(
                &out_tx,
                &task,
                format!(
                    "CAS .bc {} size {} != expected {}",
                    task.bc_digest,
                    bytes.len(),
                    task.bc_raw_size
                ),
                start,
            )
            .await;
            return;
        }
        bytes
    };

    let actual_bc_digest = blake3::hash(&bc_bytes).to_hex().to_string();
    if actual_bc_digest != task.bc_digest {
        send_bitcode_cgu_done_err(
            &out_tx,
            &task,
            format!(
                ".bc digest mismatch: expected {}, got {actual_bc_digest}",
                task.bc_digest
            ),
            start,
        )
        .await;
        return;
    }

    let compile_res = if let Some(ref kvm) = kvm_ctx {
        let tc_key = canonical_tc_key
            .as_deref()
            .expect("canonical_tc_key must be present when llvm_lib_path matched");
        let Some(img) = kvm.erofs_store.image_for_toolchain(tc_key) else {
            send_bitcode_cgu_done_err(
                &out_tx,
                &task,
                format!("no EROFS image available for bitcode toolchain {tc_key}"),
                start,
            )
            .await;
            return;
        };
        let (exec_cancel_tx, exec_cancel_rx) = oneshot::channel();
        let vm_fut = crate::worker::vm_exec::execute_bitcode_cgu_in_vm(
            &kvm.pool,
            KvmBitcodeJobParams {
                task_id: task.task_id.clone(),
                parent_job_id: task.parent_job_id.clone(),
                tenant_id: task.tenant_id.clone(),
                erofs_toolchain_hash: img.hash,
                cgu_id: task.cgu_id.clone(),
                bc_digest: task.bc_digest.clone(),
                bc_bytes,
                target_triple: task.target_triple.clone(),
                codegen_spec: proto_spec.clone(),
                timeout: job_timeout,
            },
            exec_cancel_rx,
        );
        tokio::pin!(vm_fut);
        let vm_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => {
                let _ = exec_cancel_tx.send(());
                let _ = vm_fut.await;
                return;
            }
            res = &mut vm_fut => res,
        };
        vm_res
            .map(|verified_obj| verified_obj.obj_bytes)
            .map_err(|e| anyhow::anyhow!("{e}"))
    } else {
        tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = crate::worker::bitcode::compile_bc_to_obj_in_sandbox(
                &sandbox_mode,
                llvm_lib_path,
                bc_bytes,
                spec,
                job_timeout,
                (!task.target_triple.is_empty()).then_some(task.target_triple.as_str()),
            ) => res,
        }
    };
    let obj_bytes = match compile_res {
        Ok(b) => b,
        Err(err) => {
            send_bitcode_cgu_done_err(
                &out_tx,
                &task,
                format!("compile_bc_to_obj failed: {err:#}"),
                start,
            )
            .await;
            return;
        }
    };

    let obj_raw_size = obj_bytes.len() as u64;
    let prep_res = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => return,
        res = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
            let maybe_inline = crate::worker::bitcode::compress_bitcode_inline(&obj_bytes)?;
            let (obj_zstd_inline, upload_bytes) = match maybe_inline {
                Some(zstd) => (zstd, None),
                None => (Vec::new(), Some(obj_bytes)),
            };
            Ok((obj_digest, obj_zstd_inline, upload_bytes))
        }) => res,
    };
    let (obj_digest, obj_zstd_inline, upload_bytes) = match prep_res {
        Ok(Ok(v)) => v,
        Ok(Err(err)) => {
            send_bitcode_cgu_done_err(
                &out_tx,
                &task,
                format!("failed compressing compiled .o: {err:#}"),
                start,
            )
            .await;
            return;
        }
        Err(err) => {
            send_bitcode_cgu_done_err(
                &out_tx,
                &task,
                format!("compiled .o compress task failed: {err}"),
                start,
            )
            .await;
            return;
        }
    };

    if let Some(raw_obj) = upload_bytes {
        let uploader = GrpcOutputUploader {
            cas_pool,
            cas,
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };
        let upload_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = uploader.upload_blob(&obj_digest, raw_obj) => res,
        };
        if let Err(err) = upload_res {
            send_bitcode_cgu_done_err(
                &out_tx,
                &task,
                format!("failed uploading compiled .o {obj_digest} to CAS: {err:#}"),
                start,
            )
            .await;
            return;
        }
    }

    if matches!(cancel_rx.try_recv(), Ok(())) {
        return;
    }

    let _ = out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                task_id: task.task_id,
                parent_job_id: task.parent_job_id,
                cgu_id: task.cgu_id,
                ok: true,
                error: String::new(),
                obj_digest,
                obj_raw_size,
                obj_zstd_inline,
                duration_ms: start.elapsed().as_millis() as u64,
            })),
        })
        .await;
}

async fn send_thin_lto_backend_done_err(
    out_tx: &mpsc::Sender<WorkerToCoordinator>,
    task: &ThinLtoBackendTask,
    error: String,
    oom_killed: bool,
    oom_limit_bytes: u64,
    start: Instant,
) {
    let _ = out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBackendDone(
                ThinLtoBackendDone {
                    task_id: task.task_id.clone(),
                    batch_id: task.batch_id.clone(),
                    parent_job_id: task.parent_job_id.clone(),
                    job_index: task.job_index,
                    ok: false,
                    obj_digest: String::new(),
                    obj_raw_size: 0,
                    obj_zstd_inline: Vec::new(),
                    error,
                    duration_ms: start.elapsed().as_millis() as u64,
                    oom_killed,
                    oom_limit_bytes,
                    obj_is_transient_s3: false,
                },
            )),
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn upload_dtlto_output_object(
    task: &ThinLtoBackendTask,
    dtlto_client: &DtltoServiceClient<CoordinatorChannel>,
    cas_pool: &Arc<WorkerCasPool>,
    sandbox_mgr: &Arc<SandboxManager>,
    obj_bytes: Vec<u8>,
) -> anyhow::Result<(String, u64, Vec<u8>, bool)> {
    use anyhow::Context as _;

    anyhow::ensure!(!obj_bytes.is_empty(), "DTLTO backend produced empty .o output");
    let obj_raw_size = obj_bytes.len() as u64;
    anyhow::ensure!(
        obj_raw_size <= crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64,
        "DTLTO .o output size ({obj_raw_size}) exceeds max ({})",
        crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES
    );

    let (obj_digest, zstd_bytes, obj_bytes) =
        tokio::task::spawn_blocking(move || -> anyhow::Result<(String, Vec<u8>, Vec<u8>)> {
            let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
            let zstd_bytes =
                zstd::bulk::compress(&obj_bytes, crate::worker::bitcode::BITCODE_ZSTD_LEVEL)
                    .context("failed compressing DTLTO .o")?;
            Ok((obj_digest, zstd_bytes, obj_bytes))
        })
        .await
        .map_err(|e| anyhow::anyhow!("DTLTO .o compress task failed: {e}"))??;

    let use_s3_out = cas_pool
        .dtlto_output_presign_supported
        .load(Ordering::Relaxed);
    let inline_cap = if use_s3_out {
        crate::dtlto_pack::DTLTO_S3_INLINE_MAX_COMPRESSED_BYTES
    } else {
        crate::worker::bitcode::BITCODE_INLINE_MAX_COMPRESSED_BYTES
    };
    let fits_full_inline = obj_raw_size <= crate::worker::bitcode::BITCODE_INLINE_MAX_RAW_BYTES as u64
        && zstd_bytes.len()
            <= crate::worker::bitcode::bitcode_inline_max_wire_bytes(obj_raw_size as usize);
    if fits_full_inline && zstd_bytes.len() <= inline_cap {
        return Ok((obj_digest, obj_raw_size, zstd_bytes, false));
    }

    let upload_via_grpc = |raw_obj: Vec<u8>| {
        let cas_pool = Arc::clone(cas_pool);
        let cas = Arc::clone(&sandbox_mgr.cas);
        let digest = obj_digest.clone();
        async move {
            let uploader = GrpcOutputUploader {
                cas_pool,
                cas,
                bg_uploads: None,
                allow_overlapped_upload: false,
                conditional_overlapped_upload_cap: None,
                local_cas_for_direct_fetch: None,
                binary_delta_ctx: None,
                produced_binary_delta: std::sync::Mutex::new(None),
                proactive_rlib_ctx: None,
                produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
            };
            uploader
                .upload_blob(&digest, raw_obj)
                .await
                .with_context(|| format!("failed uploading DTLTO .o {digest} to CAS"))
        }
    };

    if use_s3_out {
        let mut client = dtlto_client.clone();
        match client
            .request_dtlto_output_upload_url(RequestDtltoOutputUploadUrlRequest {
                batch_id: task.batch_id.clone(),
                parent_job_id: task.parent_job_id.clone(),
                job_index: task.job_index,
                obj_digest: obj_digest.clone(),
                obj_raw_size,
                task_id: task.task_id.clone(),
            })
            .await
        {
            Ok(resp) => {
                drop(obj_bytes);
                let inner = resp.into_inner();
                if inner.already_present {
                    return Ok((obj_digest, obj_raw_size, Vec::new(), false));
                }
                let parsed_url = validate_presigned_url(&inner.presigned_put_url)?;
                put_presigned_with_retry(
                    &cas_pool.http_client,
                    &parsed_url,
                    PresignedPutSource::Bytes(zstd_bytes.into()),
                    &format!("DTLTO .o {obj_digest}"),
                )
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                let confirm = client
                    .confirm_dtlto_output_upload(ConfirmDtltoOutputUploadRequest {
                        batch_id: task.batch_id.clone(),
                        parent_job_id: task.parent_job_id.clone(),
                        job_index: task.job_index,
                        obj_digest: obj_digest.clone(),
                        obj_raw_size,
                        is_transient_fallback: inner.is_transient_fallback,
                        task_id: task.task_id.clone(),
                    })
                    .await
                    .map_err(|s| {
                        anyhow::anyhow!("ConfirmDtltoOutputUpload RPC failed for {obj_digest}: {s}")
                    })?
                    .into_inner();
                anyhow::ensure!(
                    confirm.confirmed,
                    "ConfirmDtltoOutputUpload rejected {obj_digest}: {}",
                    confirm.error
                );
                return Ok((
                    obj_digest,
                    obj_raw_size,
                    Vec::new(),
                    inner.is_transient_fallback,
                ));
            }
            Err(status) if status.code() == tonic::Code::Unimplemented => {
                cas_pool
                    .dtlto_output_presign_supported
                    .store(false, Ordering::Relaxed);
                if fits_full_inline {
                    return Ok((obj_digest, obj_raw_size, zstd_bytes, false));
                }
                upload_via_grpc(obj_bytes).await?;
                return Ok((obj_digest, obj_raw_size, Vec::new(), false));
            }
            Err(status)
                if matches!(
                    status.code(),
                    tonic::Code::FailedPrecondition | tonic::Code::ResourceExhausted
                ) =>
            {
                upload_via_grpc(obj_bytes).await?;
                return Ok((obj_digest, obj_raw_size, Vec::new(), false));
            }
            Err(status) => {
                anyhow::bail!(
                    "RequestDtltoOutputUploadUrl RPC failed for {obj_digest}: {status}"
                );
            }
        }
    }

    upload_via_grpc(obj_bytes).await?;
    Ok((obj_digest, obj_raw_size, Vec::new(), false))
}

#[allow(clippy::too_many_arguments)]
async fn run_dtlto_backend_task(
    task: ThinLtoBackendTask,
    discovered_dtlto_clangs: Arc<Vec<DiscoveredDtltoClang>>,
    dtlto_client: DtltoServiceClient<CoordinatorChannel>,
    cas_pool: Arc<WorkerCasPool>,
    sandbox_mgr: Arc<SandboxManager>,
    semaphore: Arc<Semaphore>,
    active_jobs: Arc<AtomicU32>,
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    sandbox_mode: WorkerSandboxMode,
    kvm_ctx: Option<Arc<KvmRuntimeContext>>,
    job_timeout: Duration,
    mut cancel_rx: oneshot::Receiver<()>,
    _cancel_guard: CancelKeyGuard,
) {
    use anyhow::Context as _;

    let start = Instant::now();

    let _permit = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => return,
        res = semaphore.acquire() => match res {
            Ok(p) => p,
            Err(_) => {
                send_thin_lto_backend_done_err(
                    &out_tx,
                    &task,
                    "worker semaphore closed".to_string(),
                    false,
                    0,
                    start,
                )
                .await;
                return;
            }
        },
    };
    let _active_guard = ActiveJobGuard::new(active_jobs);

    let validated_common_args = match crate::dtlto_validate::validate_dtlto_backend_task(&task) {
        Ok(args) => args,
        Err(err) => {
            send_thin_lto_backend_done_err(
                &out_tx,
                &task,
                format!("invalid ThinLtoBackendTask: {err}"),
                false,
                0,
                start,
            )
            .await;
            return;
        }
    };

    let obj_bytes = if let Some(ref kvm) = kvm_ctx {
        if !kvm.guest_caps.supports_dtlto_peer
            || !kvm.guest_caps.dtlto_clang_backends.iter().any(|b| {
                b.llvm_major == task.llvm_major
                    && b.supported_targets.iter().any(|t| t == &task.target_triple)
            })
        {
            send_thin_lto_backend_done_err(
                &out_tx,
                &task,
                format!(
                    "guest microVM does not support DTLTO clang-{} backend for target {}",
                    task.llvm_major, task.target_triple
                ),
                false,
                0,
                start,
            )
            .await;
            return;
        }
        if let Err(reason) =
            validate_assigned_tenant_id(crate::config::SANDBOX_MODE_KVM_MICROVM, &task.tenant_id)
        {
            send_thin_lto_backend_done_err(&out_tx, &task, reason, false, 0, start).await;
            return;
        }

        let pins = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = pull_dtlto_task_inputs(&cas_pool, &sandbox_mgr, &task) => match res {
                Ok(p) => p,
                Err(err) => {
                    send_thin_lto_backend_done_err(
                        &out_tx,
                        &task,
                        format!("failed fetching DTLTO inputs from CAS: {err:#}"),
                        false,
                        0,
                        start,
                    )
                    .await;
                    return;
                }
            },
        };

        let (exec_cancel_tx, exec_cancel_rx) = oneshot::channel();
        let vm_fut = crate::worker::vm_exec::execute_dtlto_backend_in_vm(
            &kvm.pool,
            KvmDtltoBackendJobParams {
                task: task.clone(),
                tenant_id: task.tenant_id.clone(),
                host_cas: Arc::clone(&sandbox_mgr.cas),
                input_pins: pins,
                timeout: job_timeout,
            },
            exec_cancel_rx,
        );
        tokio::pin!(vm_fut);
        let vm_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => {
                let _ = exec_cancel_tx.send(());
                let _ = vm_fut.await;
                return;
            }
            res = &mut vm_fut => res,
        };
        match vm_res {
            Ok(out) => out.obj_bytes,
            Err(BwrapDtltoError::Cancelled) => {
                send_thin_lto_backend_done_err(
                    &out_tx,
                    &task,
                    "DTLTO backend unexpectedly reported cancelled".to_string(),
                    false,
                    0,
                    start,
                )
                .await;
                return;
            }
            Err(BwrapDtltoError::OomKilled {
                limit_bytes,
                stderr,
            }) => {
                send_thin_lto_backend_done_err(&out_tx, &task, stderr, true, limit_bytes, start)
                    .await;
                return;
            }
            Err(BwrapDtltoError::Failed(err)) => {
                send_thin_lto_backend_done_err(
                    &out_tx,
                    &task,
                    format!("{err:#}"),
                    false,
                    0,
                    start,
                )
                .await;
                return;
            }
        }
    } else {
        let (bwrap_bin, max_job_fsize_bytes, cgroup_cpu, seccomp_mode) = match &sandbox_mode {
            WorkerSandboxMode::LinuxNs {
                bwrap_bin,
                max_job_fsize_bytes,
                cgroup_cpu,
                seccomp_mode,
                ..
            } => (bwrap_bin, *max_job_fsize_bytes, cgroup_cpu, *seccomp_mode),
            WorkerSandboxMode::None => {
                send_thin_lto_backend_done_err(
                    &out_tx,
                    &task,
                    "DTLTO backend execution requires linux-ns sandbox mode".to_string(),
                    false,
                    0,
                    start,
                )
                .await;
                return;
            }
        };

        let Some(clang_bin) = discovered_dtlto_clangs
            .iter()
            .find(|d| {
                d.info.llvm_major == task.llvm_major
                    && d.info.supported_targets.iter().any(|t| t == &task.target_triple)
            })
            .map(|d| d.clang_bin.clone())
        else {
            send_thin_lto_backend_done_err(
                &out_tx,
                &task,
                format!(
                    "no DTLTO clang-{} backend supporting target {}",
                    task.llvm_major, task.target_triple
                ),
                false,
                0,
                start,
            )
            .await;
            return;
        };

        let pins = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = pull_dtlto_task_inputs(&cas_pool, &sandbox_mgr, &task) => match res {
                Ok(p) => p,
                Err(err) => {
                    send_thin_lto_backend_done_err(
                        &out_tx,
                        &task,
                        format!("failed fetching DTLTO inputs from CAS: {err:#}"),
                        false,
                        0,
                        start,
                    )
                    .await;
                    return;
                }
            },
        };

        let mut stage_entries = Vec::with_capacity(2 + task.imports.len());
        stage_entries.push((task.primary_bc_name.clone(), task.primary_bc_digest.clone()));
        stage_entries.push((task.index_bc_name.clone(), task.index_bc_digest.clone()));
        for imp in &task.imports {
            stage_entries.push((imp.name.clone(), imp.digest.clone()));
        }

        let sandbox_mgr_c = Arc::clone(&sandbox_mgr);
        let stage_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = tokio::task::spawn_blocking(move || -> anyhow::Result<tempfile::TempDir> {
                let stage_dir = tempfile::Builder::new()
                    .prefix("dtlto-stage-")
                    .tempdir_in(&sandbox_mgr_c.work_dir)
                    .with_context(|| {
                        format!(
                            "failed creating DTLTO stage_dir in {}",
                            sandbox_mgr_c.work_dir.display()
                        )
                    })?;
                let mut staged: HashMap<String, String> = HashMap::with_capacity(stage_entries.len());
                for (name, digest) in stage_entries {
                    if let Some(prev) = staged.get(&name) {
                        anyhow::ensure!(
                            prev == &digest,
                            "DTLTO stage filename collision on {name:?}: {prev} vs {digest}"
                        );
                        continue;
                    }
                    let key = CasBlobKey::new(&digest, false);
                    let src = sandbox_mgr_c.cas.blob_path(&key).with_context(|| {
                        format!("missing CAS blob path for DTLTO input {digest}")
                    })?;
                    let dst = stage_dir.path().join(&name);
                    match std::fs::hard_link(&src, &dst) {
                        Ok(()) => {}
                        Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
                            std::fs::copy(&src, &dst).with_context(|| {
                                format!(
                                    "failed copying DTLTO input {} to {}",
                                    src.display(),
                                    dst.display()
                                )
                            })?;
                        }
                        Err(err) => {
                            return Err(err).with_context(|| {
                                format!(
                                    "failed hardlinking DTLTO input {} to {}",
                                    src.display(),
                                    dst.display()
                                )
                            });
                        }
                    }
                    staged.insert(name, digest);
                }
                Ok(stage_dir)
            }) => res,
        };

        let stage_dir = match stage_res {
            Ok(Ok(dir)) => dir,
            Ok(Err(err)) => {
                send_thin_lto_backend_done_err(
                    &out_tx,
                    &task,
                    format!("failed staging DTLTO inputs: {err:#}"),
                    false,
                    0,
                    start,
                )
                .await;
                return;
            }
            Err(err) => {
                send_thin_lto_backend_done_err(
                    &out_tx,
                    &task,
                    format!("DTLTO input staging task failed: {err}"),
                    false,
                    0,
                    start,
                )
                .await;
                return;
            }
        };

        let compile_res = {
            let (exec_cancel_tx, exec_cancel_rx) = oneshot::channel();
            let compile_fut = crate::worker::bwrap::run_bwrap_dtlto_compile_with_cgroup(
                bwrap_bin,
                max_job_fsize_bytes,
                &clang_bin,
                stage_dir.path(),
                &task.primary_bc_name,
                &task.index_bc_name,
                &task.target_triple,
                &validated_common_args,
                task.min_memory_bytes,
                job_timeout,
                cgroup_cpu,
                seccomp_mode,
                exec_cancel_rx,
            );
            tokio::pin!(compile_fut);
            tokio::select! {
                biased;
                _ = recv_cancel(&mut cancel_rx) => {
                    let _ = exec_cancel_tx.send(());
                    let _ = compile_fut.await;
                    return;
                }
                res = &mut compile_fut => res,
            }
        };

        let _ = tokio::task::spawn_blocking(move || drop(stage_dir)).await;
        drop(pins);

        match compile_res {
            Ok(out) => out.obj_bytes,
            Err(BwrapDtltoError::Cancelled) => {
                send_thin_lto_backend_done_err(
                    &out_tx,
                    &task,
                    "DTLTO backend unexpectedly reported cancelled".to_string(),
                    false,
                    0,
                    start,
                )
                .await;
                return;
            }
            Err(BwrapDtltoError::OomKilled {
                limit_bytes,
                stderr,
            }) => {
                send_thin_lto_backend_done_err(&out_tx, &task, stderr, true, limit_bytes, start)
                    .await;
                return;
            }
            Err(BwrapDtltoError::Failed(err)) => {
                send_thin_lto_backend_done_err(
                    &out_tx,
                    &task,
                    format!("{err:#}"),
                    false,
                    0,
                    start,
                )
                .await;
                return;
            }
        }
    };

    if obj_bytes.is_empty() {
        send_thin_lto_backend_done_err(
            &out_tx,
            &task,
            "DTLTO backend produced empty .o output".to_string(),
            false,
            0,
            start,
        )
        .await;
        return;
    }

    let upload_res = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => return,
        res = upload_dtlto_output_object(&task, &dtlto_client, &cas_pool, &sandbox_mgr, obj_bytes) => res,
    };
    let (obj_digest, obj_raw_size, obj_zstd_inline, obj_is_transient_s3) = match upload_res {
        Ok(v) => v,
        Err(err) => {
            send_thin_lto_backend_done_err(
                &out_tx,
                &task,
                format!("failed uploading DTLTO .o: {err:#}"),
                false,
                0,
                start,
            )
            .await;
            return;
        }
    };

    if matches!(cancel_rx.try_recv(), Ok(())) {
        return;
    }

    let _ = out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBackendDone(
                ThinLtoBackendDone {
                    task_id: task.task_id,
                    batch_id: task.batch_id,
                    parent_job_id: task.parent_job_id,
                    job_index: task.job_index,
                    ok: true,
                    obj_digest,
                    obj_raw_size,
                    obj_zstd_inline,
                    error: String::new(),
                    duration_ms: start.elapsed().as_millis() as u64,
                    oom_killed: false,
                    oom_limit_bytes: 0,
                    obj_is_transient_s3,
                },
            )),
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_assigned_c_job(
    job_id: String,
    req: ExecuteCRequest,
    discovered_clang: Arc<Option<DiscoveredClang>>,
    cas_pool: Arc<WorkerCasPool>,
    cas: Arc<CasStore>,
    semaphore: Arc<Semaphore>,
    active_jobs: Arc<AtomicU32>,
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    sandbox_mode: WorkerSandboxMode,
    job_timeout: Duration,
    mut cancel_rx: oneshot::Receiver<()>,
    _cancel_guard: CancelKeyGuard,
    tenant_id: String,
    kvm_ctx: Option<Arc<KvmRuntimeContext>>,
) {
    let _permit = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => return,
        res = semaphore.acquire_owned() => match res {
            Ok(p) => p,
            Err(_) => {
                send_job_error(&out_tx, job_id, "worker semaphore closed".to_string()).await;
                return;
            }
        },
    };
    let _active_guard = ActiveJobGuard::new(active_jobs);

    let clang_info = if let Some(ref kvm) = kvm_ctx {
        let Some(ref info) = kvm.guest_caps.clang else {
            send_job_error(
                &out_tx,
                job_id,
                "microVM guest has no capable LLVM 19+ clang toolchain".to_string(),
            )
            .await;
            return;
        };
        info
    } else {
        let Some(clang) = discovered_clang.as_ref().as_ref() else {
            send_job_error(
                &out_tx,
                job_id,
                "worker has no capable LLVM 19+ clang toolchain".to_string(),
            )
            .await;
            return;
        };
        &clang.info
    };

    if let Err(reason) = crate::coordinator::validate::validate_execute_c_request(&req) {
        send_job_error(&out_tx, job_id, reason).await;
        return;
    }

    if !crate::coordinator::validate::clang_supports_target_lang(
        clang_info,
        &req.target_triple,
        &req.language,
    ) {
        send_job_error(
            &out_tx,
            job_id,
            format!(
                "worker clang {} does not support target={} language={}",
                clang_info.clang_version, req.target_triple, req.language
            ),
        )
        .await;
        return;
    }

    let uploader = GrpcOutputUploader {
        cas_pool,
        cas,
        bg_uploads: None,
        allow_overlapped_upload: false,
        conditional_overlapped_upload_cap: None,
        local_cas_for_direct_fetch: None,
        binary_delta_ctx: None,
        produced_binary_delta: std::sync::Mutex::new(None),
        proactive_rlib_ctx: None,
        produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
    };

    let preprocessed_bytes = if let Some(inline) = req.inline_preprocessed.clone() {
        let decode_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = tokio::task::spawn_blocking(move || {
                decode_inline_blob(inline, MAX_INLINE_INPUT_FILE_BYTES)
            }) => res,
        };
        let (decoded_digest, bytes) = match decode_res {
            Ok(Ok(v)) => v,
            Ok(Err(err)) => {
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("invalid inline_preprocessed blob: {err}"),
                )
                .await;
                return;
            }
            Err(err) => {
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("inline_preprocessed decode task failed: {err}"),
                )
                .await;
                return;
            }
        };
        if decoded_digest != req.preprocessed_digest {
            send_job_error(
                &out_tx,
                job_id,
                format!(
                    "inline_preprocessed digest {} != preprocessed_digest {}",
                    decoded_digest, req.preprocessed_digest
                ),
            )
            .await;
            return;
        }
        if bytes.len() as u64 != req.preprocessed_size_bytes {
            send_job_error(
                &out_tx,
                job_id,
                format!(
                    "inline_preprocessed length {} != preprocessed_size_bytes {}",
                    bytes.len(),
                    req.preprocessed_size_bytes
                ),
            )
            .await;
            return;
        }
        bytes
    } else {
        let dl_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => return,
            res = uploader.download_blob_bytes(
                &req.preprocessed_digest,
                req.preprocessed_size_bytes,
            ) => res,
        };
        let bytes = match dl_res {
            Ok(b) => b,
            Err(err) => {
                send_job_error(
                    &out_tx,
                    job_id,
                    format!(
                        "failed fetching preprocessed input {} from CAS: {err:#}",
                        req.preprocessed_digest
                    ),
                )
                .await;
                return;
            }
        };
        let expected_digest = req.preprocessed_digest.clone();
        let (bytes, actual_digest) = match tokio::task::spawn_blocking(move || {
            let digest = blake3::hash(&bytes).to_hex().to_string();
            (bytes, digest)
        })
        .await
        {
            Ok(v) => v,
            Err(err) => {
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("preprocessed input hash check failed: {err}"),
                )
                .await;
                return;
            }
        };
        if actual_digest != expected_digest {
            send_job_error(
                &out_tx,
                job_id,
                format!(
                    "CAS preprocessed input digest mismatch: expected {expected_digest}, got {actual_digest}"
                ),
            )
            .await;
            return;
        }
        bytes
    };

    let (exec_cancel_tx, exec_cancel_rx) = oneshot::channel();
    let compile_res = {
        let compile_fut = async {
            if let Some(ref kvm) = kvm_ctx {
                crate::worker::vm_exec::execute_clang_job_in_vm(
                    &kvm.pool,
                    KvmClangJobParams {
                        job_id: job_id.clone(),
                        tenant_id,
                        request: req.clone(),
                        preprocessed_bytes,
                        max_object_bytes:
                            crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES,
                        timeout: job_timeout,
                    },
                    exec_cancel_rx,
                )
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))
            } else {
                let clang = discovered_clang
                    .as_ref()
                    .as_ref()
                    .expect("validated discovered_clang in non-KVM mode");
                match &sandbox_mode {
                    WorkerSandboxMode::LinuxNs {
                        bwrap_bin,
                        max_job_fsize_bytes,
                        cgroup_cpu,
                        seccomp_mode,
                        ..
                    } => {
                        crate::worker::bwrap::run_bwrap_clang_compile_with_cgroup(
                            bwrap_bin,
                            &clang.clang_bin,
                            &req,
                            &preprocessed_bytes,
                            job_timeout,
                            *max_job_fsize_bytes,
                            crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES,
                            cgroup_cpu,
                            *seccomp_mode,
                            exec_cancel_rx,
                        )
                        .await
                    }
                    WorkerSandboxMode::None => {
                        run_direct_clang_compile(
                            &clang.clang_bin,
                            &req,
                            &preprocessed_bytes,
                            job_timeout,
                            crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES,
                            exec_cancel_rx,
                        )
                        .await
                    }
                }
            }
        };
        tokio::pin!(compile_fut);
        tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => {
                let _ = exec_cancel_tx.send(());
                let _ = compile_fut.await;
                return;
            }
            res = &mut compile_fut => res,
        }
    };

    let outcome = match compile_res {
        Ok(o) => o,
        Err(err) => {
            send_job_error(&out_tx, job_id, format!("clang execution failed: {err:#}")).await;
            return;
        }
    };

    if outcome.exit_code == 0 {
        let Some(obj_bytes) = outcome.object_bytes else {
            send_job_error(
                &out_tx,
                job_id,
                "clang exited 0 without producing object_bytes".to_string(),
            )
            .await;
            return;
        };
        let obj_size = obj_bytes.len() as u64;
        let (digest, inline_object, upload_bytes) = match tokio::task::spawn_blocking(move || {
            let digest = blake3::hash(&obj_bytes).to_hex().to_string();
            if obj_bytes.len() <= MAX_INLINE_OUTPUT_FILE_BYTES {
                let inline = encode_inline_blob(digest.clone(), obj_bytes);
                (digest, Some(inline), None)
            } else {
                (digest, None, Some(obj_bytes))
            }
        })
        .await
        {
            Ok(v) => v,
            Err(err) => {
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("clang object hash/encode task failed: {err}"),
                )
                .await;
                return;
            }
        };
        if let Some(obj_bytes) = upload_bytes {
            let upload_res = tokio::select! {
                biased;
                _ = recv_cancel(&mut cancel_rx) => return,
                res = uploader.upload_blob(&digest, obj_bytes) => res,
            };
            if let Err(err) = upload_res {
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("failed uploading clang object {digest} to CAS: {err:#}"),
                )
                .await;
                return;
            }
        }

        if matches!(cancel_rx.try_recv(), Ok(())) {
            return;
        }

        let _ = out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::CJobCompleted(CJobCompleted {
                    job_id,
                    result: Some(CObjectResult {
                        exit_code: 0,
                        stdout: outcome.stdout,
                        stderr: outcome.stderr,
                        object_file: Some(OutputFile {
                            rel_path: req.output_rel_path,
                            digest,
                            size_bytes: obj_size,
                            is_executable: false,
                        }),
                    }),
                    duration_ms: outcome.duration_ms,
                    inline_object,
                    embeds_canonical_path: outcome.embeds_canonical_path,
                })),
            })
            .await;
    } else {
        if matches!(cancel_rx.try_recv(), Ok(())) {
            return;
        }

        let _ = out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::CJobCompleted(CJobCompleted {
                    job_id,
                    result: Some(CObjectResult {
                        exit_code: outcome.exit_code,
                        stdout: outcome.stdout,
                        stderr: outcome.stderr,
                        object_file: None,
                    }),
                    duration_ms: outcome.duration_ms,
                    inline_object: None,
                    embeds_canonical_path: false,
                })),
            })
            .await;
    }
}

fn discover_system_mold_bin() -> Option<PathBuf> {
    static MOLD_BIN: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    MOLD_BIN
        .get_or_init(|| {
            for cand in [Path::new("/usr/bin/mold"), Path::new("/usr/local/bin/mold")] {
                if crate::platform::is_executable_file(cand) {
                    tracing::info!(
                        mold_bin = %cand.display(),
                        "discovered system mold linker for prelink-cached native links"
                    );
                    return Some(cand.to_path_buf());
                }
            }
            None
        })
        .clone()
}

#[allow(clippy::too_many_arguments)]
async fn run_assigned_job(
    job_id: String,
    req: ExecuteRequest,
    disable_pipelining: bool,
    shard_spec: Option<ShardSpec>,
    mut assemble_mailbox: Option<(mpsc::UnboundedReceiver<DeliverShardObjects>, AssembleMailboxGuard)>,
    bitcode_shard_spec: Option<BitcodeShardSpec>,
    mut bitcode_mailbox: Option<(mpsc::UnboundedReceiver<BitcodeCguResult>, BitcodeMailboxGuard)>,
    mut cancel_rx: oneshot::Receiver<()>,
    cas_pool: Arc<WorkerCasPool>,
    sandbox_mgr: Arc<SandboxManager>,
    toolchains: Arc<RwLock<Vec<DiscoveredToolchain>>>,
    dynamic_tracker: Option<Arc<Mutex<DynamicToolchainTracker>>>,
    semaphore: Arc<Semaphore>,
    jobserver: EpochJobserver,
    active_jobs: Arc<AtomicU32>,
    active_cancels: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
    executor: Arc<dyn Executor>,
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    job_timeout: Duration,
    speed_score: Arc<AtomicU64>,
    base_score: f64,
    glibc_version: Option<GlibcVersion>,
    driver_bin: Option<PathBuf>,
    doctest_capture_bin: Option<PathBuf>,
    dsymutil_bin: Option<PathBuf>,
    llvm_ar_bin: Option<PathBuf>,
    bg_uploads: Option<Arc<BackgroundUploadSupervisor>>,
    local_cas_for_direct_fetch: Option<Arc<CasStore>>,
    max_cached_binary_bytes: Option<u64>,
    requested_parallel_frontend_threads: u32,
    is_sandboxed: bool,
    enable_bitcode_sharding: bool,
    requested_cpu_slots: u32,
    requested_min_memory_bytes: u64,
    cpu_cores: u32,
    max_concurrent_jobs: u32,
    slot_grant_mailboxes: SlotGrantMailboxMap,
    tenant_id: String,
    kvm_ctx: Option<Arc<KvmRuntimeContext>>,
    resolved_sandbox_mode: WorkerSandboxMode,
    discovered_dtlto_clangs: Arc<Vec<DiscoveredDtltoClang>>,
    dtlto_client: Option<DtltoServiceClient<CoordinatorChannel>>,
    dtlto_batch_mailboxes: DtltoBatchMailboxMap,
    dtlto_park_mailboxes: DtltoParkMailboxMap,
    dtlto_resume_mailboxes: DtltoResumeMailboxMap,
    delta_worker_client: Option<WorkerServiceClient<CoordinatorChannel>>,
) {
    if let Err(reason) = crate::coordinator::validate::validate_execute_request_args_and_env(&req) {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(&out_tx, job_id, reason).await;
        return;
    }
    if kvm_ctx.is_some() && crate::action_key::request_requires_rustdoc(&req) {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "rustdoc execution is not supported in kvm-microvm mode".to_string(),
        )
        .await;
        return;
    }
    let requires_darwin_dsymutil = crate::action_key::request_requires_darwin_dsymutil(&req);
    let has_dsymutil = kvm_ctx
        .as_ref()
        .map_or(dsymutil_bin.is_some(), |k| k.guest_caps.supports_darwin_dsymutil);
    if requires_darwin_dsymutil && !has_dsymutil {
        remove_cancel(&active_cancels, &job_id);
        let _ = out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobLinkFallback(
                    JobLinkFallback {
                        job_id,
                        reason: "worker does not have darwin dsymutil installed".to_string(),
                        missing_native_libs: Vec::new(),
                    },
                )),
            })
            .await;
        return;
    }
    if !is_sandboxed && crate::action_key::requested_manifest_dir_mount(&req).is_some() {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "real manifest dir mount requires a sandboxed worker".to_string(),
        )
        .await;
        return;
    }
    if !is_sandboxed && crate::action_key::requested_out_dir_mount(&req).is_some() {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "real out dir mount requires a sandboxed worker".to_string(),
        )
        .await;
        return;
    }
    if crate::action_key::requested_real_ws_manifest_root(&req).is_some() {
        if !is_sandboxed {
            remove_cancel(&active_cancels, &job_id);
            send_job_error(
                &out_tx,
                job_id,
                "real ws manifest root requires a sandboxed worker".to_string(),
            )
            .await;
            return;
        }
        if kvm_ctx
            .as_ref()
            .is_some_and(|k| !k.guest_caps.supports_real_ws_manifest)
        {
            remove_cancel(&active_cancels, &job_id);
            send_job_error(
                &out_tx,
                job_id,
                "kvm guest does not support real_ws_manifest_root".to_string(),
            )
            .await;
            return;
        }
    }
    if req.link_mode == crate::proto::LinkMode::SelfContained as i32
        && kvm_ctx
            .as_ref()
            .is_some_and(|k| !k.guest_caps.supports_self_contained_linking)
    {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "kvm guest does not support LINK_MODE_SELF_CONTAINED".to_string(),
        )
        .await;
        return;
    }
    if crate::action_key::request_has_ws_extra_files(&req)
        && kvm_ctx
            .as_ref()
            .is_some_and(|k| !k.guest_caps.supports_ws_extra_files)
    {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "kvm guest does not support ws_extra files".to_string(),
        )
        .await;
        return;
    }
    if req.driver_kind != crate::proto::DriverKind::Rustc as i32
        && (shard_spec.is_some() || bitcode_shard_spec.is_some())
    {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "sharding is only supported for DRIVER_KIND_RUSTC".to_string(),
        )
        .await;
        return;
    }
    if is_sandboxed && shard_spec.is_some() {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "sharding disabled in sandboxed mode".to_string(),
        )
        .await;
        return;
    }
    if !enable_bitcode_sharding && bitcode_shard_spec.is_some() {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "bitcode sharding is disabled on this worker".to_string(),
        )
        .await;
        return;
    }
    if let Some(ref spec) = shard_spec
        && let Err(reason) =
            crate::coordinator::validate::validate_remap_overrides(&spec.remap_overrides)
    {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(&out_tx, job_id, reason).await;
        return;
    }
    if shard_spec.is_some() && bitcode_shard_spec.is_some() {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "AssignJob cannot specify both shard_spec and bitcode_shard_spec".to_string(),
        )
        .await;
        return;
    }
    if shard_spec.is_some()
        && crate::action_key::parse_effective_codegen_backend(&req.normalized_args)
            .has_explicit_flag
    {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "cgu sharding unsupported with explicit -Z codegen-backend".to_string(),
        )
        .await;
        return;
    }
    if bitcode_shard_spec.is_some() && crate::action_key::request_requires_cranelift(&req) {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            "bitcode sharding unsupported with cranelift codegen backend".to_string(),
        )
        .await;
        return;
    }
    let validated_shard = match shard_spec {
        Some(spec) => match validate_shard_spec(&job_id, spec, assemble_mailbox.is_some()) {
            Ok(v) => Some(v),
            Err(reason) => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(&out_tx, job_id, reason).await;
                return;
            }
        },
        None => None,
    };
    let raw_bitcode_shard_spec = bitcode_shard_spec.clone();
    let validated_bitcode = match bitcode_shard_spec {
        Some(spec) => match validate_bitcode_shard_spec(&job_id, spec, bitcode_mailbox.is_some()) {
            Ok(v) => Some(v),
            Err(reason) => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(&out_tx, job_id, reason).await;
                return;
            }
        },
        None => None,
    };

    let semaphore_permits = requested_cpu_slots.clamp(1, max_concurrent_jobs.max(1));
    let effective_cpu_slots =
        requested_cpu_slots.clamp(1, max_concurrent_jobs.max(1).min(cpu_cores.max(1)));

    let mut permit = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => {
            remove_cancel(&active_cancels, &job_id);
            send_job_error(&out_tx, job_id, "job cancelled before execution".to_string()).await;
            return;
        }
        res = Arc::clone(&semaphore).acquire_many_owned(semaphore_permits) => match res {
            Ok(p) => p,
            Err(_) => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(&out_tx, job_id, "worker semaphore closed".to_string()).await;
                return;
            }
        },
    };
    let _active_guard = ActiveJobGuard::new(active_jobs);

    let require_cgu_plugin = validated_shard.is_some();
    let is_bitcode_shard0 = validated_bitcode.is_some();
    let is_microvm = kvm_ctx.is_some();
    let (matched, canonical_tc_key, _tc_use_guard) = {
        let guard = toolchains.read().expect("toolchains rwlock poisoned");
        let found = if is_bitcode_shard0 {
            let target_arch = crate::worker::bitcode::target_arch_from_triple(&req.target_triple);
            find_matching_toolchain_for_bitcode_shard0_with_mode(
                &guard,
                &req,
                target_arch,
                is_microvm,
            )
        } else {
            find_matching_toolchain_with_mode(&guard, &req, require_cgu_plugin, is_microvm)
        };
        let use_guard = ActiveToolchainUseGuard::acquire(
            dynamic_tracker.as_ref(),
            found
                .as_ref()
                .and_then(|(m, _)| m.rustup_toolchain_name.as_deref()),
        );
        match found {
            Some((m, key)) => (Some(m), Some(key), use_guard),
            None => (None, None, use_guard),
        }
    };
    let Some(matched) = matched else {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            format!(
                "no matching toolchain for {} ({}) host={} target={} llvm={} (cgu_plugin_required={}, bitcode_shard0={}, cranelift_required={})",
                req.rustc_release,
                req.rustc_commit_hash,
                req.host_triple,
                req.target_triple,
                req.llvm_version,
                require_cgu_plugin,
                is_bitcode_shard0,
                crate::action_key::request_requires_cranelift(&req)
            ),
        )
        .await;
        return;
    };
    let erofs_toolchain_hash = if let Some(ref kvm) = kvm_ctx {
        let tc_key = canonical_tc_key
            .as_deref()
            .expect("canonical_tc_key must be present when matched");
        match kvm.erofs_store.image_for_toolchain(tc_key) {
            Some(img) => Some(img.hash),
            None => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("no EROFS image available for matched toolchain {tc_key}"),
                )
                .await;
                return;
            }
        }
    } else {
        None
    };
    let is_rustc_driver = req.driver_kind == crate::proto::DriverKind::Rustc as i32;
    let requires_clippy = crate::action_key::request_requires_clippy(&req);
    let requires_rustdoc = crate::action_key::request_requires_rustdoc(&req);
    let requires_bundled_rust_lld = crate::action_key::request_requires_bundled_rust_lld(&req);
    let is_transparent_dtlto = crate::action_key::request_is_transparent_dtlto(&req);
    let is_scoped_rlib_dtlto = crate::action_key::request_is_scoped_rlib_dtlto(&req);
    let MatchedToolchain {
        rustc_bin,
        clippy_bin,
        rustdoc_bin,
        host_triple: tc_host_triple,
        cgu_plugin_path,
        lld_bin: matched_lld_bin,
        llvm_lib_path: matched_llvm_lib_path,
        parallel_frontend_supported: matched_parallel_frontend_supported,
        supports_dtlto_leader: matched_supports_dtlto_leader,
        rustup_toolchain_name: _,
    } = matched;
    let (driver_exec_bin, rustdoc_test) = if requires_rustdoc {
        let Some(p) = rustdoc_bin else {
            remove_cancel(&active_cancels, &job_id);
            send_job_error(
                &out_tx,
                job_id,
                "matched toolchain missing rustdoc binary".to_string(),
            )
            .await;
            return;
        };
        let Some(capture_bin) = doctest_capture_bin else {
            remove_cancel(&active_cancels, &job_id);
            send_job_error(
                &out_tx,
                job_id,
                "worker missing shardc-doctest-capture binary".to_string(),
            )
            .await;
            return;
        };
        (
            p,
            Some(crate::worker::executor::RustdocTestExecConfig {
                merge_mode: crate::action_key::request_rustdoc_merge_mode(&req),
                rustc_release: req.rustc_release.clone(),
                target_triple: req.target_triple.clone(),
                capture_bin,
            }),
        )
    } else if requires_clippy {
        match clippy_bin {
            Some(p) => (p, None),
            None => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(
                    &out_tx,
                    job_id,
                    "matched toolchain missing clippy-driver binary".to_string(),
                )
                .await;
                return;
            }
        }
    } else {
        (rustc_bin, None)
    };
    let plugin_path = if require_cgu_plugin {
        match cgu_plugin_path {
            Some(p) => Some(p),
            None => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(
                    &out_tx,
                    job_id,
                    "matched toolchain missing CGU codegen plugin".to_string(),
                )
                .await;
                return;
            }
        }
    } else {
        None
    };

    let pull_res = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => None,
        res = pull_missing_inputs_with_pool_opts(
            &cas_pool,
            &sandbox_mgr.cas,
            &sandbox_mgr.tree_cache,
            &req.input_manifest,
            &req.inline_inputs,
            kvm_ctx.is_some(),
        ) => Some(res),
    };
    let input_pins = match pull_res {
        None => {
            remove_cancel(&active_cancels, &job_id);
            send_job_error(&out_tx, job_id, "job cancelled during input fetch".to_string()).await;
            return;
        }
        Some(Err(err)) => {
            remove_cancel(&active_cancels, &job_id);
            send_job_error(
                &out_tx,
                job_id,
                format!("failed downloading missing inputs: {err:#}"),
            )
            .await;
            return;
        }
        Some(Ok(pins)) => pins,
    };

    if matches!(cancel_rx.try_recv(), Ok(())) {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(&out_tx, job_id, "job cancelled before materialization".to_string()).await;
        return;
    }

    let link_mode = request_link_mode(&req);
    let codegen_slot_cap =
        crate::coordinator::state::effective_codegen_slot_cap(&req.normalized_args);
    let can_pipeline_rmeta = is_rustc_driver
        && link_mode == LinkMode::None
        && crate::worker::executor::should_pipeline_rmeta(&req.normalized_args);
    let allow_overlapped_upload =
        crate::action_key::should_allow_overlapped_upload(&req) && validated_shard.is_none();
    let conditional_overlapped_upload_cap = if crate::action_key::request_is_linked_binary(&req)
        && !crate::action_key::should_skip_action_cache(&req)
        && !req.omit_output_blobs
        && validated_shard.is_none()
    {
        max_cached_binary_bytes
    } else {
        None
    };
    let is_delta_eligible_job = !req.omit_output_blobs
        && validated_shard.is_none()
        && crate::action_key::request_is_linked_binary(&req)
        && sandbox_mgr.delta_base_cache.is_enabled();
    let binary_delta_ctx = is_delta_eligible_job.then(|| {
        let base_digest = (!req.delta_base_digest.is_empty()
            && crate::cas::CasStore::validate_digest(&req.delta_base_digest).is_ok())
        .then(|| req.delta_base_digest.clone());
        BinaryDeltaJobContext {
            job_id: job_id.clone(),
            tenant_id: tenant_id.clone(),
            delta_base_digest: base_digest,
            delta_base_cache: Arc::clone(&sandbox_mgr.delta_base_cache),
            worker_client: delta_worker_client.clone(),
            cpu_budget: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(effective_cpu_slots as usize)
                .clamp(1, crate::binary_delta::DEFAULT_MAX_ENCODE_THREADS),
        }
    });
    let linux_ns_input_rlib_digests: HashMap<String, String> =
        if kvm_ctx.is_none() && link_mode == LinkMode::ClientVirtualSysroot {
        req.input_manifest
            .iter()
            .filter(|f| {
                f.kind == InputKind::Regular as i32 && f.canonical_path.ends_with(".rlib")
            })
            .map(|f| {
                (
                    format!("{CANONICAL_PREFIX}/{}", f.canonical_path),
                    f.digest.clone(),
                )
            })
            .collect()
    } else {
        HashMap::new()
    };
    let (sandbox, kvm_input_pins, input_manifest) = if kvm_ctx.is_some() {
        let (reg_pins, _tree_pins) = input_pins;
        (None, reg_pins, req.input_manifest)
    } else {
        let job_id_clone = job_id.clone();
        let manifest = req.input_manifest;
        let sandbox_mgr_c = Arc::clone(&sandbox_mgr);
        let materialize_started = Instant::now();
        let manifest_len = manifest.len();
        let materialize_res = tokio::task::spawn_blocking(move || {
            sandbox_mgr_c.materialize(&job_id_clone, &manifest)
        })
        .await;
        if manifest_len >= 200 {
            tracing::debug!(
                job_id = %job_id,
                manifest_len,
                materialize_ms = materialize_started.elapsed().as_millis() as u64,
                "worker sandbox materialize timing"
            );
        }

        drop(input_pins);

        let sandbox = match materialize_res {
            Ok(Ok(sb)) => sb,
            Ok(Err(err)) => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("failed materializing sandbox: {err:#}"),
                )
                .await;
                return;
            }
            Err(err) => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("sandbox materialization task failed: {err}"),
                )
                .await;
                return;
            }
        };
        (Some(sandbox), Vec::new(), Vec::new())
    };

    let lease: Option<JobserverLease> = if is_sandboxed {
        None
    } else {
        let lease_res = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => None,
            res = jobserver.acquire() => Some(res),
        };
        match lease_res {
            None => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(
                    &out_tx,
                    job_id,
                    "job cancelled while waiting for jobserver token".to_string(),
                )
                .await;
                return;
            }
            Some(Err(err)) => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("failed acquiring jobserver token: {err:#}"),
                )
                .await;
                return;
            }
            Some(Ok(lease)) => Some(lease),
        }
    };

    let effective_parallel_frontend_threads = if is_rustc_driver
        && matched_parallel_frontend_supported
        && validated_shard.is_none()
        && requested_parallel_frontend_threads >= 2
    {
        let mut clamped = requested_parallel_frontend_threads
            .min(crate::config::MAX_PARALLEL_FRONTEND_THREADS)
            .min(effective_cpu_slots);
        if !is_sandboxed {
            clamped = clamped.min(u32::try_from(jobserver.budget()).unwrap_or(u32::MAX));
        }
        if clamped >= 2 { clamped } else { 0 }
    } else {
        0
    };

    let parsed_llvm_major = crate::dtlto_validate::parse_llvm_major(&req.llvm_version);
    let local_clang_bin_for_target = discovered_dtlto_clangs
        .iter()
        .find(|d| {
            d.info.llvm_major == parsed_llvm_major
                && d.info.supported_targets.iter().any(|t| t == &req.target_triple)
        })
        .map(|d| d.clang_bin.clone());
    let proactive_rlib_ctx = if kvm_ctx.is_none()
        && matches!(resolved_sandbox_mode, WorkerSandboxMode::LinuxNs { .. })
        && !sandbox_mgr.copy_mode
        && is_rustc_driver
        && rustdoc_test.is_none()
        && validated_shard.is_none()
        && validated_bitcode.is_none()
        && parsed_llvm_major >= crate::worker::clang::MIN_DTLTO_CLANG_MAJOR
        && crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&req.target_triple.as_str())
        && let Some(extract_embedded_llvmbc) =
            crate::action_key::args_rlib_extract_embedded_llvmbc(&req.normalized_args)
    {
        Some(ProactiveRlibUploadContext {
            extract_embedded_llvmbc,
            llvm_major: parsed_llvm_major,
            local_clang_bin: local_clang_bin_for_target.clone(),
            min_bytes: crate::worker::rlib_unpack::PROACTIVE_RLIB_PREWARM_MIN_BYTES,
            prewarmer: Arc::clone(&sandbox_mgr.rlib_prewarmer),
        })
    } else {
        None
    };

    let grpc_uploader = Arc::new(GrpcOutputUploader {
        cas_pool: Arc::clone(&cas_pool),
        cas: Arc::clone(&sandbox_mgr.cas),
        bg_uploads,
        allow_overlapped_upload,
        conditional_overlapped_upload_cap,
        local_cas_for_direct_fetch,
        binary_delta_ctx,
        produced_binary_delta: std::sync::Mutex::new(None),
        proactive_rlib_ctx,
        produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
    });
    let uploader: Arc<dyn OutputUploader> = Arc::clone(&grpc_uploader) as Arc<dyn OutputUploader>;
    let is_sharded = validated_shard.is_some() || validated_bitcode.is_some();
    let shard_role_index = validated_shard.as_ref().and_then(|s| match s.role {
        ValidatedShardRole::Shard => Some(s.shard_index),
        ValidatedShardRole::Assemble => None,
    });

    let (pipelined_tx, forwarder_task) = if !is_rustc_driver || disable_pipelining || is_sharded {
        (None, None)
    } else {
        let (tx, mut rx) = mpsc::channel::<PipelinedMetadataEmit>(4);
        let out_tx_c = out_tx.clone();
        let job_id_c = job_id.clone();
        let mut extra = if can_pipeline_rmeta && semaphore_permits > 1 && codegen_slot_cap == 1 {
            permit.split((semaphore_permits - 1) as usize)
        } else {
            None
        };
        let handle = tokio::spawn(async move {
            while let Some(pm) = rx.recv().await {
                let msg = WorkerToCoordinator {
                    msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                        JobPipelinedMetadata {
                            job_id: job_id_c.clone(),
                            metadata: Some(pm.metadata),
                            json_artifact_line: pm.json_artifact_line,
                            inline_blob: pm.inline_blob,
                        },
                    )),
                };
                if out_tx_c.send(msg).await.is_err() {
                    break;
                }
                drop(extra.take());
            }
        });
        (Some(tx), Some(handle))
    };

    let mut shard_dir_guard: Option<Arc<tempfile::TempDir>> = None;
    let mut assemble_tasks: Option<AssembleTasksGuard> = None;
    let mut _assemble_mb_guard: Option<AssembleMailboxGuard> = None;

    let (shard_execution, exec_cancel_rx) = if let Some(spec) = validated_shard {
        let dir = match tempfile::Builder::new()
            .prefix("cgu-shard-")
            .tempdir_in(&sandbox_mgr.work_dir)
        {
            Ok(d) => Arc::new(d),
            Err(err) => {
                if let Some(lease) = lease {
                    lease.release_abnormal();
                }
                if let Some(handle) = forwarder_task {
                    handle.abort();
                    let _ = handle.await;
                }
                remove_cancel(&active_cancels, &job_id);
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("failed creating CGU shard directory: {err}"),
                )
                .await;
                return;
            }
        };
        let shard_dir_path = dir.path().to_path_buf();
        shard_dir_guard = Some(Arc::clone(&dir));
        let sentinel_path = sandbox
            .as_ref()
            .expect("shard sandbox must be materialized")
            .job_dir
            .join("cgu_plugin.sentinel");
        let plugin = plugin_path.expect("validated plugin_path when sharded");

        match spec.role {
            ValidatedShardRole::Shard => (
                Some(ShardExecutionConfig {
                    plugin_path: plugin,
                    shard_index: spec.shard_index,
                    shard_total: spec.shard_total,
                    inject_lto_off: spec.inject_lto_off,
                    sentinel_path,
                    remap_overrides: spec.remap_overrides,
                    collect_env_deps: spec.collect_env_deps,
                    role: ShardExecutionRole::Shard {
                        shard_dir: shard_dir_path,
                    },
                }),
                cancel_rx,
            ),
            ValidatedShardRole::Assemble => {
                let ipc_socket_path = std::env::temp_dir().join(format!(
                    "mr-{}.sock",
                    &Uuid::new_v4().simple().to_string()[..16]
                ));
                let barrier = match AssembleIpcBarrier::bind(ipc_socket_path.clone()) {
                    Ok(b) => b,
                    Err(err) => {
                        if let Some(lease) = lease {
                            lease.release_abnormal();
                        }
                        if let Some(handle) = forwarder_task {
                            handle.abort();
                            let _ = handle.await;
                        }
                        remove_cancel(&active_cancels, &job_id);
                        send_job_error(
                            &out_tx,
                            job_id,
                            format!("failed binding assemble IPC barrier: {err:#}"),
                        )
                        .await;
                        return;
                    }
                };
                let (decision_tx, decision_rx) = oneshot::channel::<BarrierDecision>();
                let barrier_task = tokio::spawn(async move {
                    let _ = barrier.wait_and_respond(decision_rx).await;
                });
                let decision_slot = Arc::new(Mutex::new(Some(decision_tx)));

                let (mb_rx, mb_guard) = assemble_mailbox
                    .take()
                    .expect("validated assemble_mailbox presence");
                _assemble_mb_guard = Some(mb_guard);
                let mailbox_collector = tokio::spawn(run_assemble_mailbox_collector(
                    mb_rx,
                    spec.shard_total,
                    dir,
                    Arc::clone(&cas_pool),
                    Arc::clone(&sandbox_mgr),
                    Arc::clone(&decision_slot),
                ));

                let (exec_cancel_tx, exec_cancel_rx) = oneshot::channel::<()>();
                let decision_slot_cancel = Arc::clone(&decision_slot);
                let cancel_bridge = tokio::spawn(async move {
                    if cancel_rx.await.is_ok() {
                        send_barrier_decision(
                            &decision_slot_cancel,
                            BarrierDecision::Abort("job cancelled".to_string()),
                        );
                        let _ = exec_cancel_tx.send(());
                    }
                });

                assemble_tasks = Some(AssembleTasksGuard::new(
                    cancel_bridge,
                    mailbox_collector,
                    barrier_task,
                ));

                (
                    Some(ShardExecutionConfig {
                        plugin_path: plugin,
                        shard_index: spec.shard_index,
                        shard_total: spec.shard_total,
                        inject_lto_off: spec.inject_lto_off,
                        sentinel_path,
                        remap_overrides: Vec::new(),
                        collect_env_deps: false,
                        role: ShardExecutionRole::Assemble {
                            shard_dir: shard_dir_path,
                            ipc_socket_path,
                        },
                    }),
                    exec_cancel_rx,
                )
            }
        }
    } else {
        (None, cancel_rx)
    };

    let mut _bc_mb_guard: Option<BitcodeMailboxGuard> = None;
    let (bitcode_shard, bc_emit_forwarder) = if let Some(bc_spec) = validated_bitcode {
        let Some(llvm_lib_path) = matched_llvm_lib_path else {
            if let Some(lease) = lease {
                lease.release_abnormal();
            }
            if let Some(handle) = forwarder_task {
                handle.abort();
                let _ = handle.await;
            }
            remove_cancel(&active_cancels, &job_id);
            send_job_error(
                &out_tx,
                job_id,
                "matched toolchain missing libLLVM.so for bitcode Shard 0".to_string(),
            )
            .await;
            return;
        };
        let (res_rx, mb_guard) = bitcode_mailbox
            .take()
            .expect("validated bitcode_mailbox presence");
        _bc_mb_guard = Some(mb_guard);
        let (emit_tx, mut emit_rx) = mpsc::unbounded_channel::<BitcodeCguEmit>();
        let out_tx_c = out_tx.clone();
        let mut extra = if semaphore_permits > 1 {
            permit.split((semaphore_permits - 1) as usize)
        } else {
            None
        };
        let forwarder = tokio::spawn(async move {
            while let Some(emit) = emit_rx.recv().await {
                if out_tx_c
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::BitcodeCguEmit(emit)),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                drop(extra.take());
            }
        });
        (
            Some(BitcodeShardExecutionConfig {
                parent_job_id: job_id.clone(),
                target_triple: req.target_triple.clone(),
                llvm_lib_path,
                llvm_ar_bin: llvm_ar_bin.clone(),
                codegen_spec: bc_spec.codegen_spec,
                explicit_codegen_units: bc_spec.explicit_codegen_units,
                emit_tx,
                result_rx: res_rx,
            }),
            Some(forwarder),
        )
    } else {
        (None, None)
    };

    let (slot_control_tx, slot_control_task, mut fallback_resident_permit) = if is_sandboxed
        && ((effective_cpu_slots >= 2 && !is_sharded && codegen_slot_cap > 1)
            || link_mode == LinkMode::ClientVirtualSysroot)
    {
        let extra_permits =
            if !is_sharded && !(can_pipeline_rmeta && codegen_slot_cap == 1) && semaphore_permits > 1
            {
                permit.split((semaphore_permits - 1) as usize)
            } else {
                None
            };
        let (tx, handle) = spawn_slot_control_task(
            job_id.clone(),
            permit,
            extra_permits,
            Arc::clone(&semaphore),
            out_tx.clone(),
            slot_grant_mailboxes,
            dtlto_park_mailboxes,
            dtlto_resume_mailboxes,
        );
        (Some(tx), Some(handle), None)
    } else {
        (None, None, Some(permit))
    };

    let dtlto_eligible = link_mode == LinkMode::ClientVirtualSysroot
        && (requires_bundled_rust_lld || is_transparent_dtlto || is_scoped_rlib_dtlto)
        && matched_supports_dtlto_leader
        && crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&req.target_triple.as_str())
        && rustdoc_test.is_none()
        && !is_sharded
        && parsed_llvm_major >= 22;
    let make_grpc_dtlto_bridge = |client: DtltoServiceClient<CoordinatorChannel>| {
        Arc::new(GrpcDtltoHostBridge {
            out_tx: out_tx.clone(),
            dtlto_client: client,
            cas_pool: Arc::clone(&cas_pool),
            sandbox_mgr: Arc::clone(&sandbox_mgr),
            batch_mailboxes: dtlto_batch_mailboxes.clone(),
            active_rxs: Mutex::new(HashMap::new()),
            pending_s3_upload_plans: Arc::new(Mutex::new(HashMap::new())),
        })
    };
    let (kvm_dtlto_enabled, kvm_dtlto_bridge, dtlto_config) = if let Some(ref kvm) = kvm_ctx {
        if dtlto_eligible
            && kvm.guest_caps.supports_dtlto_leader
            && let Some(client) = dtlto_client
        {
            let bridge: Arc<dyn HostGuestDtltoBridge> = make_grpc_dtlto_bridge(client);
            (true, Some(bridge), None)
        } else {
            (false, None, None)
        }
    } else if matches!(resolved_sandbox_mode, WorkerSandboxMode::LinuxNs { .. })
        && dtlto_eligible
        && let Some(client) = dtlto_client
    {
        let local_clang_bin = local_clang_bin_for_target;
        let bridge: Arc<dyn DtltoHostBridge> = make_grpc_dtlto_bridge(client);
        (
            false,
            None,
            Some(DtltoLinkLeaderConfig {
                llvm_major: parsed_llvm_major,
                target_triple: req.target_triple.clone(),
                tenant_id: tenant_id.clone(),
                bridge,
                local_clang_bin,
                work_dir: sandbox_mgr.work_dir.clone(),
                transparent_dtlto: is_transparent_dtlto && !requires_bundled_rust_lld,
                scoped_rlib_dtlto: is_scoped_rlib_dtlto && !requires_bundled_rust_lld,
                rlib_unpack_cache: Some(Arc::clone(&sandbox_mgr.rlib_unpack_cache)),
                prelink_cache: Some(Arc::clone(&sandbox_mgr.thinlto_prelink_cache)),
                cas: Some(Arc::clone(&sandbox_mgr.cas)),
                mold_bin: discover_system_mold_bin(),
                input_rlib_digests: Arc::new(linux_ns_input_rlib_digests),
            }),
        )
    } else {
        (false, None, None)
    };
    let dtlto_disabled = if kvm_ctx.is_some() {
        !kvm_dtlto_enabled
    } else {
        dtlto_config.is_none()
    };

    let normalized_args =
        ensure_worker_target_arg(req.normalized_args, &tc_host_triple, &req.target_triple);
    let start = Instant::now();
    let outcome = if let Some(ref kvm) = kvm_ctx {
        let (bitcode_emit_tx, bitcode_result_rx) = match bitcode_shard {
            Some(bc) => (Some(bc.emit_tx), Some(bc.result_rx)),
            None => (None, None),
        };
        let driver = if requires_clippy {
            GuestRustDriver::ClippyDriver
        } else {
            GuestRustDriver::Rustc
        };
        let params = KvmRustcJobParams {
            job_id: job_id.clone(),
            tenant_id,
            erofs_toolchain_hash: erofs_toolchain_hash
                .expect("erofs_toolchain_hash must be present in kvm-microvm mode"),
            driver,
            normalized_args,
            normalized_env: req.normalized_env,
            input_manifest,
            link_mode,
            target_triple: req.target_triple,
            host_triple: tc_host_triple,
            rustc_release: req.rustc_release,
            parallel_frontend_threads: effective_parallel_frontend_threads,
            effective_cpu_slots,
            min_memory_bytes: requested_min_memory_bytes,
            can_pipeline_rmeta,
            bitcode_shard_spec: raw_bitcode_shard_spec,
            guest_glibc: glibc_version,
            host_cas: Arc::clone(&sandbox_mgr.cas),
            input_pins: kvm_input_pins,
            uploader,
            pipelined_tx,
            bitcode_emit_tx,
            bitcode_result_rx,
            slot_control_tx,
            timeout: job_timeout,
            real_ws_manifest_root: req.real_ws_manifest_root,
            thinlto_mode: req.thinlto_mode,
            dtlto_enabled: kvm_dtlto_enabled,
            dtlto_llvm_major: parsed_llvm_major,
            dtlto_bridge: kvm_dtlto_bridge,
        };
        crate::worker::vm_exec::execute_rustc_job_in_vm(&kvm.pool, params, exec_cancel_rx).await
    } else {
        let sandbox = sandbox.expect("sandbox must be materialized in non-KVM mode");
        executor
            .execute(
                ExecutionContext {
                    job_id: job_id.clone(),
                    rustc_bin: driver_exec_bin,
                    sandbox,
                    normalized_args,
                    normalized_env: req.normalized_env,
                    timeout: job_timeout,
                    jobserver_fifo: lease.as_ref().map(|l| l.fifo_path().to_path_buf()),
                    pipelined_tx,
                    shard_execution,
                    link_mode,
                    worker_glibc: glibc_version,
                    sysroot_lld: if link_mode == LinkMode::ClientVirtualSysroot {
                        matched_lld_bin.zip(driver_bin).map(|(lld_bin, driver_bin)| {
                            crate::worker::executor::SysrootLldConfig {
                                lld_bin,
                                driver_bin,
                                target_triple: req.target_triple.clone(),
                                dsymutil_bin: if requires_darwin_dsymutil {
                                    dsymutil_bin.clone()
                                } else {
                                    None
                                },
                            }
                        })
                    } else {
                        None
                    },
                    bitcode_shard,
                    parallel_frontend_threads: effective_parallel_frontend_threads,
                    cpu_slots: effective_cpu_slots,
                    min_memory_bytes: requested_min_memory_bytes,
                    slot_control_tx,
                    rustdoc_test,
                    dtlto_config,
                    real_ws_manifest_root: (!req.real_ws_manifest_root.is_empty())
                        .then_some(req.real_ws_manifest_root),
                },
                exec_cancel_rx,
                uploader,
            )
            .await
    };
    let duration_ms = start.elapsed().as_millis() as u64;

    let _held_permits = if let Some(handle) = slot_control_task {
        handle.await.ok()
    } else {
        Some((fallback_resident_permit.take(), None))
    };

    if let Some(handle) = bc_emit_forwarder {
        handle.abort();
        let _ = handle.await;
    }
    drop(_bc_mb_guard);

    if let Some(guard) = assemble_tasks.take() {
        guard.abort_and_await().await;
    }
    drop(shard_dir_guard);
    drop(_assemble_mb_guard);

    match &outcome {
        ExecutionOutcome::Completed { result, .. } if result.exit_code == 101 => {
            if let Some(lease) = lease {
                lease.release_abnormal();
            }
            if let Some(handle) = forwarder_task {
                let _ = handle.await;
            }
        }
        ExecutionOutcome::Completed { .. }
        | ExecutionOutcome::ShardCompleted { .. }
        | ExecutionOutcome::LinkFallback { .. } => {
            if let Some(lease) = lease {
                lease.release_normal();
            }
            if let Some(handle) = forwarder_task {
                let _ = handle.await;
            }
        }
        ExecutionOutcome::ExecutionError(_) => {
            if let Some(lease) = lease {
                lease.release_abnormal();
            }
            if let Some(handle) = forwarder_task {
                handle.abort();
                let _ = handle.await;
            }
        }
    }

    let removed_cancel = remove_cancel(&active_cancels, &job_id);

    if let Some(shard_index) = shard_role_index {
        match outcome {
            ExecutionOutcome::ShardCompleted {
                all_cgu_names,
                artifacts,
                inline_outputs,
                env_dep_lines,
            } => {
                let _ = out_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::ShardCompleted(ShardCompleted {
                            job_id,
                            shard_index,
                            all_cgu_names,
                            artifacts,
                            inline_outputs,
                            duration_ms,
                            env_dep_lines,
                        })),
                    })
                    .await;
            }
            ExecutionOutcome::Completed { result, .. } => {
                if result.exit_code != 0 {
                    let _ = out_tx
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::ShardCompileError(
                                ShardCompileError {
                                    job_id,
                                    shard_index,
                                    exit_code: result.exit_code,
                                    stdout: result.stdout,
                                    stderr: result.stderr,
                                },
                            )),
                        })
                        .await;
                } else {
                    send_job_error(
                        &out_tx,
                        job_id,
                        "SHARD role unexpectedly returned Completed with exit_code 0".to_string(),
                    )
                    .await;
                }
            }
            ExecutionOutcome::ExecutionError(reason) => {
                send_job_error(&out_tx, job_id, reason).await;
            }
            ExecutionOutcome::LinkFallback { reason, .. } => {
                send_job_error(
                    &out_tx,
                    job_id,
                    format!("unexpected LinkFallback for SHARD job: {reason}"),
                )
                .await;
            }
        }
    } else {
        match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                dtlto_fallback,
                dtlto_telemetry,
            } => {
                if !is_sharded {
                    update_speed_score_completed(&speed_score, base_score);
                }
                let succeeded = result.exit_code == 0;
                let binary_delta = if succeeded {
                    grpc_uploader.take_binary_delta()
                } else {
                    None
                };
                let _ = out_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                            job_id,
                            result: Some(result),
                            duration_ms,
                            inline_outputs,
                            dtlto_telemetry,
                            dtlto_fallback: dtlto_fallback
                                || (is_transparent_dtlto && dtlto_disabled),
                            binary_delta,
                        })),
                    })
                    .await;
                if succeeded {
                    if let Some((pctx, pinned_rlibs)) =
                        grpc_uploader.take_produced_rlibs_for_prewarm()
                    {
                        tokio::task::spawn_blocking(move || {
                            let split_tools = crate::worker::clang::discover_llvm_split_tools(
                                pctx.llvm_major,
                                pctx.local_clang_bin.as_deref(),
                            );
                            let split_llvm_major =
                                split_tools.as_ref().map_or(0, |t| t.llvm_major);
                            let split_uniquified = split_tools
                                .as_ref()
                                .is_some_and(|t| t.llvm_major > 0 && t.libllvm_path.is_some());
                            for (pin, cas_path, digest) in pinned_rlibs {
                                pctx.prewarmer.try_enqueue(
                                    crate::worker::rlib_unpack::ProactiveRlibUnpackJob {
                                        rlib_path: cas_path,
                                        key: crate::worker::rlib_unpack::RlibUnpackCacheKey {
                                            rlib_digest: digest,
                                            extract_embedded_llvmbc: pctx.extract_embedded_llvmbc,
                                            split_llvm_major,
                                            split_uniquified,
                                        },
                                        max_rlib_extract_bytes:
                                            crate::worker::rlib_unpack::DEFAULT_MAX_DTLTO_STAGED_BYTES,
                                        split_tools: split_tools.clone(),
                                        _cas_pin: pin,
                                    },
                                );
                            }
                        });
                    }
                } else {
                    let _ = grpc_uploader.take_produced_rlibs_for_prewarm();
                }
            }
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                let _ = out_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::JobLinkFallback(
                            JobLinkFallback {
                                job_id,
                                reason,
                                missing_native_libs,
                            },
                        )),
                    })
                    .await;
            }
            ExecutionOutcome::ExecutionError(reason) => {
                if !is_sharded {
                    let was_cancelled = !removed_cancel || reason.contains("cancelled");
                    if !was_cancelled {
                        update_speed_score_error(&speed_score);
                    }
                }
                send_job_error(&out_tx, job_id, reason).await;
            }
            ExecutionOutcome::ShardCompleted { .. } => {
                send_job_error(
                    &out_tx,
                    job_id,
                    "unexpected ShardCompleted outcome for non-SHARD job".to_string(),
                )
                .await;
            }
        }
    }
}

fn remove_cancel(
    active_cancels: &Mutex<HashMap<String, oneshot::Sender<()>>>,
    job_id: &str,
) -> bool {
    active_cancels
        .lock()
        .expect("active_cancels mutex poisoned")
        .remove(job_id)
        .is_some()
}

async fn send_job_error(
    out_tx: &mpsc::Sender<WorkerToCoordinator>,
    job_id: String,
    reason: String,
) {
    let _ = out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobError(
                JobExecutionError { job_id, reason },
            )),
        })
        .await;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MatchedToolchain {
    rustc_bin: PathBuf,
    clippy_bin: Option<PathBuf>,
    rustdoc_bin: Option<PathBuf>,
    host_triple: String,
    cgu_plugin_path: Option<PathBuf>,
    lld_bin: Option<PathBuf>,
    llvm_lib_path: Option<PathBuf>,
    parallel_frontend_supported: bool,
    supports_dtlto_leader: bool,
    rustup_toolchain_name: Option<String>,
}

#[cfg(test)]
fn find_matching_toolchain(
    toolchains: &[DiscoveredToolchain],
    req: &ExecuteRequest,
    require_cgu_plugin: bool,
) -> Option<MatchedToolchain> {
    find_matching_toolchain_with_mode(toolchains, req, require_cgu_plugin, false)
        .map(|(matched, _)| matched)
}

fn find_matching_toolchain_with_mode(
    toolchains: &[DiscoveredToolchain],
    req: &ExecuteRequest,
    require_cgu_plugin: bool,
    is_microvm: bool,
) -> Option<(MatchedToolchain, String)> {
    find_matching_toolchain_inner(toolchains, req, require_cgu_plugin, None, is_microvm)
}

#[cfg(test)]
fn find_matching_toolchain_for_bitcode_shard0(
    toolchains: &[DiscoveredToolchain],
    req: &ExecuteRequest,
    target_arch: &str,
) -> Option<MatchedToolchain> {
    find_matching_toolchain_for_bitcode_shard0_with_mode(toolchains, req, target_arch, false)
        .map(|(matched, _)| matched)
}

fn find_matching_toolchain_for_bitcode_shard0_with_mode(
    toolchains: &[DiscoveredToolchain],
    req: &ExecuteRequest,
    target_arch: &str,
    is_microvm: bool,
) -> Option<(MatchedToolchain, String)> {
    if target_arch.is_empty()
        || req.rustc_commit_hash.is_empty()
        || req.rustc_commit_hash == "unknown"
        || req.llvm_version.is_empty()
        || req.llvm_version == "unknown"
    {
        return None;
    }
    find_matching_toolchain_inner(toolchains, req, false, Some(target_arch), is_microvm)
}

fn find_matching_toolchain_inner(
    toolchains: &[DiscoveredToolchain],
    req: &ExecuteRequest,
    require_cgu_plugin: bool,
    require_bitcode_target_arch: Option<&str>,
    is_microvm: bool,
) -> Option<(MatchedToolchain, String)> {
    if req.rustc_commit_hash == "unknown" {
        return None;
    }
    if require_bitcode_target_arch.is_some_and(str::is_empty) {
        return None;
    }
    let (require_native_host, requires_host_abi, require_lld) =
        match LinkMode::try_from(req.link_mode) {
            Ok(LinkMode::None) => (false, request_requires_host_abi(req), false),
            Ok(LinkMode::WorkerNativeLibc) => {
                if req.target_triple != req.host_triple {
                    return None;
                }
                (true, true, false)
            }
            Ok(LinkMode::ClientVirtualSysroot) => (false, request_requires_host_abi(req), true),
            Ok(LinkMode::SelfContained) => {
                if !crate::worker::toolchain::is_self_contained_wasm_target(&req.target_triple) {
                    return None;
                }
                (false, request_requires_host_abi(req), false)
            }
            Err(_) => return None,
        };
    let require_cranelift = crate::action_key::request_requires_cranelift(req);
    let require_clippy = crate::action_key::request_requires_clippy(req);
    let require_rustdoc = crate::action_key::request_requires_rustdoc(req);
    let require_darwin_lld = crate::worker::toolchain::is_darwin_target(&req.target_triple);
    let require_msvc_lld = crate::worker::toolchain::is_windows_msvc_target(&req.target_triple);
    let require_bundled_rust_lld = crate::action_key::request_requires_bundled_rust_lld(req);
    let require_dtlto_leader = crate::action_key::request_requires_dtlto_leader(req);
    let matches = |tc: &&DiscoveredToolchain, require_host: bool| -> bool {
        tc.info.rustc_release == req.rustc_release
            && tc.info.commit_hash == req.rustc_commit_hash
            && (!require_host || tc.info.host_triple == req.host_triple)
            && (!require_native_host || tc.info.host_triple == req.target_triple)
            && tc.info.llvm_version == req.llvm_version
            && tc
                .info
                .target_triples
                .iter()
                .any(|t| t == &req.target_triple)
            && (!require_cranelift || tc.info.cranelift_supported)
            && (!require_clippy
                || (tc.info.clippy_supported
                    && tc.clippy_bin.as_ref().is_some_and(|p| p.is_file())))
            && (!require_rustdoc
                || (tc.info.rustdoc_supported
                    && tc.rustdoc_bin.as_ref().is_some_and(|p| p.is_file())))
            && (!require_cgu_plugin || tc.cgu_plugin_path.as_ref().is_some_and(|p| p.is_file()))
            && (!require_lld
                || if require_dtlto_leader {
                    !require_darwin_lld
                        && !require_msvc_lld
                        && crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS
                            .contains(&req.target_triple.as_str())
                        && tc.info.supports_dtlto_leader
                        && tc.info.supports_bundled_rust_lld
                        && (is_microvm
                            || tc.lld_bin.as_ref().is_some_and(|p| {
                                tc.sysroot().is_some_and(|s| {
                                    crate::worker::toolchain::is_lld_bin_inside_sysroot(p, s)
                                })
                            }))
                } else if require_darwin_lld {
                    !require_bundled_rust_lld
                        && tc.info.supports_darwin_lld_linking
                        && (is_microvm
                            || tc.darwin_lld_bin.as_ref().is_some_and(|p| p.is_file()))
                } else if require_msvc_lld {
                    !require_bundled_rust_lld
                        && tc.info.supports_msvc_lld_linking
                        && (is_microvm || tc.msvc_lld_bin.as_ref().is_some_and(|p| p.is_file()))
                } else if require_bundled_rust_lld {
                    tc.info.supports_bundled_rust_lld
                        && (is_microvm
                            || tc.lld_bin.as_ref().is_some_and(|p| {
                                tc.sysroot().is_some_and(|s| {
                                    crate::worker::toolchain::is_lld_bin_inside_sysroot(p, s)
                                })
                            }))
                } else {
                    tc.info.supports_sysroot_lld_linking
                        && (is_microvm || tc.lld_bin.as_ref().is_some_and(|p| p.is_file()))
                })
            && match require_bitcode_target_arch {
                Some(arch) => {
                    tc.info.bitcode_sharding_supported
                        && tc.info.llvm_targets.iter().any(|t| t == arch)
                        && tc.llvm_lib_path.as_ref().is_some_and(|p| p.is_file())
                }
                None => true,
            }
    };
    // Prefer exact host match when present; fall back to cross-host match when !requires_host_abi.
    toolchains
        .iter()
        .find(|tc| matches(tc, true))
        .or_else(|| {
            if requires_host_abi {
                None
            } else {
                toolchains.iter().find(|tc| matches(tc, false))
            }
        })
        .map(|tc| {
            (
                MatchedToolchain {
                    rustc_bin: tc.rustc_bin.clone(),
                    clippy_bin: tc.clippy_bin.clone(),
                    rustdoc_bin: tc.rustdoc_bin.clone(),
                    host_triple: tc.info.host_triple.clone(),
                    cgu_plugin_path: tc.cgu_plugin_path.clone(),
                    lld_bin: if require_lld && require_darwin_lld {
                        tc.darwin_lld_bin.clone()
                    } else if require_lld && require_msvc_lld {
                        tc.msvc_lld_bin.clone()
                    } else {
                        tc.lld_bin.clone()
                    },
                    llvm_lib_path: tc.llvm_lib_path.clone(),
                    parallel_frontend_supported: tc.info.parallel_frontend_supported,
                    supports_dtlto_leader: tc.info.supports_dtlto_leader,
                    rustup_toolchain_name: tc.rustup_toolchain_name.clone(),
                },
                canonical_toolchain_key(tc),
            )
        })
}

#[cfg(test)]
fn find_llvm_lib_for_bitcode_task(
    toolchains: &[DiscoveredToolchain],
    commit_hash: &str,
    llvm_version: &str,
    target_arch: &str,
) -> Option<(PathBuf, Option<String>)> {
    find_llvm_lib_and_key_for_bitcode_task(toolchains, commit_hash, llvm_version, target_arch)
        .map(|(path, rustup_name, _)| (path, rustup_name))
}

fn find_llvm_lib_and_key_for_bitcode_task(
    toolchains: &[DiscoveredToolchain],
    commit_hash: &str,
    llvm_version: &str,
    target_arch: &str,
) -> Option<(PathBuf, Option<String>, String)> {
    if commit_hash.is_empty()
        || commit_hash == "unknown"
        || llvm_version.is_empty()
        || llvm_version == "unknown"
        || target_arch.is_empty()
    {
        return None;
    }
    toolchains.iter().find_map(|tc| {
        if tc.info.bitcode_sharding_supported
            && tc.info.commit_hash == commit_hash
            && tc.info.llvm_version == llvm_version
            && tc.info.llvm_targets.iter().any(|t| t == target_arch)
        {
            tc.llvm_lib_path
                .as_ref()
                .filter(|p| p.is_file())
                .cloned()
                .map(|p| {
                    (
                        p,
                        tc.rustup_toolchain_name.clone(),
                        canonical_toolchain_key(tc),
                    )
                })
        } else {
            None
        }
    })
}

fn ensure_worker_target_arg(
    normalized_args: Vec<String>,
    worker_host_triple: &str,
    target_triple: &str,
) -> Vec<String> {
    if worker_host_triple == target_triple || target_triple.is_empty() {
        return normalized_args;
    }
    let has_target_arg = normalized_args
        .iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--target" || arg.starts_with("--target="));
    if has_target_arg {
        return normalized_args;
    }
    let mut out = Vec::with_capacity(normalized_args.len() + 2);
    out.push("--target".to_string());
    out.push(target_triple.to_string());
    out.extend(normalized_args);
    out
}

const CAS_PIN_GRACE: Duration = Duration::from_secs(60);

struct InFlightDownloadGuard {
    map: InFlightDownloadMap,
    key: CasBlobKey,
    tx: Option<tokio::sync::watch::Sender<Option<Result<(), String>>>>,
}

impl InFlightDownloadGuard {
    fn complete(mut self, res: Result<(), String>) {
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

impl Drop for InFlightDownloadGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            {
                let mut guard = self
                    .map
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.remove(&self.key);
            }
            let _ = tx.send(Some(Err("download task aborted".to_string())));
        }
    }
}

struct InFlightTreeDownloadGuard {
    map: InFlightTreeDownloadMap,
    digest: String,
    tx: Option<tokio::sync::watch::Sender<Option<Result<(), String>>>>,
}

impl InFlightTreeDownloadGuard {
    fn complete(mut self, res: Result<(), String>) {
        {
            let mut guard = self
                .map
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(&self.digest);
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(res));
        }
    }
}

impl Drop for InFlightTreeDownloadGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            {
                let mut guard = self
                    .map
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.remove(&self.digest);
            }
            let _ = tx.send(Some(Err("download task aborted".to_string())));
        }
    }
}

struct OwnedDigestTarget {
    digest: String,
    regular_guards: Vec<(CasBlobKey, InFlightDownloadGuard)>,
    tree_guard: Option<InFlightTreeDownloadGuard>,
}

impl OwnedDigestTarget {
    fn complete_all(self, res: Result<(), String>) {
        for (_key, guard) in self.regular_guards {
            guard.complete(res.clone());
        }
        if let Some(guard) = self.tree_guard {
            guard.complete(res);
        }
    }
}

enum BatchBlobSink {
    SingleWriter(Box<CasWriter>),
    MultiWriters(Vec<CasWriter>),
    TreeBuffer { buf: Vec<u8> },
}

struct InlineIngestSummary {
    regular_pins: Vec<PinGuard>,
    tree_pins: Vec<TreePinGuard>,
    missing_regular: Vec<CasBlobKey>,
    missing_trees: Vec<String>,
    ingested_regular: bool,
}

struct ActiveBatchBlob {
    target: OwnedDigestTarget,
    expected_total: u64,
    expected_offset: u64,
    chunk_idx: usize,
    sink: BatchBlobSink,
}

async fn ensure_blob_in_cas_singleflight(
    cas_pool: &Arc<WorkerCasPool>,
    cas: &Arc<CasStore>,
    key: &CasBlobKey,
) -> anyhow::Result<PinGuard> {
    if let Ok(pin) = cas.pin(key, CAS_PIN_GRACE) {
        return Ok(pin);
    }

    let (mut rx, spawn_tx) = {
        let mut map = cas_pool
            .in_flight_downloads
            .lock()
            .expect("in_flight_downloads mutex poisoned");
        if let Ok(pin) = cas.pin(key, CAS_PIN_GRACE) {
            return Ok(pin);
        }
        if let Some(existing_rx) = map.get(key) {
            (existing_rx.clone(), None)
        } else {
            let (tx, rx) = tokio::sync::watch::channel::<Option<Result<(), String>>>(None);
            map.insert(key.clone(), rx.clone());
            (rx, Some(tx))
        }
    };

    if let Some(tx) = spawn_tx {
        let pool_clone = Arc::clone(cas_pool);
        let cas_clone = Arc::clone(cas);
        let key_clone = key.clone();
        let mut pool_shutdown_rx = pool_clone.subscribe_shutdown();
        let guard = InFlightDownloadGuard {
            map: Arc::clone(&pool_clone.in_flight_downloads),
            key: key_clone.clone(),
            tx: Some(tx),
        };
        if *pool_shutdown_rx.borrow() {
            guard.complete(Err("worker CAS pool shutting down".to_string()));
            return Err(anyhow::anyhow!("worker CAS pool shutting down"));
        }
        tokio::spawn(async move {
            let run_fut = async move {
                let Ok(_permit) = pool_clone.download_sem.clone().acquire_owned().await else {
                    guard.complete(Err("worker CAS download semaphore closed".to_string()));
                    return;
                };
                if let Ok(_pin) = cas_clone.pin(&key_clone, CAS_PIN_GRACE) {
                    guard.complete(Ok(()));
                    return;
                }
                let client = pool_clone.next_client();
                let res = download_blob_into_cas(client, &cas_clone, &key_clone)
                    .await
                    .map_err(|e| format!("{e:#}"));
                guard.complete(res);
            };
            tokio::select! {
                biased;
                _ = pool_shutdown_rx.wait_for(|v| *v) => {}
                _ = run_fut => {}
            }
        });
    }

    loop {
        if let Some(ref outcome) = *rx.borrow_and_update() {
            match outcome {
                Ok(()) => return cas.pin(key, CAS_PIN_GRACE).map_err(Into::into),
                Err(msg) => anyhow::bail!("{msg}"),
            }
        }
        if rx.changed().await.is_err() {
            anyhow::bail!(
                "singleflight download channel closed unexpectedly for {}",
                key.digest
            );
        }
    }
}

#[cfg(test)]
async fn pull_missing_inputs(
    cas_client: &CasServiceClient<CoordinatorChannel>,
    cas: &Arc<CasStore>,
    tree_cache: &Arc<WorkerTreeCache>,
    manifest: &[InputFile],
    inline_inputs: &[InlineBlob],
) -> anyhow::Result<(Vec<PinGuard>, Vec<TreePinGuard>)> {
    let pool = Arc::new(WorkerCasPool::from_single(cas_client.clone()));
    pull_missing_inputs_with_pool(&pool, cas, tree_cache, manifest, inline_inputs).await
}

#[cfg(test)]
async fn pull_missing_inputs_with_pool(
    cas_pool: &Arc<WorkerCasPool>,
    cas: &Arc<CasStore>,
    tree_cache: &Arc<WorkerTreeCache>,
    manifest: &[InputFile],
    inline_inputs: &[InlineBlob],
) -> anyhow::Result<(Vec<PinGuard>, Vec<TreePinGuard>)> {
    pull_missing_inputs_with_pool_opts(cas_pool, cas, tree_cache, manifest, inline_inputs, false)
        .await
}

struct InFlightDtltoPackGuard {
    map: InFlightDtltoPackMap,
    key: (String, String),
    tx: Option<tokio::sync::watch::Sender<Option<Result<(), String>>>>,
}

impl InFlightDtltoPackGuard {
    fn complete(mut self, res: Result<(), String>) {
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

impl Drop for InFlightDtltoPackGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            {
                let mut guard = self
                    .map
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.remove(&self.key);
            }
            let _ = tx.send(Some(Err("DTLTO S3 download task aborted".to_string())));
        }
    }
}

struct CasChunkWriter(CasWriter);

impl std::io::Write for CasChunkWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .write_chunk(buf)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn completed_pack_is_satisfied(
    completed_dtlto_packs: &Mutex<CompletedDtltoPackCache>,
    completed_key: &CompletedDtltoPackKey,
    missing_digests: &HashSet<String>,
    cas: &Arc<CasStore>,
) -> bool {
    let needed_opt = {
        let cache = completed_dtlto_packs
            .lock()
            .expect("completed_dtlto_packs mutex poisoned");
        cache.get(completed_key).map(|members| {
            missing_digests
                .iter()
                .filter(|d| members.contains(*d))
                .cloned()
                .collect::<Vec<String>>()
        })
    };
    let Some(needed) = needed_opt else {
        return false;
    };
    for digest in needed {
        if cas
            .pin(&CasBlobKey::new(&digest, false), CAS_PIN_GRACE)
            .is_err()
        {
            completed_dtlto_packs
                .lock()
                .expect("completed_dtlto_packs mutex poisoned")
                .remove(completed_key);
            return false;
        }
    }
    true
}

async fn ensure_dtlto_s3_plan_downloaded(
    cas_pool: &Arc<WorkerCasPool>,
    cas: &Arc<CasStore>,
    batch_id: &str,
    plan: &DtltoS3DownloadPlan,
    missing_digests: &Arc<HashSet<String>>,
) -> anyhow::Result<()> {
    let _ = validate_presigned_url(&plan.presigned_get_url)?;
    if plan.is_pack {
        anyhow::ensure!(
            crate::dtlto_validate::is_valid_blake3_hex(&plan.pack_manifest_digest),
            "invalid pack_manifest_digest {:?}",
            plan.pack_manifest_digest
        );
    } else {
        anyhow::ensure!(
            plan.member_digests.len() == 1
                && crate::dtlto_validate::is_valid_blake3_hex(&plan.member_digests[0]),
            "invalid standalone DtltoS3DownloadPlan member_digests"
        );
        anyhow::ensure!(
            plan.raw_size <= crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES,
            "DtltoS3DownloadPlan raw_size ({}) exceeds max ({})",
            plan.raw_size,
            crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES
        );
    }

    let in_flight_key = (batch_id.to_string(), plan.item_id.clone());
    let completed_key = (
        batch_id.to_string(),
        plan.item_id.clone(),
        plan.pack_manifest_digest.clone(),
    );

    let (mut rx, spawn_tx) = {
        let mut map = cas_pool
            .in_flight_dtlto_packs
            .lock()
            .expect("in_flight_dtlto_packs mutex poisoned");
        if let Some(existing_rx) = map.get(&in_flight_key) {
            (existing_rx.clone(), None)
        } else if plan.is_pack {
            // Re-check completed_dtlto_packs under in_flight_dtlto_packs lock to close any TOCTOU
            // window if a pack finished unpacking between Step 2 and Step 3.
            if completed_pack_is_satisfied(
                &cas_pool.completed_dtlto_packs,
                &completed_key,
                missing_digests,
                cas,
            ) {
                return Ok(());
            }
            let (tx, rx) = tokio::sync::watch::channel::<Option<Result<(), String>>>(None);
            map.insert(in_flight_key.clone(), rx.clone());
            (rx, Some(tx))
        } else {
            let key = CasBlobKey::new(&plan.member_digests[0], false);
            if cas.pin(&key, CAS_PIN_GRACE).is_ok() {
                return Ok(());
            }
            let (tx, rx) = tokio::sync::watch::channel::<Option<Result<(), String>>>(None);
            map.insert(in_flight_key.clone(), rx.clone());
            (rx, Some(tx))
        }
    };

    if let Some(tx) = spawn_tx {
        let pool_clone = Arc::clone(cas_pool);
        let cas_clone = Arc::clone(cas);
        let mut pool_shutdown_rx = pool_clone.subscribe_shutdown();
        let guard = InFlightDtltoPackGuard {
            map: Arc::clone(&pool_clone.in_flight_dtlto_packs),
            key: in_flight_key,
            tx: Some(tx),
        };
        if *pool_shutdown_rx.borrow() {
            guard.complete(Err("worker CAS pool shutting down".to_string()));
            anyhow::bail!("worker CAS pool shutting down");
        }
        let plan_c = plan.clone();
        let missing_c = Arc::clone(missing_digests);
        tokio::spawn(async move {
            let run_fut = async move {
                let Ok(_permit) = pool_clone.download_sem.clone().acquire_owned().await else {
                    guard.complete(Err("worker CAS download semaphore closed".to_string()));
                    return;
                };
                if plan_c.is_pack {
                    if completed_pack_is_satisfied(
                        &pool_clone.completed_dtlto_packs,
                        &completed_key,
                        &missing_c,
                        &cas_clone,
                    ) {
                        guard.complete(Ok(()));
                        return;
                    }
                    let manifest_c = plan_c.pack_manifest_digest.clone();
                    let cas_for_decode = Arc::clone(&cas_clone);
                    let res = stream_presigned_get_to_blocking(
                        &pool_clone.http_client,
                        &plan_c.presigned_get_url,
                        pool_clone.subscribe_shutdown(),
                        None,
                        move |reader| {
                            crate::dtlto_pack::decode_dtlto_pack_zstd_into_cas(
                                reader,
                                &manifest_c,
                                &cas_for_decode,
                                CAS_PIN_GRACE,
                            )
                        },
                    )
                    .await;
                    match res {
                        Ok(decoded) => {
                            let member_set: HashSet<String> =
                                decoded.into_iter().map(|(d, _pin)| d).collect();
                            pool_clone
                                .completed_dtlto_packs
                                .lock()
                                .expect("completed_dtlto_packs mutex poisoned")
                                .insert(completed_key, member_set);
                            guard.complete(Ok(()));
                        }
                        Err(err) => {
                            guard.complete(Err(format!("{err:#}")));
                        }
                    }
                } else {
                    let digest = plan_c.member_digests[0].clone();
                    let expected_raw_size = plan_c.raw_size;
                    if cas_clone
                        .pin(&CasBlobKey::new(&digest, false), CAS_PIN_GRACE)
                        .is_ok()
                    {
                        guard.complete(Ok(()));
                        return;
                    }
                    let digest_c = digest.clone();
                    let cas_for_write = Arc::clone(&cas_clone);
                    let res = stream_presigned_get_to_blocking(
                        &pool_clone.http_client,
                        &plan_c.presigned_get_url,
                        pool_clone.subscribe_shutdown(),
                        None,
                        move |reader| {
                            let writer = cas_for_write.begin_write(digest_c.clone(), false)?;
                            let mut sink = CasChunkWriter(writer);
                            stream_zstd_exact(
                                reader,
                                expected_raw_size,
                                &format!("DTLTO S3 input {digest_c}"),
                                &mut sink,
                            )?;
                            let (_written, _pin) = sink.0.commit_and_pin(CAS_PIN_GRACE)?;
                            Ok(())
                        },
                    )
                    .await
                    .map_err(|e| format!("{e:#}"));
                    guard.complete(res);
                }
            };
            tokio::select! {
                biased;
                _ = pool_shutdown_rx.wait_for(|v| *v) => {}
                _ = run_fut => {}
            }
        });
    }

    loop {
        if let Some(ref outcome) = *rx.borrow_and_update() {
            match outcome {
                Ok(()) => return Ok(()),
                Err(msg) => anyhow::bail!("{msg}"),
            }
        }
        if rx.changed().await.is_err() {
            anyhow::bail!(
                "singleflight DTLTO S3 download channel closed unexpectedly for {}",
                plan.item_id
            );
        }
    }
}

async fn pull_dtlto_task_inputs(
    cas_pool: &Arc<WorkerCasPool>,
    sandbox_mgr: &Arc<SandboxManager>,
    task: &ThinLtoBackendTask,
) -> anyhow::Result<Vec<PinGuard>> {
    let mut seen = HashSet::with_capacity(2 + task.imports.len());
    let mut unique_digests = Vec::with_capacity(2 + task.imports.len());
    for d in std::iter::once(&task.primary_bc_digest)
        .chain(std::iter::once(&task.index_bc_digest))
        .chain(task.imports.iter().map(|i| &i.digest))
    {
        if seen.insert(d.clone()) {
            unique_digests.push(d.clone());
        }
    }

    if task.s3_download_plans.is_empty() {
        return pull_digests_into_cas_singleflight(cas_pool, sandbox_mgr, unique_digests).await;
    }

    let mut pins = Vec::with_capacity(unique_digests.len());
    let mut missing_digests = HashSet::new();
    for d in unique_digests {
        match sandbox_mgr
            .cas
            .pin(&CasBlobKey::new(&d, false), CAS_PIN_GRACE)
        {
            Ok(pin) => pins.push(pin),
            Err(_) => {
                missing_digests.insert(d);
            }
        }
    }
    if missing_digests.is_empty() {
        return Ok(pins);
    }

    let mut needed_plans = Vec::new();
    for plan in &task.s3_download_plans {
        if !plan.is_pack {
            if plan
                .member_digests
                .first()
                .is_some_and(|d| missing_digests.contains(d))
            {
                needed_plans.push(plan.clone());
            }
        } else {
            let completed_key = (
                task.batch_id.clone(),
                plan.item_id.clone(),
                plan.pack_manifest_digest.clone(),
            );
            let skip = {
                let mut cache = cas_pool
                    .completed_dtlto_packs
                    .lock()
                    .expect("completed_dtlto_packs mutex poisoned");
                if let Some(members) = cache.get(&completed_key) {
                    if missing_digests.is_disjoint(members) {
                        true
                    } else {
                        cache.remove(&completed_key);
                        false
                    }
                } else {
                    false
                }
            };
            if !skip {
                needed_plans.push(plan.clone());
            }
        }
    }

    if !needed_plans.is_empty() {
        let missing_arc = Arc::new(missing_digests.clone());
        let sem = Arc::new(Semaphore::new(DTLTO_S3_DOWNLOAD_CONCURRENCY));
        let mut join_set: JoinSet<anyhow::Result<()>> = JoinSet::new();
        for plan in needed_plans {
            let cas_pool_c = Arc::clone(cas_pool);
            let cas_c = Arc::clone(&sandbox_mgr.cas);
            let batch_id_c = task.batch_id.clone();
            let missing_c = Arc::clone(&missing_arc);
            let sem_c = Arc::clone(&sem);
            join_set.spawn(async move {
                let _permit = sem_c
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow::anyhow!("DTLTO S3 download semaphore closed"))?;
                ensure_dtlto_s3_plan_downloaded(
                    &cas_pool_c,
                    &cas_c,
                    &batch_id_c,
                    &plan,
                    &missing_c,
                )
                .await
            });
        }
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    return Err(err);
                }
                Err(err) => {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    anyhow::bail!("DTLTO S3 download task panicked: {err}");
                }
            }
        }
    }

    let mut still_missing = Vec::new();
    for d in missing_digests {
        match sandbox_mgr
            .cas
            .pin(&CasBlobKey::new(&d, false), CAS_PIN_GRACE)
        {
            Ok(pin) => pins.push(pin),
            Err(_) => still_missing.push(d),
        }
    }
    if !still_missing.is_empty() {
        let extra_pins =
            pull_digests_into_cas_singleflight(cas_pool, sandbox_mgr, still_missing).await?;
        pins.extend(extra_pins);
    }

    Ok(pins)
}

async fn pull_digests_into_cas_singleflight(
    cas_pool: &Arc<WorkerCasPool>,
    sandbox_mgr: &Arc<SandboxManager>,
    digests: impl IntoIterator<Item = String>,
) -> anyhow::Result<Vec<PinGuard>> {
    let manifest: Vec<InputFile> = digests
        .into_iter()
        .enumerate()
        .map(|(idx, digest)| InputFile {
            canonical_path: format!("dtlto/{idx}"),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest,
            symlink_target: String::new(),
        })
        .collect();
    if manifest.is_empty() {
        return Ok(Vec::new());
    }
    let (pins, _tree_pins) = pull_missing_inputs_with_pool_opts(
        cas_pool,
        &sandbox_mgr.cas,
        &sandbox_mgr.tree_cache,
        &manifest,
        &[],
        false,
    )
    .await?;
    Ok(pins)
}

async fn pull_missing_inputs_with_pool_opts(
    cas_pool: &Arc<WorkerCasPool>,
    cas: &Arc<CasStore>,
    tree_cache: &Arc<WorkerTreeCache>,
    manifest: &[InputFile],
    inline_inputs: &[InlineBlob],
    store_tree_bundles_as_raw_cas: bool,
) -> anyhow::Result<(Vec<PinGuard>, Vec<TreePinGuard>)> {
    let mut seen_regular = HashSet::new();
    let mut keys = Vec::new();
    let mut seen_trees = HashSet::new();
    let mut tree_digests = Vec::new();
    for entry in manifest {
        let kind = InputKind::try_from(entry.kind)
            .map_err(|_| anyhow::anyhow!("unknown InputKind value: {}", entry.kind))?;
        match kind {
            InputKind::Regular => {
                CasStore::validate_digest(&entry.digest)?;
                let key = CasBlobKey::new(&entry.digest, entry.is_executable);
                if seen_regular.insert(key.clone()) {
                    keys.push(key);
                }
            }
            InputKind::TreeBundle => {
                CasStore::validate_digest(&entry.digest)?;
                if store_tree_bundles_as_raw_cas {
                    let key = CasBlobKey::new(&entry.digest, false);
                    if seen_regular.insert(key.clone()) {
                        keys.push(key);
                    }
                } else if seen_trees.insert(entry.digest.clone()) {
                    tree_digests.push(entry.digest.clone());
                }
            }
            InputKind::Symlink => {}
        }
    }

    let InlineIngestSummary {
        mut regular_pins,
        mut tree_pins,
        missing_regular,
        missing_trees,
        ingested_regular,
    } = if !inline_inputs.is_empty() {
        let cas_clone = Arc::clone(cas);
        let tree_cache_clone = Arc::clone(tree_cache);
        anyhow::ensure!(
            inline_inputs.len() <= MAX_INLINE_INPUT_BLOBS,
            "inline_inputs count {} exceeds MAX_INLINE_INPUT_BLOBS ({MAX_INLINE_INPUT_BLOBS})",
            inline_inputs.len()
        );
        let inline_owned = inline_inputs.to_vec();
        tokio::task::spawn_blocking(move || -> anyhow::Result<InlineIngestSummary> {
            let inline_map: HashMap<String, Vec<u8>> = decode_inline_blobs_bounded(
                inline_owned,
                MAX_INLINE_INPUT_BLOBS,
                MAX_INLINE_INPUT_FILE_BYTES,
                MAX_INLINE_INPUT_TOTAL_BYTES,
            )?
            .into_iter()
            .collect();

            let mut pins = Vec::with_capacity(keys.len());
            let mut missing_keys = Vec::new();
            let mut ingested_reg = false;
            for key in keys {
                if let Some(data) = inline_map.get(&key.digest) {
                    let pin = match cas_clone.pin(&key, CAS_PIN_GRACE) {
                        Ok(pin) => pin,
                        Err(_) => {
                            cas_clone.put_bytes(
                                Some(&key.digest),
                                key.is_executable,
                                data,
                                CAS_PIN_GRACE,
                            )?;
                            ingested_reg = true;
                            cas_clone.pin(&key, CAS_PIN_GRACE)?
                        }
                    };
                    pins.push(pin);
                } else {
                    match cas_clone.pin(&key, CAS_PIN_GRACE) {
                        Ok(pin) => pins.push(pin),
                        Err(_) => missing_keys.push(key),
                    }
                }
            }

            let mut t_pins = Vec::with_capacity(tree_digests.len());
            let mut missing_t = Vec::new();
            for digest in tree_digests {
                if let Some(data) = inline_map.get(&digest) {
                    let pin = match tree_cache_clone.pin(&digest, CAS_PIN_GRACE) {
                        Ok(pin) => pin,
                        Err(_) => tree_cache_clone.put_bundle(
                            &digest,
                            data,
                            CAS_PIN_GRACE,
                            &cas_clone,
                        )?,
                    };
                    t_pins.push(pin);
                } else {
                    match tree_cache_clone.pin(&digest, CAS_PIN_GRACE) {
                        Ok(pin) => t_pins.push(pin),
                        Err(_) => missing_t.push(digest),
                    }
                }
            }

            Ok(InlineIngestSummary {
                regular_pins: pins,
                tree_pins: t_pins,
                missing_regular: missing_keys,
                missing_trees: missing_t,
                ingested_regular: ingested_reg,
            })
        })
        .await
        .map_err(|e| anyhow::anyhow!("inline input ingest task failed: {e}"))??
    } else {
        let mut pins = Vec::with_capacity(keys.len());
        let mut missing_keys = Vec::new();
        for key in keys {
            match cas.pin(&key, CAS_PIN_GRACE) {
                Ok(pin) => pins.push(pin),
                Err(_) => missing_keys.push(key),
            }
        }
        let mut t_pins = Vec::with_capacity(tree_digests.len());
        let mut missing_t = Vec::new();
        for digest in tree_digests {
            match tree_cache.pin(&digest, CAS_PIN_GRACE) {
                Ok(pin) => t_pins.push(pin),
                Err(_) => missing_t.push(digest),
            }
        }
        InlineIngestSummary {
            regular_pins: pins,
            tree_pins: t_pins,
            missing_regular: missing_keys,
            missing_trees: missing_t,
            ingested_regular: false,
        }
    };

    let had_missing_regular = !missing_regular.is_empty();

    // Register singleflight guards sequentially (never holding both locks simultaneously).
    let mut regular_waiters: Vec<(CasBlobKey, DownloadWatchRx)> = Vec::new();
    let mut owned_regular: Vec<(CasBlobKey, InFlightDownloadGuard)> = Vec::new();
    if !missing_regular.is_empty() {
        let mut map = cas_pool
            .in_flight_downloads
            .lock()
            .expect("in_flight_downloads mutex poisoned");
        for key in missing_regular {
            if let Ok(pin) = cas.pin(&key, CAS_PIN_GRACE) {
                regular_pins.push(pin);
                continue;
            }
            if let Some(existing_rx) = map.get(&key) {
                regular_waiters.push((key, existing_rx.clone()));
            } else {
                let (tx, rx) = tokio::sync::watch::channel::<Option<Result<(), String>>>(None);
                map.insert(key.clone(), rx.clone());
                owned_regular.push((
                    key.clone(),
                    InFlightDownloadGuard {
                        map: Arc::clone(&cas_pool.in_flight_downloads),
                        key: key.clone(),
                        tx: Some(tx),
                    },
                ));
                regular_waiters.push((key, rx));
            }
        }
    }

    let mut tree_waiters: Vec<(String, DownloadWatchRx)> = Vec::new();
    let mut owned_trees: Vec<(String, InFlightTreeDownloadGuard)> = Vec::new();
    if !missing_trees.is_empty() {
        let mut map = cas_pool
            .in_flight_tree_downloads
            .lock()
            .expect("in_flight_tree_downloads mutex poisoned");
        for digest in missing_trees {
            if let Ok(pin) = tree_cache.pin(&digest, CAS_PIN_GRACE) {
                tree_pins.push(pin);
                continue;
            }
            if let Some(existing_rx) = map.get(&digest) {
                tree_waiters.push((digest, existing_rx.clone()));
            } else {
                let (tx, rx) = tokio::sync::watch::channel::<Option<Result<(), String>>>(None);
                map.insert(digest.clone(), rx.clone());
                owned_trees.push((
                    digest.clone(),
                    InFlightTreeDownloadGuard {
                        map: Arc::clone(&cas_pool.in_flight_tree_downloads),
                        digest: digest.clone(),
                        tx: Some(tx),
                    },
                ));
                tree_waiters.push((digest, rx));
            }
        }
    }

    // Group owned regular & tree guards by unique digest and chunk into batches of up to 64.
    if !owned_regular.is_empty() || !owned_trees.is_empty() {
        let mut target_idx_by_digest: HashMap<String, usize> = HashMap::new();
        let mut targets: Vec<OwnedDigestTarget> = Vec::new();

        for (key, guard) in owned_regular {
            let idx = *target_idx_by_digest
                .entry(key.digest.clone())
                .or_insert_with(|| {
                    let i = targets.len();
                    targets.push(OwnedDigestTarget {
                        digest: key.digest.clone(),
                        regular_guards: Vec::new(),
                        tree_guard: None,
                    });
                    i
                });
            targets[idx].regular_guards.push((key, guard));
        }

        for (digest, guard) in owned_trees {
            let idx = *target_idx_by_digest
                .entry(digest.clone())
                .or_insert_with(|| {
                    let i = targets.len();
                    targets.push(OwnedDigestTarget {
                        digest: digest.clone(),
                        regular_guards: Vec::new(),
                        tree_guard: None,
                    });
                    i
                });
            targets[idx].tree_guard = Some(guard);
        }

        while !targets.is_empty() {
            let take = targets.len().min(BATCH_DOWNLOAD_MAX_DIGESTS);
            let batch: Vec<OwnedDigestTarget> = targets.drain(..take).collect();
            let pool_clone = Arc::clone(cas_pool);
            let cas_clone = Arc::clone(cas);
            let tree_cache_clone = Arc::clone(tree_cache);
            let mut pool_shutdown_rx = pool_clone.subscribe_shutdown();
            if *pool_shutdown_rx.borrow() {
                for target in batch {
                    target.complete_all(Err("worker CAS pool shutting down".to_string()));
                }
                continue;
            }
            tokio::spawn(async move {
                let task_shutdown_rx = pool_clone.subscribe_shutdown();
                let run_fut = async move {
                    // Complete any targets that were already populated locally before hitting S3/gRPC.
                    let mut remaining_batch = Vec::with_capacity(batch.len());
                    for mut target in batch {
                        let mut still_needed_reg = Vec::with_capacity(target.regular_guards.len());
                        for (key, guard) in target.regular_guards {
                            if let Ok(_pin) = cas_clone.pin(&key, CAS_PIN_GRACE) {
                                guard.complete(Ok(()));
                            } else {
                                still_needed_reg.push((key, guard));
                            }
                        }
                        target.regular_guards = still_needed_reg;
                        if let Some(tg) = target.tree_guard.take() {
                            if let Ok(_pin) = tree_cache_clone.pin(&target.digest, CAS_PIN_GRACE) {
                                tg.complete(Ok(()));
                            } else {
                                target.tree_guard = Some(tg);
                            }
                        }
                        if !target.regular_guards.is_empty() || target.tree_guard.is_some() {
                            remaining_batch.push(target);
                        }
                    }

                    if remaining_batch.is_empty() {
                        return;
                    }

                    let mut grpc_fallback_targets = if pool_clone
                        .presigned_download_supported
                        .load(Ordering::Relaxed)
                    {
                        let digests: Vec<String> =
                            remaining_batch.iter().map(|t| t.digest.clone()).collect();
                        let mut url_map: HashMap<String, (String, u64)> = HashMap::new();
                        for chunk in digests.chunks(MAX_PRESIGNED_RPC_ITEMS) {
                            let mut client = pool_clone.next_client();
                            match client
                                .get_presigned_download_urls(GetPresignedDownloadUrlsRequest {
                                    digests: chunk.to_vec(),
                                })
                                .await
                            {
                                Ok(resp) => {
                                    for item in resp.into_inner().urls {
                                        url_map.insert(item.digest, (item.url, item.raw_size_bytes));
                                    }
                                }
                                Err(status) if status.code() == tonic::Code::Unimplemented => {
                                    pool_clone
                                        .presigned_download_supported
                                        .store(false, Ordering::Relaxed);
                                    url_map.clear();
                                    break;
                                }
                                Err(status) => {
                                    tracing::debug!(
                                        %status,
                                        "GetPresignedDownloadUrls failed; falling back to gRPC"
                                    );
                                    break;
                                }
                            }
                        }

                        let mut presigned_targets: Vec<(OwnedDigestTarget, String, u64)> =
                            Vec::new();
                        let mut fallback_targets: Vec<OwnedDigestTarget> = Vec::new();
                        for target in remaining_batch {
                            if let Some((url, raw_size_bytes)) = url_map.get(&target.digest) {
                                presigned_targets.push((target, url.clone(), *raw_size_bytes));
                            } else {
                                fallback_targets.push(target);
                            }
                        }

                        if !presigned_targets.is_empty() {
                            let mut join_set: JoinSet<(OwnedDigestTarget, anyhow::Result<()>)> =
                                JoinSet::new();
                            for (target, url, raw_size_bytes) in presigned_targets {
                                let pool_for_task = Arc::clone(&pool_clone);
                                let cas_for_task = Arc::clone(&cas_clone);
                                let tc_for_task = Arc::clone(&tree_cache_clone);
                                let mut http_shutdown_rx = pool_clone.subscribe_shutdown();
                                join_set.spawn(async move {
                                    let Ok(_permit) =
                                        pool_for_task.download_sem.clone().acquire_owned().await
                                    else {
                                        return (
                                            target,
                                            Err(anyhow::anyhow!(
                                                "worker CAS download semaphore closed"
                                            )),
                                        );
                                    };
                                    let res = download_target_from_presigned_url(
                                        &pool_for_task.http_client,
                                        &url,
                                        raw_size_bytes,
                                        &cas_for_task,
                                        &tc_for_task,
                                        &target,
                                        &mut http_shutdown_rx,
                                    )
                                    .await;
                                    (target, res)
                                });
                            }

                            while let Some(joined) = join_set.join_next().await {
                                match joined {
                                    Ok((target, Ok(()))) => {
                                        target.complete_all(Ok(()));
                                    }
                                    Ok((target, Err(err))) => {
                                        if *task_shutdown_rx.borrow() {
                                            target.complete_all(Err(format!(
                                                "worker CAS pool shutting down: {err:#}"
                                            )));
                                        } else {
                                            tracing::debug!(
                                                digest = %target.digest,
                                                error = %err,
                                                "direct S3 pre-signed download failed; falling back to gRPC"
                                            );
                                            fallback_targets.push(target);
                                        }
                                    }
                                    Err(join_err) => {
                                        tracing::warn!(
                                            error = %join_err,
                                            "pre-signed download task panicked"
                                        );
                                    }
                                }
                            }
                        }

                        fallback_targets
                    } else {
                        remaining_batch
                    };

                    if grpc_fallback_targets.is_empty() {
                        return;
                    }
                    if *task_shutdown_rx.borrow() {
                        for target in grpc_fallback_targets {
                            target.complete_all(Err("worker CAS pool shutting down".to_string()));
                        }
                        return;
                    }

                    let Ok(_permit) = pool_clone.download_sem.clone().acquire_owned().await else {
                        for target in grpc_fallback_targets {
                            target.complete_all(Err(
                                "worker CAS download semaphore closed".to_string()
                            ));
                        }
                        return;
                    };

                    // Re-check local CAS in case another task populated targets while waiting.
                    let mut final_grpc_targets = Vec::with_capacity(grpc_fallback_targets.len());
                    for mut target in grpc_fallback_targets.drain(..) {
                        let mut still_needed_reg = Vec::with_capacity(target.regular_guards.len());
                        for (key, guard) in target.regular_guards {
                            if let Ok(_pin) = cas_clone.pin(&key, CAS_PIN_GRACE) {
                                guard.complete(Ok(()));
                            } else {
                                still_needed_reg.push((key, guard));
                            }
                        }
                        target.regular_guards = still_needed_reg;
                        if let Some(tg) = target.tree_guard.take() {
                            if let Ok(_pin) = tree_cache_clone.pin(&target.digest, CAS_PIN_GRACE) {
                                tg.complete(Ok(()));
                            } else {
                                target.tree_guard = Some(tg);
                            }
                        }
                        if !target.regular_guards.is_empty() || target.tree_guard.is_some() {
                            final_grpc_targets.push(target);
                        }
                    }

                    if final_grpc_targets.is_empty() {
                        return;
                    }

                    if pool_clone.batch_download_supported.load(Ordering::Relaxed) {
                        run_batch_download_or_fallback(
                            &pool_clone,
                            &cas_clone,
                            &tree_cache_clone,
                            final_grpc_targets,
                        )
                        .await;
                    } else {
                        download_targets_individually(
                            &pool_clone,
                            &cas_clone,
                            &tree_cache_clone,
                            final_grpc_targets,
                        )
                        .await;
                    }
                };
                tokio::select! {
                    biased;
                    _ = pool_shutdown_rx.wait_for(|v| *v) => {}
                    _ = run_fut => {}
                }
            });
        }
    }

    for (key, mut rx) in regular_waiters {
        loop {
            if let Some(ref outcome) = *rx.borrow_and_update() {
                match outcome {
                    Ok(()) => {
                        regular_pins.push(cas.pin(&key, CAS_PIN_GRACE)?);
                        break;
                    }
                    Err(msg) => anyhow::bail!("{msg}"),
                }
            }
            if rx.changed().await.is_err() {
                anyhow::bail!(
                    "singleflight download channel closed unexpectedly for {}",
                    key.digest
                );
            }
        }
    }

    for (digest, mut rx) in tree_waiters {
        loop {
            if let Some(ref outcome) = *rx.borrow_and_update() {
                match outcome {
                    Ok(()) => {
                        tree_pins.push(tree_cache.pin(&digest, CAS_PIN_GRACE)?);
                        break;
                    }
                    Err(msg) => anyhow::bail!("{msg}"),
                }
            }
            if rx.changed().await.is_err() {
                anyhow::bail!(
                    "singleflight tree download channel closed unexpectedly for {digest}"
                );
            }
        }
    }

    if ingested_regular || had_missing_regular {
        let tree_cache_clone = Arc::clone(tree_cache);
        let cas_clone = Arc::clone(cas);
        tokio::task::spawn_blocking(move || tree_cache_clone.evict_if_needed(&cas_clone))
            .await
            .map_err(|e| anyhow::anyhow!("tree cache eviction task failed: {e}"))?;
    }

    Ok((regular_pins, tree_pins))
}

struct PresignedDownloadSink {
    writers: Vec<CasWriter>,
    tree_buf: Option<Vec<u8>>,
    hasher: blake3::Hasher,
    written_bytes: u64,
    expected_raw_size: u64,
}

impl std::io::Write for PresignedDownloadSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written_bytes.checked_add(buf.len() as u64).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed S3 payload size overflow",
            )
        })?;
        if next > self.expected_raw_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "decompressed S3 payload exceeds expected size {}: {} > {}",
                    self.expected_raw_size, next, self.expected_raw_size
                ),
            ));
        }
        self.hasher.update(buf);
        for writer in &mut self.writers {
            writer
                .write_chunk(buf)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        if let Some(tree_buf) = &mut self.tree_buf {
            tree_buf.extend_from_slice(buf);
        }
        self.written_bytes = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn download_target_from_presigned_url(
    http: &reqwest::Client,
    url: &str,
    expected_raw_size: u64,
    cas: &Arc<CasStore>,
    tree_cache: &Arc<WorkerTreeCache>,
    target: &OwnedDigestTarget,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let parsed_url = validate_presigned_url(url)?;
    if target.tree_guard.is_some() && expected_raw_size > MAX_TREE_BUNDLE_EXTRACT_BYTES {
        anyhow::bail!(
            "TreeBundle {} size {expected_raw_size} exceeds MAX_TREE_BUNDLE_EXTRACT_BYTES ({MAX_TREE_BUNDLE_EXTRACT_BYTES})",
            target.digest
        );
    }

    let mut resp = tokio::select! {
        biased;
        _ = shutdown_rx.wait_for(|v| *v) => {
            anyhow::bail!("worker CAS pool shutting down");
        }
        res = http.get(parsed_url).send() => {
            res.map_err(|e| anyhow::anyhow!("S3 pre-signed GET request failed: {}", e.without_url()))?
        }
    };
    anyhow::ensure!(
        resp.status() == reqwest::StatusCode::OK,
        "S3 pre-signed GET returned unexpected status {}",
        resp.status()
    );

    let (tx, mut rx) = mpsc::channel::<Option<Vec<u8>>>(8);
    let cas_clone = Arc::clone(cas);
    let tree_cache_clone = Arc::clone(tree_cache);
    let digest_owned = target.digest.clone();
    let regular_keys: Vec<CasBlobKey> = target
        .regular_guards
        .iter()
        .map(|(k, _)| k.clone())
        .collect();
    let has_tree = target.tree_guard.is_some();

    let blocking_handle = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        use std::io::Write as _;
        let mut writers = Vec::with_capacity(regular_keys.len());
        for key in &regular_keys {
            writers.push(cas_clone.begin_write(digest_owned.clone(), key.is_executable)?);
        }
        let tree_buf = if has_tree {
            let cap = usize::try_from(expected_raw_size)
                .unwrap_or(0)
                .min(4 * 1024 * 1024);
            Some(Vec::with_capacity(cap))
        } else {
            None
        };
        let sink = PresignedDownloadSink {
            writers,
            tree_buf,
            hasher: blake3::Hasher::new(),
            written_bytes: 0,
            expected_raw_size,
        };
        let mut decoder = zstd::stream::write::Decoder::new(sink)?;
        loop {
            match rx.blocking_recv() {
                Some(Some(chunk)) => {
                    decoder.write_all(&chunk)?;
                }
                Some(None) => {
                    break;
                }
                None => {
                    anyhow::bail!("S3 pre-signed GET stream aborted for {digest_owned}");
                }
            }
        }
        let sink = decoder.finish()?;
        anyhow::ensure!(
            sink.written_bytes == expected_raw_size,
            "S3 pre-signed GET size mismatch for {digest_owned}: expected {expected_raw_size}, got {}",
            sink.written_bytes
        );
        let actual_digest = sink.hasher.finalize().to_hex();
        anyhow::ensure!(
            actual_digest.as_str() == digest_owned,
            "S3 pre-signed GET BLAKE3 mismatch: expected {digest_owned}, got {actual_digest}"
        );
        for writer in sink.writers {
            writer.commit(CAS_PIN_GRACE)?;
        }
        if let Some(tree_buf) = sink.tree_buf {
            tree_cache_clone.put_bundle(&digest_owned, &tree_buf, CAS_PIN_GRACE, &cas_clone)?;
        }
        Ok(())
    });

    loop {
        let chunk_opt = tokio::select! {
            biased;
            _ = shutdown_rx.wait_for(|v| *v) => None,
            res = resp.chunk() => Some(res),
        };
        let Some(chunk_res) = chunk_opt else {
            drop(tx);
            let _ = blocking_handle.await;
            anyhow::bail!("worker CAS pool shutting down");
        };
        match chunk_res {
            Ok(Some(chunk)) => {
                if tx.send(Some(chunk.to_vec())).await.is_err() {
                    break;
                }
            }
            Ok(None) => {
                let _ = tx.send(None).await;
                break;
            }
            Err(err) => {
                drop(tx);
                let _ = blocking_handle.await;
                return Err(anyhow::anyhow!("S3 pre-signed GET stream error: {err}"));
            }
        }
    }
    drop(tx);
    blocking_handle
        .await
        .map_err(|e| anyhow::anyhow!("presigned download decode task failed: {e}"))??;
    Ok(())
}

fn fail_batch_targets(
    active: Option<ActiveBatchBlob>,
    remaining: HashMap<String, OwnedDigestTarget>,
    msg: &str,
) {
    if let Some(blob) = active {
        blob.target.complete_all(Err(msg.to_string()));
    }
    for (_, target) in remaining {
        target.complete_all(Err(msg.to_string()));
    }
}

async fn run_batch_download_or_fallback(
    pool: &Arc<WorkerCasPool>,
    cas: &Arc<CasStore>,
    tree_cache: &Arc<WorkerTreeCache>,
    batch: Vec<OwnedDigestTarget>,
) {
    let digests: Vec<String> = batch.iter().map(|t| t.digest.clone()).collect();
    let mut client = pool.next_client();
    let mut stream = match client
        .batch_download_blobs(BatchDownloadBlobsRequest {
            digests,
            preferred_zstd_level: 0,
        })
        .await
    {
        Ok(resp) => resp.into_inner(),
        Err(status) if status.code() == tonic::Code::Unimplemented => {
            pool.batch_download_supported.store(false, Ordering::Relaxed);
            download_targets_individually(pool, cas, tree_cache, batch).await;
            return;
        }
        Err(status) => {
            let msg = format!("BatchDownloadBlobs failed: {status}");
            for target in batch {
                target.complete_all(Err(msg.clone()));
            }
            return;
        }
    };

    let first_event = match stream.message().await {
        Ok(Some(ev)) => ev,
        Ok(None) => {
            for target in batch {
                target.complete_all(Err("BatchDownloadBlobs returned empty stream".to_string()));
            }
            return;
        }
        Err(status) if status.code() == tonic::Code::Unimplemented => {
            pool.batch_download_supported.store(false, Ordering::Relaxed);
            download_targets_individually(pool, cas, tree_cache, batch).await;
            return;
        }
        Err(status) => {
            let msg = format!("BatchDownloadBlobs stream error: {status}");
            for target in batch {
                target.complete_all(Err(msg.clone()));
            }
            return;
        }
    };

    let (event_tx, mut event_rx) =
        mpsc::channel::<Option<Result<BatchDownloadBlobEvent, String>>>(8);
    let cas_clone = Arc::clone(cas);
    let tree_cache_clone = Arc::clone(tree_cache);
    let blocking_handle = tokio::task::spawn_blocking(move || {
        let mut remaining: HashMap<String, OwnedDigestTarget> =
            batch.into_iter().map(|t| (t.digest.clone(), t)).collect();
        let mut active: Option<ActiveBatchBlob> = None;

        loop {
            let ev = match event_rx.blocking_recv() {
                Some(Some(Ok(ev))) => ev,
                Some(Some(Err(err))) => {
                    fail_batch_targets(active.take(), remaining, &err);
                    return;
                }
                Some(None) => break,
                None => {
                    fail_batch_targets(
                        active.take(),
                        remaining,
                        "BatchDownloadBlobs stream aborted",
                    );
                    return;
                }
            };

            match ev.event {
                None => {
                    fail_batch_targets(
                        active.take(),
                        remaining,
                        "BatchDownloadBlobs event missing payload",
                    );
                    return;
                }
                Some(batch_download_blob_event::Event::NotFoundDigest(digest)) => {
                    if active.is_some() {
                        fail_batch_targets(
                            active.take(),
                            remaining,
                            &format!(
                                "BatchDownloadBlobs received NotFoundDigest({digest}) mid-blob"
                            ),
                        );
                        return;
                    }
                    let Some(target) = remaining.remove(&digest) else {
                        fail_batch_targets(
                            None,
                            remaining,
                            &format!("BatchDownloadBlobs unexpected NotFoundDigest({digest})"),
                        );
                        return;
                    };
                    target.complete_all(Err(format!(
                        "blob not found in Coordinator CAS: {digest}"
                    )));
                }
                Some(batch_download_blob_event::Event::Chunk(chunk)) => {
                    if active.is_none() {
                        if chunk.offset != 0 {
                            fail_batch_targets(
                                None,
                                remaining,
                                &format!(
                                    "BatchDownloadBlobs chunk 0 offset must be 0, got {}",
                                    chunk.offset
                                ),
                            );
                            return;
                        }
                        let Some(target) = remaining.remove(&chunk.digest) else {
                            fail_batch_targets(
                                None,
                                remaining,
                                &format!(
                                    "BatchDownloadBlobs unexpected chunk digest: {}",
                                    chunk.digest
                                ),
                            );
                            return;
                        };
                        if chunk.total_size > 0 && chunk.raw_len == 0 {
                            let msg = format!(
                                "BatchDownloadBlobs zero-progress chunk 0 for non-empty blob {}",
                                target.digest
                            );
                            target.complete_all(Err(msg.clone()));
                            fail_batch_targets(None, remaining, &msg);
                            return;
                        }
                        if target.tree_guard.is_some()
                            && chunk.total_size > MAX_TREE_BUNDLE_EXTRACT_BYTES
                        {
                            let msg = format!(
                                "TreeBundle {} size {} exceeds MAX_TREE_BUNDLE_EXTRACT_BYTES ({})",
                                target.digest, chunk.total_size, MAX_TREE_BUNDLE_EXTRACT_BYTES
                            );
                            target.complete_all(Err(msg.clone()));
                            fail_batch_targets(None, remaining, &msg);
                            return;
                        }
                        let sink_res: anyhow::Result<BatchBlobSink> = if target.tree_guard.is_some()
                        {
                            let cap = usize::try_from(chunk.total_size)
                                .unwrap_or(0)
                                .min(4 * 1024 * 1024);
                            Ok(BatchBlobSink::TreeBuffer {
                                buf: Vec::with_capacity(cap),
                            })
                        } else if target.regular_guards.len() == 1 {
                            let key = &target.regular_guards[0].0;
                            cas_clone
                                .begin_write(key.digest.clone(), key.is_executable)
                                .map(|w| BatchBlobSink::SingleWriter(Box::new(w)))
                                .map_err(Into::into)
                        } else {
                            let mut writers = Vec::with_capacity(target.regular_guards.len());
                            let mut err = None;
                            for (key, _) in &target.regular_guards {
                                match cas_clone.begin_write(key.digest.clone(), key.is_executable) {
                                    Ok(w) => writers.push(w),
                                    Err(e) => {
                                        err = Some(anyhow::Error::from(e));
                                        break;
                                    }
                                }
                            }
                            match err {
                                Some(e) => Err(e),
                                None => Ok(BatchBlobSink::MultiWriters(writers)),
                            }
                        };
                        let sink = match sink_res {
                            Ok(s) => s,
                            Err(e) => {
                                let msg = format!("{e:#}");
                                target.complete_all(Err(msg.clone()));
                                fail_batch_targets(None, remaining, &msg);
                                return;
                            }
                        };
                        active = Some(ActiveBatchBlob {
                            target,
                            expected_total: chunk.total_size,
                            expected_offset: 0,
                            chunk_idx: 0,
                            sink,
                        });
                    }

                    let mut blob = active.take().expect("active initialized above");
                    if blob.chunk_idx > 0 {
                        if !chunk.digest.is_empty() && chunk.digest != blob.target.digest {
                            let msg = format!(
                                "BatchDownloadBlobs chunk {} digest mismatch: expected {}, got {}",
                                blob.chunk_idx, blob.target.digest, chunk.digest
                            );
                            fail_batch_targets(Some(blob), remaining, &msg);
                            return;
                        }
                        if chunk.total_size != 0 && chunk.total_size != blob.expected_total {
                            let msg = format!(
                                "BatchDownloadBlobs chunk {} total_size mismatch: expected {}, got {}",
                                blob.chunk_idx, blob.expected_total, chunk.total_size
                            );
                            fail_batch_targets(Some(blob), remaining, &msg);
                            return;
                        }
                        if blob.expected_total == 0 || chunk.raw_len == 0 {
                            let msg = format!(
                                "BatchDownloadBlobs unexpected empty or trailing chunk {} for {}",
                                blob.chunk_idx, blob.target.digest
                            );
                            fail_batch_targets(Some(blob), remaining, &msg);
                            return;
                        }
                    }

                    if chunk.offset != blob.expected_offset {
                        let msg = format!(
                            "BatchDownloadBlobs non-contiguous offset at chunk {}: expected {}, got {}",
                            blob.chunk_idx, blob.expected_offset, chunk.offset
                        );
                        fail_batch_targets(Some(blob), remaining, &msg);
                        return;
                    }

                    let raw_len = match usize::try_from(chunk.raw_len) {
                        Ok(n) => n,
                        Err(_) => {
                            fail_batch_targets(
                                Some(blob),
                                remaining,
                                "BatchDownloadBlobs chunk raw_len overflow",
                            );
                            return;
                        }
                    };
                    let raw = match decompress_chunk(&chunk.zstd_data, raw_len) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("{e:#}");
                            fail_batch_targets(Some(blob), remaining, &msg);
                            return;
                        }
                    };

                    let Some(next_offset) = blob.expected_offset.checked_add(raw.len() as u64) else {
                        fail_batch_targets(
                            Some(blob),
                            remaining,
                            "BatchDownloadBlobs size overflow",
                        );
                        return;
                    };
                    if next_offset > blob.expected_total {
                        let msg = format!(
                            "BatchDownloadBlobs chunk exceeds declared total_size {}: {} > {}",
                            blob.expected_total, next_offset, blob.expected_total
                        );
                        fail_batch_targets(Some(blob), remaining, &msg);
                        return;
                    }

                    let write_res: anyhow::Result<()> = match &mut blob.sink {
                        BatchBlobSink::SingleWriter(w) => w.write_chunk(&raw).map_err(Into::into),
                        BatchBlobSink::MultiWriters(ws) => {
                            let mut res = Ok(());
                            for w in ws {
                                if let Err(e) = w.write_chunk(&raw) {
                                    res = Err(e.into());
                                    break;
                                }
                            }
                            res
                        }
                        BatchBlobSink::TreeBuffer { buf } => {
                            buf.extend_from_slice(&raw);
                            Ok(())
                        }
                    };
                    if let Err(e) = write_res {
                        let msg = format!("{e:#}");
                        fail_batch_targets(Some(blob), remaining, &msg);
                        return;
                    }

                    blob.expected_offset = next_offset;
                    blob.chunk_idx += 1;

                    if blob.expected_offset == blob.expected_total {
                        match blob.sink {
                            BatchBlobSink::SingleWriter(w) => {
                                let res = w
                                    .commit(CAS_PIN_GRACE)
                                    .map(|_| ())
                                    .map_err(|e| format!("{e:#}"));
                                blob.target.complete_all(res);
                            }
                            BatchBlobSink::MultiWriters(ws) => {
                                for (w, (_key, guard)) in ws.into_iter().zip(blob.target.regular_guards)
                                {
                                    let res = w
                                        .commit(CAS_PIN_GRACE)
                                        .map(|_| ())
                                        .map_err(|e| format!("{e:#}"));
                                    guard.complete(res);
                                }
                                if let Some(tg) = blob.target.tree_guard {
                                    tg.complete(Err(
                                        "internal error: unexpected tree_guard on MultiWriters"
                                            .to_string(),
                                    ));
                                }
                            }
                            BatchBlobSink::TreeBuffer { buf } => {
                                let tree_res = tree_cache_clone
                                    .put_bundle(&blob.target.digest, &buf, CAS_PIN_GRACE, &cas_clone)
                                    .map(|_pin| ())
                                    .map_err(|e| format!("{e:#}"));
                                if let Some(tg) = blob.target.tree_guard {
                                    tg.complete(tree_res);
                                }
                                for (key, guard) in blob.target.regular_guards {
                                    let reg_res = cas_clone
                                        .put_bytes(
                                            Some(&key.digest),
                                            key.is_executable,
                                            &buf,
                                            CAS_PIN_GRACE,
                                        )
                                        .map(|_| ())
                                        .map_err(|e| format!("{e:#}"));
                                    guard.complete(reg_res);
                                }
                            }
                        }
                    } else {
                        active = Some(blob);
                    }
                }
            }
        }

        if let Some(blob) = active.take() {
            let msg = format!(
                "BatchDownloadBlobs stream truncated for {}: expected {} bytes, got {}",
                blob.target.digest, blob.expected_total, blob.expected_offset
            );
            blob.target.complete_all(Err(msg));
        }
        for (_, target) in remaining {
            let msg = format!(
                "BatchDownloadBlobs stream ended without delivering {}",
                target.digest
            );
            target.complete_all(Err(msg));
        }
    });

    if event_tx.send(Some(Ok(first_event))).await.is_ok() {
        loop {
            match stream.message().await {
                Ok(Some(ev)) => {
                    if event_tx.send(Some(Ok(ev))).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = event_tx.send(None).await;
                    break;
                }
                Err(status) => {
                    let _ = event_tx
                        .send(Some(Err(format!("BatchDownloadBlobs stream error: {status}"))))
                        .await;
                    break;
                }
            }
        }
    }
    drop(event_tx);
    let _ = blocking_handle.await;
}

async fn download_targets_individually(
    pool: &Arc<WorkerCasPool>,
    cas: &Arc<CasStore>,
    tree_cache: &Arc<WorkerTreeCache>,
    batch: Vec<OwnedDigestTarget>,
) {
    for target in batch {
        for (key, guard) in target.regular_guards {
            let client = pool.next_client();
            let res = download_blob_into_cas(client, cas, &key)
                .await
                .map_err(|e| format!("{e:#}"));
            guard.complete(res);
        }
        if let Some(guard) = target.tree_guard {
            let client = pool.next_client();
            let res = download_tree_blob_single(client, tree_cache, cas, &target.digest)
                .await
                .map_err(|e| format!("{e:#}"));
            guard.complete(res);
        }
    }
}

async fn download_tree_blob_single(
    mut cas_client: CasServiceClient<CoordinatorChannel>,
    tree_cache: &Arc<WorkerTreeCache>,
    blob_cas: &Arc<CasStore>,
    digest: &str,
) -> anyhow::Result<()> {
    let mut stream = cas_client
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await?
        .into_inner();

    let (chunk_tx, mut chunk_rx) = mpsc::channel::<Option<Result<BlobChunk, String>>>(4);
    let tree_cache_clone = Arc::clone(tree_cache);
    let blob_cas_clone = Arc::clone(blob_cas);
    let digest_owned = digest.to_string();
    let blocking_handle = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let mut chunk_idx = 0usize;
        let mut expected_total = 0u64;
        let mut expected_offset = 0u64;
        let mut buf: Vec<u8> = Vec::new();

        loop {
            let chunk = match chunk_rx.blocking_recv() {
                Some(Some(Ok(c))) => c,
                Some(Some(Err(err))) => anyhow::bail!("{err}"),
                Some(None) => break,
                None => {
                    anyhow::bail!("DownloadBlob stream aborted for {digest_owned}");
                }
            };

            if chunk_idx == 0 {
                if chunk.digest != digest_owned {
                    anyhow::bail!(
                        "DownloadBlob chunk 0 digest mismatch: expected {digest_owned}, got {}",
                        chunk.digest
                    );
                }
                if chunk.offset != 0 {
                    anyhow::bail!(
                        "DownloadBlob chunk 0 offset must be 0, got {}",
                        chunk.offset
                    );
                }
                expected_total = chunk.total_size;
                if expected_total > MAX_TREE_BUNDLE_EXTRACT_BYTES {
                    anyhow::bail!(
                        "TreeBundle {digest_owned} size {expected_total} exceeds MAX_TREE_BUNDLE_EXTRACT_BYTES ({MAX_TREE_BUNDLE_EXTRACT_BYTES})"
                    );
                }
                if expected_total > 0 && chunk.raw_len == 0 {
                    anyhow::bail!(
                        "DownloadBlob zero-progress chunk 0 for non-empty blob {digest_owned}"
                    );
                }
                buf = Vec::with_capacity(
                    usize::try_from(expected_total)
                        .unwrap_or(0)
                        .min(4 * 1024 * 1024),
                );
            } else {
                if !chunk.digest.is_empty() && chunk.digest != digest_owned {
                    anyhow::bail!(
                        "DownloadBlob chunk {chunk_idx} digest mismatch: expected {digest_owned}, got {}",
                        chunk.digest
                    );
                }
                if chunk.total_size != 0 && chunk.total_size != expected_total {
                    anyhow::bail!(
                        "DownloadBlob chunk {chunk_idx} total_size mismatch: expected {expected_total}, got {}",
                        chunk.total_size
                    );
                }
                if expected_total == 0 || chunk.raw_len == 0 {
                    anyhow::bail!(
                        "DownloadBlob unexpected empty or trailing chunk {chunk_idx} for {digest_owned}"
                    );
                }
            }

            if chunk.offset != expected_offset {
                anyhow::bail!(
                    "DownloadBlob non-contiguous offset at chunk {chunk_idx}: expected {expected_offset}, got {}",
                    chunk.offset
                );
            }

            let raw_len = usize::try_from(chunk.raw_len)
                .map_err(|_| anyhow::anyhow!("DownloadBlob chunk raw_len overflow"))?;
            let raw = decompress_chunk(&chunk.zstd_data, raw_len)?;

            let next_offset = expected_offset
                .checked_add(raw.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("DownloadBlob size overflow for {digest_owned}"))?;
            if next_offset > expected_total {
                anyhow::bail!(
                    "DownloadBlob chunk exceeds declared total_size {expected_total}: {next_offset} > {expected_total}"
                );
            }

            buf.extend_from_slice(&raw);
            expected_offset = next_offset;
            chunk_idx += 1;
        }

        if chunk_idx == 0 {
            anyhow::bail!("empty DownloadBlob stream for {digest_owned}");
        }
        if expected_offset != expected_total {
            anyhow::bail!(
                "DownloadBlob truncated for {digest_owned}: expected {expected_total} bytes, got {expected_offset}"
            );
        }

        tree_cache_clone.put_bundle(&digest_owned, &buf, CAS_PIN_GRACE, &blob_cas_clone)?;
        Ok(())
    });

    loop {
        match stream.message().await {
            Ok(Some(chunk)) => {
                if chunk_tx.send(Some(Ok(chunk))).await.is_err() {
                    break;
                }
            }
            Ok(None) => {
                let _ = chunk_tx.send(None).await;
                break;
            }
            Err(status) => {
                let _ = chunk_tx.send(Some(Err(status.to_string()))).await;
                let _ = blocking_handle.await;
                return Err(status.into());
            }
        }
    }
    drop(chunk_tx);
    blocking_handle
        .await
        .map_err(|e| anyhow::anyhow!("download_tree_blob_single task failed: {e}"))??;
    Ok(())
}

async fn download_blob_into_cas(
    mut cas_client: CasServiceClient<CoordinatorChannel>,
    cas: &Arc<CasStore>,
    key: &CasBlobKey,
) -> anyhow::Result<()> {
    let mut stream = cas_client
        .download_blob(DownloadBlobRequest {
            digest: key.digest.clone(),
            preferred_zstd_level: 0,
        })
        .await?
        .into_inner();

    let (chunk_tx, mut chunk_rx) = mpsc::channel::<Option<crate::proto::BlobChunk>>(4);
    let cas_clone = Arc::clone(cas);
    let key_clone = key.clone();
    let blocking_handle = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let mut writer = cas_clone.begin_write(key_clone.digest.clone(), key_clone.is_executable)?;
        let mut chunk_idx = 0usize;
        let mut expected_total = 0u64;
        let mut expected_offset = 0u64;

        loop {
            let chunk = match chunk_rx.blocking_recv() {
                Some(Some(c)) => c,
                Some(None) => break,
                None => {
                    anyhow::bail!("DownloadBlob stream aborted for {}", key_clone.digest);
                }
            };

            if chunk_idx == 0 {
                if chunk.digest != key_clone.digest {
                    anyhow::bail!(
                        "DownloadBlob chunk 0 digest mismatch: expected {}, got {}",
                        key_clone.digest,
                        chunk.digest
                    );
                }
                if chunk.offset != 0 {
                    anyhow::bail!(
                        "DownloadBlob chunk 0 offset must be 0, got {}",
                        chunk.offset
                    );
                }
                expected_total = chunk.total_size;
                if expected_total > 0 && chunk.raw_len == 0 {
                    anyhow::bail!(
                        "DownloadBlob zero-progress chunk 0 for non-empty blob {}",
                        key_clone.digest
                    );
                }
            } else {
                if !chunk.digest.is_empty() && chunk.digest != key_clone.digest {
                    anyhow::bail!(
                        "DownloadBlob chunk {chunk_idx} digest mismatch: expected {}, got {}",
                        key_clone.digest,
                        chunk.digest
                    );
                }
                if chunk.total_size != 0 && chunk.total_size != expected_total {
                    anyhow::bail!(
                        "DownloadBlob chunk {chunk_idx} total_size mismatch: expected {}, got {}",
                        expected_total,
                        chunk.total_size
                    );
                }
                if expected_total == 0 || chunk.raw_len == 0 {
                    anyhow::bail!(
                        "DownloadBlob unexpected empty or trailing chunk {chunk_idx} for {}",
                        key_clone.digest
                    );
                }
            }

            if chunk.offset != expected_offset {
                anyhow::bail!(
                    "DownloadBlob non-contiguous offset at chunk {chunk_idx}: expected {}, got {}",
                    expected_offset,
                    chunk.offset
                );
            }

            let raw_len = usize::try_from(chunk.raw_len)
                .map_err(|_| anyhow::anyhow!("DownloadBlob chunk raw_len overflow"))?;
            let raw = decompress_chunk(&chunk.zstd_data, raw_len)?;

            let next_offset = expected_offset
                .checked_add(raw.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("DownloadBlob size overflow for {}", key_clone.digest))?;
            if next_offset > expected_total {
                anyhow::bail!(
                    "DownloadBlob chunk exceeds declared total_size {}: {} > {}",
                    expected_total,
                    next_offset,
                    expected_total
                );
            }

            writer.write_chunk(&raw)?;
            expected_offset = next_offset;
            chunk_idx += 1;
        }

        if chunk_idx == 0 {
            anyhow::bail!("empty DownloadBlob stream for {}", key_clone.digest);
        }
        if expected_offset != expected_total {
            anyhow::bail!(
                "DownloadBlob truncated for {}: expected {} bytes, got {}",
                key_clone.digest,
                expected_total,
                expected_offset
            );
        }

        writer.commit(CAS_PIN_GRACE)?;
        Ok(())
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
                return Err(status.into());
            }
        }
    }
    drop(chunk_tx);
    blocking_handle
        .await
        .map_err(|e| anyhow::anyhow!("download_blob_into_cas task failed: {e}"))??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::clang::discover_clang;
    use crate::worker::toolchain::discover_toolchains;
    use tonic::transport::Endpoint;

    #[test]
    fn worker_measure_cpu_speed_score_is_bounded_and_finite() {
        use crate::toolchain::{build_scalar_probe_table, run_scalar_compiler_probe};
        let table = build_scalar_probe_table();
        assert_eq!(table.len(), 65_536);
        // Verify single-cycle Sattolo permutation visits all 65,536 entries.
        let mut idx = 0u32;
        let mut visited = 0usize;
        loop {
            idx = table[idx as usize];
            visited += 1;
            if idx == 0 || visited > table.len() {
                break;
            }
        }
        assert_eq!(visited, table.len(), "table must be a single cycle");
        assert_eq!(
            run_scalar_compiler_probe(&table),
            run_scalar_compiler_probe(&table)
        );

        let score = measure_cpu_speed_score();
        assert!(score.is_finite(), "score must be finite: {score}");
        assert!(
            (0.2..=20.0).contains(&score),
            "score must be within [0.2, 20.0], got {score}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn worker_persist_worker_id_file_sets_0644_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("worker").join("worker_id");
        persist_worker_id_file(&path, "test-worker-id").unwrap();
        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents, "test-worker-id");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "expected 0o644 permissions, got {mode:#o}");
    }

    #[test]
    fn worker_rolling_speed_score_updates() {
        let score = AtomicU64::new(4.0f64.to_bits());
        update_speed_score_completed(&score, 2.0);
        let after_ok = load_speed_score(&score);
        assert!((after_ok - 3.4).abs() < 1e-9, "got {after_ok}");

        update_speed_score_error(&score);
        let after_err = load_speed_score(&score);
        assert!((after_err - (3.4 * 0.85)).abs() < 1e-9, "got {after_err}");
    }

    #[test]
    fn worker_rtt_ewma_update_smooths_samples() {
        // Non-positive or non-finite prior RTT initializes from the clamped sample.
        assert!((update_rtt_ewma(0.0, 12.5) - 12.5).abs() < 1e-9);
        assert!((update_rtt_ewma(-5.0, 12.5) - 12.5).abs() < 1e-9);
        assert!((update_rtt_ewma(f64::NAN, 12.5) - 12.5).abs() < 1e-9);

        // Clamps samples to [0.05, 60_000.0].
        assert!((update_rtt_ewma(0.0, 0.001) - 0.05).abs() < 1e-9);
        assert!((update_rtt_ewma(0.0, 120_000.0) - 60_000.0).abs() < 1e-9);

        // Smooths finite positive prior with 0.7 * prev + 0.3 * clamped.
        let next = update_rtt_ewma(10.0, 20.0);
        assert!((next - 13.0).abs() < 1e-9, "got {next}");

        let clamped_next = update_rtt_ewma(10.0, 0.001);
        assert!((clamped_next - (0.7 * 10.0 + 0.3 * 0.05)).abs() < 1e-9);
    }

    #[test]
    fn worker_find_matching_toolchain_selects_sysroot_with_target_and_snapshot_aggregates() {
        let base_info = |targets: Vec<&str>| ToolchainInfo {
            rustc_release: "1.88.0".to_string(),
            commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            commit_date: "2025-06-23".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.5".to_string(),
            target_triples: targets.into_iter().map(ToString::to_string).collect(),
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
        let toolchains = vec![
            DiscoveredToolchain {
                info: base_info(vec!["x86_64-unknown-linux-gnu"]),
                rustc_bin: PathBuf::from("/opt/sysroot-host/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
            DiscoveredToolchain {
                info: base_info(vec![
                    "x86_64-unknown-linux-gnu",
                    "aarch64-unknown-linux-gnu",
                ]),
                rustc_bin: PathBuf::from("/opt/sysroot-cross/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        ];

        let cross_req = ExecuteRequest {
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "aarch64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.5".to_string(),
            ..Default::default()
        };
        assert_eq!(
            find_matching_toolchain(&toolchains, &cross_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/sysroot-cross/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        let host_req = ExecuteRequest {
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            ..cross_req
        };
        assert_eq!(
            find_matching_toolchain(&toolchains, &host_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/sysroot-host/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        let lock = RwLock::new(toolchains);
        let aggregated = snapshot_toolchain_infos(&lock, true, false, false);
        assert_eq!(aggregated.len(), 1);
        assert_eq!(
            aggregated[0].target_triples,
            vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-unknown-linux-gnu".to_string(),
            ]
        );
    }

    #[test]
    fn worker_cleanup_stale_jobserver_fifos_removes_only_matching_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stale_fifo = dir.path().join("jobserver-1234-abc.fifo");
        let keep_file = dir.path().join("other.txt");
        std::fs::write(&stale_fifo, b"").expect("create stale fifo placeholder");
        std::fs::write(&keep_file, b"keep").expect("create other file");

        cleanup_stale_jobserver_fifos(dir.path());
        assert!(!stale_fifo.exists());
        assert!(keep_file.exists());

        // Non-existent directory must be ignored cleanly.
        cleanup_stale_jobserver_fifos(&dir.path().join("missing"));
    }

    #[test]
    fn worker_find_matching_toolchain_cross_host_and_target_arg_injection() {
        let make_tc = |host: &str, targets: Vec<&str>, bin: &str| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.88.0".to_string(),
                commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                commit_date: "2025-06-23".to_string(),
                host_triple: host.to_string(),
                llvm_version: "20.1.5".to_string(),
                target_triples: targets.into_iter().map(ToString::to_string).collect(),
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
            },
            rustc_bin: PathBuf::from(bin),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let linux_only = vec![make_tc(
            "x86_64-unknown-linux-gnu",
            vec!["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "/opt/linux/bin/rustc",
        )];

        let pure_mac_req = ExecuteRequest {
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            llvm_version: "20.1.5".to_string(),
            ..Default::default()
        };
        assert_eq!(
            find_matching_toolchain(&linux_only, &pure_mac_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/linux/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        let mut dylib_req = pure_mac_req.clone();
        dylib_req.input_manifest.push(InputFile {
            canonical_path: "deps/0/libpm.dylib".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        });
        assert_eq!(find_matching_toolchain(&linux_only, &dylib_req, false), None);

        let mut so_req = pure_mac_req.clone();
        so_req.input_manifest.push(InputFile {
            canonical_path: "deps/0/libpm.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: "b".repeat(64),
            symlink_target: String::new(),
        });
        assert_eq!(find_matching_toolchain(&linux_only, &so_req, false), None);

        // When both cross-host and exact-host toolchains exist, prefer exact host match.
        let both = vec![
            make_tc(
                "x86_64-unknown-linux-gnu",
                vec!["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
                "/opt/linux/bin/rustc",
            ),
            make_tc(
                "aarch64-apple-darwin",
                vec!["aarch64-apple-darwin"],
                "/opt/macos/bin/rustc",
            ),
        ];
        assert_eq!(
            find_matching_toolchain(&both, &pure_mac_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/macos/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "aarch64-apple-darwin".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        // Target arg injection tests.
        assert_eq!(
            ensure_worker_target_arg(
                vec!["--crate-type".into(), "rlib".into()],
                "x86_64-unknown-linux-gnu",
                "aarch64-apple-darwin",
            ),
            vec![
                "--target".to_string(),
                "aarch64-apple-darwin".to_string(),
                "--crate-type".to_string(),
                "rlib".to_string(),
            ]
        );
        assert_eq!(
            ensure_worker_target_arg(
                vec!["--".into(), "/__shardc__/src/lib.rs".into()],
                "x86_64-unknown-linux-gnu",
                "aarch64-apple-darwin",
            ),
            vec![
                "--target".to_string(),
                "aarch64-apple-darwin".to_string(),
                "--".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ]
        );
        // No-op when worker_host == target.
        assert_eq!(
            ensure_worker_target_arg(
                vec!["--crate-type".into(), "rlib".into()],
                "aarch64-apple-darwin",
                "aarch64-apple-darwin",
            ),
            vec!["--crate-type".to_string(), "rlib".to_string()]
        );
        // Does not duplicate existing --target or --target= before `--`.
        assert_eq!(
            ensure_worker_target_arg(
                vec![
                    "--crate-type".into(),
                    "rlib".into(),
                    "--target".into(),
                    "aarch64-apple-darwin".into(),
                ],
                "x86_64-unknown-linux-gnu",
                "aarch64-apple-darwin",
            ),
            vec![
                "--crate-type".to_string(),
                "rlib".to_string(),
                "--target".to_string(),
                "aarch64-apple-darwin".to_string(),
            ]
        );
        assert_eq!(
            ensure_worker_target_arg(
                vec!["--target=aarch64-apple-darwin".into(), "src/lib.rs".into()],
                "x86_64-unknown-linux-gnu",
                "aarch64-apple-darwin",
            ),
            vec![
                "--target=aarch64-apple-darwin".to_string(),
                "src/lib.rs".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn worker_pull_missing_inputs_and_upload_blobs_concurrently() {
        use crate::cas::CasKeyMode;
        use crate::coordinator::service::serve_coordinator_on_listener;
        use crate::coordinator::state::CoordinatorState;
        use tokio::net::TcpListener;

        let coord_dir = tempfile::tempdir().unwrap();
        let worker_dir = tempfile::tempdir().unwrap();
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
        let cas_client =
            CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(channel))
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker_cas = CasStore::open(
            worker_dir.path().join("cas"),
            CasKeyMode::DigestAndExec,
            32 * 1024 * 1024,
        )
        .unwrap();
        let worker_tree_cache =
            WorkerTreeCache::open(&worker_dir.path().join("cas"), 32 * 1024 * 1024).unwrap();

        // Populate 20 blobs in coordinator CAS (> MAX_CONCURRENT_CAS_TRANSFERS),
        // with 1 already present in worker CAS and 1 duplicate entry in manifest.
        let mut manifest = Vec::new();
        let mut expected_blobs = Vec::new();
        for i in 0..20usize {
            let data = format!("concurrent-input-blob-{i:02}-{}", "x".repeat(i * 64)).into_bytes();
            let digest = state
                .cas
                .put_bytes(None, false, &data, CAS_PIN_GRACE)
                .unwrap();
            if i == 0 {
                worker_cas
                    .put_bytes(None, i % 5 == 0, &data, CAS_PIN_GRACE)
                    .unwrap();
            }
            manifest.push(InputFile {
                canonical_path: format!("src/f{i}.rs"),
                kind: InputKind::Regular as i32,
                is_executable: i % 5 == 0,
                digest: digest.clone(),
                symlink_target: String::new(),
            });
            expected_blobs.push((digest, data, i % 5 == 0));
        }
        // Duplicate an entry in the manifest.
        manifest.push(manifest[3].clone());

        let (pins, tree_pins) = pull_missing_inputs(
            &cas_client,
            &worker_cas,
            &worker_tree_cache,
            &manifest,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(pins.len(), 20);
        assert!(tree_pins.is_empty());
        for (digest, expected_data, is_exec) in &expected_blobs {
            let got = worker_cas
                .read_bytes(&CasBlobKey::new(digest, *is_exec))
                .unwrap();
            assert_eq!(&got, expected_data);
        }
        drop(pins);

        // Also verify GrpcOutputUploader::upload_blobs uploads > MAX_CONCURRENT_CAS_TRANSFERS
        // deduplicated blobs directly without a FindMissingBlobs round-trip.
        let uploader = GrpcOutputUploader {
            cas_pool: Arc::new(WorkerCasPool::from_single(cas_client.clone())),
            cas: Arc::clone(&worker_cas),
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };
        let mut out_blobs = Vec::new();
        let mut expected_outputs = Vec::new();
        for i in 0..20usize {
            let data = format!("concurrent-output-blob-{i:02}-{}", "y".repeat(i * 64)).into_bytes();
            let digest = blake3::hash(&data).to_hex().to_string();
            out_blobs.push((digest.clone(), data.clone()));
            expected_outputs.push((digest, data));
        }
        // Add a duplicate and an already-existing blob.
        out_blobs.push(out_blobs[0].clone());
        out_blobs.push((expected_blobs[1].0.clone(), expected_blobs[1].1.clone()));

        uploader.upload_blobs(out_blobs).await.unwrap();
        for (digest, expected_data) in &expected_outputs {
            let got = state
                .cas
                .read_bytes(&CasBlobKey::new(digest, false))
                .unwrap();
            assert_eq!(&got, expected_data);
        }

        server_task.abort();
    }

    #[test]
    fn worker_aggregate_toolchain_infos_ors_cgu_sharding_supported() {
        let make_tc = |targets: Vec<&str>, bin: &str, supported: bool| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.101.0-nightly".to_string(),
                commit_hash: "deadbeef12345678".to_string(),
                commit_date: "2026-11-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "22.0.0".to_string(),
                target_triples: targets.into_iter().map(ToString::to_string).collect(),
                cgu_sharding_supported: supported,
                supports_sysroot_lld_linking: supported,
                bitcode_sharding_supported: supported,
                llvm_targets: if supported {
                    vec!["x86_64".to_string(), "aarch64".to_string()]
                } else {
                    vec!["x86_64".to_string(), "x86_64".to_string()]
                },
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: supported,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: false,
                supports_dtlto_leader: false,
            },
            rustc_bin: PathBuf::from(bin),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: supported.then(|| PathBuf::from("/tmp/libshardc_codegen.so")),
            lld_bin: supported.then(|| PathBuf::from("/tmp/rust-lld")),
            darwin_lld_bin: supported.then(|| PathBuf::from("/tmp/rust-lld")),
            msvc_lld_bin: None,
            llvm_lib_path: supported.then(|| PathBuf::from("/tmp/libLLVM.so.22")),
            rustup_toolchain_name: None,
        };

        let aggregated = aggregate_toolchain_infos(
            &[
                make_tc(vec!["x86_64-unknown-linux-gnu"], "/opt/a/bin/rustc", false),
                make_tc(
                    vec!["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"],
                    "/opt/b/bin/rustc",
                    true,
                ),
            ],
            true,
            false,
            false,
        );
        assert_eq!(aggregated.len(), 1);
        assert!(aggregated[0].cgu_sharding_supported);
        assert!(aggregated[0].supports_sysroot_lld_linking);
        assert!(aggregated[0].bitcode_sharding_supported);
        assert_eq!(
            aggregated[0].target_triples,
            vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-unknown-linux-gnu".to_string(),
            ]
        );
        assert_eq!(
            aggregated[0].llvm_targets,
            vec!["x86_64".to_string(), "aarch64".to_string()]
        );

        let aggregated_disallowed = aggregate_toolchain_infos(
            &[
                make_tc(vec!["x86_64-unknown-linux-gnu"], "/opt/a/bin/rustc", false),
                make_tc(vec!["aarch64-unknown-linux-gnu"], "/opt/b/bin/rustc", true),
            ],
            false,
            false,
            false,
        );
        assert_eq!(aggregated_disallowed.len(), 1);
        assert!(!aggregated_disallowed[0].supports_sysroot_lld_linking);
        assert!(aggregated_disallowed[0].bitcode_sharding_supported);

        let aggregated_false = aggregate_toolchain_infos(
            &[
                make_tc(vec!["x86_64-unknown-linux-gnu"], "/opt/a/bin/rustc", false),
                make_tc(vec!["aarch64-unknown-linux-gnu"], "/opt/b/bin/rustc", false),
            ],
            true,
            false,
            false,
        );
        assert_eq!(aggregated_false.len(), 1);
        assert!(!aggregated_false[0].cgu_sharding_supported);
        assert!(!aggregated_false[0].supports_sysroot_lld_linking);
        assert!(!aggregated_false[0].bitcode_sharding_supported);
        assert_eq!(aggregated_false[0].llvm_targets, vec!["x86_64".to_string()]);
    }

    #[test]
    fn aggregate_toolchain_infos_ors_parallel_frontend_supported() {
        let make_tc = |bin: &str, parallel_frontend_supported: bool| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.101.0-nightly".to_string(),
                commit_hash: "deadbeef12345678".to_string(),
                commit_date: "2026-11-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "22.0.0".to_string(),
                target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: false,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: false,
                supports_dtlto_leader: false,
            },
            rustc_bin: PathBuf::from(bin),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let aggregated = aggregate_toolchain_infos(
            &[
                make_tc("/opt/a/bin/rustc", false),
                make_tc("/opt/b/bin/rustc", true),
            ],
            false,
            false,
            false,
        );
        assert_eq!(aggregated.len(), 1);
        assert!(aggregated[0].parallel_frontend_supported);

        let aggregated_false = aggregate_toolchain_infos(
            &[
                make_tc("/opt/a/bin/rustc", false),
                make_tc("/opt/b/bin/rustc", false),
            ],
            false,
            false,
            false,
        );
        assert_eq!(aggregated_false.len(), 1);
        assert!(!aggregated_false[0].parallel_frontend_supported);
    }

    #[test]
    fn aggregate_toolchain_infos_ors_cranelift_supported() {
        let make_tc = |bin: &str, cranelift_supported: bool| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.101.0-nightly".to_string(),
                commit_hash: "deadbeef12345678".to_string(),
                commit_date: "2026-11-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "22.0.0".to_string(),
                target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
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
            },
            rustc_bin: PathBuf::from(bin),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let aggregated = aggregate_toolchain_infos(
            &[
                make_tc("/opt/a/bin/rustc", false),
                make_tc("/opt/b/bin/rustc", true),
            ],
            false,
            false,
            false,
        );
        assert_eq!(aggregated.len(), 1);
        assert!(aggregated[0].cranelift_supported);

        let aggregated_false = aggregate_toolchain_infos(
            &[
                make_tc("/opt/a/bin/rustc", false),
                make_tc("/opt/b/bin/rustc", false),
            ],
            false,
            false,
            false,
        );
        assert_eq!(aggregated_false.len(), 1);
        assert!(!aggregated_false[0].cranelift_supported);
    }

    #[test]
    fn find_matching_toolchain_enforces_cranelift_supported() {
        let make_tc = |bin: &str, cranelift_supported: bool| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.101.0-nightly".to_string(),
                commit_hash: "deadbeef12345678".to_string(),
                commit_date: "2026-11-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "23.1.5".to_string(),
                target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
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
            },
            rustc_bin: PathBuf::from(bin),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let llvm_only = vec![make_tc("/opt/llvm-only/bin/rustc", false)];
        let both = vec![
            make_tc("/opt/llvm-only/bin/rustc", false),
            make_tc("/opt/with-clif/bin/rustc", true),
        ];

        let make_req = |args: Vec<&str>| ExecuteRequest {
            rustc_release: "1.101.0-nightly".to_string(),
            rustc_commit_hash: "deadbeef12345678".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "23.1.5".to_string(),
            normalized_args: args.into_iter().map(ToString::to_string).collect(),
            ..Default::default()
        };

        let clif_req = make_req(vec!["-Z", "codegen-backend=cranelift"]);
        assert_eq!(find_matching_toolchain(&llvm_only, &clif_req, false), None);
        assert_eq!(
            find_matching_toolchain(&both, &clif_req, false).map(|m| m.rustc_bin),
            Some(PathBuf::from("/opt/with-clif/bin/rustc"))
        );

        let llvm_req = make_req(vec!["-Z", "codegen-backend=llvm"]);
        assert_eq!(
            find_matching_toolchain(&llvm_only, &llvm_req, false).map(|m| m.rustc_bin),
            Some(PathBuf::from("/opt/llvm-only/bin/rustc"))
        );

        let last_wins_llvm_req = make_req(vec![
            "-Z",
            "codegen-backend=cranelift",
            "-Z",
            "codegen-backend=llvm",
        ]);
        assert_eq!(
            find_matching_toolchain(&llvm_only, &last_wins_llvm_req, false).map(|m| m.rustc_bin),
            Some(PathBuf::from("/opt/llvm-only/bin/rustc"))
        );
    }

    #[test]
    fn find_matching_toolchain_requires_clippy_bin_when_driver_is_clippy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing_clippy = dir.path().join("missing-clippy-driver");
        let ready_clippy = dir.path().join("ready-clippy-driver");
        std::fs::write(&ready_clippy, b"#!/bin/sh\n").expect("write fake clippy-driver");

        let make_tc = |bin: &str, clippy_supported: bool, clippy_bin: Option<PathBuf>| {
            DiscoveredToolchain {
                info: ToolchainInfo {
                    rustc_release: "1.99.1".to_string(),
                    commit_hash: "deadbeef12345678".to_string(),
                    commit_date: "2026-09-01".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    llvm_version: "22.0.0".to_string(),
                    target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                    cgu_sharding_supported: false,
                    supports_sysroot_lld_linking: false,
                    bitcode_sharding_supported: false,
                    llvm_targets: Vec::new(),
                    parallel_frontend_supported: false,
                    cranelift_supported: false,
                    supports_darwin_lld_linking: false,
                    supports_msvc_lld_linking: false,
                    clippy_supported,
                    rustdoc_supported: false,
                    supports_bundled_rust_lld: false,
                    supports_dtlto_leader: false,
                },
                rustc_bin: PathBuf::from(bin),
                clippy_bin,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            }
        };

        let toolchains = vec![
            make_tc("/opt/no-clippy/bin/rustc", false, None),
            make_tc("/opt/missing-file/bin/rustc", true, Some(missing_clippy)),
            make_tc(
                "/opt/with-clippy/bin/rustc",
                true,
                Some(ready_clippy.clone()),
            ),
        ];

        let rustc_req = ExecuteRequest {
            rustc_release: "1.99.1".to_string(),
            rustc_commit_hash: "deadbeef12345678".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "22.0.0".to_string(),
            driver_kind: crate::proto::DriverKind::Rustc as i32,
            ..Default::default()
        };
        assert_eq!(
            find_matching_toolchain(&toolchains, &rustc_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/no-clippy/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        let clippy_req = ExecuteRequest {
            driver_kind: crate::proto::DriverKind::Clippy as i32,
            ..rustc_req
        };
        assert_eq!(
            find_matching_toolchain(&toolchains[..2], &clippy_req, false),
            None
        );
        assert_eq!(
            find_matching_toolchain(&toolchains, &clippy_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/with-clippy/bin/rustc"),
                clippy_bin: Some(ready_clippy),
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        let aggregated = aggregate_toolchain_infos(&toolchains, false, false, false);
        assert_eq!(aggregated.len(), 1);
        assert!(aggregated[0].clippy_supported);
    }

    #[test]
    fn find_matching_toolchain_requires_rustdoc_bin_when_driver_is_rustdoc_test() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing_rustdoc = dir.path().join("missing-rustdoc");
        let ready_rustdoc = dir.path().join("ready-rustdoc");
        std::fs::write(&ready_rustdoc, b"#!/bin/sh\n").expect("write fake rustdoc");

        let make_tc = |bin: &str, rustdoc_supported: bool, rustdoc_bin: Option<PathBuf>| {
            DiscoveredToolchain {
                info: ToolchainInfo {
                    rustc_release: "1.99.1".to_string(),
                    commit_hash: "deadbeef12345678".to_string(),
                    commit_date: "2026-09-01".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    llvm_version: "22.0.0".to_string(),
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
                    rustdoc_supported,
                    supports_bundled_rust_lld: false,
                    supports_dtlto_leader: false,
                },
                rustc_bin: PathBuf::from(bin),
                clippy_bin: None,
                rustdoc_bin,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            }
        };

        let toolchains = vec![
            make_tc("/opt/no-rustdoc/bin/rustc", false, None),
            make_tc("/opt/missing-file/bin/rustc", true, Some(missing_rustdoc)),
            make_tc(
                "/opt/with-rustdoc/bin/rustc",
                true,
                Some(ready_rustdoc.clone()),
            ),
        ];

        let rustc_req = ExecuteRequest {
            rustc_release: "1.99.1".to_string(),
            rustc_commit_hash: "deadbeef12345678".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "22.0.0".to_string(),
            driver_kind: crate::proto::DriverKind::Rustc as i32,
            ..Default::default()
        };
        assert_eq!(
            find_matching_toolchain(&toolchains, &rustc_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/no-rustdoc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        let rustdoc_req = ExecuteRequest {
            driver_kind: crate::proto::DriverKind::RustdocTest as i32,
            ..rustc_req
        };
        assert_eq!(
            find_matching_toolchain(&toolchains[..2], &rustdoc_req, false),
            None
        );
        assert_eq!(
            find_matching_toolchain(&toolchains, &rustdoc_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/with-rustdoc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: Some(ready_rustdoc),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        let masked = aggregate_toolchain_infos(&toolchains, false, false, false);
        assert_eq!(masked.len(), 1);
        assert!(!masked[0].rustdoc_supported);

        let allowed = aggregate_toolchain_infos(&toolchains, false, false, true);
        assert_eq!(allowed.len(), 1);
        assert!(allowed[0].rustdoc_supported);
    }

    #[test]
    fn worker_hydrate_cached_cgu_plugins_sets_flag_only_for_cached_nightly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plugins_dir = dir.path();

        let cached_commit = "aaaa1111bbbb2222";
        let uncached_commit = "cccc3333dddd4444";
        let stable_commit = "eeee5555ffff6666";
        let host = "x86_64-unknown-linux-gnu";

        let cached_path = cached_plugin_path(plugins_dir, cached_commit, host);
        std::fs::create_dir_all(cached_path.parent().unwrap()).expect("create plugin dir");
        std::fs::write(&cached_path, b"fake-plugin").expect("write cached plugin");

        // Even if a file exists at the cache path for a stable toolchain, it must not hydrate.
        let stable_path = cached_plugin_path(plugins_dir, stable_commit, host);
        std::fs::create_dir_all(stable_path.parent().unwrap()).expect("create stable plugin dir");
        std::fs::write(&stable_path, b"fake-stable-plugin").expect("write stable plugin");

        let mut toolchains = vec![
            DiscoveredToolchain {
                info: ToolchainInfo {
                    rustc_release: "1.101.0-nightly".to_string(),
                    commit_hash: cached_commit.to_string(),
                    commit_date: "2026-11-01".to_string(),
                    host_triple: host.to_string(),
                    llvm_version: "22.0.0".to_string(),
                    target_triples: vec![host.to_string()],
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
                },
                rustc_bin: PathBuf::from("/opt/nightly-cached/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
            DiscoveredToolchain {
                info: ToolchainInfo {
                    rustc_release: "1.101.0-nightly".to_string(),
                    commit_hash: uncached_commit.to_string(),
                    commit_date: "2026-11-01".to_string(),
                    host_triple: host.to_string(),
                    llvm_version: "22.0.0".to_string(),
                    target_triples: vec![host.to_string()],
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
                },
                rustc_bin: PathBuf::from("/opt/nightly-uncached/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
            DiscoveredToolchain {
                info: ToolchainInfo {
                    rustc_release: "1.88.0".to_string(),
                    commit_hash: stable_commit.to_string(),
                    commit_date: "2025-06-23".to_string(),
                    host_triple: host.to_string(),
                    llvm_version: "20.1.5".to_string(),
                    target_triples: vec![host.to_string()],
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
                },
                rustc_bin: PathBuf::from("/opt/stable/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        ];

        hydrate_cached_cgu_plugins(&mut toolchains, plugins_dir);

        assert_eq!(toolchains[0].cgu_plugin_path.as_ref(), Some(&cached_path));
        assert!(toolchains[0].info.cgu_sharding_supported);

        assert!(toolchains[1].cgu_plugin_path.is_none());
        assert!(!toolchains[1].info.cgu_sharding_supported);

        assert!(toolchains[2].cgu_plugin_path.is_none());
        assert!(!toolchains[2].info.cgu_sharding_supported);
    }

    #[test]
    fn worker_find_matching_toolchain_requires_ready_cgu_plugin_when_sharded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing_plugin = dir.path().join("missing.so");
        let ready_plugin = dir.path().join("ready.so");
        std::fs::write(&ready_plugin, b"plugin").expect("write ready plugin");

        let make_tc = |bin: &str, plugin: Option<PathBuf>| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.101.0-nightly".to_string(),
                commit_hash: "deadbeef12345678".to_string(),
                commit_date: "2026-11-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "22.0.0".to_string(),
                target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                cgu_sharding_supported: plugin.is_some(),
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
            },
            rustc_bin: PathBuf::from(bin),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: plugin,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let toolchains = vec![
            make_tc("/opt/no-plugin/bin/rustc", None),
            make_tc("/opt/missing-plugin/bin/rustc", Some(missing_plugin)),
            make_tc("/opt/ready-plugin/bin/rustc", Some(ready_plugin.clone())),
        ];

        let req = ExecuteRequest {
            rustc_release: "1.101.0-nightly".to_string(),
            rustc_commit_hash: "deadbeef12345678".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "22.0.0".to_string(),
            ..Default::default()
        };

        // Unsharded matches the first sysroot even without plugin.
        assert_eq!(
            find_matching_toolchain(&toolchains, &req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/no-plugin/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        // Sharded skips both `None` and non-existent file, selecting the ready sysroot.
        assert_eq!(
            find_matching_toolchain(&toolchains, &req, true),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/ready-plugin/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: Some(ready_plugin),
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        // If no sysroot has an existing plugin file, sharded lookup returns None.
        assert_eq!(
            find_matching_toolchain(&toolchains[..2], &req, true),
            None
        );
    }

    #[tokio::test]
    async fn worker_assemble_mailbox_buffers_early_delivery_and_clears_on_drop() {
        let mailboxes: AssembleMailboxMap = Arc::new(Mutex::new(HashMap::new()));
        let (mb_tx, mut mb_rx) = mpsc::unbounded_channel();
        mailboxes
            .lock()
            .expect("lock")
            .insert("job-assemble".to_string(), mb_tx);

        let guard = AssembleMailboxGuard {
            mailboxes: Arc::clone(&mailboxes),
            parent_job_id: "job-assemble".to_string(),
        };

        // Early DeliverShardObjects sent before consumer polls are buffered in order.
        for idx in [1u32, 2u32] {
            let tx = mailboxes
                .lock()
                .expect("lock")
                .get("job-assemble")
                .cloned()
                .expect("mailbox registered");
            tx.send(DeliverShardObjects {
                parent_job_id: "job-assemble".to_string(),
                shard_index: idx,
                ..Default::default()
            })
            .expect("send buffered");
        }

        let first = mb_rx.recv().await.expect("first message");
        let second = mb_rx.recv().await.expect("second message");
        assert_eq!(first.shard_index, 1);
        assert_eq!(second.shard_index, 2);

        // Clearing the map on session disconnect/shutdown wakes the receiver with None.
        mailboxes.lock().expect("lock").clear();
        assert!(mb_rx.recv().await.is_none());
        drop(guard);

        // Dropping AssembleMailboxGuard removes the entry from the map.
        let (mb_tx2, mut mb_rx2) = mpsc::unbounded_channel();
        mailboxes
            .lock()
            .expect("lock")
            .insert("job-assemble-2".to_string(), mb_tx2);
        let guard2 = AssembleMailboxGuard {
            mailboxes: Arc::clone(&mailboxes),
            parent_job_id: "job-assemble-2".to_string(),
        };
        assert!(mailboxes.lock().expect("lock").contains_key("job-assemble-2"));
        drop(guard2);
        assert!(!mailboxes.lock().expect("lock").contains_key("job-assemble-2"));
        assert!(mb_rx2.recv().await.is_none());
    }

    #[test]
    fn worker_validate_shard_spec_validates_remap_overrides() {
        use crate::proto::RemapOverride;

        let valid = validate_shard_spec(
            "job-1",
            ShardSpec {
                shard_index: 1,
                shard_total: 2,
                role: ShardRole::Shard as i32,
                inject_lto_off: true,
                parent_job_id: "parent-1".to_string(),
                remap_overrides: vec![
                    RemapOverride {
                        from_canonical: format!("{CANONICAL_PREFIX}/src"),
                        to: "/client/src".to_string(),
                    },
                    RemapOverride {
                        from_canonical: format!("{CANONICAL_PREFIX}/out"),
                        to: "/client/out".to_string(),
                    },
                ],
                collect_env_deps: true,
            },
            false,
        )
        .expect("valid ShardSpec");
        assert!(valid.collect_env_deps);
        assert_eq!(
            valid.remap_overrides,
            vec![
                (format!("{CANONICAL_PREFIX}/src"), "/client/src".to_string()),
                (format!("{CANONICAL_PREFIX}/out"), "/client/out".to_string()),
            ]
        );

        let missing_prefix = validate_shard_spec(
            "job-1",
            ShardSpec {
                shard_index: 1,
                shard_total: 2,
                role: ShardRole::Shard as i32,
                inject_lto_off: false,
                parent_job_id: "parent-1".to_string(),
                remap_overrides: vec![RemapOverride {
                    from_canonical: "/other/src".to_string(),
                    to: "/client/src".to_string(),
                }],
                collect_env_deps: false,
            },
            false,
        );
        assert!(missing_prefix.is_err());

        let with_equals = validate_shard_spec(
            "job-1",
            ShardSpec {
                shard_index: 1,
                shard_total: 2,
                role: ShardRole::Shard as i32,
                inject_lto_off: false,
                parent_job_id: "parent-1".to_string(),
                remap_overrides: vec![RemapOverride {
                    from_canonical: format!("{CANONICAL_PREFIX}/src=bad"),
                    to: "/client/src".to_string(),
                }],
                collect_env_deps: false,
            },
            false,
        );
        assert!(with_equals.is_err());
    }

    #[tokio::test]
    async fn worker_pull_missing_inputs_singleflight_deduplicates_concurrent_downloads() {
        use std::sync::atomic::AtomicUsize;
        use crate::cas::CasKeyMode;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BlobChunk, FindMissingBlobsRequest, FindMissingBlobsResponse, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct CountingMockCas {
            digest: String,
            data: Vec<u8>,
            download_calls: Arc<AtomicUsize>,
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

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let req = request.into_inner();
                if req.digest != self.digest {
                    return Err(tonic::Status::not_found("unexpected digest"));
                }
                self.download_calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(30)).await;
                let chunks = encode_blob_chunks(&self.digest, &self.data)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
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
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }
        }

        let payload = b"shared-singleflight-rlib-payload-for-many-workers".to_vec();
        let digest = blake3::hash(&payload).to_hex().to_string();
        let download_calls = Arc::new(AtomicUsize::new(0));
        let mock_cas = CountingMockCas {
            digest: digest.clone(),
            data: payload.clone(),
            download_calls: Arc::clone(&download_calls),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
            .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)
            .tcp_nodelay(true);
        let mut clients = Vec::with_capacity(WORKER_CAS_POOL_SIZE);
        for _ in 0..WORKER_CAS_POOL_SIZE {
            let ch = endpoint.connect().await.unwrap();
            clients.push(
                CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(ch))
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            );
        }
        let cas_pool = Arc::new(WorkerCasPool::new(clients));

        let worker_dir = tempfile::tempdir().unwrap();
        let worker_cas = CasStore::open(
            worker_dir.path().join("cas"),
            CasKeyMode::DigestAndExec,
            32 * 1024 * 1024,
        )
        .unwrap();
        let worker_tree_cache =
            WorkerTreeCache::open(&worker_dir.path().join("cas"), 32 * 1024 * 1024).unwrap();

        let manifest = vec![InputFile {
            canonical_path: "deps/libshared.rlib".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: digest.clone(),
            symlink_target: String::new(),
        }];

        let mut tasks = JoinSet::new();
        for _ in 0..10 {
            let pool = Arc::clone(&cas_pool);
            let cas = Arc::clone(&worker_cas);
            let tc = Arc::clone(&worker_tree_cache);
            let m = manifest.clone();
            tasks.spawn(
                async move { pull_missing_inputs_with_pool(&pool, &cas, &tc, &m, &[]).await },
            );
        }

        let mut all_pins = Vec::new();
        while let Some(res) = tasks.join_next().await {
            let (pins, tree_pins) = res.unwrap().unwrap();
            assert_eq!(pins.len(), 1);
            assert!(tree_pins.is_empty());
            all_pins.push(pins);
        }

        assert_eq!(download_calls.load(Ordering::SeqCst), 1);
        assert!(!cas_pool.batch_download_supported.load(Ordering::Relaxed));
        let stored = worker_cas
            .read_bytes(&CasBlobKey::new(&digest, false))
            .unwrap();
        assert_eq!(stored, payload);
        assert!(
            cas_pool
                .in_flight_downloads
                .lock()
                .unwrap()
                .is_empty()
        );
        drop(all_pins);
        server_task.abort();
    }

    #[tokio::test]
    async fn worker_batch_download_populates_cas_and_tree_cache_and_falls_back_on_unimplemented() {
        use std::sync::atomic::AtomicUsize;
        use crate::cas::CasKeyMode;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            BlobChunk, FindMissingBlobsRequest, FindMissingBlobsResponse, UploadBlobResponse,
            batch_download_blob_event,
        };
        use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct BatchMockCas {
            blobs: Arc<HashMap<String, Vec<u8>>>,
            batch_calls: Arc<AtomicUsize>,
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
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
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

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("batch should handle this"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                self.batch_calls.fetch_add(1, Ordering::SeqCst);
                let digests = request.into_inner().digests;
                let blobs = Arc::clone(&self.blobs);
                let (tx, rx) = mpsc::channel(16);
                tokio::spawn(async move {
                    for d in digests {
                        if let Some(data) = blobs.get(&d) {
                            let chunks = encode_blob_chunks(&d, data).unwrap();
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
                                        batch_download_blob_event::Event::NotFoundDigest(d),
                                    ),
                                }))
                                .await;
                        }
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }
        }

        // 1. BatchDownloadBlobs populates Regular CAS (including 0-byte and multi-chunk >1 MiB)
        //    and WorkerTreeCache, and handles NotFoundDigest cleanly.
        let zero_bytes: Vec<u8> = Vec::new();
        let zero_digest = blake3::hash(&zero_bytes).to_hex().to_string();
        let large_bytes = vec![b'Z'; 1_500_000];
        let large_digest = blake3::hash(&large_bytes).to_hex().to_string();
        let bundle_bytes = encode_tree_bundle(&mut [
            TreeEntry {
                rel_path: "lib.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"pub fn batch_ok() -> bool { true }\n".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "tool.sh".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: true,
                    data: b"#!/bin/sh\necho ok\n".to_vec(),
                },
            },
        ])
        .unwrap();
        let bundle_digest = blake3::hash(&bundle_bytes).to_hex().to_string();

        let mut blob_map = HashMap::new();
        blob_map.insert(zero_digest.clone(), zero_bytes.clone());
        blob_map.insert(large_digest.clone(), large_bytes.clone());
        blob_map.insert(bundle_digest.clone(), bundle_bytes.clone());

        let batch_calls = Arc::new(AtomicUsize::new(0));
        let batch_mock = BatchMockCas {
            blobs: Arc::new(blob_map),
            batch_calls: Arc::clone(&batch_calls),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(batch_mock))
                .serve_with_incoming(incoming)
                .await;
        });

        let ch = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let cas_client = CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(ch))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let cas_pool = Arc::new(WorkerCasPool::from_single(cas_client));

        let worker_dir = tempfile::tempdir().unwrap();
        let worker_cas = CasStore::open(
            worker_dir.path().join("cas"),
            CasKeyMode::DigestAndExec,
            32 * 1024 * 1024,
        )
        .unwrap();
        let worker_tree_cache =
            WorkerTreeCache::open(&worker_dir.path().join("cas"), 32 * 1024 * 1024).unwrap();

        let manifest = vec![
            InputFile {
                canonical_path: "deps/empty.txt".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: zero_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "deps/large.rlib".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: large_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: bundle_digest.clone(),
                symlink_target: String::new(),
            },
        ];

        let (pins, tree_pins) = pull_missing_inputs_with_pool(
            &cas_pool,
            &worker_cas,
            &worker_tree_cache,
            &manifest,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(pins.len(), 2);
        assert_eq!(tree_pins.len(), 1);
        assert_eq!(batch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            worker_cas
                .read_bytes(&CasBlobKey::new(&zero_digest, false))
                .unwrap(),
            zero_bytes
        );
        assert_eq!(
            worker_cas
                .read_bytes(&CasBlobKey::new(&large_digest, false))
                .unwrap(),
            large_bytes
        );
        assert!(
            worker_tree_cache
                .tree_path(&bundle_digest)
                .unwrap()
                .join("lib.rs")
                .is_file()
        );
        drop(pins);
        drop(tree_pins);

        // Requesting present + missing digest delivers NotFoundDigest cleanly.
        let missing_digest = "f".repeat(64);
        let manifest_missing = vec![
            InputFile {
                canonical_path: "deps/empty.txt".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: zero_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "deps/missing.rlib".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: missing_digest,
                symlink_target: String::new(),
            },
        ];
        let err = pull_missing_inputs_with_pool(
            &cas_pool,
            &worker_cas,
            &worker_tree_cache,
            &manifest_missing,
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not found"));
        server_task.abort();

        // 2. UNIMPLEMENTED fallback on first stream message preserves singleflight deduplication
        //    (LegacyMockCas download_calls == 1 per unique blob across concurrent pulls).
        #[derive(Clone)]
        struct LegacyMockCas {
            blobs: Arc<HashMap<String, Vec<u8>>>,
            download_calls: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl CasService for LegacyMockCas {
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

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let d = request.into_inner().digest;
                let Some(data) = self.blobs.get(&d) else {
                    return Err(tonic::Status::not_found("missing"));
                };
                self.download_calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(25)).await;
                let chunks = encode_blob_chunks(&d, data)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
                let (tx, rx) = mpsc::channel(4);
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
                Err(tonic::Status::unimplemented("legacy"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                let (tx, rx) = mpsc::channel(1);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Err(tonic::Status::unimplemented("legacy stream")))
                        .await;
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("legacy"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("legacy"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }
        }

        let reg_payload = b"legacy-fallback-regular-blob".to_vec();
        let reg_digest = blake3::hash(&reg_payload).to_hex().to_string();
        let mut legacy_map = HashMap::new();
        legacy_map.insert(reg_digest.clone(), reg_payload.clone());
        legacy_map.insert(bundle_digest.clone(), bundle_bytes);

        let legacy_calls = Arc::new(AtomicUsize::new(0));
        let legacy_mock = LegacyMockCas {
            blobs: Arc::new(legacy_map),
            download_calls: Arc::clone(&legacy_calls),
        };
        let legacy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let legacy_addr = legacy_listener.local_addr().unwrap();
        let legacy_incoming = TcpIncoming::from(legacy_listener).with_nodelay(Some(true));
        let legacy_server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(legacy_mock))
                .serve_with_incoming(legacy_incoming)
                .await;
        });

        let legacy_ch = Endpoint::from_shared(format!("http://{legacy_addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let legacy_client =
            CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(legacy_ch))
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let legacy_pool = Arc::new(WorkerCasPool::from_single(legacy_client));

        let legacy_dir = tempfile::tempdir().unwrap();
        let legacy_cas = CasStore::open(
            legacy_dir.path().join("cas"),
            CasKeyMode::DigestAndExec,
            32 * 1024 * 1024,
        )
        .unwrap();
        let legacy_tc =
            WorkerTreeCache::open(&legacy_dir.path().join("cas"), 32 * 1024 * 1024).unwrap();

        let legacy_manifest = vec![
            InputFile {
                canonical_path: "deps/liblegacy.rlib".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: reg_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: bundle_digest.clone(),
                symlink_target: String::new(),
            },
        ];

        let mut join_set = JoinSet::new();
        for _ in 0..8 {
            let pool = Arc::clone(&legacy_pool);
            let cas = Arc::clone(&legacy_cas);
            let tc = Arc::clone(&legacy_tc);
            let m = legacy_manifest.clone();
            join_set.spawn(
                async move { pull_missing_inputs_with_pool(&pool, &cas, &tc, &m, &[]).await },
            );
        }
        while let Some(res) = join_set.join_next().await {
            let (p, tp) = res.unwrap().unwrap();
            assert_eq!(p.len(), 1);
            assert_eq!(tp.len(), 1);
        }

        // 1 download for Regular + 1 download for TreeBundle == 2 total (1 per unique blob).
        assert_eq!(legacy_calls.load(Ordering::SeqCst), 2);
        assert!(!legacy_pool.batch_download_supported.load(Ordering::Relaxed));
        assert_eq!(
            legacy_cas
                .read_bytes(&CasBlobKey::new(&reg_digest, false))
                .unwrap(),
            reg_payload
        );
        assert!(
            legacy_tc
                .tree_path(&bundle_digest)
                .unwrap()
                .join("tool.sh")
                .is_file()
        );
        assert!(legacy_pool.in_flight_downloads.lock().unwrap().is_empty());
        assert!(
            legacy_pool
                .in_flight_tree_downloads
                .lock()
                .unwrap()
                .is_empty()
        );
        legacy_server.abort();
    }

    #[test]
    fn worker_find_matching_toolchain_enforces_native_host_for_worker_native_libc() {
        let make_tc = |host: &str, targets: Vec<&str>, bin: &str| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.88.0".to_string(),
                commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                commit_date: "2025-06-23".to_string(),
                host_triple: host.to_string(),
                llvm_version: "20.1.5".to_string(),
                target_triples: targets.into_iter().map(ToString::to_string).collect(),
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
            },
            rustc_bin: PathBuf::from(bin),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let toolchains = vec![
            make_tc(
                "x86_64-unknown-linux-gnu",
                vec!["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"],
                "/opt/x86_64/bin/rustc",
            ),
            make_tc(
                "aarch64-unknown-linux-gnu",
                vec!["aarch64-unknown-linux-gnu"],
                "/opt/aarch64/bin/rustc",
            ),
        ];

        // Even with empty deps/, WorkerNativeLibc rejects cross-host sysroot when only x86_64 exists.
        let aarch64_native_req = ExecuteRequest {
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            host_triple: "aarch64-unknown-linux-gnu".to_string(),
            target_triple: "aarch64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.5".to_string(),
            link_mode: LinkMode::WorkerNativeLibc as i32,
            ..Default::default()
        };
        assert_eq!(
            find_matching_toolchain(&toolchains[..1], &aarch64_native_req, false),
            None
        );

        // When both toolchains are present, WorkerNativeLibc selects only tc.host_triple == req.target_triple.
        assert_eq!(
            find_matching_toolchain(&toolchains, &aarch64_native_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/aarch64/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "aarch64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        // Cross-target request (target != host) is rejected under WorkerNativeLibc.
        let cross_target_req = ExecuteRequest {
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "aarch64-unknown-linux-gnu".to_string(),
            ..aarch64_native_req.clone()
        };
        assert_eq!(
            find_matching_toolchain(&toolchains, &cross_target_req, false),
            None
        );

        // ClientVirtualSysroot requires both supports_sysroot_lld_linking and an existing lld_bin file,
        // and permits cross-host linking when !requires_host_abi.
        let virtual_sysroot_req = ExecuteRequest {
            link_mode: LinkMode::ClientVirtualSysroot as i32,
            ..aarch64_native_req.clone()
        };
        assert_eq!(
            find_matching_toolchain(&toolchains, &virtual_sysroot_req, false),
            None
        );

        let lld_dir = tempfile::tempdir().unwrap();
        let real_lld = lld_dir.path().join("rust-lld");
        std::fs::write(&real_lld, b"lld").unwrap();
        let mut vsys_toolchains = vec![DiscoveredToolchain {
            info: ToolchainInfo {
                supports_sysroot_lld_linking: true,
                ..toolchains[0].info.clone()
            },
            rustc_bin: toolchains[0].rustc_bin.clone(),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: Some(real_lld.clone()),
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];
        assert_eq!(
            find_matching_toolchain(&vsys_toolchains, &virtual_sysroot_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/x86_64/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: Some(real_lld),
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );
        vsys_toolchains[0].lld_bin = Some(lld_dir.path().join("missing-lld"));
        assert_eq!(
            find_matching_toolchain(&vsys_toolchains, &virtual_sysroot_req, false),
            None
        );

        let unknown_mode_req = ExecuteRequest {
            link_mode: 99,
            ..aarch64_native_req
        };
        assert_eq!(
            find_matching_toolchain(&toolchains, &unknown_mode_req, false),
            None
        );
    }

    #[tokio::test]
    async fn worker_run_assigned_job_link_fallback_preserves_speed_score() {
        struct MockLinkFallbackExecutor;

        #[async_trait::async_trait]
        impl Executor for MockLinkFallbackExecutor {
            async fn execute(
                &self,
                ctx: ExecutionContext,
                _cancel: oneshot::Receiver<()>,
                _cas_uploader: Arc<dyn OutputUploader>,
            ) -> ExecutionOutcome {
                assert_eq!(ctx.link_mode, LinkMode::WorkerNativeLibc);
                assert_eq!(
                    ctx.worker_glibc,
                    Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    })
                );
                ExecutionOutcome::LinkFallback {
                    reason: "disallowed DT_NEEDED in app: libssl.so.3".to_string(),
                    missing_native_libs: Vec::new(),
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sandbox_mgr = Arc::new(
            SandboxManager::new(
                dir.path().join("cas"),
                dir.path().join("work"),
                10 * 1024 * 1024,
                true,
            )
            .unwrap(),
        );
        let jobserver = EpochJobserver::new(dir.path().join("jobserver"), 1).unwrap();

        let tc = DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.88.0".to_string(),
                commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                commit_date: "2025-06-23".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "20.1.5".to_string(),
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
            },
            rustc_bin: PathBuf::from("/opt/rustc/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };
        let toolchains = Arc::new(RwLock::new(vec![tc]));

        let lazy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let cas_client =
            CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(lazy_ch));
        let cas_pool = Arc::new(WorkerCasPool::from_single(cas_client));

        let initial_score = 4.25f64;
        let speed_score = Arc::new(AtomicU64::new(initial_score.to_bits()));
        let active_jobs = Arc::new(AtomicU32::new(0));
        let active_cancels = Arc::new(Mutex::new(HashMap::new()));
        let semaphore = Arc::new(Semaphore::new(1));
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert("job-fb".to_string(), _cancel_tx);

        let req = ExecuteRequest {
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.5".to_string(),
            link_mode: LinkMode::WorkerNativeLibc as i32,
            ..Default::default()
        };

        run_assigned_job(
            "job-fb".to_string(),
            req,
            false,
            None,
            None,
            None,
            None,
            cancel_rx,
            cas_pool,
            sandbox_mgr,
            toolchains,
            None,
            semaphore,
            jobserver,
            active_jobs,
            active_cancels,
            Arc::new(MockLinkFallbackExecutor),
            out_tx,
            Duration::from_secs(10),
            Arc::clone(&speed_score),
            initial_score,
            Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            0,
            false,
            false,
            1,
            0,
            1,
            1,
            Arc::new(Mutex::new(HashMap::new())),
            String::new(),
            None,
            WorkerSandboxMode::None,
            Arc::new(Vec::new()),
            None,
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            None,
        )
        .await;

        let msg = out_rx
            .recv()
            .await
            .expect("expected WorkerToCoordinator message");
        match msg.msg {
            Some(worker_to_coordinator::Msg::JobLinkFallback(fb)) => {
                assert_eq!(fb.job_id, "job-fb");
                assert_eq!(fb.reason, "disallowed DT_NEEDED in app: libssl.so.3");
                assert!(fb.missing_native_libs.is_empty());
            }
            other => panic!("expected JobLinkFallback, got {other:?}"),
        }
        assert_eq!(
            load_speed_score(&speed_score).to_bits(),
            initial_score.to_bits(),
            "LinkFallback must not decay worker speed_score"
        );
    }

    #[tokio::test]
    async fn worker_run_assigned_job_ice_101_rotates_jobserver_and_preserves_pipelined_ordering() {
        use std::io::Read as _;

        struct MockIce101Executor {
            leak_fifo_token: bool,
            exit_code: i32,
        }

        #[async_trait::async_trait]
        impl Executor for MockIce101Executor {
            async fn execute(
                &self,
                ctx: ExecutionContext,
                _cancel: oneshot::Receiver<()>,
                _cas_uploader: Arc<dyn OutputUploader>,
            ) -> ExecutionOutcome {
                if self.leak_fifo_token {
                    // Simulate a -Z threads helper thread acquiring a FIFO token and exiting via
                    // std::process::exit(101) without writing the token back.
                    let fifo_path = ctx
                        .jobserver_fifo
                        .as_ref()
                        .expect("jobserver_fifo should be provided");
                    let mut fifo = std::fs::File::open(fifo_path).expect("open jobserver FIFO");
                    let mut buf = [0u8; 1];
                    fifo.read_exact(&mut buf)
                        .expect("read one token from jobserver FIFO");
                }
                if let Some(tx) = &ctx.pipelined_tx {
                    let _ = tx
                        .send(PipelinedMetadataEmit {
                            metadata: crate::proto::OutputFile {
                                rel_path: "libfoo.rmeta".to_string(),
                                digest: "a".repeat(64),
                                size_bytes: 4,
                                is_executable: false,
                            },
                            json_artifact_line: b"{\"artifact\":\"libfoo.rmeta\"}\n".to_vec(),
                            inline_blob: None,
                        })
                        .await;
                }
                ExecutionOutcome::Completed {
                    result: crate::proto::ActionResult {
                        exit_code: self.exit_code,
                        stdout: Vec::new(),
                        stderr: b"ICE".to_vec(),
                        outputs: Vec::new(),
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    },
                    inline_outputs: Vec::new(),
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sandbox_mgr = Arc::new(
            SandboxManager::new(
                dir.path().join("cas"),
                dir.path().join("work"),
                10 * 1024 * 1024,
                true,
            )
            .unwrap(),
        );
        let jobserver = EpochJobserver::new(dir.path().join("jobserver"), 2).unwrap();
        assert_eq!(jobserver.current_epoch_id(), 0);

        let tc = DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.88.0".to_string(),
                commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                commit_date: "2025-06-23".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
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
            },
            rustc_bin: PathBuf::from("/opt/rustc/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };
        let toolchains = Arc::new(RwLock::new(vec![tc]));

        let lazy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let cas_pool = Arc::new(WorkerCasPool::from_single(CasServiceClient::new(
            crate::transport::wrap_unauthenticated_channel(lazy_ch),
        )));
        let speed_score = Arc::new(AtomicU64::new(5.0f64.to_bits()));
        let active_jobs = Arc::new(AtomicU32::new(0));
        let active_cancels = Arc::new(Mutex::new(HashMap::new()));
        let semaphore = Arc::new(Semaphore::new(2));
        let (out_tx, mut out_rx) = mpsc::channel(8);
        let (cancel_tx, cancel_rx) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert("job-ice-101".to_string(), cancel_tx);

        let req = ExecuteRequest {
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.5".to_string(),
            link_mode: LinkMode::None as i32,
            parallel_frontend_threads: 2,
            ..Default::default()
        };

        run_assigned_job(
            "job-ice-101".to_string(),
            req.clone(),
            false,
            None,
            None,
            None,
            None,
            cancel_rx,
            Arc::clone(&cas_pool),
            Arc::clone(&sandbox_mgr),
            Arc::clone(&toolchains),
            None,
            Arc::clone(&semaphore),
            jobserver.clone(),
            Arc::clone(&active_jobs),
            Arc::clone(&active_cancels),
            Arc::new(MockIce101Executor {
                leak_fifo_token: true,
                exit_code: 101,
            }),
            out_tx.clone(),
            Duration::from_secs(10),
            Arc::clone(&speed_score),
            5.0,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            0,
            false,
            false,
            1,
            0,
            2,
            2,
            Arc::new(Mutex::new(HashMap::new())),
            String::new(),
            None,
            WorkerSandboxMode::None,
            Arc::new(Vec::new()),
            None,
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            None,
        )
        .await;

        // Pipelined metadata forwarder must have been awaited before JobCompleted.
        let first = out_rx.recv().await.expect("expected JobPipelinedMetadata");
        assert!(matches!(
            first.msg,
            Some(worker_to_coordinator::Msg::JobPipelinedMetadata(ref pm)) if pm.job_id == "job-ice-101"
        ));
        let second = out_rx.recv().await.expect("expected JobCompleted");
        match second.msg {
            Some(worker_to_coordinator::Msg::JobCompleted(jc)) => {
                assert_eq!(jc.job_id, "job-ice-101");
                assert_eq!(jc.result.unwrap().exit_code, 101);
            }
            other => panic!("expected JobCompleted, got {other:?}"),
        }

        // Abnormal release rotated the jobserver epoch and reclaimed the leaked FIFO token.
        assert_eq!(jobserver.current_epoch_id(), 1);
        assert_eq!(jobserver.free_slots_estimate(), 2);
        let l1 = jobserver
            .try_acquire(0)
            .unwrap()
            .expect("first reclaimed token should be acquirable");
        let l2 = jobserver
            .try_acquire(0)
            .unwrap()
            .expect("second reclaimed token should be acquirable");
        assert!(jobserver.try_acquire(0).unwrap().is_none());
        l1.release_normal();
        l2.release_normal();

        // Non-ICE compile error (exit_code == 1) releases normally without rotating epoch.
        let (cancel_tx2, cancel_rx2) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert("job-err-1".to_string(), cancel_tx2);
        run_assigned_job(
            "job-err-1".to_string(),
            req,
            true,
            None,
            None,
            None,
            None,
            cancel_rx2,
            cas_pool,
            sandbox_mgr,
            toolchains,
            None,
            semaphore,
            jobserver.clone(),
            active_jobs,
            active_cancels,
            Arc::new(MockIce101Executor {
                leak_fifo_token: false,
                exit_code: 1,
            }),
            out_tx,
            Duration::from_secs(10),
            speed_score,
            5.0,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            0,
            false,
            false,
            1,
            0,
            2,
            2,
            Arc::new(Mutex::new(HashMap::new())),
            String::new(),
            None,
            WorkerSandboxMode::None,
            Arc::new(Vec::new()),
            None,
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            None,
        )
        .await;
        let msg = out_rx.recv().await.expect("expected JobCompleted");
        assert!(matches!(
            msg.msg,
            Some(worker_to_coordinator::Msg::JobCompleted(ref jc))
                if jc.job_id == "job-err-1" && jc.result.as_ref().unwrap().exit_code == 1
        ));
        assert_eq!(jobserver.current_epoch_id(), 1);
        assert_eq!(jobserver.free_slots_estimate(), 2);
    }

    #[tokio::test]
    async fn grpc_output_uploader_streams_large_file_entry_without_buffering() {
        use crate::cas::hash_file_streaming;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BlobChunk, FindMissingBlobsRequest, FindMissingBlobsResponse, UploadBlobResponse,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone, Default)]
        struct RecordingUploadCas {
            uploads: Arc<Mutex<Vec<Vec<BlobChunk>>>>,
        }

        #[tonic::async_trait]
        impl CasService for RecordingUploadCas {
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
                let mut chunks = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    chunks.push(chunk);
                }
                if chunks.is_empty() {
                    return Err(tonic::Status::invalid_argument("empty upload stream"));
                }
                let digest = chunks[0].digest.clone();
                let committed_bytes = chunks[0].total_size;
                self.uploads.lock().unwrap().push(chunks);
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
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::BatchDownloadBlobEvent, tonic::Status>,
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
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("large-output.rlib");
        let total_size = 9 * 1024 * 1024usize;
        let payload: Vec<u8> = (0..total_size)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 9)) & 0xFF) as u8)
            .collect();
        std::fs::write(&file_path, &payload).unwrap();
        let (expected_digest, expected_size) = hash_file_streaming(&file_path).unwrap();
        assert_eq!(expected_size, total_size as u64);

        let mock_cas = RecordingUploadCas::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let cas_clone = mock_cas.clone();
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(cas_clone))
                .serve_with_incoming(incoming)
                .await;
        });

        let ch = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let client = CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(ch))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let uploader = GrpcOutputUploader {
            cas_pool: Arc::new(WorkerCasPool::from_single(client)),
            cas: CasStore::open(
                dir.path().join("cas"),
                crate::cas::CasKeyMode::DigestAndExec,
                1024 * 1024,
            )
            .unwrap(),
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: expected_digest.clone(),
                is_executable: false,
                is_linked_binary: false,
                rel_path: String::new(),
                payload: OutputUploadPayload::File {
                    path: file_path.clone(),
                    size_bytes: expected_size,
                },
            }])
            .await
            .unwrap();

        {
            let uploads = mock_cas.uploads.lock().unwrap();
            assert_eq!(uploads.len(), 1);
            let chunks = &uploads[0];
            assert!(chunks.len() > 1, "9 MiB upload must span multiple chunks");

            let mut expected_offset = 0u64;
            let mut hasher = blake3::Hasher::new();
            for (idx, chunk) in chunks.iter().enumerate() {
                if idx == 0 {
                    assert_eq!(chunk.digest, expected_digest);
                    assert_eq!(chunk.total_size, expected_size);
                } else {
                    assert!(chunk.digest.is_empty());
                    assert_eq!(chunk.total_size, 0);
                }
                assert_eq!(chunk.offset, expected_offset);
                let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
                assert_eq!(raw.len(), chunk.raw_len as usize);
                hasher.update(&raw);
                expected_offset += raw.len() as u64;
            }
            assert_eq!(expected_offset, expected_size);
            assert_eq!(hasher.finalize().to_hex().to_string(), expected_digest);
        }

        // Missing file surfaces encoder Err (not UploadBlob server Err).
        let missing_err = uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: expected_digest.clone(),
                is_executable: false,
                is_linked_binary: false,
                rel_path: String::new(),
                payload: OutputUploadPayload::File {
                    path: dir.path().join("does-not-exist.rlib"),
                    size_bytes: 128,
                },
            }])
            .await
            .unwrap_err();
        let missing_msg = missing_err.to_string();
        assert!(
            missing_msg.contains("stream encode failed"),
            "expected stream encode error for missing file, got: {missing_msg}"
        );

        // Wrong-size file surfaces encoder size-mismatch Err.
        let size_err = uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: expected_digest,
                is_executable: false,
                is_linked_binary: false,
                rel_path: String::new(),
                payload: OutputUploadPayload::File {
                    path: file_path,
                    size_bytes: expected_size + 1,
                },
            }])
            .await
            .unwrap_err();
        let size_msg = size_err.to_string();
        assert!(
            size_msg.contains("stream encode failed") && size_msg.contains("file size mismatch"),
            "expected stream encode size mismatch error, got: {size_msg}"
        );

        server_task.abort();
    }

    #[derive(Clone)]
    enum MockLiveUploadMode {
        AcceptWithCommitGate(tokio::sync::watch::Receiver<bool>),
        UnimplementedImmediate,
        UnimplementedOnFirstMessage,
    }

    type RecordedBlobUploads = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    #[derive(Clone)]
    struct MockLiveCas {
        mode: MockLiveUploadMode,
        sync_uploads: RecordedBlobUploads,
        live_uploads: RecordedBlobUploads,
        live_call_count: Arc<AtomicUsize>,
    }

    impl MockLiveCas {
        fn new(mode: MockLiveUploadMode) -> Self {
            Self {
                mode,
                sync_uploads: Arc::new(Mutex::new(Vec::new())),
                live_uploads: Arc::new(Mutex::new(Vec::new())),
                live_call_count: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    #[tonic::async_trait]
    impl crate::proto::cas_service_server::CasService for MockLiveCas {
        async fn find_missing_blobs(
            &self,
            _request: tonic::Request<crate::proto::FindMissingBlobsRequest>,
        ) -> Result<tonic::Response<crate::proto::FindMissingBlobsResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(
                crate::proto::FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                },
            ))
        }

        async fn upload_blob(
            &self,
            request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<crate::proto::UploadBlobResponse>, tonic::Status> {
            let mut stream = request.into_inner();
            let mut digest = String::new();
            let mut raw = Vec::new();
            let mut first = true;
            while let Some(chunk) = stream.message().await? {
                if first {
                    digest = chunk.digest.clone();
                    first = false;
                }
                let decoded = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                    .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                raw.extend_from_slice(&decoded);
            }
            if first {
                return Err(tonic::Status::invalid_argument("empty upload stream"));
            }
            let committed_bytes = raw.len() as u64;
            self.sync_uploads
                .lock()
                .unwrap()
                .push((digest.clone(), raw));
            Ok(tonic::Response::new(crate::proto::UploadBlobResponse {
                digest,
                committed_bytes,
            }))
        }

        type UploadBlobLiveStream =
            tokio_stream::wrappers::ReceiverStream<Result<UploadBlobLiveAck, tonic::Status>>;

        async fn upload_blob_live(
            &self,
            request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
            match &self.mode {
                MockLiveUploadMode::UnimplementedImmediate => Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                )),
                MockLiveUploadMode::UnimplementedOnFirstMessage => {
                    self.live_call_count.fetch_add(1, Ordering::Relaxed);
                    let (tx, rx) = mpsc::channel(4);
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Err(tonic::Status::unimplemented(
                                "UploadBlobLive stream unimplemented",
                            )))
                            .await;
                    });
                    Ok(tonic::Response::new(ReceiverStream::new(rx)))
                }
                MockLiveUploadMode::AcceptWithCommitGate(gate_rx) => {
                    self.live_call_count.fetch_add(1, Ordering::Relaxed);
                    let mut stream = request.into_inner();
                    let mut gate_rx = gate_rx.clone();
                    let live_uploads = Arc::clone(&self.live_uploads);
                    let (tx, rx) = mpsc::channel(4);
                    tokio::spawn(async move {
                        let first = match stream.message().await {
                            Ok(Some(c)) => c,
                            Ok(None) => {
                                let _ = tx
                                    .send(Err(tonic::Status::invalid_argument("empty live upload")))
                                    .await;
                                return;
                            }
                            Err(e) => {
                                let _ = tx.send(Err(e)).await;
                                return;
                            }
                        };
                        let digest = first.digest.clone();
                        let total_size = first.total_size;
                        if tx
                            .send(Ok(UploadBlobLiveAck {
                                stage: UploadBlobLiveStage::Registered as i32,
                                digest: digest.clone(),
                                committed_bytes: 0,
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let mut raw = Vec::with_capacity(total_size as usize);
                        match decompress_chunk(&first.zstd_data, first.raw_len as usize) {
                            Ok(bytes) => raw.extend_from_slice(&bytes),
                            Err(e) => {
                                let _ = tx
                                    .send(Err(tonic::Status::invalid_argument(e.to_string())))
                                    .await;
                                return;
                            }
                        }
                        loop {
                            match stream.message().await {
                                Ok(Some(chunk)) => {
                                    match decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                                    {
                                        Ok(bytes) => raw.extend_from_slice(&bytes),
                                        Err(e) => {
                                            let _ = tx
                                                .send(Err(tonic::Status::invalid_argument(
                                                    e.to_string(),
                                                )))
                                                .await;
                                            return;
                                        }
                                    }
                                }
                                Ok(None) => break,
                                Err(e) => {
                                    let _ = tx.send(Err(e)).await;
                                    return;
                                }
                            }
                        }
                        if gate_rx.wait_for(|v| *v).await.is_err() {
                            return;
                        }
                        let committed_bytes = raw.len() as u64;
                        live_uploads.lock().unwrap().push((digest.clone(), raw));
                        let _ = tx
                            .send(Ok(UploadBlobLiveAck {
                                stage: UploadBlobLiveStage::Committed as i32,
                                digest,
                                committed_bytes,
                            }))
                            .await;
                    });
                    Ok(tonic::Response::new(ReceiverStream::new(rx)))
                }
            }
        }

        type DownloadBlobStream =
            tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

        async fn download_blob(
            &self,
            _request: tonic::Request<DownloadBlobRequest>,
        ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("not used"))
        }

        async fn batch_upload_blobs(
            &self,
            _request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("not used"))
        }

        type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
            Result<crate::proto::BatchDownloadBlobEvent, tonic::Status>,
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
            Err(tonic::Status::unimplemented("not used"))
        }

        async fn release_session_lease(
            &self,
            _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
        ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("not used"))
        }

        async fn get_presigned_download_urls(
            &self,
            _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
        ) -> Result<tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }

        async fn request_presigned_upload_urls(
            &self,
            _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
        ) -> Result<
            tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }

        async fn confirm_presigned_uploads(
            &self,
            _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
        ) -> Result<tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }
    }

    async fn spawn_mock_live_cas(
        cas: MockLiveCas,
    ) -> (
        CasServiceClient<CoordinatorChannel>,
        tokio::task::JoinHandle<()>,
    ) {
        use crate::proto::cas_service_server::CasServiceServer;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let ch = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let client = CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(ch))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        (client, server_task)
    }

    #[tokio::test]
    async fn grpc_output_uploader_live_returns_on_registered_ack_and_cleans_staging_on_commit() {
        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join(UPLOAD_STAGING_DIR_NAME);
        let sandbox_file = dir.path().join("sandbox-big.rlib");

        let total_size = 2 * 1024 * 1024 + 512 * 1024usize;
        let payload: Vec<u8> = (0..total_size)
            .map(|i| ((i.wrapping_mul(29) ^ (i >> 7)) & 0xFF) as u8)
            .collect();
        std::fs::write(&sandbox_file, &payload).unwrap();
        let digest = blake3::hash(&payload).to_hex().to_string();

        let small_bytes = b"small-sync-blob".to_vec();
        let small_digest = blake3::hash(&small_bytes).to_hex().to_string();

        let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
        let mock_cas = MockLiveCas::new(MockLiveUploadMode::AcceptWithCommitGate(gate_rx));
        let (client, server_task) = spawn_mock_live_cas(mock_cas.clone()).await;

        let cas_pool = Arc::new(WorkerCasPool::from_single(client));
        let supervisor = Arc::new(BackgroundUploadSupervisor::new(staging_dir.clone()));
        let uploader = GrpcOutputUploader {
            cas_pool,
            cas: CasStore::open(
                dir.path().join("cas"),
                crate::cas::CasKeyMode::DigestAndExec,
                1024 * 1024,
            )
            .unwrap(),
            bg_uploads: Some(Arc::clone(&supervisor)),
            allow_overlapped_upload: true,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        uploader
            .upload_blob_entries_live(vec![
                OutputUploadEntry {
                    digest: small_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::Bytes(small_bytes.clone()),
                },
                OutputUploadEntry {
                    digest: digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::File {
                        path: sandbox_file.clone(),
                        size_bytes: total_size as u64,
                    },
                },
            ])
            .await
            .unwrap();

        // upload_blob_entries_live must return right after REGISTERED, before COMMITTED is released.
        assert_eq!(supervisor.staged_bytes(), total_size as u64);
        assert!(mock_cas.live_uploads.lock().unwrap().is_empty());
        {
            let sync = mock_cas.sync_uploads.lock().unwrap();
            assert_eq!(sync.len(), 1);
            assert_eq!(sync[0], (small_digest, small_bytes));
        }

        // Simulate releasing the job sandbox immediately after JobCompleted.
        std::fs::remove_file(&sandbox_file).unwrap();

        // Release COMMITTED gate and poll until background task cleans staging.
        gate_tx.send(true).unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while supervisor.staged_bytes() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("background upload did not release staged_bytes in time");

        let leftover: Vec<_> = std::fs::read_dir(&staging_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            leftover.is_empty(),
            "expected staging dir to be empty after commit, found {leftover:?}"
        );

        {
            let live = mock_cas.live_uploads.lock().unwrap();
            assert_eq!(live.len(), 1);
            assert_eq!(live[0].0, digest);
            assert_eq!(live[0].1, payload);
        }

        supervisor.shutdown().await;
        server_task.abort();
    }

    #[tokio::test]
    async fn grpc_output_uploader_live_falls_back_on_unimplemented_and_staging_budget_full() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Immediate Code::Unimplemented with force_rename staging enabled.
        let staging_1 = dir.path().join("staging-1").join(UPLOAD_STAGING_DIR_NAME);
        let file_1 = dir.path().join("out-1.rlib");
        let payload_1 = vec![0xA5u8; MAX_INLINE_OUTPUT_FILE_BYTES + 4096];
        std::fs::write(&file_1, &payload_1).unwrap();
        let digest_1 = blake3::hash(&payload_1).to_hex().to_string();

        let mock_1 = MockLiveCas::new(MockLiveUploadMode::UnimplementedImmediate);
        let (client_1, server_1) = spawn_mock_live_cas(mock_1.clone()).await;
        let pool_1 = Arc::new(WorkerCasPool::from_single(client_1));
        let sup_1 = Arc::new(BackgroundUploadSupervisor::new(staging_1.clone()));
        sup_1.set_force_rename(true);
        let up_1 = GrpcOutputUploader {
            cas_pool: Arc::clone(&pool_1),
            cas: CasStore::open(
                dir.path().join("cas-1"),
                crate::cas::CasKeyMode::DigestAndExec,
                1024 * 1024,
            )
            .unwrap(),
            bg_uploads: Some(Arc::clone(&sup_1)),
            allow_overlapped_upload: true,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        up_1.upload_blob_entries_live(vec![OutputUploadEntry {
            digest: digest_1.clone(),
            is_executable: false,
            is_linked_binary: false,
            rel_path: String::new(),
            payload: OutputUploadPayload::File {
                path: file_1.clone(),
                size_bytes: payload_1.len() as u64,
            },
        }])
        .await
        .unwrap();

        assert!(!pool_1.live_upload_supported.load(Ordering::Relaxed));
        assert!(!up_1.supports_overlapped_upload());
        assert_eq!(sup_1.staged_bytes(), 0);
        assert!(
            std::fs::read_dir(&staging_1)
                .unwrap()
                .filter_map(Result::ok)
                .next()
                .is_none()
        );
        {
            let sync = mock_1.sync_uploads.lock().unwrap();
            assert_eq!(sync.len(), 1);
            assert_eq!(sync[0], (digest_1, payload_1));
        }
        sup_1.shutdown().await;
        server_1.abort();

        // 2. First-stream-message Code::Unimplemented with force_rename on multi-chunk file.
        let staging_2 = dir.path().join("staging-2").join(UPLOAD_STAGING_DIR_NAME);
        let file_2 = dir.path().join("out-2.rlib");
        let payload_2: Vec<u8> = (0..(2 * 1024 * 1024 + 8192usize))
            .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xFF) as u8)
            .collect();
        std::fs::write(&file_2, &payload_2).unwrap();
        let digest_2 = blake3::hash(&payload_2).to_hex().to_string();

        let mock_2 = MockLiveCas::new(MockLiveUploadMode::UnimplementedOnFirstMessage);
        let (client_2, server_2) = spawn_mock_live_cas(mock_2.clone()).await;
        let pool_2 = Arc::new(WorkerCasPool::from_single(client_2));
        let sup_2 = Arc::new(BackgroundUploadSupervisor::new(staging_2.clone()));
        sup_2.set_force_rename(true);
        let up_2 = GrpcOutputUploader {
            cas_pool: Arc::clone(&pool_2),
            cas: CasStore::open(
                dir.path().join("cas-2"),
                crate::cas::CasKeyMode::DigestAndExec,
                1024 * 1024,
            )
            .unwrap(),
            bg_uploads: Some(Arc::clone(&sup_2)),
            allow_overlapped_upload: true,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        up_2.upload_blob_entries_live(vec![OutputUploadEntry {
            digest: digest_2.clone(),
            is_executable: false,
            is_linked_binary: false,
            rel_path: String::new(),
            payload: OutputUploadPayload::File {
                path: file_2.clone(),
                size_bytes: payload_2.len() as u64,
            },
        }])
        .await
        .unwrap();

        assert_eq!(mock_2.live_call_count.load(Ordering::Relaxed), 1);
        assert!(!pool_2.live_upload_supported.load(Ordering::Relaxed));
        assert_eq!(sup_2.staged_bytes(), 0);
        assert!(
            std::fs::read_dir(&staging_2)
                .unwrap()
                .filter_map(Result::ok)
                .next()
                .is_none()
        );
        {
            let sync = mock_2.sync_uploads.lock().unwrap();
            assert_eq!(sync.len(), 1);
            assert_eq!(sync[0], (digest_2, payload_2));
        }
        sup_2.shutdown().await;
        server_2.abort();

        // 3. Tight max_staged_bytes saturation falls back synchronously without disabling live upload.
        let staging_3 = dir.path().join("staging-3").join(UPLOAD_STAGING_DIR_NAME);
        let file_3 = dir.path().join("out-3.rlib");
        let payload_3 = vec![0x5Cu8; 600 * 1024];
        std::fs::write(&file_3, &payload_3).unwrap();
        let digest_3 = blake3::hash(&payload_3).to_hex().to_string();

        let (_gate_tx, gate_rx) = tokio::sync::watch::channel(true);
        let mock_3 = MockLiveCas::new(MockLiveUploadMode::AcceptWithCommitGate(gate_rx));
        let (client_3, server_3) = spawn_mock_live_cas(mock_3.clone()).await;
        let pool_3 = Arc::new(WorkerCasPool::from_single(client_3));
        let sup_3 = Arc::new(BackgroundUploadSupervisor::with_limits(
            staging_3,
            MAX_CONCURRENT_BG_UPLOADS,
            512 * 1024,
        ));
        let up_3 = GrpcOutputUploader {
            cas_pool: Arc::clone(&pool_3),
            cas: CasStore::open(
                dir.path().join("cas-3"),
                crate::cas::CasKeyMode::DigestAndExec,
                1024 * 1024,
            )
            .unwrap(),
            bg_uploads: Some(Arc::clone(&sup_3)),
            allow_overlapped_upload: true,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        up_3.upload_blob_entries_live(vec![OutputUploadEntry {
            digest: digest_3.clone(),
            is_executable: false,
            is_linked_binary: false,
            rel_path: String::new(),
            payload: OutputUploadPayload::File {
                path: file_3,
                size_bytes: payload_3.len() as u64,
            },
        }])
        .await
        .unwrap();

        assert!(pool_3.live_upload_supported.load(Ordering::Relaxed));
        assert_eq!(mock_3.live_call_count.load(Ordering::Relaxed), 0);
        assert_eq!(sup_3.staged_bytes(), 0);
        {
            let sync = mock_3.sync_uploads.lock().unwrap();
            assert_eq!(sync.len(), 1);
            assert_eq!(sync[0], (digest_3, payload_3));
        }
        sup_3.shutdown().await;
        server_3.abort();
    }

    #[test]
    fn find_llvm_lib_for_bitcode_task_matches_cross_arch_ignoring_host_triple() {
        let dir = tempfile::tempdir().unwrap();
        let llvm_lib = dir.path().join("libLLVM.so.20");
        std::fs::write(&llvm_lib, b"elf").unwrap();

        let tc = DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.99.1".to_string(),
                commit_hash: "a".repeat(40),
                commit_date: "2026-01-01".to_string(),
                host_triple: "aarch64-unknown-linux-gnu".to_string(),
                llvm_version: "20.1.0".to_string(),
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
            },
            rustc_bin: PathBuf::from("/opt/aarch64/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: Some(llvm_lib.clone()),
            rustup_toolchain_name: None,
        };
        let toolchains = vec![tc];

        assert_eq!(
            find_llvm_lib_for_bitcode_task(&toolchains, &"a".repeat(40), "20.1.0", "x86_64"),
            Some((llvm_lib, None))
        );
        assert_eq!(
            find_llvm_lib_for_bitcode_task(&toolchains, &"b".repeat(40), "20.1.0", "x86_64"),
            None
        );
        assert_eq!(
            find_llvm_lib_for_bitcode_task(&toolchains, &"a".repeat(40), "21.0.0", "x86_64"),
            None
        );
        assert_eq!(
            find_llvm_lib_for_bitcode_task(&toolchains, &"a".repeat(40), "20.1.0", "riscv64"),
            None
        );
        assert_eq!(
            find_llvm_lib_for_bitcode_task(&toolchains, "unknown", "20.1.0", "x86_64"),
            None
        );
    }

    #[tokio::test]
    async fn run_bitcode_cgu_task_compiles_inline_rejects_bad_inputs_and_handles_cancel() {
        let discovered = discover_toolchains();
        let tc = discovered
            .iter()
            .find(|tc| {
                tc.info.bitcode_sharding_supported
                    && tc.llvm_lib_path.as_ref().is_some_and(|p| p.is_file())
            })
            .expect("host must have at least one bitcode-capable rustc toolchain");

        let dir = tempfile::tempdir().unwrap();
        let src_rs = dir.path().join("lib.rs");
        std::fs::write(
            &src_rs,
            "#[inline(never)] pub fn add(a: i32, b: i32) -> i32 { a.wrapping_add(b) }\n",
        )
        .unwrap();
        let out_dir = dir.path().join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let rustc_out = std::process::Command::new(&tc.rustc_bin)
            .args([
                "--crate-name",
                "bc_unit",
                "--crate-type",
                "rlib",
                "--emit=llvm-bc",
                "-C",
                "opt-level=2",
                "-C",
                "linker-plugin-lto",
                "-C",
                "no-prepopulate-passes",
                "-C",
                "lto=no",
                "-C",
                "embed-bitcode=yes",
                "--out-dir",
            ])
            .arg(&out_dir)
            .arg(&src_rs)
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "rustc emit llvm-bc failed: {}",
            String::from_utf8_lossy(&rustc_out.stderr)
        );
        let bc_path = std::fs::read_dir(&out_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("bc"))
            .expect("expected .bc output");
        let bc_bytes = std::fs::read(&bc_path).unwrap();
        let bc_digest = blake3::hash(&bc_bytes).to_hex().to_string();
        let bc_raw_size = bc_bytes.len() as u64;
        let bc_zstd_inline = crate::worker::bitcode::compress_bitcode_inline(&bc_bytes)
            .unwrap()
            .expect("small .bc must compress inline");

        let cas = CasStore::open(
            dir.path().join("cas"),
            crate::cas::CasKeyMode::DigestAndExec,
            1024 * 1024,
        )
        .unwrap();
        let lazy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let cas_pool = Arc::new(WorkerCasPool::from_single(CasServiceClient::new(
            crate::transport::wrap_unauthenticated_channel(lazy_ch),
        )));
        let toolchains = Arc::new(RwLock::new(vec![tc.clone()]));
        let semaphore = Arc::new(Semaphore::new(2));
        let active_jobs = Arc::new(AtomicU32::new(0));
        let active_cancels = Arc::new(Mutex::new(HashMap::new()));
        let (out_tx, mut out_rx) = mpsc::channel(8);

        // (a) Valid inline .bc -> .o compilation with ELF + BLAKE3 parity.
        let valid_task = BitcodeCguTask {
            task_id: "task-valid".to_string(),
            parent_job_id: "parent-1".to_string(),
            cgu_id: "bc_unit.cgu.0".to_string(),
            rustc_commit_hash: tc.info.commit_hash.clone(),
            llvm_version: tc.info.llvm_version.clone(),
            target_triple: tc.info.host_triple.clone(),
            codegen_spec: Some(crate::worker::bitcode::BitcodeCodeGenSpec::default().to_proto()),
            bc_digest: bc_digest.clone(),
            bc_raw_size,
            bc_zstd_inline,
            tenant_id: String::new(),
        };
        let (c_tx, c_rx) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert(valid_task.task_id.clone(), c_tx);
        let guard = CancelKeyGuard {
            active_cancels: Arc::clone(&active_cancels),
            key: valid_task.task_id.clone(),
        };
        run_bitcode_cgu_task(
            valid_task,
            Arc::clone(&toolchains),
            None,
            Arc::clone(&cas_pool),
            Arc::clone(&cas),
            Arc::clone(&semaphore),
            Arc::clone(&active_jobs),
            out_tx.clone(),
            WorkerSandboxMode::None,
            Duration::from_secs(30),
            c_rx,
            guard,
            None,
        )
        .await;
        match out_rx.recv().await.and_then(|m| m.msg) {
            Some(worker_to_coordinator::Msg::BitcodeCguDone(done)) => {
                assert!(done.ok, "expected ok=true, got error: {}", done.error);
                let obj = crate::worker::bitcode::decompress_bitcode_inline(
                    &done.obj_zstd_inline,
                    done.obj_raw_size as usize,
                )
                .unwrap();
                assert!(crate::elf::is_elf_bytes(&obj));
                assert_eq!(blake3::hash(&obj).to_hex().as_str(), done.obj_digest);
            }
            other => panic!("expected BitcodeCguDone, got {other:?}"),
        }
        assert!(active_cancels.lock().unwrap().is_empty());

        // (b1) Missing toolchain -> BitcodeCguDone { ok: false }.
        let missing_tc_task = BitcodeCguTask {
            task_id: "task-no-tc".to_string(),
            parent_job_id: "parent-1".to_string(),
            cgu_id: "bc_unit.cgu.0".to_string(),
            rustc_commit_hash: "0".repeat(40),
            llvm_version: tc.info.llvm_version.clone(),
            target_triple: tc.info.host_triple.clone(),
            codegen_spec: Some(crate::worker::bitcode::BitcodeCodeGenSpec::default().to_proto()),
            bc_digest,
            bc_raw_size,
            bc_zstd_inline: Vec::new(),
            tenant_id: String::new(),
        };
        let (c_tx2, c_rx2) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert(missing_tc_task.task_id.clone(), c_tx2);
        let guard2 = CancelKeyGuard {
            active_cancels: Arc::clone(&active_cancels),
            key: missing_tc_task.task_id.clone(),
        };
        run_bitcode_cgu_task(
            missing_tc_task,
            Arc::clone(&toolchains),
            None,
            Arc::clone(&cas_pool),
            Arc::clone(&cas),
            Arc::clone(&semaphore),
            Arc::clone(&active_jobs),
            out_tx.clone(),
            WorkerSandboxMode::None,
            Duration::from_secs(30),
            c_rx2,
            guard2,
            None,
        )
        .await;
        match out_rx.recv().await.and_then(|m| m.msg) {
            Some(worker_to_coordinator::Msg::BitcodeCguDone(done)) => assert!(!done.ok),
            other => panic!("expected BitcodeCguDone(ok=false), got {other:?}"),
        }

        // (b2) Invalid digest -> BitcodeCguDone { ok: false }.
        let bad_digest_task = BitcodeCguTask {
            task_id: "task-bad-digest".to_string(),
            parent_job_id: "parent-1".to_string(),
            cgu_id: "bc_unit.cgu.0".to_string(),
            rustc_commit_hash: tc.info.commit_hash.clone(),
            llvm_version: tc.info.llvm_version.clone(),
            target_triple: tc.info.host_triple.clone(),
            codegen_spec: Some(crate::worker::bitcode::BitcodeCodeGenSpec::default().to_proto()),
            bc_digest: "not-a-valid-digest".to_string(),
            bc_raw_size: 16,
            bc_zstd_inline: Vec::new(),
            tenant_id: String::new(),
        };
        let (c_tx3, c_rx3) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert(bad_digest_task.task_id.clone(), c_tx3);
        let guard3 = CancelKeyGuard {
            active_cancels: Arc::clone(&active_cancels),
            key: bad_digest_task.task_id.clone(),
        };
        run_bitcode_cgu_task(
            bad_digest_task,
            Arc::clone(&toolchains),
            None,
            Arc::clone(&cas_pool),
            Arc::clone(&cas),
            Arc::clone(&semaphore),
            Arc::clone(&active_jobs),
            out_tx.clone(),
            WorkerSandboxMode::None,
            Duration::from_secs(30),
            c_rx3,
            guard3,
            None,
        )
        .await;
        match out_rx.recv().await.and_then(|m| m.msg) {
            Some(worker_to_coordinator::Msg::BitcodeCguDone(done)) => assert!(!done.ok),
            other => panic!("expected BitcodeCguDone(ok=false), got {other:?}"),
        }

        // (c) Pre-signalled cancel_rx cleans up active_cancels without emitting BitcodeCguDone.
        let cancel_task = BitcodeCguTask {
            task_id: "task-cancel".to_string(),
            parent_job_id: "parent-1".to_string(),
            cgu_id: "bc_unit.cgu.0".to_string(),
            rustc_commit_hash: tc.info.commit_hash.clone(),
            llvm_version: tc.info.llvm_version.clone(),
            target_triple: tc.info.host_triple.clone(),
            codegen_spec: Some(crate::worker::bitcode::BitcodeCodeGenSpec::default().to_proto()),
            bc_digest: "a".repeat(64),
            bc_raw_size: 16,
            bc_zstd_inline: Vec::new(),
            tenant_id: String::new(),
        };
        let (c_tx4, c_rx4) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert(cancel_task.task_id.clone(), c_tx4);
        let guard4 = CancelKeyGuard {
            active_cancels: Arc::clone(&active_cancels),
            key: cancel_task.task_id.clone(),
        };
        if let Some(tx) = active_cancels.lock().unwrap().remove("task-cancel") {
            let _ = tx.send(());
        }
        run_bitcode_cgu_task(
            cancel_task,
            toolchains,
            None,
            cas_pool,
            cas,
            semaphore,
            active_jobs,
            out_tx,
            WorkerSandboxMode::None,
            Duration::from_secs(30),
            c_rx4,
            guard4,
            None,
        )
        .await;
        assert!(active_cancels.lock().unwrap().is_empty());
        assert!(out_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn run_assigned_c_job_compiles_inline_rejects_bad_inputs_and_handles_cancel() {
        let clang = match discover_clang(None) {
            Some(c) => c,
            None if !cfg!(target_os = "linux") => {
                eprintln!(
                    "skipping run_assigned_c_job_compiles_inline_rejects_bad_inputs_and_handles_cancel: no LLVM 19+ clang on non-Linux host"
                );
                return;
            }
            None => panic!("host must have LLVM 19+ clang installed for worker::runner C tests"),
        };
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            dir.path().join("cas"),
            crate::cas::CasKeyMode::DigestAndExec,
            1024 * 1024,
        )
        .unwrap();
        let lazy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let cas_pool = Arc::new(WorkerCasPool::from_single(CasServiceClient::new(
            crate::transport::wrap_unauthenticated_channel(lazy_ch),
        )));
        let semaphore = Arc::new(Semaphore::new(2));
        let active_jobs = Arc::new(AtomicU32::new(0));
        let active_cancels = Arc::new(Mutex::new(HashMap::new()));
        let (out_tx, mut out_rx) = mpsc::channel(8);

        let src = b"int c_add(int a, int b) { return a + b; }\n";
        let digest = blake3::hash(src).to_hex().to_string();
        let valid_req = ExecuteCRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            target_triple: "aarch64-apple-darwin".to_string(),
            deployment_target: "14.0".to_string(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: digest.clone(),
            preprocessed_size_bytes: src.len() as u64,
            inline_preprocessed: Some(encode_inline_blob(digest, src.to_vec())),
            output_rel_path: "demo.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        };

        // (a) Valid inline C compile -> CJobCompleted with inline_object & valid Mach-O arm64.
        let (c_tx1, c_rx1) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert("c-job-1".to_string(), c_tx1);
        let guard1 = CancelKeyGuard {
            active_cancels: Arc::clone(&active_cancels),
            key: "c-job-1".to_string(),
        };
        let discovered = Arc::new(Some(clang));
        run_assigned_c_job(
            "c-job-1".to_string(),
            valid_req.clone(),
            Arc::clone(&discovered),
            Arc::clone(&cas_pool),
            Arc::clone(&cas),
            Arc::clone(&semaphore),
            Arc::clone(&active_jobs),
            out_tx.clone(),
            WorkerSandboxMode::None,
            Duration::from_secs(30),
            c_rx1,
            guard1,
            String::new(),
            None,
        )
        .await;
        match out_rx.recv().await.and_then(|m| m.msg) {
            Some(worker_to_coordinator::Msg::CJobCompleted(done)) => {
                assert_eq!(done.job_id, "c-job-1");
                assert!(!done.embeds_canonical_path);
                let res = done.result.expect("result");
                assert_eq!(res.exit_code, 0);
                let obj_file = res.object_file.expect("object_file");
                assert_eq!(obj_file.rel_path, "demo.o");
                let inline = done.inline_object.expect("inline_object");
                let (dec_digest, dec_bytes) =
                    decode_inline_blob(inline, MAX_INLINE_OUTPUT_FILE_BYTES).unwrap();
                assert_eq!(dec_digest, obj_file.digest);
                assert!(crate::worker::clang::is_valid_object_for_target(
                    &dec_bytes,
                    "aarch64-apple-darwin"
                ));
            }
            other => panic!("expected CJobCompleted, got {other:?}"),
        }
        assert!(active_cancels.lock().unwrap().is_empty());

        // (b) Forbidden flag -> JobError (defense-in-depth).
        let mut bad_req = valid_req.clone();
        bad_req.compile_flags = vec!["--config=/etc/passwd".to_string()];
        let (c_tx2, c_rx2) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert("c-job-bad".to_string(), c_tx2);
        let guard2 = CancelKeyGuard {
            active_cancels: Arc::clone(&active_cancels),
            key: "c-job-bad".to_string(),
        };
        run_assigned_c_job(
            "c-job-bad".to_string(),
            bad_req,
            Arc::clone(&discovered),
            Arc::clone(&cas_pool),
            Arc::clone(&cas),
            Arc::clone(&semaphore),
            Arc::clone(&active_jobs),
            out_tx.clone(),
            WorkerSandboxMode::None,
            Duration::from_secs(30),
            c_rx2,
            guard2,
            String::new(),
            None,
        )
        .await;
        match out_rx.recv().await.and_then(|m| m.msg) {
            Some(worker_to_coordinator::Msg::JobError(err)) => {
                assert_eq!(err.job_id, "c-job-bad");
            }
            other => panic!("expected JobError, got {other:?}"),
        }

        // (c) Pre-signalled cancel_rx cleans up active_cancels without emitting anything.
        let (c_tx3, c_rx3) = oneshot::channel();
        active_cancels
            .lock()
            .unwrap()
            .insert("c-job-cancel".to_string(), c_tx3);
        let guard3 = CancelKeyGuard {
            active_cancels: Arc::clone(&active_cancels),
            key: "c-job-cancel".to_string(),
        };
        if let Some(tx) = active_cancels.lock().unwrap().remove("c-job-cancel") {
            let _ = tx.send(());
        }
        run_assigned_c_job(
            "c-job-cancel".to_string(),
            valid_req,
            discovered,
            cas_pool,
            cas,
            semaphore,
            active_jobs,
            out_tx,
            WorkerSandboxMode::None,
            Duration::from_secs(30),
            c_rx3,
            guard3,
            String::new(),
            None,
        )
        .await;
        assert!(active_cancels.lock().unwrap().is_empty());
        assert!(out_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn direct_cas_service_enforces_hmac_probes_exec_and_non_exec_and_rejects_writes() {
        use std::os::unix::fs::PermissionsExt as _;

        use crate::direct_fetch::{DIRECT_FETCH_TOKEN_TTL_SECS, mint_direct_fetch_token};
        use crate::proto::cas_service_server::CasServiceServer;
        use tokio::net::TcpListener;
        use tonic::metadata::MetadataValue;
        use tonic::transport::server::TcpIncoming;

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            dir.path().join("cas"),
            crate::cas::CasKeyMode::DigestAndExec,
            16 * 1024 * 1024,
        )
        .unwrap();

        let non_exec_payload: Vec<u8> = (0..(300 * 1024usize))
            .map(|i| ((i.wrapping_mul(13) ^ (i >> 5)) & 0xFF) as u8)
            .collect();
        let exec_payload: Vec<u8> = (0..(320 * 1024usize))
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        let non_exec_digest = blake3::hash(&non_exec_payload).to_hex().to_string();
        let exec_digest = blake3::hash(&exec_payload).to_hex().to_string();

        let non_exec_src = dir.path().join("libfoo.rlib");
        let exec_src = dir.path().join("foo_bin");
        std::fs::write(&non_exec_src, &non_exec_payload).unwrap();
        std::fs::write(&exec_src, &exec_payload).unwrap();

        cas.put_verified_file(
            &non_exec_digest,
            false,
            &non_exec_src,
            Duration::from_secs(60),
        )
        .unwrap();
        cas.put_verified_file(&exec_digest, true, &exec_src, Duration::from_secs(60))
            .unwrap();

        let non_exec_mode = std::fs::metadata(
            cas.blob_path(&CasBlobKey::new(non_exec_digest.clone(), false))
                .unwrap(),
        )
        .unwrap()
        .permissions()
        .mode()
            & 0o777;
        let exec_mode = std::fs::metadata(
            cas.blob_path(&CasBlobKey::new(exec_digest.clone(), true))
                .unwrap(),
        )
        .unwrap()
        .permissions()
        .mode()
            & 0o777;
        assert_eq!(non_exec_mode, 0o444);
        assert_eq!(exec_mode, 0o555);

        let worker_id = "worker-direct-test".to_string();
        let auth = Arc::new(DirectCasAuthState {
            worker_id: worker_id.clone(),
            secret: Mutex::new(None),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let service = DirectCasServiceImpl {
            cas: Arc::clone(&cas),
            auth: Arc::clone(&auth),
        };
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(
                    CasServiceServer::new(service)
                        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        let ch = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = CasServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let secret_bytes = [0x42u8; DIRECT_FETCH_SECRET_LEN];
        let now = current_unix_secs();
        let future_exp = now + DIRECT_FETCH_TOKEN_TTL_SECS;

        // 1. When auth.secret is None, DownloadBlob fails with Code::Unauthenticated.
        {
            let tok = mint_direct_fetch_token(&secret_bytes, &worker_id, &non_exec_digest, future_exp);
            let mut req = tonic::Request::new(DownloadBlobRequest {
                digest: non_exec_digest.clone(),
                preferred_zstd_level: 0,
            });
            req.metadata_mut().insert(
                "authorization",
                MetadataValue::try_from(format!("Bearer {tok}")).unwrap(),
            );
            let status = client.download_blob(req).await.unwrap_err();
            assert_eq!(status.code(), tonic::Code::Unauthenticated);
        }

        // 2. Install session secret via SessionSecretGuard.
        *auth.secret.lock().unwrap() = Some(DirectFetchSecret::new(secret_bytes));
        let secret_guard = SessionSecretGuard {
            auth: Arc::clone(&auth),
        };

        // 3. Valid HMAC token streams both non-exec (0o444) and exec (0o555) blobs with BLAKE3 parity.
        for (digest, expected) in [
            (&non_exec_digest, &non_exec_payload),
            (&exec_digest, &exec_payload),
        ] {
            let tok = mint_direct_fetch_token(&secret_bytes, &worker_id, digest, future_exp);
            let mut req = tonic::Request::new(DownloadBlobRequest {
                digest: digest.clone(),
                preferred_zstd_level: 0,
            });
            req.metadata_mut().insert(
                "authorization",
                MetadataValue::try_from(format!("Bearer {tok}")).unwrap(),
            );
            let mut stream = client.download_blob(req).await.unwrap().into_inner();
            let mut assembled = Vec::new();
            while let Some(chunk) = stream.message().await.unwrap() {
                let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
                assembled.extend_from_slice(&raw);
            }
            assert_eq!(&assembled, expected);
            assert_eq!(blake3::hash(&assembled).to_hex().to_string(), *digest);
        }

        // 4. Missing, malformed, expired, wrong-digest, and wrong-worker tokens fail with Code::Unauthenticated.
        let missing_req = tonic::Request::new(DownloadBlobRequest {
            digest: non_exec_digest.clone(),
            preferred_zstd_level: 0,
        });
        assert_eq!(
            client.download_blob(missing_req).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );

        let mut bad_scheme_req = tonic::Request::new(DownloadBlobRequest {
            digest: non_exec_digest.clone(),
            preferred_zstd_level: 0,
        });
        bad_scheme_req
            .metadata_mut()
            .insert("authorization", MetadataValue::from_static("Basic abc"));
        assert_eq!(
            client.download_blob(bad_scheme_req).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );

        let expired_tok =
            mint_direct_fetch_token(&secret_bytes, &worker_id, &non_exec_digest, now.saturating_sub(10));
        let mut expired_req = tonic::Request::new(DownloadBlobRequest {
            digest: non_exec_digest.clone(),
            preferred_zstd_level: 0,
        });
        expired_req.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {expired_tok}")).unwrap(),
        );
        assert_eq!(
            client.download_blob(expired_req).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );

        let wrong_digest_tok =
            mint_direct_fetch_token(&secret_bytes, &worker_id, &exec_digest, future_exp);
        let mut wrong_digest_req = tonic::Request::new(DownloadBlobRequest {
            digest: non_exec_digest.clone(),
            preferred_zstd_level: 0,
        });
        wrong_digest_req.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {wrong_digest_tok}")).unwrap(),
        );
        assert_eq!(
            client
                .download_blob(wrong_digest_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );

        let wrong_worker_tok =
            mint_direct_fetch_token(&secret_bytes, "other-worker", &non_exec_digest, future_exp);
        let mut wrong_worker_req = tonic::Request::new(DownloadBlobRequest {
            digest: non_exec_digest.clone(),
            preferred_zstd_level: 0,
        });
        wrong_worker_req.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {wrong_worker_tok}")).unwrap(),
        );
        assert_eq!(
            client
                .download_blob(wrong_worker_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );

        // Malformed digest -> Code::InvalidArgument; absent digest with valid token -> Code::NotFound.
        let bad_digest_tok =
            mint_direct_fetch_token(&secret_bytes, &worker_id, "not-a-digest", future_exp);
        let mut bad_digest_req = tonic::Request::new(DownloadBlobRequest {
            digest: "not-a-digest".to_string(),
            preferred_zstd_level: 0,
        });
        bad_digest_req.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {bad_digest_tok}")).unwrap(),
        );
        assert_eq!(
            client
                .download_blob(bad_digest_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let missing_digest = "f".repeat(64);
        let not_found_tok =
            mint_direct_fetch_token(&secret_bytes, &worker_id, &missing_digest, future_exp);
        let mut not_found_req = tonic::Request::new(DownloadBlobRequest {
            digest: missing_digest,
            preferred_zstd_level: 0,
        });
        not_found_req.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {not_found_tok}")).unwrap(),
        );
        assert_eq!(
            client
                .download_blob(not_found_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::NotFound
        );

        // 5. All non-DownloadBlob RPCs fail with Code::PermissionDenied.
        assert_eq!(
            client
                .upload_blob(tokio_stream::iter(Vec::<BlobChunk>::new()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .find_missing_blobs(crate::proto::FindMissingBlobsRequest {
                    digests: vec![non_exec_digest.clone()],
                    crates_io_hints: Vec::new(),
                    session_id: String::new(),
                })
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .upload_blob_live(tokio_stream::iter(Vec::<BlobChunk>::new()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .batch_upload_blobs(tokio_stream::iter(Vec::<BlobChunk>::new()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .batch_download_blobs(BatchDownloadBlobsRequest {
                    digests: vec![non_exec_digest.clone()],
                    preferred_zstd_level: 0,
                })
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .renew_session_lease(crate::proto::RenewSessionLeaseRequest {
                    session_id: "s".to_string(),
                })
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .release_session_lease(crate::proto::ReleaseSessionLeaseRequest {
                    session_id: "s".to_string(),
                })
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );

        // 6. Dropping SessionSecretGuard clears auth.secret and rejects subsequent fetches.
        drop(secret_guard);
        assert!(auth.secret.lock().unwrap().is_none());
        let valid_tok =
            mint_direct_fetch_token(&secret_bytes, &worker_id, &non_exec_digest, future_exp);
        let mut post_drop_req = tonic::Request::new(DownloadBlobRequest {
            digest: non_exec_digest,
            preferred_zstd_level: 0,
        });
        post_drop_req.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {valid_tok}")).unwrap(),
        );
        assert_eq!(
            client
                .download_blob(post_drop_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn grpc_output_uploader_persists_to_local_cas_for_direct_fetch() {
        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join(UPLOAD_STAGING_DIR_NAME);
        let local_cas = CasStore::open(
            dir.path().join("local-cas"),
            crate::cas::CasKeyMode::DigestAndExec,
            16 * 1024 * 1024,
        )
        .unwrap();

        let (gate_tx, gate_rx) = tokio::sync::watch::channel(true);
        let mock_cas = MockLiveCas::new(MockLiveUploadMode::AcceptWithCommitGate(gate_rx));
        let (client, server_task) = spawn_mock_live_cas(mock_cas.clone()).await;

        let cas_pool = Arc::new(WorkerCasPool::from_single(client));
        let supervisor = Arc::new(BackgroundUploadSupervisor::new(staging_dir));
        supervisor.set_force_rename(true);

        let uploader = GrpcOutputUploader {
            cas_pool,
            cas: Arc::clone(&local_cas),
            bg_uploads: Some(Arc::clone(&supervisor)),
            allow_overlapped_upload: true,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: Some(Arc::clone(&local_cas)),
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        // 1. Live upload with force_rename persists exec file BEFORE stage_file moves src away,
        //    and sync Bytes entry is also persisted.
        let bytes_payload = b"dep-or-overflow-bytes".to_vec();
        let bytes_digest = blake3::hash(&bytes_payload).to_hex().to_string();

        let live_size = MAX_INLINE_OUTPUT_FILE_BYTES + 16 * 1024;
        let live_payload: Vec<u8> = (0..live_size)
            .map(|i| ((i.wrapping_mul(19) ^ (i >> 4)) & 0xFF) as u8)
            .collect();
        let live_digest = blake3::hash(&live_payload).to_hex().to_string();
        let live_src = dir.path().join("my_exec_bin");
        std::fs::write(&live_src, &live_payload).unwrap();

        uploader
            .upload_blob_entries_live(vec![
                OutputUploadEntry {
                    digest: bytes_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::Bytes(bytes_payload.clone()),
                },
                OutputUploadEntry {
                    digest: live_digest.clone(),
                    is_executable: true,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::File {
                        path: live_src.clone(),
                        size_bytes: live_size as u64,
                    },
                },
            ])
            .await
            .unwrap();

        assert!(
            !live_src.exists(),
            "force_rename should move live_src away into staging"
        );
        assert_eq!(
            local_cas
                .read_bytes(&CasBlobKey::new(bytes_digest, false))
                .unwrap(),
            bytes_payload
        );
        assert_eq!(
            local_cas
                .read_bytes(&CasBlobKey::new(live_digest, true))
                .unwrap(),
            live_payload
        );

        // 2. Synchronous upload_blob_entries persists File entry with is_executable = false.
        let sync_size = MAX_INLINE_OUTPUT_FILE_BYTES + 8192;
        let sync_payload = vec![0x7Au8; sync_size];
        let sync_digest = blake3::hash(&sync_payload).to_hex().to_string();
        let sync_src = dir.path().join("sync_out.rlib");
        std::fs::write(&sync_src, &sync_payload).unwrap();

        uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: sync_digest.clone(),
                is_executable: false,
                is_linked_binary: false,
                rel_path: String::new(),
                payload: OutputUploadPayload::File {
                    path: sync_src,
                    size_bytes: sync_size as u64,
                },
            }])
            .await
            .unwrap();

        assert_eq!(
            local_cas
                .read_bytes(&CasBlobKey::new(sync_digest, false))
                .unwrap(),
            sync_payload
        );

        drop(gate_tx);
        supervisor.shutdown().await;
        server_task.abort();
    }

    #[test]
    fn find_matching_toolchain_for_bitcode_shard0_requires_both_lld_and_llvm_for_virtual_sysroot() {
        let dir = tempfile::tempdir().unwrap();
        let lld_path = dir.path().join("rust-lld");
        let llvm_path = dir.path().join("libLLVM.so");
        std::fs::write(&lld_path, b"lld").unwrap();
        std::fs::write(&llvm_path, b"llvm").unwrap();

        let base_info = ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: "58cf8f9c35b355199727627d07ae34a4e2846d67".to_string(),
            commit_date: "2026-10-13".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            llvm_version: "23.1.1".to_string(),
            llvm_targets: vec!["x86_64".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
        };

        let req = ExecuteRequest {
            rustc_release: base_info.rustc_release.clone(),
            rustc_commit_hash: base_info.commit_hash.clone(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: base_info.llvm_version.clone(),
            link_mode: LinkMode::ClientVirtualSysroot as i32,
            ..Default::default()
        };

        let lld_only = DiscoveredToolchain {
            info: ToolchainInfo {
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: false,
                ..base_info.clone()
            },
            rustc_bin: PathBuf::from("/opt/lld-only/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: Some(lld_path.clone()),
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };
        let llvm_only = DiscoveredToolchain {
            info: ToolchainInfo {
                supports_sysroot_lld_linking: false,
                bitcode_sharding_supported: true,
                ..base_info.clone()
            },
            rustc_bin: PathBuf::from("/opt/llvm-only/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: Some(llvm_path.clone()),
            rustup_toolchain_name: None,
        };
        let both = DiscoveredToolchain {
            info: ToolchainInfo {
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: true,
                ..base_info
            },
            rustc_bin: PathBuf::from("/opt/both/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: Some(lld_path.clone()),
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: Some(llvm_path.clone()),
            rustup_toolchain_name: None,
        };

        // Split capabilities across two distinct toolchains must NOT match.
        assert_eq!(
            find_matching_toolchain_for_bitcode_shard0(
                &[lld_only.clone(), llvm_only.clone()],
                &req,
                "x86_64",
            ),
            None
        );

        // Missing lld_bin or llvm_lib_path file on disk must NOT match.
        let mut missing_lld_file = both.clone();
        missing_lld_file.lld_bin = Some(dir.path().join("missing-lld"));
        assert_eq!(
            find_matching_toolchain_for_bitcode_shard0(&[missing_lld_file], &req, "x86_64"),
            None
        );
        let mut missing_llvm_file = both.clone();
        missing_llvm_file.llvm_lib_path = Some(dir.path().join("missing-llvm.so"));
        assert_eq!(
            find_matching_toolchain_for_bitcode_shard0(&[missing_llvm_file], &req, "x86_64"),
            None
        );

        // Toolchain with BOTH capabilities and existing files matches.
        assert_eq!(
            find_matching_toolchain_for_bitcode_shard0(
                &[lld_only, llvm_only, both],
                &req,
                "x86_64",
            ),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/both/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: Some(lld_path),
                llvm_lib_path: Some(llvm_path),
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );
    }

    #[tokio::test]
    async fn grpc_output_uploader_conditional_overlapped_upload_thresholds() {
        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join("staging").join(UPLOAD_STAGING_DIR_NAME);
        let cap = (MAX_INLINE_OUTPUT_FILE_BYTES + 1024) as u64;

        let (_gate_tx, gate_rx) = tokio::sync::watch::channel(true);
        let mock_cas = MockLiveCas::new(MockLiveUploadMode::AcceptWithCommitGate(gate_rx));
        let (client, server_task) = spawn_mock_live_cas(mock_cas.clone()).await;

        let cas_pool = Arc::new(WorkerCasPool::from_single(client));
        let cas = CasStore::open(
            dir.path().join("cas"),
            crate::cas::CasKeyMode::DigestAndExec,
            1024 * 1024,
        )
        .unwrap();
        let supervisor = Arc::new(BackgroundUploadSupervisor::new(staging_dir));

        let make_uploader = |bg_uploads, allow_overlapped_upload, cap_opt| GrpcOutputUploader {
            cas_pool: Arc::clone(&cas_pool),
            cas: Arc::clone(&cas),
            bg_uploads,
            allow_overlapped_upload,
            conditional_overlapped_upload_cap: cap_opt,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        // Conditional cap thresholds: < cap (false), == cap (false), > cap (true).
        let cond = make_uploader(Some(Arc::clone(&supervisor)), false, Some(cap));
        assert!(!cond.supports_overlapped_upload());
        assert!(!cond.should_use_overlapped_upload(cap - 1));
        assert!(!cond.should_use_overlapped_upload(cap));
        assert!(cond.should_use_overlapped_upload(cap + 1));

        // cap == 0 -> always uses overlapped upload.
        let cap_zero = make_uploader(Some(Arc::clone(&supervisor)), false, Some(0));
        assert!(cap_zero.should_use_overlapped_upload(0));
        assert!(cap_zero.should_use_overlapped_upload(1));

        // None cap and allow_overlapped_upload == false -> always false.
        let none_cap = make_uploader(Some(Arc::clone(&supervisor)), false, None);
        assert!(!none_cap.should_use_overlapped_upload(u64::MAX));

        // Unconditional allow_overlapped_upload == true -> always true.
        let uncond = make_uploader(Some(Arc::clone(&supervisor)), true, None);
        assert!(uncond.should_use_overlapped_upload(0));

        // bg_uploads == None -> false even with cap == 0 or allow_overlapped_upload == true.
        let no_bg = make_uploader(None, true, Some(0));
        assert!(!no_bg.should_use_overlapped_upload(cap + 1));

        // live_upload_supported == false -> false.
        cas_pool.live_upload_supported.store(false, Ordering::Relaxed);
        assert!(!cond.should_use_overlapped_upload(cap + 1));
        assert!(!uncond.should_use_overlapped_upload(cap + 1));
        cas_pool.live_upload_supported.store(true, Ordering::Relaxed);

        // Verify upload_blob_entries_live with allow_overlapped_upload: false and
        // conditional_overlapped_upload_cap: Some(cap) on a file > MAX_INLINE_OUTPUT_FILE_BYTES
        // invokes UploadBlobLive (NOT sync UploadBlob).
        let file_size = (cap as usize) + 4096;
        let payload = vec![0x3Cu8; file_size];
        let digest = blake3::hash(&payload).to_hex().to_string();
        let out_path = dir.path().join("big-bin");
        std::fs::write(&out_path, &payload).unwrap();

        cond.upload_blob_entries_live(vec![OutputUploadEntry {
            digest: digest.clone(),
            is_executable: true,
            is_linked_binary: false,
            rel_path: String::new(),
            payload: OutputUploadPayload::File {
                path: out_path,
                size_bytes: file_size as u64,
            },
        }])
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while supervisor.staged_bytes() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("conditional live upload did not complete in time");

        assert_eq!(mock_cas.live_call_count.load(Ordering::Relaxed), 1);
        assert!(mock_cas.sync_uploads.lock().unwrap().is_empty());
        {
            let live = mock_cas.live_uploads.lock().unwrap();
            assert_eq!(live.len(), 1);
            assert_eq!(live[0].0, digest);
            assert_eq!(live[0].1, payload);
        }

        supervisor.shutdown().await;
        server_task.abort();
    }

    #[tokio::test]
    async fn worker_refuses_auth_token_over_http_without_override() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        config.worker.coordinator_url = "http://127.0.0.1:1".to_string();
        config.worker.auth_token_env =
            Some(crate::transport::AuthTokenSecret::new("secret-token".to_string()).unwrap());
        config.worker.allow_insecure_http_token = false;

        let (_tx, rx) = oneshot::channel();
        let err = run_worker_with_shutdown(&config, rx)
            .await
            .expect_err("expected worker to refuse sending bearer token over plaintext http://");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("http://"),
            "expected error mentioning plaintext http://, got: {msg}"
        );
    }

    #[tokio::test]
    async fn background_upload_supervisor_wait_drained_until_waits_and_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join(UPLOAD_STAGING_DIR_NAME);
        let supervisor = BackgroundUploadSupervisor::new(staging_dir);

        let src_1 = dir.path().join("blob-1.bin");
        std::fs::write(&src_1, b"hello background upload").unwrap();
        let staged_1 = supervisor
            .stage_file(&src_1, "1111111111111111111111111111111111111111111111111111111111111111")
            .unwrap();
        let staged_1_path = staged_1.path.clone();
        assert!(staged_1_path.exists());

        supervisor.spawn_task(async move {
            let _keep = staged_1;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let drained = supervisor
            .wait_drained_until(tokio::time::Instant::now() + Duration::from_secs(2))
            .await;
        assert!(drained, "expected wait_drained_until to return true");
        assert!(
            !staged_1_path.exists(),
            "expected staged file 1 to be cleaned after task completion"
        );

        let src_2 = dir.path().join("blob-2.bin");
        std::fs::write(&src_2, b"stalled background upload").unwrap();
        let staged_2 = supervisor
            .stage_file(&src_2, "2222222222222222222222222222222222222222222222222222222222222222")
            .unwrap();
        let staged_2_path = staged_2.path.clone();
        assert!(staged_2_path.exists());

        supervisor.spawn_task(async move {
            let _keep = staged_2;
            std::future::pending::<()>().await;
        });

        let drained_timeout = supervisor
            .wait_drained_until(tokio::time::Instant::now() + Duration::from_millis(50))
            .await;
        assert!(
            !drained_timeout,
            "expected wait_drained_until to return false on timeout"
        );
        assert!(
            staged_2_path.exists(),
            "expected staged file 2 to remain until shutdown()"
        );

        supervisor.shutdown().await;
        assert!(
            !staged_2_path.exists(),
            "expected shutdown() to abort stalled upload and clean staged file 2"
        );
    }

    #[derive(Clone)]
    struct MockDrainCas {
        src_digest: String,
        src_bytes: Vec<u8>,
        gate_rx: watch::Receiver<bool>,
        download_started_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        download_cancelled: Arc<AtomicBool>,
    }

    #[tonic::async_trait]
    impl crate::proto::cas_service_server::CasService for MockDrainCas {
        async fn find_missing_blobs(
            &self,
            _request: tonic::Request<crate::proto::FindMissingBlobsRequest>,
        ) -> Result<tonic::Response<crate::proto::FindMissingBlobsResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(
                crate::proto::FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                },
            ))
        }

        async fn upload_blob(
            &self,
            request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<crate::proto::UploadBlobResponse>, tonic::Status> {
            let mut stream = request.into_inner();
            let mut digest = String::new();
            let mut raw_bytes = 0u64;
            let mut first = true;
            while let Some(chunk) = stream.message().await? {
                if first {
                    digest = chunk.digest.clone();
                    first = false;
                }
                let decoded = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                    .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                raw_bytes += decoded.len() as u64;
            }
            Ok(tonic::Response::new(crate::proto::UploadBlobResponse {
                digest,
                committed_bytes: raw_bytes,
            }))
        }

        type UploadBlobLiveStream =
            tokio_stream::wrappers::ReceiverStream<Result<UploadBlobLiveAck, tonic::Status>>;

        async fn upload_blob_live(
            &self,
            _request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("not used"))
        }

        type DownloadBlobStream =
            tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

        async fn download_blob(
            &self,
            request: tonic::Request<DownloadBlobRequest>,
        ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
            let digest = request.into_inner().digest;
            if digest != self.src_digest {
                return Err(tonic::Status::not_found(format!("unknown digest {digest}")));
            }
            if let Some(tx) = self.download_started_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let mut gate_rx = self.gate_rx.clone();
            let bytes = self.src_bytes.clone();
            let (tx, rx) = mpsc::channel(4);
            let download_cancelled = Arc::clone(&self.download_cancelled);
            tokio::spawn(async move {
                struct CancelGuard(Option<Arc<AtomicBool>>);
                impl Drop for CancelGuard {
                    fn drop(&mut self) {
                        if let Some(flag) = self.0.take() {
                            flag.store(true, Ordering::SeqCst);
                        }
                    }
                }
                let mut guard = CancelGuard(Some(download_cancelled));
                tokio::select! {
                    _ = tx.closed() => return,
                    gate_res = gate_rx.wait_for(|v| *v) => {
                        if gate_res.is_err() {
                            return;
                        }
                    }
                }
                if let Ok(chunks) = encode_blob_chunks(&digest, &bytes) {
                    for chunk in chunks {
                        if tx.send(Ok(chunk)).await.is_err() {
                            return;
                        }
                    }
                }
                guard.0 = None;
            });
            Ok(tonic::Response::new(ReceiverStream::new(rx)))
        }

        async fn batch_upload_blobs(
            &self,
            _request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("not used"))
        }

        type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
            Result<crate::proto::BatchDownloadBlobEvent, tonic::Status>,
        >;

        async fn batch_download_blobs(
            &self,
            _request: tonic::Request<BatchDownloadBlobsRequest>,
        ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("use download_blob"))
        }

        async fn renew_session_lease(
            &self,
            _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
        ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("not used"))
        }

        async fn release_session_lease(
            &self,
            _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
        ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("not used"))
        }

        async fn get_presigned_download_urls(
            &self,
            _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
        ) -> Result<tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }

        async fn request_presigned_upload_urls(
            &self,
            _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
        ) -> Result<
            tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }

        async fn confirm_presigned_uploads(
            &self,
            _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
        ) -> Result<tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }
    }

    type MockDrainSession = (
        WorkerRegister,
        mpsc::Sender<Result<crate::proto::CoordinatorToWorker, tonic::Status>>,
        mpsc::UnboundedReceiver<WorkerToCoordinator>,
    );

    struct MockDrainWorkerService {
        connect_count: Arc<AtomicUsize>,
        session_tx: mpsc::UnboundedSender<MockDrainSession>,
    }

    #[tonic::async_trait]
    impl crate::proto::worker_service_server::WorkerService for MockDrainWorkerService {
        type WorkerSessionStream = tokio_stream::wrappers::ReceiverStream<
            Result<crate::proto::CoordinatorToWorker, tonic::Status>,
        >;

        async fn worker_session(
            &self,
            request: tonic::Request<tonic::Streaming<WorkerToCoordinator>>,
        ) -> Result<tonic::Response<Self::WorkerSessionStream>, tonic::Status> {
            self.connect_count.fetch_add(1, Ordering::SeqCst);
            let mut in_stream = request.into_inner();
            let first = in_stream
                .message()
                .await?
                .ok_or_else(|| tonic::Status::invalid_argument("missing WorkerRegister"))?;
            let reg = match first.msg {
                Some(worker_to_coordinator::Msg::Register(r)) => r,
                other => {
                    return Err(tonic::Status::invalid_argument(format!(
                        "expected WorkerRegister, got {other:?}"
                    )));
                }
            };
            let (out_tx, out_rx) = mpsc::channel(32);
            let (obs_tx, obs_rx) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok(Some(msg)) = in_stream.message().await {
                    if obs_tx.send(msg).is_err() {
                        break;
                    }
                }
            });
            let _ = self.session_tx.send((reg, out_tx, obs_rx));
            Ok(tonic::Response::new(ReceiverStream::new(out_rx)))
        }
            async fn request_binary_delta_upload_url(
                &self,
                _request: tonic::Request<crate::proto::RequestBinaryDeltaUploadUrlRequest>,
            ) -> Result<tonic::Response<crate::proto::RequestBinaryDeltaUploadUrlResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "binary delta upload url not yet wired",
                ))
            }
    }

    #[tokio::test]
    async fn worker_graceful_drain_finishes_in_flight_job_keeps_heartbeats_rejects_new_jobs_and_does_not_reconnect()
    {
        use crate::proto::cas_service_server::CasServiceServer;
        use crate::proto::worker_service_server::WorkerServiceServer;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        let src_bytes = b"pub fn drain_test_fn() -> i32 { 42 }\n".to_vec();
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
        let (cas_gate_tx, cas_gate_rx) = watch::channel(false);
        let (download_started_tx, download_started_rx) = oneshot::channel();
        let mock_cas = MockDrainCas {
            src_digest: src_digest.clone(),
            src_bytes,
            gate_rx: cas_gate_rx,
            download_started_tx: Arc::new(Mutex::new(Some(download_started_tx))),
            download_cancelled: Arc::new(AtomicBool::new(false)),
        };

        let connect_count = Arc::new(AtomicUsize::new(0));
        let (session_tx, mut session_rx) = mpsc::unbounded_channel();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let svc = MockDrainWorkerService {
            connect_count: Arc::clone(&connect_count),
            session_tx,
        };
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(WorkerServiceServer::new(svc))
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        config.worker.coordinator_url = format!("http://{addr}");
        config.worker.sandbox_mode = "none".to_string();
        config.worker.drain_timeout_secs = 15;
        config.worker.max_concurrent_jobs = 2;

        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_drain_tx, drain_rx) = mpsc::unbounded_channel();
        let worker_handle = tokio::spawn(async move {
            run_worker_with_drain(&config, shutdown_rx, drain_rx).await
        });

        let (reg, out_tx, mut obs_rx) = tokio::time::timeout(
            Duration::from_secs(5),
            session_rx.recv(),
        )
        .await
        .expect("timed out waiting for worker session")
        .expect("session channel closed");

        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::Registered(
                    crate::proto::WorkerRegistered {
                        worker_id: reg.worker_id.clone(),
                        heartbeat_interval_ms: 100,
                        direct_fetch_hmac_secret: Vec::new(),
                    },
                )),
            }))
            .await
            .unwrap();

        let tc = reg
            .toolchains
            .first()
            .expect("expected at least one discovered toolchain on test host")
            .clone();
        let target_triple = tc
            .target_triples
            .first()
            .cloned()
            .unwrap_or_else(|| tc.host_triple.clone());

        let inflight_req = ExecuteRequest {
            rustc_release: tc.rustc_release.clone(),
            rustc_commit_hash: tc.commit_hash.clone(),
            host_triple: tc.host_triple.clone(),
            target_triple: target_triple.clone(),
            llvm_version: tc.llvm_version.clone(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "drain_ok".to_string(),
                "--crate-type".to_string(),
                "rlib".to_string(),
                "--edition".to_string(),
                "2021".to_string(),
                format!("{CANONICAL_PREFIX}/src/lib.rs"),
            ],
            input_manifest: vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest,
                symlink_target: String::new(),
            }],
            link_mode: LinkMode::None as i32,
            ..Default::default()
        };

        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::AssignJob(
                    crate::proto::AssignJob {
                        job_id: "job-inflight".to_string(),
                        request: Some(inflight_req.clone()),
                        ..Default::default()
                    },
                )),
            }))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), download_started_rx)
            .await
            .expect("in-flight job did not start downloading input")
            .unwrap();

        // Send Drain signal from coordinator.
        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::Drain(
                    crate::proto::DrainWorkerSignal {},
                )),
            }))
            .await
            .unwrap();

        // Wait for WorkerDraining and at least 2 subsequent Heartbeats while draining.
        let mut saw_draining = false;
        let mut heartbeats_during_drain = 0usize;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !saw_draining || heartbeats_during_drain < 2 {
                let msg = obs_rx.recv().await.expect("obs_rx closed unexpectedly");
                match msg.msg {
                    Some(worker_to_coordinator::Msg::Draining(_)) => {
                        saw_draining = true;
                    }
                    Some(worker_to_coordinator::Msg::Heartbeat(_)) if saw_draining => {
                        heartbeats_during_drain += 1;
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("did not observe WorkerDraining + heartbeats during drain");

        // Send racing AssignJob, AssignCJob, and BitcodeCguTask while draining.
        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::AssignJob(
                    crate::proto::AssignJob {
                        job_id: "job-race-rust".to_string(),
                        request: Some(inflight_req),
                        ..Default::default()
                    },
                )),
            }))
            .await
            .unwrap();
        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::AssignCJob(
                    crate::proto::AssignCJob {
                        job_id: "job-race-c".to_string(),
                        request: Some(ExecuteCRequest::default()),
                        tenant_id: String::new(),
                    },
                )),
            }))
            .await
            .unwrap();
        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::BitcodeCguTask(
                    BitcodeCguTask {
                        task_id: "task-race-bitcode".to_string(),
                        parent_job_id: "parent-race".to_string(),
                        cgu_id: "cgu0".to_string(),
                        ..Default::default()
                    },
                )),
            }))
            .await
            .unwrap();

        let mut rejected_rust = false;
        let mut rejected_c = false;
        let mut rejected_bitcode = false;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !(rejected_rust && rejected_c && rejected_bitcode) {
                let msg = obs_rx.recv().await.expect("obs_rx closed before rejections");
                match msg.msg {
                    Some(worker_to_coordinator::Msg::JobError(err))
                        if err.job_id == "job-race-rust" =>
                    {
                        assert_eq!(err.reason, "worker draining");
                        rejected_rust = true;
                    }
                    Some(worker_to_coordinator::Msg::JobError(err))
                        if err.job_id == "job-race-c" =>
                    {
                        assert_eq!(err.reason, "worker draining");
                        rejected_c = true;
                    }
                    Some(worker_to_coordinator::Msg::BitcodeCguDone(done))
                        if done.task_id == "task-race-bitcode" =>
                    {
                        assert!(!done.ok);
                        assert_eq!(done.error, "worker draining");
                        rejected_bitcode = true;
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out waiting for draining rejections");

        // Let the in-flight job proceed and complete.
        cas_gate_tx.send(true).unwrap();

        let mut inflight_finished = false;
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(msg) = obs_rx.recv().await {
                match msg.msg {
                    Some(worker_to_coordinator::Msg::JobCompleted(done))
                        if done.job_id == "job-inflight" =>
                    {
                        inflight_finished = true;
                    }
                    Some(worker_to_coordinator::Msg::JobError(err))
                        if err.job_id == "job-inflight" =>
                    {
                        panic!("in-flight job failed unexpectedly during drain: {}", err.reason);
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out waiting for worker to close outbound stream after in-flight job");
        assert!(inflight_finished, "expected job-inflight JobCompleted");

        // Close coordinator response stream cleanly as soon as worker half-closes out_tx.
        drop(out_tx);

        let worker_res = tokio::time::timeout(Duration::from_secs(5), worker_handle)
            .await
            .expect("worker did not exit cleanly after drain")
            .unwrap();
        assert!(worker_res.is_ok(), "worker returned error: {worker_res:?}");
        assert_eq!(
            connect_count.load(Ordering::SeqCst),
            1,
            "draining worker must not reconnect"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn worker_drain_timeout_cancels_stuck_job_and_exits() {
        use crate::proto::cas_service_server::CasServiceServer;
        use crate::proto::worker_service_server::WorkerServiceServer;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        let src_bytes = b"pub fn stuck() -> i32 { 1 }\n".to_vec();
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
        let (_cas_gate_tx, cas_gate_rx) = watch::channel(false);
        let (download_started_tx, download_started_rx) = oneshot::channel();
        let download_cancelled = Arc::new(AtomicBool::new(false));
        let mock_cas = MockDrainCas {
            src_digest: src_digest.clone(),
            src_bytes,
            gate_rx: cas_gate_rx,
            download_started_tx: Arc::new(Mutex::new(Some(download_started_tx))),
            download_cancelled: Arc::clone(&download_cancelled),
        };

        let connect_count = Arc::new(AtomicUsize::new(0));
        let (session_tx, mut session_rx) = mpsc::unbounded_channel();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let svc = MockDrainWorkerService {
            connect_count: Arc::clone(&connect_count),
            session_tx,
        };
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(WorkerServiceServer::new(svc))
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        config.worker.coordinator_url = format!("http://{addr}");
        config.worker.sandbox_mode = "none".to_string();
        config.worker.drain_timeout_secs = 1;

        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let (drain_tx, drain_rx) = mpsc::unbounded_channel();
        let worker_handle = tokio::spawn(async move {
            run_worker_with_drain(&config, shutdown_rx, drain_rx).await
        });

        let (reg, out_tx, mut obs_rx) = tokio::time::timeout(
            Duration::from_secs(5),
            session_rx.recv(),
        )
        .await
        .unwrap()
        .unwrap();

        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::Registered(
                    crate::proto::WorkerRegistered {
                        worker_id: reg.worker_id.clone(),
                        heartbeat_interval_ms: 500,
                        direct_fetch_hmac_secret: Vec::new(),
                    },
                )),
            }))
            .await
            .unwrap();

        let tc = reg.toolchains.first().expect("expected toolchain").clone();
        let target_triple = tc
            .target_triples
            .first()
            .cloned()
            .unwrap_or_else(|| tc.host_triple.clone());

        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::AssignJob(
                    crate::proto::AssignJob {
                        job_id: "job-stuck".to_string(),
                        request: Some(ExecuteRequest {
                            rustc_release: tc.rustc_release,
                            rustc_commit_hash: tc.commit_hash,
                            host_triple: tc.host_triple,
                            target_triple,
                            llvm_version: tc.llvm_version,
                            normalized_args: vec![
                                "--crate-type".to_string(),
                                "rlib".to_string(),
                                format!("{CANONICAL_PREFIX}/src/lib.rs"),
                            ],
                            input_manifest: vec![InputFile {
                                canonical_path: "src/lib.rs".to_string(),
                                kind: InputKind::Regular as i32,
                                is_executable: false,
                                digest: src_digest,
                                symlink_target: String::new(),
                            }],
                            link_mode: LinkMode::None as i32,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )),
            }))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), download_started_rx)
            .await
            .unwrap()
            .unwrap();

        let drain_started = Instant::now();
        drain_tx.send("signal").unwrap();

        let mut saw_draining = false;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(msg) = obs_rx.recv().await {
                if matches!(msg.msg, Some(worker_to_coordinator::Msg::Draining(_))) {
                    saw_draining = true;
                }
            }
        })
        .await
        .expect("timed out waiting for worker session close on drain timeout");

        assert!(saw_draining);
        assert!(
            drain_started.elapsed() >= Duration::from_millis(800),
            "expected drain to wait ~1s before timing out"
        );

        let worker_res = tokio::time::timeout(Duration::from_secs(5), worker_handle)
            .await
            .expect("worker did not exit after drain timeout")
            .unwrap();
        assert!(worker_res.is_ok());
        assert_eq!(connect_count.load(Ordering::SeqCst), 1);

        tokio::time::timeout(Duration::from_secs(2), async {
            while !download_cancelled.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("expected stuck download_blob task to be cancelled on drain timeout");
        assert!(download_cancelled.load(Ordering::SeqCst));
        server_task.abort();
    }

    #[tokio::test]
    async fn worker_drain_stream_drop_exits_without_reconnecting() {
        use crate::proto::worker_service_server::WorkerServiceServer;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        let connect_count = Arc::new(AtomicUsize::new(0));
        let (session_tx, mut session_rx) = mpsc::unbounded_channel();

        let src_bytes = b"pub fn drop_stream() -> i32 { 7 }\n".to_vec();
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
        let (_cas_gate_tx, cas_gate_rx) = watch::channel(false);
        let (download_started_tx, download_started_rx) = oneshot::channel();
        let mock_cas = MockDrainCas {
            src_digest: src_digest.clone(),
            src_bytes,
            gate_rx: cas_gate_rx,
            download_started_tx: Arc::new(Mutex::new(Some(download_started_tx))),
            download_cancelled: Arc::new(AtomicBool::new(false)),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let svc = MockDrainWorkerService {
            connect_count: Arc::clone(&connect_count),
            session_tx,
        };
        let server_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(WorkerServiceServer::new(svc))
                .add_service(crate::proto::cas_service_server::CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        config.worker.coordinator_url = format!("http://{addr}");
        config.worker.sandbox_mode = "none".to_string();
        config.worker.drain_timeout_secs = 30;

        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let (drain_tx, drain_rx) = mpsc::unbounded_channel();
        let worker_handle = tokio::spawn(async move {
            run_worker_with_drain(&config, shutdown_rx, drain_rx).await
        });

        let (reg, out_tx, mut obs_rx) = tokio::time::timeout(
            Duration::from_secs(5),
            session_rx.recv(),
        )
        .await
        .unwrap()
        .unwrap();

        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::Registered(
                    crate::proto::WorkerRegistered {
                        worker_id: reg.worker_id,
                        heartbeat_interval_ms: 500,
                        direct_fetch_hmac_secret: Vec::new(),
                    },
                )),
            }))
            .await
            .unwrap();

        let tc = reg.toolchains.first().expect("expected toolchain").clone();
        let target_triple = tc
            .target_triples
            .first()
            .cloned()
            .unwrap_or_else(|| tc.host_triple.clone());

        out_tx
            .send(Ok(crate::proto::CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::AssignJob(
                    crate::proto::AssignJob {
                        job_id: "job-drop-mid-drain".to_string(),
                        request: Some(ExecuteRequest {
                            rustc_release: tc.rustc_release,
                            rustc_commit_hash: tc.commit_hash,
                            host_triple: tc.host_triple,
                            target_triple,
                            llvm_version: tc.llvm_version,
                            normalized_args: vec![
                                "--crate-type".to_string(),
                                "rlib".to_string(),
                                format!("{CANONICAL_PREFIX}/src/lib.rs"),
                            ],
                            input_manifest: vec![InputFile {
                                canonical_path: "src/lib.rs".to_string(),
                                kind: InputKind::Regular as i32,
                                is_executable: false,
                                digest: src_digest,
                                symlink_target: String::new(),
                            }],
                            link_mode: LinkMode::None as i32,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )),
            }))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), download_started_rx)
            .await
            .unwrap()
            .unwrap();

        // Enter drain, confirm WorkerDraining is emitted, then drop coordinator stream mid-drain.
        drain_tx.send("imds_spot_notice").unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let msg = obs_rx.recv().await.unwrap();
                if matches!(msg.msg, Some(worker_to_coordinator::Msg::Draining(_))) {
                    break;
                }
            }
        })
        .await
        .unwrap();
        drop(out_tx);

        let worker_res = tokio::time::timeout(Duration::from_secs(5), worker_handle)
            .await
            .expect("worker did not exit after stream drop during drain")
            .unwrap();
        assert!(worker_res.is_ok());
        assert_eq!(
            connect_count.load(Ordering::SeqCst),
            1,
            "expected 0 reconnect attempts after stream drop during drain"
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn worker_direct_s3_download_verifies_blake3_and_falls_back_on_error() {
        use std::sync::atomic::AtomicUsize;
        use crate::cas::CasKeyMode;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BlobChunk,
            FindMissingBlobsRequest, FindMissingBlobsResponse, GetPresignedDownloadUrlsRequest,
            GetPresignedDownloadUrlsResponse, PresignedBlobUrl, UploadBlobResponse,
            batch_download_blob_event,
        };
        use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        let reg_bytes = vec![b'A'; 180 * 1024];
        let reg_digest = blake3::hash(&reg_bytes).to_hex().to_string();

        let bundle_bytes = encode_tree_bundle(&mut [
            TreeEntry {
                rel_path: "lib.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"pub fn s3_tree_ok() -> bool { true }\n".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "run.sh".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: true,
                    data: b"#!/bin/sh\necho s3\n".to_vec(),
                },
            },
        ])
        .unwrap();
        let bundle_digest = blake3::hash(&bundle_bytes).to_hex().to_string();

        let bad_blake3_real = vec![b'B'; 140 * 1024];
        let bad_blake3_digest = blake3::hash(&bad_blake3_real).to_hex().to_string();
        let bad_blake3_corrupt = vec![b'X'; 140 * 1024];

        let bomb_real = vec![b'C'; 4096];
        let bomb_digest = blake3::hash(&bomb_real).to_hex().to_string();
        let bomb_oversize = vec![b'O'; 8192];

        let trunc_real = vec![b'D'; 135 * 1024];
        let trunc_digest = blake3::hash(&trunc_real).to_hex().to_string();

        let s503_real = vec![b'E'; 136 * 1024];
        let s503_digest = blake3::hash(&s503_real).to_hex().to_string();

        let redir_real = vec![b'F'; 137 * 1024];
        let redir_digest = blake3::hash(&redir_real).to_hex().to_string();

        let invalid_url_real = vec![b'G'; 138 * 1024];
        let invalid_url_digest = blake3::hash(&invalid_url_real).to_hex().to_string();

        let reg_zst = zstd::bulk::compress(&reg_bytes, 3).unwrap();
        let bundle_zst = zstd::bulk::compress(&bundle_bytes, 3).unwrap();
        let bad_blake3_zst = zstd::bulk::compress(&bad_blake3_corrupt, 3).unwrap();
        let bomb_zst = zstd::bulk::compress(&bomb_oversize, 3).unwrap();
        let trunc_full = zstd::bulk::compress(&trunc_real, 3).unwrap();
        let trunc_zst = trunc_full[..trunc_full.len() / 2].to_vec();

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = http_listener.accept().await else {
                    break;
                };
                let reg_zst = reg_zst.clone();
                let bundle_zst = bundle_zst.clone();
                let bad_blake3_zst = bad_blake3_zst.clone();
                let bomb_zst = bomb_zst.clone();
                let trunc_zst = trunc_zst.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req_text = String::from_utf8_lossy(&buf);
                    let path = req_text
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    match path {
                        "/ok-reg" => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                reg_zst.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&reg_zst).await;
                        }
                        "/ok-tree" => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bundle_zst.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&bundle_zst).await;
                        }
                        "/bad-blake3" => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bad_blake3_zst.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&bad_blake3_zst).await;
                        }
                        "/bomb" => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bomb_zst.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&bomb_zst).await;
                        }
                        "/truncated" => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                trunc_zst.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&trunc_zst).await;
                        }
                        "/err-503" => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        "/redirect" => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 302 Found\r\nLocation: /ok-reg\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        _ => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        #[derive(Clone)]
        struct PresignedDownloadMockCas {
            blobs: Arc<HashMap<String, Vec<u8>>>,
            presigned_urls: Arc<HashMap<String, (String, u64)>>,
            presigned_unimplemented: Arc<AtomicBool>,
            presigned_calls: Arc<AtomicUsize>,
            batch_calls: Arc<AtomicUsize>,
            download_calls: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl CasService for PresignedDownloadMockCas {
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
                Err(tonic::Status::unimplemented("not used"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                self.download_calls.fetch_add(1, Ordering::SeqCst);
                let digest = request.into_inner().digest;
                let data = self
                    .blobs
                    .get(&digest)
                    .ok_or_else(|| tonic::Status::not_found("not found"))?;
                let chunks = encode_blob_chunks(&digest, data)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    for chunk in chunks {
                        let _ = tx.send(Ok(chunk)).await;
                    }
                });
                Ok(tonic::Response::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                self.batch_calls.fetch_add(1, Ordering::SeqCst);
                let digests = request.into_inner().digests;
                let blobs = Arc::clone(&self.blobs);
                let (tx, rx) = mpsc::channel(16);
                tokio::spawn(async move {
                    for d in digests {
                        if let Some(data) = blobs.get(&d) {
                            let chunks = encode_blob_chunks(&d, data).unwrap();
                            for chunk in chunks {
                                let _ = tx
                                    .send(Ok(BatchDownloadBlobEvent {
                                        event: Some(batch_download_blob_event::Event::Chunk(chunk)),
                                    }))
                                    .await;
                            }
                        } else {
                            let _ = tx
                                .send(Ok(BatchDownloadBlobEvent {
                                    event: Some(
                                        batch_download_blob_event::Event::NotFoundDigest(d),
                                    ),
                                }))
                                .await;
                        }
                    }
                });
                Ok(tonic::Response::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                request: tonic::Request<GetPresignedDownloadUrlsRequest>,
            ) -> Result<tonic::Response<GetPresignedDownloadUrlsResponse>, tonic::Status>
            {
                self.presigned_calls.fetch_add(1, Ordering::SeqCst);
                if self.presigned_unimplemented.load(Ordering::Relaxed) {
                    return Err(tonic::Status::unimplemented("S3 CAS not configured"));
                }
                let mut urls = Vec::new();
                for d in request.into_inner().digests {
                    if let Some((url, raw_size_bytes)) = self.presigned_urls.get(&d) {
                        urls.push(PresignedBlobUrl {
                            digest: d,
                            url: url.clone(),
                            raw_size_bytes: *raw_size_bytes,
                            expires_at_unix_secs: current_unix_secs() + 300,
                        });
                    }
                }
                Ok(tonic::Response::new(GetPresignedDownloadUrlsResponse { urls }))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        let mut blobs = HashMap::new();
        blobs.insert(reg_digest.clone(), reg_bytes.clone());
        blobs.insert(bundle_digest.clone(), bundle_bytes.clone());
        blobs.insert(bad_blake3_digest.clone(), bad_blake3_real.clone());
        blobs.insert(bomb_digest.clone(), bomb_real.clone());
        blobs.insert(trunc_digest.clone(), trunc_real.clone());
        blobs.insert(s503_digest.clone(), s503_real.clone());
        blobs.insert(redir_digest.clone(), redir_real.clone());
        blobs.insert(invalid_url_digest.clone(), invalid_url_real.clone());

        let mut presigned_urls = HashMap::new();
        presigned_urls.insert(
            reg_digest.clone(),
            (format!("http://{http_addr}/ok-reg"), reg_bytes.len() as u64),
        );
        presigned_urls.insert(
            bundle_digest.clone(),
            (
                format!("http://{http_addr}/ok-tree"),
                bundle_bytes.len() as u64,
            ),
        );
        presigned_urls.insert(
            bad_blake3_digest.clone(),
            (
                format!("http://{http_addr}/bad-blake3"),
                bad_blake3_real.len() as u64,
            ),
        );
        presigned_urls.insert(
            bomb_digest.clone(),
            (format!("http://{http_addr}/bomb"), bomb_real.len() as u64),
        );
        presigned_urls.insert(
            trunc_digest.clone(),
            (
                format!("http://{http_addr}/truncated"),
                trunc_real.len() as u64,
            ),
        );
        presigned_urls.insert(
            s503_digest.clone(),
            (
                format!("http://{http_addr}/err-503"),
                s503_real.len() as u64,
            ),
        );
        presigned_urls.insert(
            redir_digest.clone(),
            (
                format!("http://{http_addr}/redirect"),
                redir_real.len() as u64,
            ),
        );
        presigned_urls.insert(
            invalid_url_digest.clone(),
            (
                "ftp://invalid-scheme.example/blob".to_string(),
                invalid_url_real.len() as u64,
            ),
        );

        let presigned_unimplemented = Arc::new(AtomicBool::new(false));
        let presigned_calls = Arc::new(AtomicUsize::new(0));
        let batch_calls = Arc::new(AtomicUsize::new(0));
        let download_calls = Arc::new(AtomicUsize::new(0));
        let mock_cas = PresignedDownloadMockCas {
            blobs: Arc::new(blobs),
            presigned_urls: Arc::new(presigned_urls),
            presigned_unimplemented: Arc::clone(&presigned_unimplemented),
            presigned_calls: Arc::clone(&presigned_calls),
            batch_calls: Arc::clone(&batch_calls),
            download_calls: Arc::clone(&download_calls),
        };

        let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc_listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(grpc_listener).with_nodelay(Some(true));
        let grpc_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let ch = Endpoint::from_shared(format!("http://{grpc_addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let cas_client = CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(ch))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let cas_pool = Arc::new(WorkerCasPool::from_single(cas_client.clone()));

        // 1. Happy path: regular (non-exec + exec for same digest) + TreeBundle via S3 HTTP only.
        let dir1 = tempfile::tempdir().unwrap();
        let cas1 = CasStore::open(dir1.path().join("cas"), CasKeyMode::DigestAndExec, 32 * 1024 * 1024)
            .unwrap();
        let tc1 = WorkerTreeCache::open(&dir1.path().join("cas"), 32 * 1024 * 1024).unwrap();
        let manifest1 = vec![
            InputFile {
                canonical_path: "deps/liba.rlib".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: reg_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "deps/tool".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: true,
                digest: reg_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: bundle_digest.clone(),
                symlink_target: String::new(),
            },
        ];
        let (pins1, tree_pins1) =
            pull_missing_inputs_with_pool(&cas_pool, &cas1, &tc1, &manifest1, &[])
                .await
                .unwrap();
        assert_eq!(pins1.len(), 2);
        assert_eq!(tree_pins1.len(), 1);
        assert_eq!(presigned_calls.load(Ordering::SeqCst), 1);
        assert_eq!(batch_calls.load(Ordering::SeqCst), 0);
        assert_eq!(download_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            cas1.read_bytes(&CasBlobKey::new(&reg_digest, false)).unwrap(),
            reg_bytes
        );
        assert_eq!(
            cas1.read_bytes(&CasBlobKey::new(&reg_digest, true)).unwrap(),
            reg_bytes
        );
        assert_eq!(
            std::fs::read(tc1.tree_path(&bundle_digest).unwrap().join("lib.rs")).unwrap(),
            b"pub fn s3_tree_ok() -> bool { true }\n"
        );

        // 2. Corrupt BLAKE3, oversize bomb, truncated zstd, HTTP 503, HTTP 302 redirect, and invalid URL
        //    must all reject without polluting CAS and fall back seamlessly to gRPC BatchDownloadBlobs.
        let dir2 = tempfile::tempdir().unwrap();
        let cas2 = CasStore::open(dir2.path().join("cas"), CasKeyMode::DigestAndExec, 32 * 1024 * 1024)
            .unwrap();
        let tc2 = WorkerTreeCache::open(&dir2.path().join("cas"), 32 * 1024 * 1024).unwrap();
        let fallback_items = vec![
            (&bad_blake3_digest, &bad_blake3_real),
            (&bomb_digest, &bomb_real),
            (&trunc_digest, &trunc_real),
            (&s503_digest, &s503_real),
            (&redir_digest, &redir_real),
            (&invalid_url_digest, &invalid_url_real),
        ];
        let manifest2: Vec<InputFile> = fallback_items
            .iter()
            .enumerate()
            .map(|(i, (d, _))| InputFile {
                canonical_path: format!("deps/f_{i}.rlib"),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: (*d).clone(),
                symlink_target: String::new(),
            })
            .collect();
        let (pins2, tree_pins2) =
            pull_missing_inputs_with_pool(&cas_pool, &cas2, &tc2, &manifest2, &[])
                .await
                .unwrap();
        assert_eq!(pins2.len(), fallback_items.len());
        assert!(tree_pins2.is_empty());
        assert_eq!(batch_calls.load(Ordering::SeqCst), 1);
        for (d, expected) in &fallback_items {
            assert_eq!(
                cas2.read_bytes(&CasBlobKey::new(*d, false)).unwrap(),
                **expected
            );
        }

        // 3. Unimplemented caches `presigned_download_supported = false`.
        let dir3 = tempfile::tempdir().unwrap();
        let cas3 = CasStore::open(dir3.path().join("cas"), CasKeyMode::DigestAndExec, 32 * 1024 * 1024)
            .unwrap();
        let tc3 = WorkerTreeCache::open(&dir3.path().join("cas"), 32 * 1024 * 1024).unwrap();
        presigned_unimplemented.store(true, Ordering::Relaxed);
        let calls_before = presigned_calls.load(Ordering::SeqCst);
        let m3a = vec![InputFile {
            canonical_path: "deps/a.rlib".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: reg_digest.clone(),
            symlink_target: String::new(),
        }];
        pull_missing_inputs_with_pool(&cas_pool, &cas3, &tc3, &m3a, &[])
            .await
            .unwrap();
        assert!(!cas_pool.presigned_download_supported.load(Ordering::Relaxed));
        assert_eq!(presigned_calls.load(Ordering::SeqCst), calls_before + 1);

        let m3b = vec![InputFile {
            canonical_path: "deps/b.rlib".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: s503_digest.clone(),
            symlink_target: String::new(),
        }];
        pull_missing_inputs_with_pool(&cas_pool, &cas3, &tc3, &m3b, &[])
            .await
            .unwrap();
        assert_eq!(presigned_calls.load(Ordering::SeqCst), calls_before + 1);

        grpc_task.abort();
        http_task.abort();
    }

    #[tokio::test]
    async fn worker_direct_s3_upload_skips_already_present_confirms_and_falls_back_on_503() {
        use std::sync::atomic::AtomicUsize;
        use crate::cas::CasKeyMode;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BlobChunk, ConfirmPresignedUploadsRequest, ConfirmPresignedUploadsResponse,
            FindMissingBlobsRequest, FindMissingBlobsResponse, GetPresignedDownloadUrlsRequest,
            GetPresignedDownloadUrlsResponse, PresignedBlobUrl, RequestPresignedUploadUrlsRequest,
            RequestPresignedUploadUrlsResponse, UploadBlobLiveAck, UploadBlobLiveStage,
            UploadBlobResponse,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        const THRESHOLD: u64 = 128 * 1024;

        let s3_objects: Arc<Mutex<HashMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let fail_put_digests: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let s3_objects_srv = Arc::clone(&s3_objects);
        let fail_put_srv = Arc::clone(&fail_put_digests);
        let http_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = http_listener.accept().await else {
                    break;
                };
                let s3_objects = Arc::clone(&s3_objects_srv);
                let fail_put = Arc::clone(&fail_put_srv);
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
                    let mut content_length: Option<usize> = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().ok();
                        }
                    }
                    let Some(content_length) = content_length else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 411 Length Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    };
                    while buf.len() < header_end + content_length {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..header_end + content_length].to_vec();
                    let digest = path.strip_prefix("/put/").unwrap_or("");
                    if method == "PUT" && !digest.is_empty() {
                        if fail_put.lock().unwrap().contains(digest) {
                            let _ = sock
                                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            s3_objects.lock().unwrap().insert(digest.to_string(), body);
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        #[derive(Clone)]
        struct PresignedUploadMockCas {
            http_addr: std::net::SocketAddr,
            s3_objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
            already_present: Arc<Mutex<HashSet<String>>>,
            grpc_uploaded: Arc<Mutex<HashMap<String, Vec<u8>>>>,
            live_uploaded: Arc<Mutex<HashMap<String, Vec<u8>>>>,
            request_upload_calls: Arc<AtomicUsize>,
            confirm_calls: Arc<AtomicUsize>,
            unimplemented: Arc<AtomicBool>,
        }

        #[tonic::async_trait]
        impl CasService for PresignedUploadMockCas {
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
                        digest = chunk.digest;
                    }
                    let dec = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                        .map_err(|e| tonic::Status::invalid_argument(e.to_string()))?;
                    raw.extend_from_slice(&dec);
                }
                let total = raw.len() as u64;
                self.grpc_uploaded.lock().unwrap().insert(digest.clone(), raw);
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: total,
                }))
            }

            type UploadBlobLiveStream =
                tokio_stream::wrappers::ReceiverStream<Result<UploadBlobLiveAck, tonic::Status>>;

            async fn upload_blob_live(
                &self,
                request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                let mut stream = request.into_inner();
                let (tx, rx) = mpsc::channel(4);
                let live_uploaded = Arc::clone(&self.live_uploaded);
                tokio::spawn(async move {
                    let mut digest = String::new();
                    let mut raw = Vec::new();
                    let mut sent_registered = false;
                    while let Ok(Some(chunk)) = stream.message().await {
                        if digest.is_empty() {
                            digest = chunk.digest.clone();
                        }
                        if !sent_registered {
                            sent_registered = true;
                            let _ = tx
                                .send(Ok(UploadBlobLiveAck {
                                    digest: digest.clone(),
                                    stage: UploadBlobLiveStage::Registered as i32,
                                    committed_bytes: 0,
                                }))
                                .await;
                        }
                        if let Ok(dec) = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize) {
                            raw.extend_from_slice(&dec);
                        }
                    }
                    let total = raw.len() as u64;
                    live_uploaded.lock().unwrap().insert(digest.clone(), raw);
                    let _ = tx
                        .send(Ok(UploadBlobLiveAck {
                            digest,
                            stage: UploadBlobLiveStage::Committed as i32,
                            committed_bytes: total,
                        }))
                        .await;
                });
                Ok(tonic::Response::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<crate::proto::BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<GetPresignedDownloadUrlsRequest>,
            ) -> Result<tonic::Response<GetPresignedDownloadUrlsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn request_presigned_upload_urls(
                &self,
                request: tonic::Request<RequestPresignedUploadUrlsRequest>,
            ) -> Result<tonic::Response<RequestPresignedUploadUrlsResponse>, tonic::Status>
            {
                self.request_upload_calls.fetch_add(1, Ordering::SeqCst);
                if self.unimplemented.load(Ordering::Relaxed) {
                    return Err(tonic::Status::unimplemented("S3 CAS not configured"));
                }
                let mut upload_urls = Vec::new();
                let mut already_present_digests = Vec::new();
                let already = self.already_present.lock().unwrap();
                for item in request.into_inner().items {
                    if item.raw_size_bytes < THRESHOLD {
                        continue;
                    }
                    if already.contains(&item.digest) {
                        already_present_digests.push(item.digest);
                    } else {
                        upload_urls.push(PresignedBlobUrl {
                            url: format!("http://{}/put/{}", self.http_addr, item.digest),
                            digest: item.digest,
                            raw_size_bytes: item.raw_size_bytes,
                            expires_at_unix_secs: current_unix_secs() + 300,
                        });
                    }
                }
                Ok(tonic::Response::new(RequestPresignedUploadUrlsResponse {
                    upload_urls,
                    already_present_digests,
                    tier_threshold_bytes: THRESHOLD,
                }))
            }

            async fn confirm_presigned_uploads(
                &self,
                request: tonic::Request<ConfirmPresignedUploadsRequest>,
            ) -> Result<tonic::Response<ConfirmPresignedUploadsResponse>, tonic::Status>
            {
                self.confirm_calls.fetch_add(1, Ordering::SeqCst);
                let s3 = self.s3_objects.lock().unwrap();
                let mut confirmed_digests = Vec::new();
                let mut missing_digests = Vec::new();
                for item in request.into_inner().items {
                    if s3.contains_key(&item.digest) {
                        confirmed_digests.push(item.digest);
                    } else {
                        missing_digests.push(item.digest);
                    }
                }
                Ok(tonic::Response::new(ConfirmPresignedUploadsResponse {
                    confirmed_digests,
                    missing_digests,
                }))
            }
        }

        let already_present: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let grpc_uploaded: Arc<Mutex<HashMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let live_uploaded: Arc<Mutex<HashMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let request_upload_calls = Arc::new(AtomicUsize::new(0));
        let confirm_calls = Arc::new(AtomicUsize::new(0));
        let unimplemented = Arc::new(AtomicBool::new(false));

        let mock_cas = PresignedUploadMockCas {
            http_addr,
            s3_objects: Arc::clone(&s3_objects),
            already_present: Arc::clone(&already_present),
            grpc_uploaded: Arc::clone(&grpc_uploaded),
            live_uploaded: Arc::clone(&live_uploaded),
            request_upload_calls: Arc::clone(&request_upload_calls),
            confirm_calls: Arc::clone(&confirm_calls),
            unimplemented: Arc::clone(&unimplemented),
        };

        let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc_listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(grpc_listener).with_nodelay(Some(true));
        let grpc_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });

        let ch = Endpoint::from_shared(format!("http://{grpc_addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let client = CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(ch))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let dir = tempfile::tempdir().unwrap();
        let local_direct_cas = CasStore::open(
            dir.path().join("direct-cas"),
            CasKeyMode::DigestAndExec,
            32 * 1024 * 1024,
        )
        .unwrap();
        let supervisor = Arc::new(BackgroundUploadSupervisor::new(dir.path().join("bg-stage")));
        let uploader = GrpcOutputUploader {
            cas_pool: Arc::new(WorkerCasPool::from_single(client)),
            cas: CasStore::open(
                dir.path().join("worker-cas"),
                CasKeyMode::DigestAndExec,
                32 * 1024 * 1024,
            )
            .unwrap(),
            bg_uploads: Some(Arc::clone(&supervisor)),
            allow_overlapped_upload: true,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: Some(Arc::clone(&local_direct_cas)),
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        // 1. upload_blob_entries: already_present + Bytes PUT + File PUT + 503 fallback + <threshold gRPC.
        let already_bytes = vec![0x11u8; 140 * 1024];
        let already_digest = blake3::hash(&already_bytes).to_hex().to_string();
        already_present.lock().unwrap().insert(already_digest.clone());

        let put_bytes = vec![0x22u8; 150 * 1024];
        let put_bytes_digest = blake3::hash(&put_bytes).to_hex().to_string();

        let put_file_bytes = vec![0x33u8; 160 * 1024];
        let put_file_digest = blake3::hash(&put_file_bytes).to_hex().to_string();
        let put_file_path = dir.path().join("put-file.rlib");
        std::fs::write(&put_file_path, &put_file_bytes).unwrap();

        let f503_bytes = vec![0x44u8; 170 * 1024];
        let f503_digest = blake3::hash(&f503_bytes).to_hex().to_string();
        let f503_path = dir.path().join("f503-file.rlib");
        std::fs::write(&f503_path, &f503_bytes).unwrap();
        fail_put_digests.lock().unwrap().insert(f503_digest.clone());

        let small_bytes = vec![0x55u8; 4096];
        let small_digest = blake3::hash(&small_bytes).to_hex().to_string();

        uploader
            .upload_blob_entries(vec![
                OutputUploadEntry {
                    digest: already_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::Bytes(already_bytes.clone()),
                },
                OutputUploadEntry {
                    digest: put_bytes_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::Bytes(put_bytes.clone()),
                },
                OutputUploadEntry {
                    digest: put_file_digest.clone(),
                    is_executable: true,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::File {
                        path: put_file_path,
                        size_bytes: put_file_bytes.len() as u64,
                    },
                },
                OutputUploadEntry {
                    digest: f503_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::File {
                        path: f503_path,
                        size_bytes: f503_bytes.len() as u64,
                    },
                },
                OutputUploadEntry {
                    digest: small_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::Bytes(small_bytes.clone()),
                },
            ])
            .await
            .unwrap();

        assert_eq!(request_upload_calls.load(Ordering::SeqCst), 1);
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 1);
        {
            let s3 = s3_objects.lock().unwrap();
            assert!(!s3.contains_key(&already_digest));
            assert!(!s3.contains_key(&f503_digest));
            assert!(!s3.contains_key(&small_digest));
            assert_eq!(
                zstd::bulk::decompress(s3.get(&put_bytes_digest).unwrap(), put_bytes.len())
                    .unwrap(),
                put_bytes
            );
            assert_eq!(
                zstd::bulk::decompress(s3.get(&put_file_digest).unwrap(), put_file_bytes.len())
                    .unwrap(),
                put_file_bytes
            );
        }
        {
            let grpc = grpc_uploaded.lock().unwrap();
            assert!(!grpc.contains_key(&already_digest));
            assert!(!grpc.contains_key(&put_bytes_digest));
            assert!(!grpc.contains_key(&put_file_digest));
            assert_eq!(grpc.get(&f503_digest).unwrap(), &f503_bytes);
            assert_eq!(grpc.get(&small_digest).unwrap(), &small_bytes);
        }
        assert_eq!(
            local_direct_cas
                .read_bytes(&CasBlobKey::new(&already_digest, false))
                .unwrap(),
            already_bytes
        );
        assert_eq!(
            local_direct_cas
                .read_bytes(&CasBlobKey::new(&put_bytes_digest, false))
                .unwrap(),
            put_bytes
        );
        assert_eq!(
            local_direct_cas
                .read_bytes(&CasBlobKey::new(&put_file_digest, true))
                .unwrap(),
            put_file_bytes
        );
        assert_eq!(
            std::fs::read_dir(uploader.cas.temp_dir()).unwrap().count(),
            0,
            "CasStore::temp_dir() must have no leftover temp files after OutputUploadPayload::File presigned upload"
        );

        // 2. upload_blob_entries_live: covers Bytes, File > MAX_INLINE_OUTPUT_FILE_BYTES,
        //    already_present, 503 fallback to live upload, <threshold fallback to gRPC,
        //    and ensures RequestPresignedUploadUrls is only called ONCE.
        let large_len = MAX_INLINE_OUTPUT_FILE_BYTES + 32 * 1024;
        let live_already_bytes = vec![0x61u8; large_len];
        let live_already_digest = blake3::hash(&live_already_bytes).to_hex().to_string();
        already_present
            .lock()
            .unwrap()
            .insert(live_already_digest.clone());
        let live_already_path = dir.path().join("live-already.rlib");
        std::fs::write(&live_already_path, &live_already_bytes).unwrap();

        let live_put_bytes = vec![0x62u8; 145 * 1024];
        let live_put_bytes_digest = blake3::hash(&live_put_bytes).to_hex().to_string();

        let live_put_file_bytes = vec![0x63u8; large_len];
        let live_put_file_digest = blake3::hash(&live_put_file_bytes).to_hex().to_string();
        let live_put_file_path = dir.path().join("live-put-file.rlib");
        std::fs::write(&live_put_file_path, &live_put_file_bytes).unwrap();

        let live_f503_bytes = vec![0x64u8; large_len];
        let live_f503_digest = blake3::hash(&live_f503_bytes).to_hex().to_string();
        let live_f503_path = dir.path().join("live-f503-file.rlib");
        std::fs::write(&live_f503_path, &live_f503_bytes).unwrap();
        fail_put_digests
            .lock()
            .unwrap()
            .insert(live_f503_digest.clone());

        let live_small_bytes = vec![0x65u8; 2048];
        let live_small_digest = blake3::hash(&live_small_bytes).to_hex().to_string();

        uploader
            .upload_blob_entries_live(vec![
                OutputUploadEntry {
                    digest: live_already_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::File {
                        path: live_already_path,
                        size_bytes: live_already_bytes.len() as u64,
                    },
                },
                OutputUploadEntry {
                    digest: live_put_bytes_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::Bytes(live_put_bytes.clone()),
                },
                OutputUploadEntry {
                    digest: live_put_file_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::File {
                        path: live_put_file_path,
                        size_bytes: live_put_file_bytes.len() as u64,
                    },
                },
                OutputUploadEntry {
                    digest: live_f503_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::File {
                        path: live_f503_path,
                        size_bytes: live_f503_bytes.len() as u64,
                    },
                },
                OutputUploadEntry {
                    digest: live_small_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::Bytes(live_small_bytes.clone()),
                },
            ])
            .await
            .unwrap();
        assert!(
            supervisor
                .wait_drained_until(tokio::time::Instant::now() + Duration::from_secs(5))
                .await
        );

        assert_eq!(request_upload_calls.load(Ordering::SeqCst), 2);
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 2);
        {
            let s3 = s3_objects.lock().unwrap();
            assert!(!s3.contains_key(&live_already_digest));
            assert!(!s3.contains_key(&live_f503_digest));
            assert!(!s3.contains_key(&live_small_digest));
            assert_eq!(
                zstd::bulk::decompress(
                    s3.get(&live_put_bytes_digest).unwrap(),
                    live_put_bytes.len()
                )
                .unwrap(),
                live_put_bytes
            );
            assert_eq!(
                zstd::bulk::decompress(
                    s3.get(&live_put_file_digest).unwrap(),
                    live_put_file_bytes.len()
                )
                .unwrap(),
                live_put_file_bytes
            );
        }
        {
            let live = live_uploaded.lock().unwrap();
            assert!(!live.contains_key(&live_already_digest));
            assert!(!live.contains_key(&live_put_bytes_digest));
            assert!(!live.contains_key(&live_put_file_digest));
            assert_eq!(live.get(&live_f503_digest).unwrap(), &live_f503_bytes);
        }
        assert_eq!(
            grpc_uploaded.lock().unwrap().get(&live_small_digest).unwrap(),
            &live_small_bytes
        );
        assert_eq!(
            std::fs::read_dir(uploader.cas.temp_dir()).unwrap().count(),
            0,
            "CasStore::temp_dir() must have no leftover temp files after live OutputUploadPayload::File presigned upload"
        );

        // 3. Unimplemented caches `presigned_upload_supported = false`.
        unimplemented.store(true, Ordering::Relaxed);
        let calls_before = request_upload_calls.load(Ordering::SeqCst);
        let u1 = vec![0x71u8; 1024];
        let u1_d = blake3::hash(&u1).to_hex().to_string();
        uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: u1_d.clone(),
                is_executable: false,
                is_linked_binary: false,
                rel_path: String::new(),
                payload: OutputUploadPayload::Bytes(u1.clone()),
            }])
            .await
            .unwrap();
        assert!(!uploader.cas_pool.presigned_upload_supported.load(Ordering::Relaxed));
        assert_eq!(request_upload_calls.load(Ordering::SeqCst), calls_before + 1);

        let u2 = vec![0x72u8; 1024];
        let u2_d = blake3::hash(&u2).to_hex().to_string();
        uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: u2_d.clone(),
                is_executable: false,
                is_linked_binary: false,
                rel_path: String::new(),
                payload: OutputUploadPayload::Bytes(u2.clone()),
            }])
            .await
            .unwrap();
        assert_eq!(request_upload_calls.load(Ordering::SeqCst), calls_before + 1);

        grpc_task.abort();
        http_task.abort();
    }

    #[test]
    fn dynamic_toolchain_tracker_protects_baked_evicts_idle_lru_and_skips_active() {
        let make_tc = |name: Option<&str>| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.99.1".to_string(),
                commit_hash: "a".repeat(40),
                commit_date: "2026-09-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "22.0.0".to_string(),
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
            },
            rustc_bin: PathBuf::from("/opt/rustup/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: name.map(ToString::to_string),
        };

        let baked = [
            make_tc(Some("stable-x86_64-unknown-linux-gnu")),
            make_tc(Some("nightly-x86_64-unknown-linux-gnu")),
        ];
        let t0 = Instant::now();
        let tracker = Arc::new(Mutex::new(DynamicToolchainTracker::new(2, &baked)));

        // Baked toolchains are never added to dynamic LRU and never selected for eviction.
        {
            let mut tr = tracker.lock().unwrap();
            tr.record_dynamic_installed("stable-x86_64-unknown-linux-gnu", t0);
            assert!(tr.lru.is_empty());
            assert_eq!(tr.select_eviction_victim(), EvictionDecision::NotNeeded);

            // Install 2 dynamic toolchains to reach cap=2.
            tr.record_dynamic_installed("1.98.0-x86_64-unknown-linux-gnu", t0 + Duration::from_secs(1));
            assert_eq!(tr.select_eviction_victim(), EvictionDecision::NotNeeded);
            tr.record_dynamic_installed("1.97.0-x86_64-unknown-linux-gnu", t0 + Duration::from_secs(2));
            // Oldest idle dynamic toolchain is 1.98.0.
            assert_eq!(
                tr.select_eviction_victim(),
                EvictionDecision::Evict("1.98.0-x86_64-unknown-linux-gnu".to_string())
            );

            // Touching 1.98.0 makes 1.97.0 the oldest; active guard on 1.97.0 skips it and picks 1.98.0.
            tr.touch_and_acquire(
                Some("1.98.0-x86_64-unknown-linux-gnu"),
                t0 + Duration::from_secs(3),
            );
            tr.release("1.98.0-x86_64-unknown-linux-gnu");
            assert_eq!(
                tr.select_eviction_victim(),
                EvictionDecision::Evict("1.97.0-x86_64-unknown-linux-gnu".to_string())
            );
        }

        // Active-use guard blocks eviction until dropped; when all dynamic are busy -> AllBusy.
        let guard_197 = ActiveToolchainUseGuard::acquire(
            Some(&tracker),
            Some("1.97.0-x86_64-unknown-linux-gnu"),
        );
        assert_eq!(
            tracker.lock().unwrap().select_eviction_victim(),
            EvictionDecision::Evict("1.98.0-x86_64-unknown-linux-gnu".to_string())
        );

        let guard_198 = ActiveToolchainUseGuard::acquire(
            Some(&tracker),
            Some("1.98.0-x86_64-unknown-linux-gnu"),
        );
        assert_eq!(
            tracker.lock().unwrap().select_eviction_victim(),
            EvictionDecision::AllBusy
        );

        drop(guard_197);
        assert_eq!(
            tracker.lock().unwrap().select_eviction_victim(),
            EvictionDecision::Evict("1.97.0-x86_64-unknown-linux-gnu".to_string())
        );
        drop(guard_198);

        // Removing evicted dynamic toolchain clears it from LRU.
        {
            let mut tr = tracker.lock().unwrap();
            tr.remove_dynamic("1.97.0-x86_64-unknown-linux-gnu");
            assert_eq!(tr.select_eviction_victim(), EvictionDecision::NotNeeded);
        }

        // max_dynamic == 0 (unlimited) never evicts.
        let mut unlimited = DynamicToolchainTracker::new(0, &baked);
        unlimited.record_dynamic_installed("1.98.0-x86_64-unknown-linux-gnu", t0);
        unlimited.record_dynamic_installed("1.97.0-x86_64-unknown-linux-gnu", t0 + Duration::from_secs(1));
        assert_eq!(unlimited.select_eviction_victim(), EvictionDecision::NotNeeded);
    }

    #[test]
    fn validate_assigned_tenant_id_enforces_non_empty_in_microvm_mode() {
        assert!(validate_assigned_tenant_id("none", "").is_ok());
        assert!(validate_assigned_tenant_id("linux-ns", "").is_ok());
        assert!(validate_assigned_tenant_id("kvm-microvm", "").is_err());
        assert!(validate_assigned_tenant_id("kvm-microvm", "   \t ").is_err());
        assert!(validate_assigned_tenant_id("kvm-microvm", "legacy").is_ok());
        assert!(validate_assigned_tenant_id("kvm-microvm", "public").is_ok());
        assert!(validate_assigned_tenant_id("kvm-microvm", "tenant-a").is_ok());
    }

    #[tokio::test]
    async fn run_worker_fails_closed_for_kvm_microvm_mode_until_b4() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        config.worker.coordinator_url = "http://127.0.0.1:1".to_string();
        config.worker.sandbox_mode = "kvm-microvm".to_string();

        let worker_id_path = config.worker_id_file_path();
        let (_tx, rx) = oneshot::channel();
        let err = run_worker_with_shutdown(&config, rx)
            .await
            .expect_err("expected kvm-microvm mode to fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("kvm-microvm"),
            "expected error mentioning kvm-microvm, got: {msg}"
        );
        assert!(
            !worker_id_path.exists(),
            "worker_id file should not be persisted when startup fails closed"
        );
    }

    #[tokio::test]
    async fn warm_tenants_tracker_dedups_caps_notifies_and_stores_pressure_hint() {
        let tracker = WarmTenantsTracker::new();
        let mut rx = tracker.subscribe();
        rx.borrow_and_update();

        assert!(!tracker.add_warm_tenant(""));
        assert!(!rx.has_changed().unwrap());

        assert!(tracker.add_warm_tenant("tenant-b"));
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();

        assert!(!tracker.add_warm_tenant("tenant-b"));
        assert!(!rx.has_changed().unwrap());

        assert!(tracker.add_warm_tenant("tenant-a"));
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();
        assert_eq!(
            tracker.snapshot(),
            vec!["tenant-a".to_string(), "tenant-b".to_string()]
        );

        assert!(!tracker.remove_warm_tenant("missing"));
        assert!(!rx.has_changed().unwrap());
        assert!(tracker.remove_warm_tenant("tenant-a"));
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();
        assert_eq!(tracker.snapshot(), vec!["tenant-b".to_string()]);

        // set_warm_tenants filters empty, deduplicates, sorts, and caps at MAX_WARM_TENANTS_PER_HEARTBEAT.
        let mut inputs = vec![String::new(), "z-dup".to_string(), "z-dup".to_string()];
        for i in 0..(crate::config::MAX_WARM_TENANTS_PER_HEARTBEAT + 20) {
            inputs.push(format!("tenant-{i:04}"));
        }
        assert!(tracker.set_warm_tenants(inputs.clone()));
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();
        let snap = tracker.snapshot();
        assert_eq!(snap.len(), crate::config::MAX_WARM_TENANTS_PER_HEARTBEAT);
        assert!(!snap.iter().any(|s| s.is_empty()));
        assert!(snap.windows(2).all(|w| w[0] < w[1]));

        // Setting the exact same set does not notify.
        assert!(!tracker.set_warm_tenants(snap.clone()));
        assert!(!rx.has_changed().unwrap());

        // add_warm_tenant refuses once capped.
        assert!(!tracker.add_warm_tenant("zz-over-cap"));
        assert!(!rx.has_changed().unwrap());

        assert!(!tracker.other_tenants_queued());
        tracker.set_other_tenants_queued(true);
        assert!(tracker.other_tenants_queued());
        tracker.set_other_tenants_queued(false);
        assert!(!tracker.other_tenants_queued());
    }

    #[tokio::test]
    async fn erofs_store_startup_and_eviction_hook_helpers() {
        use crate::worker::erofs_store::{
            ErofsPacker, STUB_EROFS_FILENAME, compute_toolchain_erofs_hash,
        };

        struct CountingFakePacker {
            calls: AtomicUsize,
            fail_next: AtomicBool,
        }

        impl ErofsPacker for CountingFakePacker {
            fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_next.swap(false, Ordering::SeqCst) {
                    anyhow::bail!("simulated mkfs.erofs failure");
                }
                std::fs::write(output_file, format!("erofs:{}", source_dir.display()))?;
                Ok(())
            }
        }

        let make_tc = |sysroot: &Path,
                       name: &str,
                       commit: &str,
                       targets: &[&str],
                       cranelift: bool,
                       clippy: bool| {
            let bin_dir = sysroot.join("bin");
            std::fs::create_dir_all(&bin_dir).unwrap();
            let rustc_bin = bin_dir.join("rustc");
            std::fs::write(&rustc_bin, b"rustc").unwrap();
            DiscoveredToolchain {
                info: ToolchainInfo {
                    rustc_release: "1.90.0".to_string(),
                    commit_hash: commit.to_string(),
                    commit_date: "2026-10-01".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    llvm_version: "20.1.0".to_string(),
                    target_triples: targets.iter().map(|s| (*s).to_string()).collect(),
                    cgu_sharding_supported: false,
                    supports_sysroot_lld_linking: false,
                    bitcode_sharding_supported: false,
                    llvm_targets: Vec::new(),
                    parallel_frontend_supported: true,
                    cranelift_supported: cranelift,
                    supports_darwin_lld_linking: false,
                    supports_msvc_lld_linking: false,
                    clippy_supported: clippy,
                    rustdoc_supported: false,
                    supports_bundled_rust_lld: false,
                    supports_dtlto_leader: false,
                },
                rustc_bin,
                clippy_bin: clippy.then(|| bin_dir.join("cargo-clippy")),
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: Some(name.to_string()),
            }
        };

        let tmp = tempfile::tempdir().unwrap();
        let packer = Arc::new(CountingFakePacker {
            calls: AtomicUsize::new(0),
            fail_next: AtomicBool::new(false),
        });
        let store_dir = tmp.path().join("kvm").join("toolchains");
        let store = Arc::new(
            ErofsToolchainStore::with_packer(store_dir.clone(), packer.clone()).unwrap(),
        );

        let tc_base = make_tc(
            &tmp.path().join("sysroot-base"),
            "1.90.0-x86_64-unknown-linux-gnu",
            "1111111111111111111111111111111111111111",
            &["x86_64-unknown-linux-gnu"],
            false,
            false,
        );
        let tc_dyn = make_tc(
            &tmp.path().join("sysroot-dyn"),
            "nightly-2026-10-01-x86_64-unknown-linux-gnu",
            "2222222222222222222222222222222222222222",
            &["x86_64-unknown-linux-gnu"],
            false,
            false,
        );

        let report = reconcile_erofs_store_at_startup(&store, &[tc_base.clone(), tc_dyn.clone()])
            .await
            .unwrap();
        assert_eq!(report.packed_count, 2);
        assert_eq!(report.reused_count, 0);
        assert!(store_dir.join(STUB_EROFS_FILENAME).is_file());

        let base_hash_v1 = compute_toolchain_erofs_hash(&tc_base);
        let dyn_hash = compute_toolchain_erofs_hash(&tc_dyn);
        assert!(store_dir.join(format!("{base_hash_v1}.erofs")).is_file());
        assert!(store_dir.join(format!("{dyn_hash}.erofs")).is_file());

        // 1. Eviction hook with 0 active mounts unlinks immediately.
        let actions = mark_evicted_toolchains_in_erofs_store(
            &store,
            &["nightly-2026-10-01-x86_64-unknown-linux-gnu".to_string()],
        );
        assert_eq!(
            actions,
            vec![(
                "nightly-2026-10-01-x86_64-unknown-linux-gnu".to_string(),
                Some(ErofsGcAction::UnlinkedImmediately {
                    hash: dyn_hash.clone()
                }),
            )]
        );
        assert!(!store_dir.join(format!("{dyn_hash}.erofs")).exists());

        // 2. Eviction hook with active mount defers unlink until guard drops & emits unmount notice.
        let dyn_guard = {
            let outcome = store.ensure_packed_toolchain(&tc_dyn).unwrap();
            store.acquire_mount(&outcome.image.hash).unwrap()
        };
        let mut unmount_rx = store.subscribe_gc_unmounts();
        let actions_mounted = mark_evicted_toolchains_in_erofs_store(
            &store,
            &["nightly-2026-10-01-x86_64-unknown-linux-gnu".to_string()],
        );
        assert_eq!(
            actions_mounted,
            vec![(
                "nightly-2026-10-01-x86_64-unknown-linux-gnu".to_string(),
                Some(ErofsGcAction::PendingUnmount {
                    hash: dyn_hash.clone(),
                    active_mounts: 1,
                }),
            )]
        );
        assert_eq!(unmount_rx.try_recv().unwrap(), dyn_hash);
        assert!(store_dir.join(format!("{dyn_hash}.erofs")).is_file());
        drop(dyn_guard);
        assert!(!store_dir.join(format!("{dyn_hash}.erofs")).exists());

        // 3. Post-merge candidate hash reflects union of targets/cranelift/clippy before UpdateToolchains.
        let toolchains = Arc::new(RwLock::new(vec![tc_base.clone()]));
        let base_mount_guard = store.acquire_mount(&base_hash_v1).unwrap();

        let tc_delta = make_tc(
            &tmp.path().join("sysroot-base"),
            "1.90.0-x86_64-unknown-linux-gnu",
            "1111111111111111111111111111111111111111",
            &["aarch64-unknown-linux-gnu"],
            true,
            true,
        );
        let delta_only_hash = compute_toolchain_erofs_hash(&tc_delta);
        assert_ne!(delta_only_hash, base_hash_v1);

        let candidate = {
            let guard = toolchains.read().unwrap();
            build_post_merge_toolchain_candidate(&guard, &tc_delta)
        };
        assert_eq!(
            candidate.info.target_triples,
            vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-unknown-linux-gnu".to_string(),
            ]
        );
        assert!(candidate.info.cranelift_supported);
        assert!(candidate.info.clippy_supported);
        let merged_hash = compute_toolchain_erofs_hash(&candidate);
        assert_ne!(merged_hash, base_hash_v1);
        assert_ne!(merged_hash, delta_only_hash);

        let outcome = pack_installed_toolchain_candidate(&store, &toolchains, &tc_delta)
            .await
            .unwrap();
        assert!(outcome.packed);
        assert_eq!(outcome.image.hash, merged_hash);
        assert_eq!(outcome.superseded_hash.as_deref(), Some(base_hash_v1.as_str()));
        assert_eq!(
            outcome.superseded_gc,
            Some(ErofsGcAction::PendingUnmount {
                hash: base_hash_v1.clone(),
                active_mounts: 1,
            })
        );
        // `toolchains` has not been mutated yet until caller merges after packing succeeds.
        assert_eq!(
            toolchains.read().unwrap()[0].info.target_triples,
            vec!["x86_64-unknown-linux-gnu".to_string()]
        );
        assert!(store_dir.join(format!("{merged_hash}.erofs")).is_file());
        assert!(store_dir.join(format!("{base_hash_v1}.erofs")).is_file());
        assert_eq!(unmount_rx.try_recv().unwrap(), base_hash_v1);
        drop(base_mount_guard);
        assert!(!store_dir.join(format!("{base_hash_v1}.erofs")).exists());
        assert!(store_dir.join(format!("{merged_hash}.erofs")).is_file());

        // 4. Packing failure returns Err so caller skips advertising un-packed toolchain.
        packer.fail_next.store(true, Ordering::SeqCst);
        let tc_fail = make_tc(
            &tmp.path().join("sysroot-fail"),
            "beta-2026-10-01-x86_64-unknown-linux-gnu",
            "3333333333333333333333333333333333333333",
            &["x86_64-unknown-linux-gnu"],
            false,
            false,
        );
        assert!(
            pack_installed_toolchain_candidate(&store, &toolchains, &tc_fail)
                .await
                .is_err()
        );
    }

    #[test]
    fn find_matching_toolchain_supports_self_contained_wasm() {
        let tc = DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.88.0".to_string(),
                commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                commit_date: "2025-06-23".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "20.1.5".to_string(),
                target_triples: vec![
                    "x86_64-unknown-linux-gnu".to_string(),
                    "wasm32-unknown-unknown".to_string(),
                ],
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
            },
            rustc_bin: PathBuf::from("/opt/x86_64/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };
        let toolchains = vec![tc];

        let wasm_req = ExecuteRequest {
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "wasm32-unknown-unknown".to_string(),
            llvm_version: "20.1.5".to_string(),
            link_mode: LinkMode::SelfContained as i32,
            ..Default::default()
        };
        assert_eq!(
            find_matching_toolchain(&toolchains, &wasm_req, false),
            Some(MatchedToolchain {
                rustc_bin: PathBuf::from("/opt/x86_64/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                cgu_plugin_path: None,
                lld_bin: None,
                llvm_lib_path: None,
                parallel_frontend_supported: false,
                supports_dtlto_leader: false,
                rustup_toolchain_name: None,
            })
        );

        let mut non_wasm_req = wasm_req;
        non_wasm_req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        assert_eq!(
            find_matching_toolchain(&toolchains, &non_wasm_req, false),
            None
        );
    }

    #[test]
    fn find_matching_toolchain_selects_msvc_lld_bin_for_windows_msvc_virtual_sysroot() {
        let dir = tempfile::tempdir().unwrap();
        let gnu_lld = dir.path().join("ld.lld");
        let msvc_lld = dir.path().join("lld-link");
        std::fs::write(&gnu_lld, b"gnu").unwrap();
        std::fs::write(&msvc_lld, b"msvc").unwrap();

        let make_tc = |supports_msvc: bool, msvc_bin: Option<PathBuf>| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.88.0".to_string(),
                commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                commit_date: "2025-06-23".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "20.1.5".to_string(),
                target_triples: vec![
                    "x86_64-unknown-linux-gnu".to_string(),
                    "x86_64-pc-windows-msvc".to_string(),
                ],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: supports_msvc,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: false,
                supports_dtlto_leader: false,
            },
            rustc_bin: PathBuf::from("/opt/x86_64/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: Some(gnu_lld.clone()),
            darwin_lld_bin: None,
            msvc_lld_bin: msvc_bin,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let msvc_req = ExecuteRequest {
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            host_triple: "x86_64-pc-windows-msvc".to_string(),
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            llvm_version: "20.1.5".to_string(),
            link_mode: LinkMode::ClientVirtualSysroot as i32,
            ..Default::default()
        };

        // Toolchain with only GNU lld is rejected for x86_64-pc-windows-msvc.
        assert_eq!(
            find_matching_toolchain(&[make_tc(false, None)], &msvc_req, false),
            None
        );

        // Toolchain with supports_msvc_lld_linking + existing msvc_lld_bin selects msvc_lld_bin.
        let matched = find_matching_toolchain(
            &[make_tc(true, Some(msvc_lld.clone()))],
            &msvc_req,
            false,
        )
        .expect("expected matching toolchain for windows-msvc virtual sysroot");
        assert_eq!(matched.lld_bin, Some(msvc_lld));

        // Missing on-disk msvc_lld_bin fails in linux-ns mode, but succeeds in microvm mode.
        let missing = dir.path().join("missing-lld-link");
        let tc_missing_file = vec![make_tc(true, Some(missing))];
        assert_eq!(find_matching_toolchain(&tc_missing_file, &msvc_req, false), None);
        assert!(
            find_matching_toolchain_with_mode(&tc_missing_file, &msvc_req, false, true).is_some()
        );
    }

    #[test]
    fn aggregate_toolchain_infos_gates_dtlto_leader_by_sandbox_mode() {
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path().join("sysroot");
        let host = "x86_64-unknown-linux-gnu";
        let rustc_bin = sysroot.join("bin").join("rustc");
        let bundled_lld = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("rust-lld");
        std::fs::create_dir_all(rustc_bin.parent().unwrap()).unwrap();
        std::fs::create_dir_all(bundled_lld.parent().unwrap()).unwrap();
        std::fs::write(&rustc_bin, b"rustc").unwrap();
        std::fs::write(&bundled_lld, b"rust-lld").unwrap();

        let base_tc = DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.99.0".to_string(),
                commit_hash: "deadbeef12345678".to_string(),
                commit_date: "2026-09-01".to_string(),
                host_triple: host.to_string(),
                llvm_version: "22.0.0".to_string(),
                target_triples: vec![host.to_string()],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: true,
                supports_dtlto_leader: true,
            },
            rustc_bin,
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: Some(bundled_lld),
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        // 1. linux-ns (allow_sysroot_lld=true, allow_dtlto_leader=true) preserves both.
        let linux_ns = aggregate_toolchain_infos(&[base_tc.clone()], true, true, false);
        assert_eq!(linux_ns.len(), 1);
        assert!(linux_ns[0].supports_bundled_rust_lld);
        assert!(linux_ns[0].supports_dtlto_leader);

        // 2. none (allow_sysroot_lld=true, allow_dtlto_leader=false) clamps dtlto_leader=false
        //    while preserving supports_bundled_rust_lld.
        let sandbox_none = aggregate_toolchain_infos(&[base_tc.clone()], true, false, false);
        assert_eq!(sandbox_none.len(), 1);
        assert!(sandbox_none[0].supports_bundled_rust_lld);
        assert!(!sandbox_none[0].supports_dtlto_leader);

        // 3. No sysroot lld (allow_sysroot_lld=false) clears both even if allow_dtlto_leader=true.
        let no_lld = aggregate_toolchain_infos(&[base_tc.clone()], false, true, false);
        assert_eq!(no_lld.len(), 1);
        assert!(!no_lld[0].supports_bundled_rust_lld);
        assert!(!no_lld[0].supports_dtlto_leader);

        // 4. kvm-microvm legacy guest_caps (supports_dtlto_leader=false) clamps supports_dtlto_leader=false
        //    while updated guest_caps (supports_dtlto_leader=true) preserves supports_dtlto_leader=true.
        let mut kvm_tc_legacy = base_tc.clone();
        let legacy_guest_caps = GuestCapabilities {
            host_triple: host.to_string(),
            glibc_major: 2,
            glibc_minor: 39,
            has_glibc: true,
            supports_native_linking: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            supports_gnu_lld: true,
            supports_darwin_lld: false,
            supports_real_ws_manifest: true,
            supports_self_contained_linking: true,
            supports_msvc_lld: false,
            supports_ws_extra_files: true,
            dtlto_clang_backends: Vec::new(),
            supports_dtlto_leader: false,
            supports_dtlto_peer: false,
        };
        apply_guest_capabilities_to_toolchain(&mut kvm_tc_legacy, &legacy_guest_caps);
        assert!(kvm_tc_legacy.info.supports_bundled_rust_lld);
        assert!(!kvm_tc_legacy.info.supports_dtlto_leader);
        let kvm_agg_legacy = aggregate_toolchain_infos(&[kvm_tc_legacy], true, false, false);
        assert!(kvm_agg_legacy[0].supports_bundled_rust_lld);
        assert!(!kvm_agg_legacy[0].supports_dtlto_leader);

        let mut kvm_tc_dtlto = base_tc;
        let dtlto_guest_caps = GuestCapabilities {
            supports_dtlto_leader: true,
            supports_dtlto_peer: true,
            ..legacy_guest_caps
        };
        apply_guest_capabilities_to_toolchain(&mut kvm_tc_dtlto, &dtlto_guest_caps);
        assert!(kvm_tc_dtlto.info.supports_bundled_rust_lld);
        assert!(kvm_tc_dtlto.info.supports_dtlto_leader);
        let kvm_agg_dtlto = aggregate_toolchain_infos(&[kvm_tc_dtlto], true, true, false);
        assert!(kvm_agg_dtlto[0].supports_bundled_rust_lld);
        assert!(kvm_agg_dtlto[0].supports_dtlto_leader);
    }

    #[test]
    fn apply_guest_capabilities_gates_dtlto_leader_on_guest_caps() {
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path().join("sysroot");
        let host = "x86_64-unknown-linux-gnu";
        let rustc_bin = sysroot.join("bin").join("rustc");
        let bundled_lld = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("rust-lld");
        std::fs::create_dir_all(rustc_bin.parent().unwrap()).unwrap();
        std::fs::create_dir_all(bundled_lld.parent().unwrap()).unwrap();
        std::fs::write(&rustc_bin, b"rustc").unwrap();
        std::fs::write(&bundled_lld, b"rust-lld").unwrap();

        let base_tc = DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.99.0".to_string(),
                commit_hash: "deadbeef12345678".to_string(),
                commit_date: "2026-09-01".to_string(),
                host_triple: host.to_string(),
                llvm_version: "22.0.0".to_string(),
                target_triples: vec![host.to_string()],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: true,
                supports_dtlto_leader: true,
            },
            rustc_bin,
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: Some(bundled_lld),
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let mut legacy = base_tc.clone();
        let legacy_caps = GuestCapabilities {
            host_triple: host.to_string(),
            glibc_major: 2,
            glibc_minor: 39,
            has_glibc: true,
            supports_native_linking: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            supports_gnu_lld: true,
            supports_darwin_lld: false,
            supports_real_ws_manifest: true,
            supports_self_contained_linking: true,
            supports_msvc_lld: false,
            supports_ws_extra_files: true,
            dtlto_clang_backends: Vec::new(),
            supports_dtlto_leader: false,
            supports_dtlto_peer: false,
        };
        apply_guest_capabilities_to_toolchain(&mut legacy, &legacy_caps);
        assert!(legacy.info.supports_bundled_rust_lld);
        assert!(!legacy.info.supports_dtlto_leader);

        let mut capable = base_tc;
        let capable_caps = GuestCapabilities {
            supports_dtlto_leader: true,
            supports_dtlto_peer: true,
            ..legacy_caps
        };
        apply_guest_capabilities_to_toolchain(&mut capable, &capable_caps);
        assert!(capable.info.supports_bundled_rust_lld);
        assert!(capable.info.supports_dtlto_leader);
    }

    #[test]
    fn find_matching_toolchain_rejects_system_lld_for_linker_plugin_lto() {
        let dir = tempfile::tempdir().unwrap();
        let host = "x86_64-unknown-linux-gnu";
        let sysroot = dir.path().join("sysroot");
        let rustc_bin = sysroot.join("bin").join("rustc");
        let bundled_lld = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("rust-lld");
        let system_lld = dir.path().join("usr_bin").join("ld.lld");
        std::fs::create_dir_all(rustc_bin.parent().unwrap()).unwrap();
        std::fs::create_dir_all(bundled_lld.parent().unwrap()).unwrap();
        std::fs::create_dir_all(system_lld.parent().unwrap()).unwrap();
        std::fs::write(&rustc_bin, b"rustc").unwrap();
        std::fs::write(&bundled_lld, b"rust-lld").unwrap();
        std::fs::write(&system_lld, b"system-ld.lld").unwrap();

        let make_tc = |bundled: bool, lld_path: PathBuf| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.99.0".to_string(),
                commit_hash: "deadbeef12345678".to_string(),
                commit_date: "2026-09-01".to_string(),
                host_triple: host.to_string(),
                llvm_version: "22.0.0".to_string(),
                target_triples: vec![
                    host.to_string(),
                    "aarch64-apple-darwin".to_string(),
                    "x86_64-pc-windows-msvc".to_string(),
                ],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: true,
                supports_msvc_lld_linking: true,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: bundled,
                supports_dtlto_leader: false,
            },
            rustc_bin: rustc_bin.clone(),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: Some(lld_path.clone()),
            darwin_lld_bin: Some(lld_path.clone()),
            msvc_lld_bin: Some(lld_path),
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let lto_req = ExecuteRequest {
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "deadbeef12345678".to_string(),
            host_triple: host.to_string(),
            target_triple: host.to_string(),
            llvm_version: "22.0.0".to_string(),
            link_mode: LinkMode::ClientVirtualSysroot as i32,
            normalized_args: vec!["-C".to_string(), "linker-plugin-lto".to_string()],
            ..Default::default()
        };

        // System lld outside sysroot is rejected even if supports_sysroot_lld_linking=true
        // or even if supports_bundled_rust_lld were erroneously true.
        assert_eq!(
            find_matching_toolchain(&[make_tc(false, system_lld.clone())], &lto_req, false),
            None
        );
        assert_eq!(
            find_matching_toolchain(&[make_tc(true, system_lld)], &lto_req, false),
            None
        );

        // Bundled rust-lld inside sysroot with supports_bundled_rust_lld=false is rejected.
        assert_eq!(
            find_matching_toolchain(&[make_tc(false, bundled_lld.clone())], &lto_req, false),
            None
        );

        // Bundled rust-lld inside sysroot with supports_bundled_rust_lld=true is accepted.
        let matched = find_matching_toolchain(&[make_tc(true, bundled_lld.clone())], &lto_req, false)
            .expect("bundled rust-lld inside sysroot should match");
        assert_eq!(matched.lld_bin, Some(bundled_lld.clone()));

        // Darwin & MSVC targets are always rejected for -C linker-plugin-lto.
        let mut darwin_req = lto_req.clone();
        darwin_req.target_triple = "aarch64-apple-darwin".to_string();
        assert_eq!(
            find_matching_toolchain(&[make_tc(true, bundled_lld.clone())], &darwin_req, false),
            None
        );
        let mut msvc_req = lto_req;
        msvc_req.target_triple = "x86_64-pc-windows-msvc".to_string();
        assert_eq!(
            find_matching_toolchain(&[make_tc(true, bundled_lld)], &msvc_req, false),
            None
        );
    }

    #[test]
    fn find_matching_toolchain_require_dtlto_leader_gates_linux_ns_and_bundled_lld() {
        let dir = tempfile::tempdir().unwrap();
        let host = "x86_64-unknown-linux-gnu";
        let sysroot = dir.path().join("sysroot");
        let rustc_bin = sysroot.join("bin").join("rustc");
        let bundled_lld = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("rust-lld");
        let system_lld = dir.path().join("usr_bin").join("ld.lld");
        std::fs::create_dir_all(rustc_bin.parent().unwrap()).unwrap();
        std::fs::create_dir_all(bundled_lld.parent().unwrap()).unwrap();
        std::fs::create_dir_all(system_lld.parent().unwrap()).unwrap();
        std::fs::write(&rustc_bin, b"rustc").unwrap();
        std::fs::write(&bundled_lld, b"rust-lld").unwrap();
        std::fs::write(&system_lld, b"system-ld.lld").unwrap();

        let make_tc = |dtlto_leader: bool, bundled: bool, lld_path: PathBuf| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.99.0".to_string(),
                commit_hash: "deadbeef12345678".to_string(),
                commit_date: "2026-09-01".to_string(),
                host_triple: host.to_string(),
                llvm_version: "22.0.0".to_string(),
                target_triples: vec![
                    host.to_string(),
                    "aarch64-apple-darwin".to_string(),
                    "x86_64-pc-windows-msvc".to_string(),
                ],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: true,
                supports_msvc_lld_linking: true,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: bundled,
                supports_dtlto_leader: dtlto_leader,
            },
            rustc_bin: rustc_bin.clone(),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: Some(lld_path.clone()),
            darwin_lld_bin: Some(lld_path.clone()),
            msvc_lld_bin: Some(lld_path),
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let transparent_req = ExecuteRequest {
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "deadbeef12345678".to_string(),
            host_triple: host.to_string(),
            target_triple: host.to_string(),
            llvm_version: "22.0.0".to_string(),
            link_mode: LinkMode::ClientVirtualSysroot as i32,
            thinlto_mode: crate::proto::ThinLtoMode::TransparentDtlto as i32,
            normalized_args: vec!["-C".to_string(), "lto=thin".to_string()],
            ..Default::default()
        };

        // Rejects supports_dtlto_leader=false even when supports_bundled_rust_lld=true.
        assert_eq!(
            find_matching_toolchain(
                &[make_tc(false, true, bundled_lld.clone())],
                &transparent_req,
                false
            ),
            None
        );
        // Rejects supports_bundled_rust_lld=false even when supports_dtlto_leader=true.
        assert_eq!(
            find_matching_toolchain(
                &[make_tc(true, false, bundled_lld.clone())],
                &transparent_req,
                false
            ),
            None
        );
        // Rejects system lld outside sysroot.
        assert_eq!(
            find_matching_toolchain(&[make_tc(true, true, system_lld)], &transparent_req, false),
            None
        );
        // microvm mode accepts supports_dtlto_leader=true and rejects supports_dtlto_leader=false.
        assert_eq!(
            find_matching_toolchain_with_mode(
                &[make_tc(false, true, bundled_lld.clone())],
                &transparent_req,
                false,
                true,
            ),
            None
        );
        assert!(
            find_matching_toolchain_with_mode(
                &[make_tc(true, true, bundled_lld.clone())],
                &transparent_req,
                false,
                true,
            )
            .is_some()
        );
        // Accepts valid linux-ns leader toolchain with bundled rust-lld inside sysroot.
        let matched = find_matching_toolchain(
            &[make_tc(true, true, bundled_lld.clone())],
            &transparent_req,
            false,
        )
        .expect("valid DTLTO leader toolchain must match");
        assert_eq!(matched.lld_bin, Some(bundled_lld.clone()));
        assert!(matched.supports_dtlto_leader);

        // Rejects Darwin and MSVC targets.
        let mut darwin_req = transparent_req.clone();
        darwin_req.target_triple = "aarch64-apple-darwin".to_string();
        assert_eq!(
            find_matching_toolchain(
                &[make_tc(true, true, bundled_lld.clone())],
                &darwin_req,
                false
            ),
            None
        );
        let mut msvc_req = transparent_req;
        msvc_req.target_triple = "x86_64-pc-windows-msvc".to_string();
        assert_eq!(
            find_matching_toolchain(&[make_tc(true, true, bundled_lld)], &msvc_req, false),
            None
        );
    }

    #[tokio::test]
    async fn run_dtlto_backend_task_validates_rejects_mismatch_and_handles_cancel_and_drain() {
        use crate::proto::cas_service_server::CasServiceServer;
        use crate::proto::worker_service_server::WorkerServiceServer;
        use tokio::net::TcpListener;
        use tonic::transport::Endpoint;
        use tonic::transport::server::TcpIncoming;

        assert!(
            validate_assigned_tenant_id(crate::config::SANDBOX_MODE_KVM_MICROVM, "").is_err(),
            "kvm-microvm must reject empty tenant_id"
        );

        let dir = tempfile::tempdir().unwrap();
        let sandbox_mgr = Arc::new(
            SandboxManager::new(
                dir.path().join("cas"),
                dir.path().join("work"),
                32 * 1024 * 1024,
                true,
            )
            .unwrap(),
        );
        let lazy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let cas_pool = Arc::new(WorkerCasPool::from_single(CasServiceClient::new(
            crate::transport::wrap_unauthenticated_channel(lazy_ch.clone()),
        )));
        let dtlto_client =
            DtltoServiceClient::new(crate::transport::wrap_unauthenticated_channel(lazy_ch));
        let clangs = Arc::new(vec![DiscoveredDtltoClang {
            clang_bin: PathBuf::from("/usr/bin/clang-22"),
            info: crate::proto::DtltoClangBackend {
                llvm_major: 22,
                supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            },
        }]);
        let linux_ns_mode = WorkerSandboxMode::LinuxNs {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            helper_exe: None,
            cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
        };
        let base_task = ThinLtoBackendTask {
            task_id: "dtlto-task-1".to_string(),
            batch_id: "batch-1".to_string(),
            parent_job_id: "parent-1".to_string(),
            job_index: 0,
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            common_backend_args: vec!["-O2".to_string()],
            primary_bc_name: "a.bc".to_string(),
            primary_bc_digest: "a".repeat(64),
            index_bc_name: "a.bc.thinlto.bc".to_string(),
            index_bc_digest: "b".repeat(64),
            imports: Vec::new(),
            tenant_id: String::new(),
            min_memory_bytes: 0,
            s3_download_plans: Vec::new(),
        };

        // 1. Disallowed backend flag (-Xclang) fails closed with ok = false.
        {
            let mut bad_flag_task = base_task.clone();
            bad_flag_task.common_backend_args = vec!["-Xclang".to_string()];
            let semaphore = Arc::new(Semaphore::new(1));
            let active_jobs = Arc::new(AtomicU32::new(0));
            let active_cancels = Arc::new(Mutex::new(HashMap::new()));
            let (out_tx, mut out_rx) = mpsc::channel(8);
            let (_cancel_tx, cancel_rx) = oneshot::channel();
            let cancel_guard = CancelKeyGuard {
                active_cancels: Arc::clone(&active_cancels),
                key: bad_flag_task.task_id.clone(),
            };
            run_dtlto_backend_task(
                bad_flag_task,
                Arc::clone(&clangs),
                dtlto_client.clone(),
                Arc::clone(&cas_pool),
                Arc::clone(&sandbox_mgr),
                semaphore,
                active_jobs,
                out_tx,
                linux_ns_mode.clone(),
                None,
                Duration::from_secs(10),
                cancel_rx,
                cancel_guard,
            )
            .await;
            let msg = out_rx.recv().await.expect("expected ThinLtoBackendDone");
            match msg.msg {
                Some(worker_to_coordinator::Msg::ThinLtoBackendDone(done)) => {
                    assert!(!done.ok);
                    assert!(done.error.contains("invalid ThinLtoBackendTask"));
                }
                other => panic!("expected ThinLtoBackendDone, got {other:?}"),
            }
        }

        // 2. Missing clang-<major> fails closed with ok = false.
        {
            let mut missing_clang_task = base_task.clone();
            missing_clang_task.llvm_major = 99;
            let semaphore = Arc::new(Semaphore::new(1));
            let active_jobs = Arc::new(AtomicU32::new(0));
            let active_cancels = Arc::new(Mutex::new(HashMap::new()));
            let (out_tx, mut out_rx) = mpsc::channel(8);
            let (_cancel_tx, cancel_rx) = oneshot::channel();
            let cancel_guard = CancelKeyGuard {
                active_cancels: Arc::clone(&active_cancels),
                key: missing_clang_task.task_id.clone(),
            };
            run_dtlto_backend_task(
                missing_clang_task,
                Arc::clone(&clangs),
                dtlto_client.clone(),
                Arc::clone(&cas_pool),
                Arc::clone(&sandbox_mgr),
                semaphore,
                active_jobs,
                out_tx,
                linux_ns_mode.clone(),
                None,
                Duration::from_secs(10),
                cancel_rx,
                cancel_guard,
            )
            .await;
            let msg = out_rx.recv().await.expect("expected ThinLtoBackendDone");
            match msg.msg {
                Some(worker_to_coordinator::Msg::ThinLtoBackendDone(done)) => {
                    assert!(!done.ok);
                    assert!(done.error.contains("clang-99"));
                }
                other => panic!("expected ThinLtoBackendDone, got {other:?}"),
            }
        }

        // 3. Cancellation via cancel_rx returns silently without emitting ThinLtoBackendDone.
        {
            let semaphore = Arc::new(Semaphore::new(1));
            let held_permit = semaphore.clone().acquire_owned().await.unwrap();
            let active_jobs = Arc::new(AtomicU32::new(0));
            let active_cancels = Arc::new(Mutex::new(HashMap::new()));
            let (out_tx, mut out_rx) = mpsc::channel(8);
            let (cancel_tx, cancel_rx) = oneshot::channel();
            let cancel_guard = CancelKeyGuard {
                active_cancels: Arc::clone(&active_cancels),
                key: base_task.task_id.clone(),
            };
            let handle = tokio::spawn(run_dtlto_backend_task(
                base_task.clone(),
                Arc::clone(&clangs),
                dtlto_client,
                Arc::clone(&cas_pool),
                Arc::clone(&sandbox_mgr),
                semaphore,
                active_jobs,
                out_tx,
                linux_ns_mode,
                None,
                Duration::from_secs(10),
                cancel_rx,
                cancel_guard,
            ));
            cancel_tx.send(()).unwrap();
            handle.await.unwrap();
            drop(held_permit);
            assert!(
                out_rx.try_recv().is_err(),
                "cancelled ThinLtoBackendTask must not emit ThinLtoBackendDone"
            );
        }

        // 4. Drain rejects a racing ThinLtoBackendTask with "worker draining" while an in-flight
        //    job holds the session open.
        {
            let src_bytes = b"pub fn drain_dtlto_test() -> i32 { 7 }\n".to_vec();
            let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
            let (cas_gate_tx, cas_gate_rx) = watch::channel(false);
            let (download_started_tx, download_started_rx) = oneshot::channel();
            let mock_cas = MockDrainCas {
                src_digest: src_digest.clone(),
                src_bytes,
                gate_rx: cas_gate_rx,
                download_started_tx: Arc::new(Mutex::new(Some(download_started_tx))),
                download_cancelled: Arc::new(AtomicBool::new(false)),
            };
            let connect_count = Arc::new(AtomicUsize::new(0));
            let (session_tx, mut session_rx) = mpsc::unbounded_channel();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
            let svc = MockDrainWorkerService {
                connect_count: Arc::clone(&connect_count),
                session_tx,
            };
            let server_task = tokio::spawn(async move {
                let _ = tonic::transport::Server::builder()
                    .add_service(WorkerServiceServer::new(svc))
                    .add_service(CasServiceServer::new(mock_cas))
                    .serve_with_incoming(incoming)
                    .await;
            });

            let worker_dir = tempfile::tempdir().unwrap();
            let mut config = Config {
                data_dir: Some(worker_dir.path().to_path_buf()),
                ..Config::default()
            };
            config.worker.coordinator_url = format!("http://{addr}");
            config.worker.sandbox_mode = "none".to_string();
            config.worker.drain_timeout_secs = 15;
            config.worker.max_concurrent_jobs = 2;

            let (_shutdown_tx, shutdown_rx) = oneshot::channel();
            let (_drain_tx, drain_rx) = mpsc::unbounded_channel();
            let worker_handle = tokio::spawn(async move {
                run_worker_with_drain(&config, shutdown_rx, drain_rx).await
            });

            let (reg, out_tx, mut obs_rx) = tokio::time::timeout(
                Duration::from_secs(5),
                session_rx.recv(),
            )
            .await
            .expect("timed out waiting for worker session")
            .expect("session channel closed");

            out_tx
                .send(Ok(crate::proto::CoordinatorToWorker {
                    msg: Some(coordinator_to_worker::Msg::Registered(
                        crate::proto::WorkerRegistered {
                            worker_id: reg.worker_id.clone(),
                            heartbeat_interval_ms: 100,
                            direct_fetch_hmac_secret: Vec::new(),
                        },
                    )),
                }))
                .await
                .unwrap();

            let tc = reg
                .toolchains
                .first()
                .expect("expected at least one discovered toolchain on test host")
                .clone();
            let target_triple = tc
                .target_triples
                .first()
                .cloned()
                .unwrap_or_else(|| tc.host_triple.clone());
            let inflight_req = ExecuteRequest {
                rustc_release: tc.rustc_release.clone(),
                rustc_commit_hash: tc.commit_hash.clone(),
                host_triple: tc.host_triple.clone(),
                target_triple,
                llvm_version: tc.llvm_version.clone(),
                normalized_args: vec![
                    "--crate-name".to_string(),
                    "drain_dtlto_ok".to_string(),
                    "--crate-type".to_string(),
                    "rlib".to_string(),
                    "--edition".to_string(),
                    "2021".to_string(),
                    format!("{CANONICAL_PREFIX}/src/lib.rs"),
                ],
                input_manifest: vec![InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: src_digest,
                    symlink_target: String::new(),
                }],
                link_mode: LinkMode::None as i32,
                ..Default::default()
            };
            out_tx
                .send(Ok(crate::proto::CoordinatorToWorker {
                    msg: Some(coordinator_to_worker::Msg::AssignJob(
                        crate::proto::AssignJob {
                            job_id: "job-inflight-dtlto-drain".to_string(),
                            request: Some(inflight_req),
                            ..Default::default()
                        },
                    )),
                }))
                .await
                .unwrap();

            tokio::time::timeout(Duration::from_secs(5), download_started_rx)
                .await
                .expect("in-flight job did not start downloading input")
                .unwrap();

            out_tx
                .send(Ok(crate::proto::CoordinatorToWorker {
                    msg: Some(coordinator_to_worker::Msg::Drain(
                        crate::proto::DrainWorkerSignal {},
                    )),
                }))
                .await
                .unwrap();

            let mut saw_draining = false;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !saw_draining {
                    let msg = obs_rx.recv().await.expect("obs_rx closed unexpectedly");
                    if matches!(msg.msg, Some(worker_to_coordinator::Msg::Draining(_))) {
                        saw_draining = true;
                    }
                }
            })
            .await
            .expect("did not observe WorkerDraining");

            let mut racing_dtlto = base_task;
            racing_dtlto.task_id = "dtlto-race-drain".to_string();
            out_tx
                .send(Ok(crate::proto::CoordinatorToWorker {
                    msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(racing_dtlto)),
                }))
                .await
                .unwrap();

            let mut rejected_dtlto = false;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !rejected_dtlto {
                    let msg = obs_rx.recv().await.expect("obs_rx closed before rejection");
                    if let Some(worker_to_coordinator::Msg::ThinLtoBackendDone(done)) = msg.msg
                        && done.task_id == "dtlto-race-drain"
                    {
                        assert!(!done.ok);
                        assert_eq!(done.error, "worker draining");
                        rejected_dtlto = true;
                    }
                }
            })
            .await
            .expect("timed out waiting for DTLTO drain rejection");

            cas_gate_tx.send(true).unwrap();

            let mut inflight_finished = false;
            tokio::time::timeout(Duration::from_secs(10), async {
                while let Some(msg) = obs_rx.recv().await {
                    match msg.msg {
                        Some(worker_to_coordinator::Msg::JobCompleted(done))
                            if done.job_id == "job-inflight-dtlto-drain" =>
                        {
                            inflight_finished = true;
                        }
                        Some(worker_to_coordinator::Msg::JobError(err))
                            if err.job_id == "job-inflight-dtlto-drain" =>
                        {
                            panic!("in-flight job failed unexpectedly: {}", err.reason);
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("timed out waiting for worker to close outbound stream");
            assert!(inflight_finished);

            drop(out_tx);
            let worker_res = tokio::time::timeout(Duration::from_secs(5), worker_handle)
                .await
                .expect("worker did not exit cleanly after drain")
                .unwrap();
            assert!(worker_res.is_ok(), "worker returned error: {worker_res:?}");
            server_task.abort();
        }
    }

    #[tokio::test]
    async fn slot_control_park_and_resume_dtlto_releases_and_reacquires_resident_permit() {
            // Part A: ParkDtlto drops N -> 0 permits, RequestBoost returns 0 while parked,
            // ResumeDtlto reacquires granted_slots, and returned permits stay alive until dropped.
            let semaphore = Arc::new(Semaphore::new(4));
            let mut initial_permit = Arc::clone(&semaphore).acquire_many_owned(2).await.unwrap();
            let extra = initial_permit.split(1);
            assert_eq!(semaphore.available_permits(), 2);

            let (out_tx, mut out_rx) = mpsc::channel::<WorkerToCoordinator>(8);
            let slot_grant_mailboxes: SlotGrantMailboxMap = Arc::new(Mutex::new(HashMap::new()));
            let dtlto_park_mailboxes: DtltoParkMailboxMap = Arc::new(Mutex::new(HashMap::new()));
            let dtlto_resume_mailboxes: DtltoResumeMailboxMap =
                Arc::new(Mutex::new(HashMap::new()));

            let (ctrl_tx, ctrl_handle) = spawn_slot_control_task(
                "job-park-1".to_string(),
                initial_permit,
                extra,
                Arc::clone(&semaphore),
                out_tx,
                slot_grant_mailboxes,
                Arc::clone(&dtlto_park_mailboxes),
                Arc::clone(&dtlto_resume_mailboxes),
            );

            // 1. ParkDtlto -> sends DtltoLeaderParkRequest, releases all permits on ParkAck(true).
            let (park_reply_tx, park_reply_rx) = oneshot::channel();
            ctrl_tx
                .send(SlotControlMsg::ParkDtlto {
                    reply_tx: park_reply_tx,
                })
                .unwrap();
            let park_msg = out_rx.recv().await.expect("expected DtltoLeaderPark");
            assert!(matches!(
                park_msg.msg,
                Some(worker_to_coordinator::Msg::DtltoLeaderPark(ref p)) if p.job_id == "job-park-1"
            ));
            let park_mb = dtlto_park_mailboxes
                .lock()
                .unwrap()
                .remove("job-park-1")
                .expect("park mailbox registered");
            park_mb.send(true).unwrap();
            assert!(park_reply_rx.await.unwrap());
            assert_eq!(
                semaphore.available_permits(),
                4,
                "ParkDtlto must release all N -> 0 permits"
            );

            // 2. RequestBoost while parked must immediately return 0.
            let (boost_reply_tx, boost_reply_rx) = oneshot::channel();
            ctrl_tx
                .send(SlotControlMsg::RequestBoost {
                    desired_extra: 2,
                    reply_tx: boost_reply_tx,
                })
                .unwrap();
            assert_eq!(boost_reply_rx.await.unwrap(), 0);
            assert!(out_rx.try_recv().is_err());

            // 3. ResumeDtlto -> sends DtltoLeaderResumeRequest, acquires granted_slots on grant.
            let (resume_reply_tx, resume_reply_rx) = oneshot::channel();
            ctrl_tx
                .send(SlotControlMsg::ResumeDtlto {
                    desired_extra: 2,
                    reply_tx: resume_reply_tx,
                })
                .unwrap();
            let resume_msg = out_rx.recv().await.expect("expected DtltoLeaderResume");
            assert!(matches!(
                resume_msg.msg,
                Some(worker_to_coordinator::Msg::DtltoLeaderResume(ref r))
                    if r.job_id == "job-park-1" && r.desired_extra_slots == 2
            ));
            let resume_mb = dtlto_resume_mailboxes
                .lock()
                .unwrap()
                .remove("job-park-1")
                .expect("resume mailbox registered");
            resume_mb.send(3).unwrap();
            assert_eq!(resume_reply_rx.await.unwrap(), 3);
            assert_eq!(semaphore.available_permits(), 1);

            // Dropping ctrl_tx returns (resident, extra) permits without dropping them early.
            drop(ctrl_tx);
            let (ret_res, ret_ext) = ctrl_handle.await.unwrap();
            assert_eq!(ret_res.as_ref().map(|p| p.num_permits()), Some(1));
            assert_eq!(ret_ext.as_ref().map(|p| p.num_permits()), Some(2));
            assert_eq!(semaphore.available_permits(), 1);
            drop((ret_res, ret_ext));
            assert_eq!(semaphore.available_permits(), 4);

            // Part B: Cancel during blocked acquire_many_owned exits promptly without hanging.
            let sem_b = Arc::new(Semaphore::new(3));
            let blocker = Arc::clone(&sem_b).acquire_many_owned(2).await.unwrap();
            let p_b = Arc::clone(&sem_b).acquire_many_owned(1).await.unwrap();
            let (out_tx_b, mut out_rx_b) = mpsc::channel::<WorkerToCoordinator>(8);
            let park_mb_b: DtltoParkMailboxMap = Arc::new(Mutex::new(HashMap::new()));
            let resume_mb_b: DtltoResumeMailboxMap = Arc::new(Mutex::new(HashMap::new()));
            let (ctrl_tx_b, ctrl_handle_b) = spawn_slot_control_task(
                "job-park-cancel".to_string(),
                p_b,
                None,
                Arc::clone(&sem_b),
                out_tx_b,
                Arc::new(Mutex::new(HashMap::new())),
                Arc::clone(&park_mb_b),
                Arc::clone(&resume_mb_b),
            );
            let (ptx_b, prx_b) = oneshot::channel();
            ctrl_tx_b
                .send(SlotControlMsg::ParkDtlto { reply_tx: ptx_b })
                .unwrap();
            let _ = out_rx_b.recv().await.unwrap();
            park_mb_b
                .lock()
                .unwrap()
                .remove("job-park-cancel")
                .unwrap()
                .send(true)
                .unwrap();
            assert!(prx_b.await.unwrap());

            let (rtx_b, rrx_b) = oneshot::channel();
            ctrl_tx_b
                .send(SlotControlMsg::ResumeDtlto {
                    desired_extra: 2,
                    reply_tx: rtx_b,
                })
                .unwrap();
            let _ = out_rx_b.recv().await.unwrap();
            resume_mb_b
                .lock()
                .unwrap()
                .remove("job-park-cancel")
                .unwrap()
                .send(3)
                .unwrap();
            // Give slot_control_task a moment to enter blocked acquire_many_owned(3), then cancel.
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(rrx_b);
            drop(ctrl_tx_b);
            let (b_res, b_ext) = tokio::time::timeout(Duration::from_secs(2), ctrl_handle_b)
                .await
                .expect("slot_control_task must not hang when cancelled during acquire_many_owned")
                .unwrap();
            assert!(b_res.is_none());
            assert!(b_ext.is_none());
            drop(blocker);
            assert_eq!(sem_b.available_permits(), 3);

            // Part C: Returned permits in run_assigned_job stay alive until JobCompleted is sent.
            struct MockCompleteExec;
            #[async_trait::async_trait]
            impl Executor for MockCompleteExec {
                async fn execute(
                    &self,
                    _ctx: ExecutionContext,
                    _cancel: oneshot::Receiver<()>,
                    _cas_uploader: Arc<dyn OutputUploader>,
                ) -> ExecutionOutcome {
                    ExecutionOutcome::Completed {
                        result: crate::proto::ActionResult {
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
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    }
                }
            }

            let dir = tempfile::tempdir().unwrap();
            let fake_lld = dir.path().join("rust-lld");
            std::fs::write(&fake_lld, b"").unwrap();
            let sandbox_mgr = Arc::new(
                SandboxManager::new(
                    dir.path().join("cas"),
                    dir.path().join("work"),
                    10 * 1024 * 1024,
                    true,
                )
                .unwrap(),
            );
            let jobserver = EpochJobserver::new(dir.path().join("jobserver"), 1).unwrap();
            let tc = DiscoveredToolchain {
                info: ToolchainInfo {
                    rustc_release: "1.88.0".to_string(),
                    commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                    commit_date: "2025-06-23".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    llvm_version: "20.1.5".to_string(),
                    target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                    cgu_sharding_supported: false,
                    supports_sysroot_lld_linking: true,
                    bitcode_sharding_supported: false,
                    llvm_targets: Vec::new(),
                    parallel_frontend_supported: false,
                    cranelift_supported: false,
                    supports_darwin_lld_linking: false,
                    supports_msvc_lld_linking: false,
                    clippy_supported: false,
                    rustdoc_supported: false,
                    supports_bundled_rust_lld: true,
                    supports_dtlto_leader: false,
                },
                rustc_bin: PathBuf::from("/opt/rustc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: Some(fake_lld),
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            };
            let toolchains = Arc::new(RwLock::new(vec![tc]));
            let lazy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
            let cas_client =
                CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(lazy_ch));
            let cas_pool = Arc::new(WorkerCasPool::from_single(cas_client));
            let sem_c = Arc::new(Semaphore::new(1));
            let (out_tx_c, mut out_rx_c) = mpsc::channel::<WorkerToCoordinator>(1);
            // Pre-fill channel so out_tx_c.send(JobCompleted) blocks until we drain it.
            out_tx_c
                .send(WorkerToCoordinator { msg: None })
                .await
                .unwrap();
            let active_cancels_c = Arc::new(Mutex::new(HashMap::new()));
            let (_ctx_c, crx_c) = oneshot::channel();
            active_cancels_c
                .lock()
                .unwrap()
                .insert("job-hold-permit".to_string(), _ctx_c);

            let req_c = ExecuteRequest {
                rustc_release: "1.88.0".to_string(),
                rustc_commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "20.1.5".to_string(),
                link_mode: LinkMode::ClientVirtualSysroot as i32,
                ..Default::default()
            };

            let sem_c_obs = Arc::clone(&sem_c);
            let job_handle = tokio::spawn(async move {
                run_assigned_job(
                    "job-hold-permit".to_string(),
                    req_c,
                    false,
                    None,
                    None,
                    None,
                    None,
                    crx_c,
                    cas_pool,
                    sandbox_mgr,
                    toolchains,
                    None,
                    sem_c,
                    jobserver,
                    Arc::new(AtomicU32::new(0)),
                    active_cancels_c,
                    Arc::new(MockCompleteExec),
                    out_tx_c,
                    Duration::from_secs(10),
                    Arc::new(AtomicU64::new(1.0f64.to_bits())),
                    1.0,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    0,
                    true,
                    false,
                    1,
                    0,
                    1,
                    1,
                    Arc::new(Mutex::new(HashMap::new())),
                    String::new(),
                    None,
                    WorkerSandboxMode::None,
                    Arc::new(Vec::new()),
                    None,
                    Arc::new(Mutex::new(HashMap::new())),
                    Arc::new(Mutex::new(HashMap::new())),
                    Arc::new(Mutex::new(HashMap::new())),
                    None,
                )
                .await;
            });

            // Wait briefly for MockCompleteExec to return and run_assigned_job to block on out_tx_c.send(JobCompleted).
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(
                sem_c_obs.available_permits(),
                0,
                "resident permit must remain held until JobCompleted is sent"
            );
            let sentinel = out_rx_c.recv().await.unwrap();
            assert!(sentinel.msg.is_none());
            let completed = out_rx_c.recv().await.unwrap();
            assert!(matches!(
                completed.msg,
                Some(worker_to_coordinator::Msg::JobCompleted(ref jc)) if jc.job_id == "job-hold-permit"
            ));
            job_handle.await.unwrap();
            assert_eq!(
                sem_c_obs.available_permits(),
                1,
                "resident permit must be released after run_assigned_job finishes"
            );
        }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn grpc_dtlto_host_bridge_materialize_output_object_to_file_streams_and_validates() {
        use crate::worker::executor::{DtltoCancelToken, DtltoHostBridge as _};

        let dir = tempfile::tempdir().unwrap();
        let emit_dir = dir.path().join("emit");
        std::fs::create_dir_all(&emit_dir).unwrap();
        let sandbox_mgr = Arc::new(
            SandboxManager::new(
                dir.path().join("cas"),
                dir.path().join("work"),
                16 * 1024 * 1024,
                true,
            )
            .unwrap(),
        );
        let lazy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let cas_client =
            CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(lazy_ch.clone()));
        let dtlto_client =
            DtltoServiceClient::new(crate::transport::wrap_unauthenticated_channel(lazy_ch));
        let cas_pool = Arc::new(WorkerCasPool::from_single(cas_client));
        let (out_tx, _out_rx) = mpsc::channel::<WorkerToCoordinator>(4);
        let bridge = GrpcDtltoHostBridge {
            out_tx,
            dtlto_client,
            cas_pool,
            sandbox_mgr: Arc::clone(&sandbox_mgr),
            batch_mailboxes: Arc::new(std::sync::Mutex::new(HashMap::new())),
            active_rxs: Mutex::new(HashMap::new()),
            pending_s3_upload_plans: Arc::new(Mutex::new(HashMap::new())),
        };

        // 192 KiB valid x86_64 ELF64 object (exercises multi-chunk 64 KiB streaming).
        let mut valid_obj = vec![0x5Au8; 192 * 1024];
        valid_obj[0..4].copy_from_slice(b"\x7fELF");
        valid_obj[4] = 2; // ELFCLASS64
        valid_obj[5] = 1; // ELFDATA2LSB
        valid_obj[6] = 1; // EV_CURRENT
        valid_obj[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        valid_obj[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        valid_obj[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        let digest = sandbox_mgr
            .cas
            .put_bytes(None, false, &valid_obj, Duration::from_secs(60))
            .unwrap();

        // 1. Valid ELF64 streaming copy from local CAS into emit_dir.
        bridge
            .materialize_output_object_to_file(
                &digest,
                valid_obj.len() as u64,
                &emit_dir,
                Path::new("m0.native.o"),
                "x86_64-unknown-linux-gnu",
                DtltoCancelToken::new(),
            )
            .await
            .expect("valid ELF64 streaming copy must succeed");
        assert_eq!(std::fs::read(emit_dir.join("m0.native.o")).unwrap(), valid_obj);
        let leftover_tmp: Vec<_> = std::fs::read_dir(&emit_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp.write."))
            .collect();
        assert!(leftover_tmp.is_empty(), "no .tmp.write.* may remain");

        // 2. Rejects unsupported target triple.
        let target_err = bridge
            .materialize_output_object_to_file(
                &digest,
                valid_obj.len() as u64,
                &emit_dir,
                Path::new("bad_target.native.o"),
                "x86_64-apple-darwin",
                DtltoCancelToken::new(),
            )
            .await
            .unwrap_err();
        assert!(
            target_err.contains("unsupported DTLTO target triple"),
            "unexpected error: {target_err}"
        );
        assert!(!emit_dir.join("bad_target.native.o").exists());

        // 3. Rejects pre-cancelled DtltoCancelToken.
        let cancelled = DtltoCancelToken::new();
        cancelled.cancel();
        let cancel_err = bridge
            .materialize_output_object_to_file(
                &digest,
                valid_obj.len() as u64,
                &emit_dir,
                Path::new("cancelled.native.o"),
                "x86_64-unknown-linux-gnu",
                cancelled,
            )
            .await
            .unwrap_err();
        assert!(
            cancel_err.contains("cancelled"),
            "unexpected error: {cancel_err}"
        );
        assert!(!emit_dir.join("cancelled.native.o").exists());

        // 4. Rejects digest mismatch (both invalid hex and corrupted CAS blob on disk), leaving no temp files.
        let invalid_digest_err = bridge
            .materialize_output_object_to_file(
                "not-a-valid-blake3-digest",
                valid_obj.len() as u64,
                &emit_dir,
                Path::new("bad_hex.native.o"),
                "x86_64-unknown-linux-gnu",
                DtltoCancelToken::new(),
            )
            .await
            .unwrap_err();
        assert!(
            invalid_digest_err.contains("invalid DTLTO output digest"),
            "unexpected error: {invalid_digest_err}"
        );

        let cas_path = sandbox_mgr
            .cas
            .blob_path(&CasBlobKey::new(&digest, false))
            .unwrap();
        let mut corrupt_obj = valid_obj.clone();
        corrupt_obj[128] ^= 0xFF;
        std::fs::remove_file(&cas_path).unwrap();
        std::fs::write(&cas_path, &corrupt_obj).unwrap();
        let mismatch_err = bridge
            .materialize_output_object_to_file(
                &digest,
                valid_obj.len() as u64,
                &emit_dir,
                Path::new("corrupt.native.o"),
                "x86_64-unknown-linux-gnu",
                DtltoCancelToken::new(),
            )
            .await
            .unwrap_err();
        assert!(
            mismatch_err.contains("digest mismatch"),
            "unexpected error: {mismatch_err}"
        );
        assert!(!emit_dir.join("corrupt.native.o").exists());
        let leftover_tmp: Vec<_> = std::fs::read_dir(&emit_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp.write."))
            .collect();
        assert!(
            leftover_tmp.is_empty(),
            "failed streaming write must unlink .tmp.write.* temp file"
        );

        // 5. Mid-stream CancellableReader cancellation aborts on the next 64 KiB read and unlinks temp file.
        struct CancelAfterOneChunkReader {
            data: std::io::Cursor<Vec<u8>>,
            cancel: DtltoCancelToken,
            reads: usize,
        }
        impl std::io::Read for CancelAfterOneChunkReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.data.read(buf)?;
                self.reads += 1;
                if self.reads == 1 {
                    self.cancel.cancel();
                }
                Ok(n)
            }
        }
        let mid_cancel = DtltoCancelToken::new();
        let mut reader = CancellableReader {
            inner: CancelAfterOneChunkReader {
                data: std::io::Cursor::new(valid_obj.clone()),
                cancel: mid_cancel.clone(),
                reads: 0,
            },
            cancel: mid_cancel,
        };
        let mid_err = crate::worker::safe_fs::write_confined_regular_file_atomic_from_reader(
            &emit_dir,
            Path::new("mid_cancel.native.o"),
            &mut reader,
            valid_obj.len() as u64,
            &digest,
            0o644,
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(mid_err.kind(), std::io::ErrorKind::Other);
        assert!(
            mid_err.to_string().contains("cancelled"),
            "unexpected mid-stream error: {mid_err}"
        );
        assert!(!emit_dir.join("mid_cancel.native.o").exists());
        let leftover_tmp: Vec<_> = std::fs::read_dir(&emit_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp.write."))
            .collect();
        assert!(
            leftover_tmp.is_empty(),
            "mid-stream cancelled write must unlink .tmp.write.* temp file"
        );
    }

    #[tokio::test]
    async fn dtlto_s3_leader_upload_and_peer_singleflight_pack_download() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tonic::transport::Endpoint;

        let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let get_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let put_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let objects_srv = Arc::clone(&objects);
        let gets_srv = Arc::clone(&get_counts);
        let puts_srv = Arc::clone(&put_counts);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let objects_c = Arc::clone(&objects_srv);
                let gets_c = Arc::clone(&gets_srv);
                let puts_c = Arc::clone(&puts_srv);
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
                    let mut content_length: Option<usize> = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().ok();
                        }
                    }
                    let key = path.trim_start_matches('/').to_string();
                    match method {
                        "PUT" => {
                            let Some(len) = content_length else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 411 Length Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                                return;
                            };
                            while buf.len() < header_end + len {
                                let n = sock.read(&mut tmp).await.unwrap_or(0);
                                if n == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&tmp[..n]);
                            }
                            let body = buf[header_end..header_end + len].to_vec();
                            objects_c.lock().unwrap().insert(key.clone(), body);
                            *puts_c.lock().unwrap().entry(key).or_insert(0) += 1;
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        "GET" => {
                            *gets_c.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
                            let body_opt = objects_c.lock().unwrap().get(&key).cloned();
                            if let Some(body) = body_opt {
                                // Yield briefly so concurrent callers coalesce on in_flight_dtlto_packs.
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = sock.write_all(hdr.as_bytes()).await;
                                let _ = sock.write_all(&body).await;
                            } else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        _ => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        let leader_dir = tempfile::tempdir().unwrap();
        let leader_src_dir = leader_dir.path().join("src");
        std::fs::create_dir_all(&leader_src_dir).unwrap();
        let leader_sandbox = Arc::new(
            SandboxManager::new(
                leader_dir.path().join("cas"),
                leader_dir.path().join("work"),
                32 * 1024 * 1024,
                true,
            )
            .unwrap(),
        );

        let small_1 = vec![0x11u8; 64 * 1024];
        let small_2 = vec![0x22u8; 128 * 1024];
        let large_1 = vec![0x33u8; (crate::dtlto_pack::DTLTO_S3_PACK_MAX_MEMBER_BYTES as usize) + 4096];

        let mut files = HashMap::new();
        let mut items = Vec::new();
        for (name, data) in [
            ("s1.bc", &small_1),
            ("s2.bc", &small_2),
            ("large.bc", &large_1),
        ] {
            std::fs::write(leader_src_dir.join(name), data).unwrap();
            let digest = blake3::hash(data).to_hex().to_string();
            let raw_size = data.len() as u64;
            files.insert(
                digest.clone(),
                ConfinedHostFile {
                    root_dir: leader_src_dir.clone(),
                    rel_path: PathBuf::from(name),
                    size_bytes: raw_size,
                },
            );
            items.push((digest, raw_size));
        }

        let planned = crate::dtlto_pack::plan_dtlto_s3_items(&items).unwrap();
        assert_eq!(planned.len(), 2, "expected 1 pack + 1 standalone item");

        let upload_plans: Vec<DtltoS3UploadPlan> = planned
            .iter()
            .map(|p| DtltoS3UploadPlan {
                item_id: p.item_id.clone(),
                is_pack: p.is_pack,
                member_digests: p.member_digests.clone(),
                presigned_put_url: format!("http://{addr}/s3/{}", p.item_id),
                expires_at_unix_secs: u64::MAX,
            })
            .collect();

        let lazy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let leader_cas_pool = Arc::new(WorkerCasPool::from_single(CasServiceClient::new(
            crate::transport::wrap_unauthenticated_channel(lazy_ch.clone()),
        )));
        upload_dtlto_s3_plans(&leader_cas_pool, &leader_sandbox, &upload_plans, &files)
            .await
            .expect("leader upload_dtlto_s3_plans must succeed");

        let pack_plan = planned.iter().find(|p| p.is_pack).unwrap();
        let large_plan = planned.iter().find(|p| !p.is_pack).unwrap();
        assert_eq!(
            put_counts.lock().unwrap().get(&format!("s3/{}", pack_plan.item_id)).copied(),
            Some(1)
        );
        assert_eq!(
            put_counts.lock().unwrap().get(&format!("s3/{}", large_plan.item_id)).copied(),
            Some(1)
        );

        // Peer worker downloads: 8 concurrent tasks requesting the same pack + standalone item
        // must trigger exactly 1 HTTP GET per item and pin all digests with CAS_PIN_GRACE.
        let peer_dir = tempfile::tempdir().unwrap();
        let peer_sandbox = Arc::new(
            SandboxManager::new(
                peer_dir.path().join("cas"),
                peer_dir.path().join("work"),
                32 * 1024 * 1024,
                true,
            )
            .unwrap(),
        );
        let peer_cas_pool = Arc::new(WorkerCasPool::from_single(CasServiceClient::new(
            crate::transport::wrap_unauthenticated_channel(lazy_ch.clone()),
        )));
        let download_plans = vec![
            DtltoS3DownloadPlan {
                item_id: pack_plan.item_id.clone(),
                is_pack: true,
                member_digests: Vec::new(),
                presigned_get_url: format!("http://{addr}/s3/{}", pack_plan.item_id),
                expires_at_unix_secs: u64::MAX,
                raw_size: 0,
                pack_manifest_digest: pack_plan.pack_manifest_digest.clone(),
            },
            DtltoS3DownloadPlan {
                item_id: large_plan.item_id.clone(),
                is_pack: false,
                member_digests: large_plan.member_digests.clone(),
                presigned_get_url: format!("http://{addr}/s3/{}", large_plan.item_id),
                expires_at_unix_secs: u64::MAX,
                raw_size: large_plan.total_raw_bytes,
                pack_manifest_digest: String::new(),
            },
        ];

        let mut peer_tasks = JoinSet::new();
        for idx in 0..8usize {
            let pool_c = Arc::clone(&peer_cas_pool);
            let sandbox_c = Arc::clone(&peer_sandbox);
            let task = ThinLtoBackendTask {
                task_id: format!("peer-task-{idx}"),
                batch_id: "batch-s3-1".to_string(),
                parent_job_id: "job-s3-1".to_string(),
                job_index: idx as u32,
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: vec!["-O2".to_string()],
                primary_bc_name: "p.bc".to_string(),
                primary_bc_digest: pack_plan.member_digests[0].clone(),
                index_bc_name: "p.thinlto.bc".to_string(),
                index_bc_digest: pack_plan.member_digests[1].clone(),
                imports: vec![crate::proto::ThinLtoImportInput {
                    name: "large.bc".to_string(),
                    digest: large_plan.member_digests[0].clone(),
                }],
                tenant_id: String::new(),
                min_memory_bytes: 0,
                s3_download_plans: download_plans.clone(),
            };
            peer_tasks.spawn(async move {
                pull_dtlto_task_inputs(&pool_c, &sandbox_c, &task).await
            });
        }

        while let Some(res) = peer_tasks.join_next().await {
            let pins = res.unwrap().expect("peer download task must succeed");
            assert_eq!(pins.len(), 3);
        }

        assert_eq!(
            get_counts
                .lock()
                .unwrap()
                .get(&format!("s3/{}", pack_plan.item_id))
                .copied(),
            Some(1),
            "8 concurrent peer downloads of the same pack must trigger exactly 1 HTTP GET"
        );
        assert_eq!(
            get_counts
                .lock()
                .unwrap()
                .get(&format!("s3/{}", large_plan.item_id))
                .copied(),
            Some(1),
            "8 concurrent peer downloads of the same standalone blob must trigger exactly 1 HTTP GET"
        );

        for (digest, _) in &items {
            assert_eq!(
                peer_sandbox
                    .cas
                    .read_bytes(&CasBlobKey::new(digest, false))
                    .unwrap()
                    .len(),
                files[digest].size_bytes as usize
            );
            // Respect CAS_PIN_GRACE: pins can be re-acquired with grace and stay resident.
            let _pin = peer_sandbox
                .cas
                .pin(&CasBlobKey::new(digest, false), CAS_PIN_GRACE)
                .expect("decoded member must be pinnable in CasStore");
        }

        // Verify HostGuestDtltoBridge::upload_missing_blobs fails closed when pending_s3_upload_plans
        // exists and missing_files is empty (checking pending_s3_upload_plans BEFORE is_empty).
        let (out_tx, _out_rx) = mpsc::channel::<WorkerToCoordinator>(4);
        let dtlto_client =
            DtltoServiceClient::new(crate::transport::wrap_unauthenticated_channel(lazy_ch));
        let pending_map: PendingS3UploadPlansMap = Arc::new(Mutex::new(HashMap::new()));
        pending_map
            .lock()
            .unwrap()
            .insert("batch-fail-closed".to_string(), upload_plans);
        let host_bridge = GrpcDtltoHostBridge {
            out_tx,
            dtlto_client,
            cas_pool: leader_cas_pool,
            sandbox_mgr: leader_sandbox,
            batch_mailboxes: Arc::new(Mutex::new(HashMap::new())),
            active_rxs: Mutex::new(HashMap::new()),
            pending_s3_upload_plans: pending_map,
        };
        let err = host_bridge
            .upload_missing_blobs("batch-fail-closed", "parent-1", HashMap::new())
            .await
            .unwrap_err();
        assert!(
            err.contains("missing ConfinedHostFile"),
            "unexpected fail-closed error: {err}"
        );

        server_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_leader_materialize_transient_s3_object_streams_and_verifies() {
        use crate::worker::executor::{DtltoCancelToken, DtltoHostBridge as _};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tonic::transport::Endpoint;

        let mut valid_obj = vec![0x5Au8; 192 * 1024];
        valid_obj[0..4].copy_from_slice(b"\x7fELF");
        valid_obj[4] = 2; // ELFCLASS64
        valid_obj[5] = 1; // ELFDATA2LSB
        valid_obj[6] = 1; // EV_CURRENT
        valid_obj[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        valid_obj[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        valid_obj[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        let valid_digest = blake3::hash(&valid_obj).to_hex().to_string();
        let valid_zstd =
            zstd::bulk::compress(&valid_obj, crate::worker::bitcode::BITCODE_ZSTD_LEVEL).unwrap();

        let non_elf_obj = vec![0x42u8; 64 * 1024];
        let non_elf_digest = blake3::hash(&non_elf_obj).to_hex().to_string();
        let non_elf_zstd =
            zstd::bulk::compress(&non_elf_obj, crate::worker::bitcode::BITCODE_ZSTD_LEVEL).unwrap();

        let mut slow_obj = vec![0u8; 512 * 1024];
        blake3::Hasher::new()
            .update(b"dtlto-slow-test-obj")
            .finalize_xof()
            .fill(&mut slow_obj);
        slow_obj[..64].copy_from_slice(&valid_obj[..64]);
        let slow_digest = blake3::hash(&slow_obj).to_hex().to_string();
        let slow_zstd =
            zstd::bulk::compress(&slow_obj, crate::worker::bitcode::BITCODE_ZSTD_LEVEL).unwrap();
        assert!(slow_zstd.len() > 64 * 1024);

        let objects: Arc<HashMap<String, Vec<u8>>> = Arc::new(HashMap::from([
            ("valid".to_string(), valid_zstd),
            ("non_elf".to_string(), non_elf_zstd),
            ("slow".to_string(), slow_zstd),
        ]));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let objects_srv = Arc::clone(&objects);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let objects_c = Arc::clone(&objects_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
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
                    let req_line = header_text.lines().next().unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");
                    let key = path.trim_start_matches('/');
                    if let Some(body) = objects_c.get(key) {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        if key == "slow" {
                            for chunk in body.chunks(1024) {
                                if sock.write_all(chunk).await.is_err() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        } else {
                            let _ = sock.write_all(body).await;
                        }
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let emit_dir = dir.path().join("emit");
        std::fs::create_dir_all(&emit_dir).unwrap();
        let sandbox_mgr = Arc::new(
            SandboxManager::new(
                dir.path().join("cas"),
                dir.path().join("work"),
                16 * 1024 * 1024,
                true,
            )
            .unwrap(),
        );
        let lazy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let cas_pool = Arc::new(WorkerCasPool::from_single(CasServiceClient::new(
            crate::transport::wrap_unauthenticated_channel(lazy_ch.clone()),
        )));
        let dtlto_client =
            DtltoServiceClient::new(crate::transport::wrap_unauthenticated_channel(lazy_ch));
        let (out_tx, _out_rx) = mpsc::channel::<WorkerToCoordinator>(4);
        let bridge = GrpcDtltoHostBridge {
            out_tx,
            dtlto_client,
            cas_pool: Arc::clone(&cas_pool),
            sandbox_mgr: Arc::clone(&sandbox_mgr),
            batch_mailboxes: Arc::new(Mutex::new(HashMap::new())),
            active_rxs: Mutex::new(HashMap::new()),
            pending_s3_upload_plans: Arc::new(Mutex::new(HashMap::new())),
        };

        let assert_no_tmp_files = || {
            let leftover_tmp: Vec<_> = std::fs::read_dir(&emit_dir)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp.write."))
                .collect();
            assert!(
                leftover_tmp.is_empty(),
                "leftover .tmp.write.* temp files found: {leftover_tmp:?}"
            );
        };

        // 1. Streams valid Zstd-compressed ELF64 .o straight into emit_dir.
        bridge
            .materialize_transient_s3_object_to_file(
                &format!("http://{addr}/valid"),
                &valid_digest,
                valid_obj.len() as u64,
                &emit_dir,
                Path::new("m0.native.o"),
                "x86_64-unknown-linux-gnu",
                DtltoCancelToken::new(),
            )
            .await
            .expect("valid transient S3 ELF64 streaming write must succeed");
        assert_eq!(std::fs::read(emit_dir.join("m0.native.o")).unwrap(), valid_obj);
        assert_no_tmp_files();

        // 2. Rejects corrupt digest mismatch.
        let wrong_digest = "0".repeat(64);
        let digest_err = bridge
            .materialize_transient_s3_object_to_file(
                &format!("http://{addr}/valid"),
                &wrong_digest,
                valid_obj.len() as u64,
                &emit_dir,
                Path::new("bad_digest.native.o"),
                "x86_64-unknown-linux-gnu",
                DtltoCancelToken::new(),
            )
            .await
            .unwrap_err();
        assert!(digest_err.contains("digest mismatch"), "unexpected: {digest_err}");
        assert!(!emit_dir.join("bad_digest.native.o").exists());
        assert_no_tmp_files();

        // 3. Rejects non-ELF object payload.
        let non_elf_err = bridge
            .materialize_transient_s3_object_to_file(
                &format!("http://{addr}/non_elf"),
                &non_elf_digest,
                non_elf_obj.len() as u64,
                &emit_dir,
                Path::new("non_elf.native.o"),
                "x86_64-unknown-linux-gnu",
                DtltoCancelToken::new(),
            )
            .await
            .unwrap_err();
        assert!(non_elf_err.contains("not a valid object"), "unexpected: {non_elf_err}");
        assert!(!emit_dir.join("non_elf.native.o").exists());
        assert_no_tmp_files();

        // 4. Rejects pre-cancelled token.
        let pre_cancel = DtltoCancelToken::new();
        pre_cancel.cancel();
        let cancel_err = bridge
            .materialize_transient_s3_object_to_file(
                &format!("http://{addr}/valid"),
                &valid_digest,
                valid_obj.len() as u64,
                &emit_dir,
                Path::new("pre_cancel.native.o"),
                "x86_64-unknown-linux-gnu",
                pre_cancel,
            )
            .await
            .unwrap_err();
        assert!(cancel_err.contains("cancelled"), "unexpected: {cancel_err}");
        assert!(!emit_dir.join("pre_cancel.native.o").exists());
        assert_no_tmp_files();

        // 5. Mid-stream cancellation awaits blocking task & leaves zero .tmp.write.* files.
        let mid_cancel = DtltoCancelToken::new();
        let mid_cancel_trig = mid_cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            mid_cancel_trig.cancel();
        });
        let mid_err = bridge
            .materialize_transient_s3_object_to_file(
                &format!("http://{addr}/slow"),
                &slow_digest,
                slow_obj.len() as u64,
                &emit_dir,
                Path::new("mid_cancel.native.o"),
                "x86_64-unknown-linux-gnu",
                mid_cancel,
            )
            .await
            .unwrap_err();
        assert!(mid_err.contains("cancelled"), "unexpected: {mid_err}");
        assert!(!emit_dir.join("mid_cancel.native.o").exists());
        assert_no_tmp_files();

        // 6. KVM resolve_dtlto_job_result fetches transient_obj_presigned_get_url.
        let resolved = resolve_dtlto_job_result(
            &cas_pool,
            &sandbox_mgr,
            ThinLtoJobResult {
                batch_id: "b-kvm".to_string(),
                parent_job_id: "j-kvm".to_string(),
                job_index: 0,
                compile_locally: false,
                obj_digest: valid_digest.clone(),
                obj_raw_size: valid_obj.len() as u64,
                obj_zstd_inline: Vec::new(),
                error: String::new(),
                from_cache: false,
                transient_obj_presigned_get_url: format!("http://{addr}/valid"),
            },
        )
        .await
        .expect("KVM resolve_dtlto_job_result transient S3 fetch must succeed");
        assert_eq!(resolved.obj_bytes, valid_obj);

        server_task.abort();
    }

    #[tokio::test]
    async fn dtlto_channel_reader_fuses_eof_and_reqwest_errors_omit_presigned_url() {
        use std::io::Read as _;

        // 1. ChannelReader fuses EOF on Some(None) so repeated reads return Ok(0), not UnexpectedEof.
        let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>(4);
        tx.send(Some(b"hello".to_vec())).await.unwrap();
        tx.send(None).await.unwrap();
        drop(tx);

        let eof_res = tokio::task::spawn_blocking(move || {
            let mut reader = ChannelReader::new(rx);
            let mut buf = [0u8; 16];
            let n1 = reader.read(&mut buf).unwrap();
            let n2 = reader.read(&mut buf).unwrap();
            let n3 = reader.read(&mut buf).unwrap();
            (n1, buf[..n1].to_vec(), n2, n3)
        })
        .await
        .unwrap();
        assert_eq!(eof_res.0, 5);
        assert_eq!(eof_res.1, b"hello");
        assert_eq!(eof_res.2, 0);
        assert_eq!(eof_res.3, 0);

        // 2. stream_presigned_get_to_blocking and put_presigned_with_retry strip SigV4 query creds.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let secret_url_str = format!(
            "http://{closed_addr}/cas/obj.zst?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=super-secret-sig-12345"
        );
        let secret_url = validate_presigned_url(&secret_url_str).unwrap();
        let http = reqwest::Client::new();
        let (_sd_tx, sd_rx) = watch::channel(false);

        let get_err = stream_presigned_get_to_blocking(
            &http,
            &secret_url_str,
            sd_rx,
            None,
            |_r| Ok(()),
        )
        .await
        .unwrap_err();
        let get_err_str = format!("{get_err:#}");
        assert!(
            !get_err_str.contains("super-secret-sig-12345")
                && !get_err_str.contains("X-Amz-Signature"),
            "GET error leaked presigned URL credentials: {get_err_str}"
        );

        let put_err = put_presigned_with_retry(
            &http,
            &secret_url,
            PresignedPutSource::Bytes(tonic::codegen::Bytes::from_static(b"payload")),
            "test PUT",
        )
        .await
        .unwrap_err();
        assert!(
            !put_err.contains("super-secret-sig-12345") && !put_err.contains("X-Amz-Signature"),
            "PUT error leaked presigned URL credentials: {put_err}"
        );

        // 3. stream_presigned_get_to_blocking stream error (truncated body) also strips SigV4 creds.
        use tokio::io::AsyncWriteExt as _;
        let trunc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trunc_addr = trunc_listener.local_addr().unwrap();
        let trunc_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = trunc_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\npartial")
                    .await;
            }
        });
        let trunc_url_str = format!(
            "http://{trunc_addr}/cas/obj.zst?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=super-secret-sig-12345"
        );
        let (_sd_tx2, sd_rx2) = watch::channel(false);
        let stream_err = stream_presigned_get_to_blocking(
            &http,
            &trunc_url_str,
            sd_rx2,
            None,
            |mut r| {
                let mut v = Vec::new();
                r.read_to_end(&mut v)?;
                Ok(())
            },
        )
        .await
        .unwrap_err();
        let stream_err_str = format!("{stream_err:#}");
        assert!(
            !stream_err_str.contains("super-secret-sig-12345")
                && !stream_err_str.contains("X-Amz-Signature"),
            "GET stream error leaked presigned URL credentials: {stream_err_str}"
        );
        trunc_srv.abort();
    }

    fn make_prng_bytes(len: usize, mut state: u64) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut i = 0usize;
        while i < len {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let take = (len - i).min(8);
            out[i..i + take].copy_from_slice(&bytes[..take]);
            i += take;
        }
        out
    }

    struct DeltaTestPresignedServers {
        cas_client: CasServiceClient<CoordinatorChannel>,
        http_addr: std::net::SocketAddr,
        s3_objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        delta_s3_puts: Arc<Mutex<HashMap<String, (usize, Vec<u8>)>>>,
        http_task: tokio::task::JoinHandle<()>,
        grpc_task: tokio::task::JoinHandle<()>,
    }

    async fn spawn_delta_test_presigned_servers() -> DeltaTestPresignedServers {
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            ConfirmPresignedUploadsResponse, FindMissingBlobsRequest, FindMissingBlobsResponse,
            PresignedBlobUrl, RequestPresignedUploadUrlsResponse, UploadBlobResponse,
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        let s3_objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let delta_s3_puts: Arc<Mutex<HashMap<String, (usize, Vec<u8>)>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let s3_objects_c = Arc::clone(&s3_objects);
        let delta_s3_puts_c = Arc::clone(&delta_s3_puts);
        let http_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = http_listener.accept().await else {
                    break;
                };
                let s3_objects = Arc::clone(&s3_objects_c);
                let delta_s3_puts = Arc::clone(&delta_s3_puts_c);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 8192];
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
                    let mut content_length: Option<usize> = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().ok();
                        }
                    }
                    let Some(content_length) = content_length else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 411 Length Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    };
                    while buf.len() < header_end + content_length {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..header_end + content_length].to_vec();
                    if method == "PUT"
                        && let Some(digest) = path.strip_prefix("/put/")
                        && !digest.is_empty()
                    {
                        s3_objects.lock().unwrap().insert(digest.to_string(), body);
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if method == "PUT"
                        && let Some(digest) = path.strip_prefix("/delta/")
                        && !digest.is_empty()
                    {
                        delta_s3_puts
                            .lock()
                            .unwrap()
                            .insert(digest.to_string(), (content_length, body));
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        #[derive(Clone)]
        struct DeltaPresignedMockCas {
            http_addr: std::net::SocketAddr,
            s3_objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        }

        #[tonic::async_trait]
        impl CasService for DeltaPresignedMockCas {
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
                        digest = chunk.digest;
                    }
                    total += chunk.raw_len as u64;
                }
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest,
                    committed_bytes: total,
                }))
            }

            type UploadBlobLiveStream =
                tokio_stream::wrappers::ReceiverStream<Result<UploadBlobLiveAck, tonic::Status>>;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<crate::proto::BatchUploadBlobsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<crate::proto::BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<GetPresignedDownloadUrlsRequest>,
            ) -> Result<tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn request_presigned_upload_urls(
                &self,
                request: tonic::Request<RequestPresignedUploadUrlsRequest>,
            ) -> Result<tonic::Response<RequestPresignedUploadUrlsResponse>, tonic::Status>
            {
                let mut upload_urls = Vec::new();
                for item in request.into_inner().items {
                    upload_urls.push(PresignedBlobUrl {
                        url: format!("http://{}/put/{}", self.http_addr, item.digest),
                        digest: item.digest,
                        raw_size_bytes: item.raw_size_bytes,
                        expires_at_unix_secs: current_unix_secs() + 300,
                    });
                }
                Ok(tonic::Response::new(RequestPresignedUploadUrlsResponse {
                    upload_urls,
                    already_present_digests: Vec::new(),
                    tier_threshold_bytes: 0,
                }))
            }

            async fn confirm_presigned_uploads(
                &self,
                request: tonic::Request<ConfirmPresignedUploadsRequest>,
            ) -> Result<tonic::Response<ConfirmPresignedUploadsResponse>, tonic::Status>
            {
                let s3 = self.s3_objects.lock().unwrap();
                let mut confirmed_digests = Vec::new();
                let mut missing_digests = Vec::new();
                for item in request.into_inner().items {
                    if s3.contains_key(&item.digest) {
                        confirmed_digests.push(item.digest);
                    } else {
                        missing_digests.push(item.digest);
                    }
                }
                Ok(tonic::Response::new(ConfirmPresignedUploadsResponse {
                    confirmed_digests,
                    missing_digests,
                }))
            }
        }

        let mock_cas = DeltaPresignedMockCas {
            http_addr,
            s3_objects: Arc::clone(&s3_objects),
        };
        let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc_listener.local_addr().unwrap();
        let incoming = TcpIncoming::from(grpc_listener).with_nodelay(Some(true));
        let grpc_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await;
        });
        let ch = Endpoint::from_shared(format!("http://{grpc_addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let cas_client = CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(ch))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        DeltaTestPresignedServers {
            cas_client,
            http_addr,
            s3_objects,
            delta_s3_puts,
            http_task,
            grpc_task,
        }
    }

    #[tokio::test]
    async fn binary_delta_worker_inline_delta_overlapped_with_upload_and_pin_order() {
        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestAndExec,
            32 * 1024 * 1024,
        )
        .unwrap();
        let delta_base_cache =
            crate::worker::delta_base_cache::DeltaBaseCache::open(&cas_dir, 20 * 1024 * 1024)
                .unwrap();
        assert!(delta_base_cache.is_enabled());

        let base_size = crate::proto::MIN_BINARY_DELTA_BYTES as usize;
        let base_bytes = make_prng_bytes(base_size, 0x1122_3344_5566_7788);
        let base_digest = blake3::hash(&base_bytes).to_hex().to_string();
        let base_path = dir.path().join("base_bin");
        std::fs::write(&base_path, &base_bytes).unwrap();
        let initial_pin = delta_base_cache
            .ingest_and_pin("", &base_digest, &base_path, base_size as u64)
            .unwrap()
            .expect("base should ingest");
        drop(initial_pin);

        let mut target_bytes = base_bytes;
        let patch = make_prng_bytes(4096, 0xdead_beef_cafe_babe);
        target_bytes[1024 * 1024..1024 * 1024 + patch.len()].copy_from_slice(&patch);
        let target_digest = blake3::hash(&target_bytes).to_hex().to_string();
        let target_path = dir.path().join("target_bin");
        std::fs::write(&target_path, &target_bytes).unwrap();

        let servers = spawn_delta_test_presigned_servers().await;
        let cas_pool = Arc::new(WorkerCasPool::from_single(servers.cas_client));
        let uploader = GrpcOutputUploader {
            cas_pool,
            cas,
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: Some(BinaryDeltaJobContext {
                job_id: "job-inline".to_string(),
                tenant_id: String::new(),
                delta_base_digest: Some(base_digest.clone()),
                delta_base_cache: Arc::clone(&delta_base_cache),
                worker_client: None,
                cpu_budget: 2,
            }),
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: target_digest.clone(),
                is_executable: true,
                is_linked_binary: true,
                rel_path: "deps/app_bin".to_string(),
                payload: OutputUploadPayload::File {
                    path: target_path,
                    size_bytes: target_bytes.len() as u64,
                },
            }])
            .await
            .unwrap();

        assert!(servers.s3_objects.lock().unwrap().contains_key(&target_digest));
        let delivery = uploader
            .take_binary_delta()
            .expect("expected inline BinaryDeltaDelivery");
        assert!(uploader.take_binary_delta().is_none());
        assert_eq!(delivery.target_digest, target_digest);
        assert_eq!(delivery.base_digest, base_digest);
        assert!(delivery.delta_size <= crate::proto::MAX_INLINE_DELTA_BYTES as u64);

        let inline_bytes = match delivery.payload {
            Some(crate::proto::binary_delta_delivery::Payload::InlineBytes(bytes)) => bytes,
            other => panic!("expected InlineBytes payload, got {other:?}"),
        };
        assert!(inline_bytes.starts_with(crate::binary_delta::DELTA_MAGIC));
        assert_eq!(inline_bytes.len() as u64, delivery.delta_size);
        assert_eq!(
            blake3::hash(&inline_bytes).to_hex().to_string(),
            delivery.delta_digest
        );

        let reconstructed_path = dir.path().join("reconstructed_bin");
        crate::binary_delta::decode_delta_to_file(
            &base_path,
            &base_digest,
            &target_digest,
            target_bytes.len() as u64,
            crate::binary_delta::DeltaSource::Bytes(&inline_bytes),
            &crate::binary_delta::DeltaDecodeOptions::default(),
            &reconstructed_path,
        )
        .unwrap();
        assert_eq!(std::fs::read(&reconstructed_path).unwrap(), target_bytes);

        let stats = delta_base_cache.stats();
        assert_eq!(stats.pinned_entries, 0);
        assert_eq!(stats.entry_count, 1);
        assert_eq!(stats.total_bytes, base_size as u64);
        assert!(
            delta_base_cache.pin("", &target_digest).unwrap().is_some(),
            "new target must be retained in DeltaBaseCache"
        );
        assert!(
            delta_base_cache.pin("", &base_digest).unwrap().is_none(),
            "old base must be evicted when base_pin drops before target_pin under 20 MiB cap"
        );

        servers.http_task.abort();
        servers.grpc_task.abort();
    }

    #[tokio::test]
    async fn binary_delta_worker_transient_s3_delta_upload_and_unimplemented_fallback() {
        use crate::proto::worker_service_server::{WorkerService, WorkerServiceServer};
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct MockDeltaWorkerService {
            http_addr: std::net::SocketAddr,
            unimplemented: Arc<AtomicBool>,
            recorded_requests: Arc<Mutex<Vec<(String, String, u64)>>>,
        }

        #[tonic::async_trait]
        impl WorkerService for MockDeltaWorkerService {
            type WorkerSessionStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::CoordinatorToWorker, tonic::Status>,
            >;

            async fn worker_session(
                &self,
                _request: tonic::Request<tonic::Streaming<WorkerToCoordinator>>,
            ) -> Result<tonic::Response<Self::WorkerSessionStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn request_binary_delta_upload_url(
                &self,
                request: tonic::Request<crate::proto::RequestBinaryDeltaUploadUrlRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestBinaryDeltaUploadUrlResponse>,
                tonic::Status,
            > {
                let req = request.into_inner();
                self.recorded_requests.lock().unwrap().push((
                    req.job_id,
                    req.delta_digest.clone(),
                    req.delta_size,
                ));
                if self.unimplemented.load(Ordering::Relaxed) {
                    return Err(tonic::Status::unimplemented("delta presign unsupported"));
                }
                Ok(tonic::Response::new(
                    crate::proto::RequestBinaryDeltaUploadUrlResponse {
                        presigned_put_url: format!(
                            "http://{}/delta/{}",
                            self.http_addr, req.delta_digest
                        ),
                        expires_at_unix_secs: current_unix_secs() + 300,
                    },
                ))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let delta_base_cache =
            crate::worker::delta_base_cache::DeltaBaseCache::open(&cas_dir, 64 * 1024 * 1024)
                .unwrap();

        let base_size = 24 * 1024 * 1024usize;
        let base_bytes = make_prng_bytes(base_size, 0x2233_4455_6677_8899);
        let base_digest = blake3::hash(&base_bytes).to_hex().to_string();
        let base_path = dir.path().join("base_24m");
        std::fs::write(&base_path, &base_bytes).unwrap();
        drop(
            delta_base_cache
                .ingest_and_pin("tenant-a", &base_digest, &base_path, base_size as u64)
                .unwrap()
                .expect("base should ingest"),
        );

        let mut target_bytes = base_bytes;
        let patch = make_prng_bytes(4 * 1024 * 1024 + 512 * 1024, 0xabcd_ef01_2345_6789);
        target_bytes[1024 * 1024..1024 * 1024 + patch.len()].copy_from_slice(&patch);
        let target_digest = blake3::hash(&target_bytes).to_hex().to_string();
        let target_path = dir.path().join("target_24m");
        std::fs::write(&target_path, &target_bytes).unwrap();

        let servers = spawn_delta_test_presigned_servers().await;
        let unimplemented = Arc::new(AtomicBool::new(false));
        let recorded_requests = Arc::new(Mutex::new(Vec::new()));
        let mock_ws = MockDeltaWorkerService {
            http_addr: servers.http_addr,
            unimplemented: Arc::clone(&unimplemented),
            recorded_requests: Arc::clone(&recorded_requests),
        };
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_incoming = TcpIncoming::from(ws_listener).with_nodelay(Some(true));
        let ws_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(WorkerServiceServer::new(mock_ws))
                .serve_with_incoming(ws_incoming)
                .await;
        });
        let ws_ch = Endpoint::from_shared(format!("http://{ws_addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let worker_client = WorkerServiceClient::new(crate::transport::wrap_unauthenticated_channel(
            ws_ch,
        ))
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let cas_pool = Arc::new(WorkerCasPool::from_single(servers.cas_client));

        // (a) Transient S3 delta upload succeeds.
        let uploader = GrpcOutputUploader {
            cas_pool: Arc::clone(&cas_pool),
            cas: Arc::clone(&cas),
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: Some(BinaryDeltaJobContext {
                job_id: "job-transient".to_string(),
                tenant_id: "tenant-a".to_string(),
                delta_base_digest: Some(base_digest.clone()),
                delta_base_cache: Arc::clone(&delta_base_cache),
                worker_client: Some(worker_client.clone()),
                cpu_budget: 2,
            }),
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };
        uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: target_digest.clone(),
                is_executable: true,
                is_linked_binary: true,
                rel_path: "deps/big_bin".to_string(),
                payload: OutputUploadPayload::File {
                    path: target_path.clone(),
                    size_bytes: target_bytes.len() as u64,
                },
            }])
            .await
            .unwrap();

        let delivery = uploader
            .take_binary_delta()
            .expect("expected transient BinaryDeltaDelivery");
        assert!(delivery.delta_size > crate::proto::MAX_INLINE_DELTA_BYTES as u64);
        assert!(delivery.delta_size <= static_binary_delta_budget(base_size as u64));
        assert!(matches!(
            delivery.payload,
            Some(crate::proto::binary_delta_delivery::Payload::TransientUploaded(true))
        ));

        let reqs = recorded_requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0],
            (
                "job-transient".to_string(),
                delivery.delta_digest.clone(),
                delivery.delta_size,
            )
        );
        let puts = servers.delta_s3_puts.lock().unwrap();
        let (put_content_len, put_body) = puts
            .get(&delivery.delta_digest)
            .expect("expected S3 PUT for transient delta");
        assert_eq!(*put_content_len as u64, delivery.delta_size);
        assert_eq!(put_body.len() as u64, delivery.delta_size);
        assert_eq!(
            blake3::hash(put_body).to_hex().to_string(),
            delivery.delta_digest
        );
        let reconstructed_path = dir.path().join("reconstructed_24m");
        crate::binary_delta::decode_delta_to_file(
            &base_path,
            &base_digest,
            &target_digest,
            target_bytes.len() as u64,
            crate::binary_delta::DeltaSource::Bytes(put_body),
            &crate::binary_delta::DeltaDecodeOptions::default(),
            &reconstructed_path,
        )
        .unwrap();
        assert_eq!(std::fs::read(&reconstructed_path).unwrap(), target_bytes);
        drop(puts);

        // (b) Status::Unimplemented flips binary_delta_presign_supported = false without failing upload.
        unimplemented.store(true, Ordering::Relaxed);
        let uploader_unimpl = GrpcOutputUploader {
            cas_pool: Arc::clone(&cas_pool),
            cas,
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: Some(BinaryDeltaJobContext {
                job_id: "job-transient-unimpl".to_string(),
                tenant_id: "tenant-a".to_string(),
                delta_base_digest: Some(base_digest),
                delta_base_cache,
                worker_client: Some(worker_client),
                cpu_budget: 2,
            }),
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };
        uploader_unimpl
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: target_digest,
                is_executable: true,
                is_linked_binary: true,
                rel_path: "deps/big_bin".to_string(),
                payload: OutputUploadPayload::File {
                    path: target_path,
                    size_bytes: target_bytes.len() as u64,
                },
            }])
            .await
            .unwrap();
        assert!(!cas_pool.binary_delta_presign_supported.load(Ordering::Relaxed));
        let cas_delivery = uploader_unimpl
            .take_binary_delta()
            .expect("Unimplemented presign should fall back to CAS binary delta delivery");
        assert!(matches!(
            cas_delivery.payload,
            Some(crate::proto::binary_delta_delivery::Payload::CasBlobDigest(ref d))
                if d == &cas_delivery.delta_digest
        ));

        ws_task.abort();
        servers.http_task.abort();
        servers.grpc_task.abort();
    }

    #[tokio::test]
    async fn binary_delta_worker_skips_non_linked_binary_and_ratio_gate_abort() {
        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestAndExec,
            32 * 1024 * 1024,
        )
        .unwrap();
        let delta_base_cache =
            crate::worker::delta_base_cache::DeltaBaseCache::open(&cas_dir, 32 * 1024 * 1024)
                .unwrap();

        let size = crate::proto::MIN_BINARY_DELTA_BYTES as usize;
        let base_bytes = make_prng_bytes(size, 0x3344_5566_7788_99aa);
        let base_digest = blake3::hash(&base_bytes).to_hex().to_string();
        let base_path = dir.path().join("base_16m");
        std::fs::write(&base_path, &base_bytes).unwrap();
        drop(
            delta_base_cache
                .ingest_and_pin("", &base_digest, &base_path, size as u64)
                .unwrap()
                .expect("base should ingest"),
        );

        let servers = spawn_delta_test_presigned_servers().await;
        let cas_pool = Arc::new(WorkerCasPool::from_single(servers.cas_client));

        // 1. Non-linked-binary (.rlib / is_linked_binary = false) >= 16 MiB is neither inserted
        //    into DeltaBaseCache nor delta-encoded.
        let mut rlib_bytes = base_bytes;
        rlib_bytes[0..64].fill(0x5A);
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        let rlib_path = dir.path().join("libfoo.rlib");
        std::fs::write(&rlib_path, &rlib_bytes).unwrap();

        let uploader_rlib = GrpcOutputUploader {
            cas_pool: Arc::clone(&cas_pool),
            cas: Arc::clone(&cas),
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: Some(BinaryDeltaJobContext {
                job_id: "job-rlib".to_string(),
                tenant_id: String::new(),
                delta_base_digest: Some(base_digest.clone()),
                delta_base_cache: Arc::clone(&delta_base_cache),
                worker_client: None,
                cpu_budget: 2,
            }),
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };
        uploader_rlib
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: rlib_digest.clone(),
                is_executable: false,
                is_linked_binary: false,
                rel_path: "deps/libfoo.rlib".to_string(),
                payload: OutputUploadPayload::File {
                    path: rlib_path,
                    size_bytes: rlib_bytes.len() as u64,
                },
            }])
            .await
            .unwrap();
        assert!(servers.s3_objects.lock().unwrap().contains_key(&rlib_digest));
        assert!(uploader_rlib.take_binary_delta().is_none());
        assert!(
            delta_base_cache.pin("", &rlib_digest).unwrap().is_none(),
            "non-linked-binary output must not be inserted into DeltaBaseCache"
        );

        // 2. Unrelated incompressible 16 MiB linked binary aborts delta cleanly while upload succeeds.
        let random_target_bytes = make_prng_bytes(size, 0xfedc_ba98_7654_3210);
        let random_target_digest = blake3::hash(&random_target_bytes).to_hex().to_string();
        let random_target_path = dir.path().join("unrelated_bin");
        std::fs::write(&random_target_path, &random_target_bytes).unwrap();

        let uploader_abort = GrpcOutputUploader {
            cas_pool,
            cas,
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: Some(BinaryDeltaJobContext {
                job_id: "job-abort".to_string(),
                tenant_id: String::new(),
                delta_base_digest: Some(base_digest),
                delta_base_cache,
                worker_client: None,
                cpu_budget: 2,
            }),
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };
        uploader_abort
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: random_target_digest.clone(),
                is_executable: true,
                is_linked_binary: true,
                rel_path: "deps/unrelated_bin".to_string(),
                payload: OutputUploadPayload::File {
                    path: random_target_path,
                    size_bytes: random_target_bytes.len() as u64,
                },
            }])
            .await
            .unwrap();
        assert!(
            servers
                .s3_objects
                .lock()
                .unwrap()
                .contains_key(&random_target_digest)
        );
        assert!(uploader_abort.take_binary_delta().is_none());

        // 3. passes_binary_delta_delivery_gate checks with Some(full_zstd) and None.
        let target_16m = crate::proto::MIN_BINARY_DELTA_BYTES;
        let budget_16m = static_binary_delta_budget(target_16m);
        assert_eq!(budget_16m, target_16m / 4);
        assert!(!passes_binary_delta_delivery_gate(0, target_16m, None));
        assert!(passes_binary_delta_delivery_gate(budget_16m, target_16m, None));
        assert!(!passes_binary_delta_delivery_gate(
            budget_16m + 1,
            target_16m,
            None
        ));
        assert!(passes_binary_delta_delivery_gate(
            budget_16m,
            target_16m,
            Some(budget_16m * 2)
        ));
        assert!(!passes_binary_delta_delivery_gate(
            budget_16m,
            target_16m,
            Some(budget_16m * 2 - 2)
        ));
        let target_4g = 4 * 1024 * 1024 * 1024u64;
        assert_eq!(
            static_binary_delta_budget(target_4g),
            crate::proto::MAX_DELTA_PAYLOAD_BYTES
        );
        assert!(passes_binary_delta_delivery_gate(
            crate::proto::MAX_DELTA_PAYLOAD_BYTES,
            target_4g,
            None
        ));
        assert!(!passes_binary_delta_delivery_gate(
            crate::proto::MAX_DELTA_PAYLOAD_BYTES + 1,
            target_4g,
            None
        ));

        servers.http_task.abort();
        servers.grpc_task.abort();
    }

    #[tokio::test]
    async fn binary_delta_worker_live_upload_rename_does_not_race_delta_encode() {
        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join("staging").join(UPLOAD_STAGING_DIR_NAME);
        let cas_dir = dir.path().join("local-cas");
        let local_cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let delta_base_cache =
            crate::worker::delta_base_cache::DeltaBaseCache::open(&cas_dir, 32 * 1024 * 1024)
                .unwrap();

        let size = crate::proto::MIN_BINARY_DELTA_BYTES as usize;
        let base_bytes = make_prng_bytes(size, 0x5566_7788_99aa_bbcc);
        let base_digest = blake3::hash(&base_bytes).to_hex().to_string();
        let base_path = dir.path().join("base_live");
        std::fs::write(&base_path, &base_bytes).unwrap();
        drop(
            delta_base_cache
                .ingest_and_pin("", &base_digest, &base_path, size as u64)
                .unwrap()
                .expect("base should ingest"),
        );

        let mut target_bytes = base_bytes;
        let patch = make_prng_bytes(8192, 0x1357_2468_ace0_bdf1);
        target_bytes[2 * 1024 * 1024..2 * 1024 * 1024 + patch.len()].copy_from_slice(&patch);
        let target_digest = blake3::hash(&target_bytes).to_hex().to_string();
        let src_path = dir.path().join("live_linked_bin");
        std::fs::write(&src_path, &target_bytes).unwrap();

        let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
        let mock_cas = MockLiveCas::new(MockLiveUploadMode::AcceptWithCommitGate(gate_rx));
        let (client, server_task) = spawn_mock_live_cas(mock_cas.clone()).await;

        let cas_pool = Arc::new(WorkerCasPool::from_single(client));
        let supervisor = Arc::new(BackgroundUploadSupervisor::new(staging_dir));
        supervisor.set_force_rename(true);

        let uploader = GrpcOutputUploader {
            cas_pool,
            cas: Arc::clone(&local_cas),
            bg_uploads: Some(Arc::clone(&supervisor)),
            allow_overlapped_upload: true,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: Some(Arc::clone(&local_cas)),
            binary_delta_ctx: Some(BinaryDeltaJobContext {
                job_id: "job-live-rename".to_string(),
                tenant_id: String::new(),
                delta_base_digest: Some(base_digest.clone()),
                delta_base_cache: Arc::clone(&delta_base_cache),
                worker_client: None,
                cpu_budget: 2,
            }),
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        uploader
            .upload_blob_entries_live(vec![OutputUploadEntry {
                digest: target_digest.clone(),
                is_executable: true,
                is_linked_binary: true,
                rel_path: "deps/live_linked_bin".to_string(),
                payload: OutputUploadPayload::File {
                    path: src_path.clone(),
                    size_bytes: target_bytes.len() as u64,
                },
            }])
            .await
            .unwrap();

        assert!(
            !src_path.exists(),
            "force_rename must move src_path away into staging"
        );
        assert_eq!(
            local_cas
                .read_bytes(&CasBlobKey::new(&target_digest, true))
                .unwrap(),
            target_bytes
        );

        let delivery = uploader
            .take_binary_delta()
            .expect("expected inline delta without rename/chmod race");
        let inline_bytes = match delivery.payload {
            Some(crate::proto::binary_delta_delivery::Payload::InlineBytes(bytes)) => bytes,
            other => panic!("expected InlineBytes payload, got {other:?}"),
        };
        let reconstructed_path = dir.path().join("reconstructed_live");
        crate::binary_delta::decode_delta_to_file(
            &base_path,
            &base_digest,
            &target_digest,
            target_bytes.len() as u64,
            crate::binary_delta::DeltaSource::Bytes(&inline_bytes),
            &crate::binary_delta::DeltaDecodeOptions::default(),
            &reconstructed_path,
        )
        .unwrap();
        assert_eq!(std::fs::read(&reconstructed_path).unwrap(), target_bytes);

        gate_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while supervisor.staged_bytes() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("background live upload did not drain in time");
        assert_eq!(mock_cas.live_uploads.lock().unwrap().len(), 1);

        supervisor.shutdown().await;
        server_task.abort();
    }

    #[tokio::test]
    async fn grpc_output_uploader_pins_large_rlib_for_proactive_prewarm() {
        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let rlib_cache =
            crate::worker::rlib_unpack::RlibUnpackCache::open(&cas_dir, 32 * 1024 * 1024).unwrap();
        let prewarmer =
            crate::worker::rlib_unpack::ProactiveRlibPrewarmer::new_with_workers(rlib_cache, 0);

        let (_gate_tx, gate_rx) = tokio::sync::watch::channel(true);
        let mock_cas = MockLiveCas::new(MockLiveUploadMode::AcceptWithCommitGate(gate_rx));
        let (client, server_task) = spawn_mock_live_cas(mock_cas).await;
        let cas_pool = Arc::new(WorkerCasPool::from_single(client));

        let uploader = GrpcOutputUploader {
            cas_pool,
            cas: Arc::clone(&cas),
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: None,
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: Some(ProactiveRlibUploadContext {
                extract_embedded_llvmbc: true,
                llvm_major: 23,
                local_clang_bin: None,
                min_bytes: 16,
                prewarmer: Arc::clone(&prewarmer),
            }),
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        let big_rlib_bytes = vec![0xAAu8; 32];
        let big_rlib_digest = blake3::hash(&big_rlib_bytes).to_hex().to_string();
        let big_rlib_path = dir.path().join("libbig.rlib");
        std::fs::write(&big_rlib_path, &big_rlib_bytes).unwrap();

        let small_rlib_bytes = vec![0xBBu8; 8];
        let small_rlib_digest = blake3::hash(&small_rlib_bytes).to_hex().to_string();
        let small_rlib_path = dir.path().join("libsmall.rlib");
        std::fs::write(&small_rlib_path, &small_rlib_bytes).unwrap();

        let rmeta_bytes = vec![0xCCu8; 32];
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();
        let rmeta_path = dir.path().join("libbig.rmeta");
        std::fs::write(&rmeta_path, &rmeta_bytes).unwrap();

        let linked_bytes = vec![0xDDu8; 32];
        let linked_digest = blake3::hash(&linked_bytes).to_hex().to_string();
        let linked_path = dir.path().join("linked.rlib");
        std::fs::write(&linked_path, &linked_bytes).unwrap();

        uploader
            .upload_blob_entries(vec![
                OutputUploadEntry {
                    digest: big_rlib_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: "deps/libbig.rlib".to_string(),
                    payload: OutputUploadPayload::File {
                        path: big_rlib_path,
                        size_bytes: big_rlib_bytes.len() as u64,
                    },
                },
                OutputUploadEntry {
                    digest: small_rlib_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: "deps/libsmall.rlib".to_string(),
                    payload: OutputUploadPayload::File {
                        path: small_rlib_path,
                        size_bytes: small_rlib_bytes.len() as u64,
                    },
                },
                OutputUploadEntry {
                    digest: rmeta_digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: "deps/libbig.rmeta".to_string(),
                    payload: OutputUploadPayload::File {
                        path: rmeta_path,
                        size_bytes: rmeta_bytes.len() as u64,
                    },
                },
                OutputUploadEntry {
                    digest: linked_digest.clone(),
                    is_executable: true,
                    is_linked_binary: true,
                    rel_path: "deps/linked.rlib".to_string(),
                    payload: OutputUploadPayload::File {
                        path: linked_path,
                        size_bytes: linked_bytes.len() as u64,
                    },
                },
            ])
            .await
            .unwrap();

        let (ctx, pinned) = uploader
            .take_produced_rlibs_for_prewarm()
            .expect("expected large non-linked .rlib to be pinned for proactive prewarm");
        assert!(ctx.extract_embedded_llvmbc);
        assert_eq!(ctx.llvm_major, 23);
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].2, big_rlib_digest);
        assert!(pinned[0].1.is_file());
        assert_eq!(
            cas.read_bytes(&CasBlobKey::new(&big_rlib_digest, false))
                .unwrap(),
            big_rlib_bytes
        );
        assert!(cas.read_bytes(&CasBlobKey::new(&small_rlib_digest, false)).is_err());
        assert!(cas.read_bytes(&CasBlobKey::new(&rmeta_digest, false)).is_err());
        assert!(cas.read_bytes(&CasBlobKey::new(&linked_digest, true)).is_err());
        assert!(
            uploader.take_produced_rlibs_for_prewarm().is_none(),
            "second take_produced_rlibs_for_prewarm call must be drained"
        );

        drop(pinned);
        prewarmer.shutdown();
        server_task.abort();
    }

    #[tokio::test]
    async fn binary_delta_worker_uses_recorded_subtree_cvs_and_emits_v3_on_shift() {
        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestAndExec,
            128 * 1024 * 1024,
        )
        .unwrap();
        let delta_base_cache =
            crate::worker::delta_base_cache::DeltaBaseCache::open(&cas_dir, 128 * 1024 * 1024)
                .unwrap();
        assert!(delta_base_cache.is_enabled());

        let base_size = 34 * 1024 * 1024;
        let base_bytes = make_prng_bytes(base_size, 0x55aa_1122_3344_7788);
        let base_path = dir.path().join("base_34m");
        std::fs::write(&base_path, &base_bytes).unwrap();
        let base_file = std::fs::File::open(&base_path).unwrap();
        let (base_hash, base_cvs) = crate::binary_delta::hash_file_parallel_pread_with_subtrees(
            &base_file,
            base_size as u64,
            4,
        )
        .unwrap();
        let base_digest = base_hash.to_hex().to_string();
        assert_eq!(base_cvs.len(), 3);

        let servers = spawn_delta_test_presigned_servers().await;
        let cas_pool = Arc::new(WorkerCasPool::from_single(servers.cas_client));
        let uploader = GrpcOutputUploader {
            cas_pool,
            cas,
            bg_uploads: None,
            allow_overlapped_upload: false,
            conditional_overlapped_upload_cap: None,
            local_cas_for_direct_fetch: None,
            binary_delta_ctx: Some(BinaryDeltaJobContext {
                job_id: "job-subtrees-v3".to_string(),
                tenant_id: String::new(),
                delta_base_digest: Some(base_digest.clone()),
                delta_base_cache: Arc::clone(&delta_base_cache),
                worker_client: None,
                cpu_budget: 2,
            }),
            produced_binary_delta: std::sync::Mutex::new(None),
            proactive_rlib_ctx: None,
            produced_rlibs_for_prewarm: std::sync::Mutex::new(Vec::new()),
        };

        uploader.record_large_output_subtree_cvs(&base_digest, Arc::from(base_cvs));
        let initial_pin = delta_base_cache
            .ingest_and_pin("", &base_digest, &base_path, base_size as u64)
            .unwrap()
            .expect("base should ingest");
        assert!(initial_pin.subtree_cvs().is_some());
        drop(initial_pin);

        // 1. In-place 1-line edit in stripe 1 -> SHDCBD02 using cached subtree CVs.
        let mut target_bytes = base_bytes.clone();
        let patch = make_prng_bytes(4096, 0xfeed_face_cafe_beef);
        target_bytes[17 * 1024 * 1024..17 * 1024 * 1024 + patch.len()].copy_from_slice(&patch);
        let target_path = dir.path().join("target_34m");
        std::fs::write(&target_path, &target_bytes).unwrap();
        let target_file = std::fs::File::open(&target_path).unwrap();
        let (target_hash, target_cvs) =
            crate::binary_delta::hash_file_parallel_pread_with_subtrees(
                &target_file,
                target_bytes.len() as u64,
                4,
            )
            .unwrap();
        let target_digest = target_hash.to_hex().to_string();
        assert_eq!(target_cvs.len(), 3);

        uploader.record_large_output_subtree_cvs(&target_digest, Arc::from(target_cvs));
        uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: target_digest.clone(),
                is_executable: true,
                is_linked_binary: true,
                rel_path: "deps/app_bin".to_string(),
                payload: OutputUploadPayload::File {
                    path: target_path,
                    size_bytes: target_bytes.len() as u64,
                },
            }])
            .await
            .unwrap();

        let target_pin = delta_base_cache
            .pin("", &target_digest)
            .unwrap()
            .expect("target should be cached in DeltaBaseCache");
        assert!(target_pin.subtree_cvs().is_some());
        drop(target_pin);

        let delivery_v2 = uploader
            .take_binary_delta()
            .expect("expected inline BinaryDeltaDelivery for in-place edit");
        let inline_v2 = match delivery_v2.payload {
            Some(crate::proto::binary_delta_delivery::Payload::InlineBytes(bytes)) => bytes,
            other => panic!("expected InlineBytes payload, got {other:?}"),
        };
        assert!(inline_v2.starts_with(crate::binary_delta::DELTA_MAGIC_V2));

        let reconstructed_v2 = dir.path().join("reconstructed_v2");
        crate::binary_delta::decode_delta_to_file(
            &base_path,
            &base_digest,
            &target_digest,
            target_bytes.len() as u64,
            crate::binary_delta::DeltaSource::Bytes(&inline_v2),
            &crate::binary_delta::DeltaDecodeOptions::default(),
            &reconstructed_v2,
        )
        .unwrap();
        assert_eq!(std::fs::read(&reconstructed_v2).unwrap(), target_bytes);

        // 2. Shifted target (+8 KiB inserted at offset 100 KiB of base) -> SHDCBD03.
        let insert_off = 100 * 1024;
        let insert_bytes = make_prng_bytes(8 * 1024, 0x9988_7766_5544_3322);
        let mut shifted_bytes = Vec::with_capacity(base_bytes.len() + insert_bytes.len());
        shifted_bytes.extend_from_slice(&base_bytes[..insert_off]);
        shifted_bytes.extend_from_slice(&insert_bytes);
        shifted_bytes.extend_from_slice(&base_bytes[insert_off..]);
        let shifted_path = dir.path().join("shifted_target");
        std::fs::write(&shifted_path, &shifted_bytes).unwrap();
        let shifted_file = std::fs::File::open(&shifted_path).unwrap();
        let (shifted_hash, shifted_cvs) =
            crate::binary_delta::hash_file_parallel_pread_with_subtrees(
                &shifted_file,
                shifted_bytes.len() as u64,
                4,
            )
            .unwrap();
        let shifted_digest = shifted_hash.to_hex().to_string();

        uploader.record_large_output_subtree_cvs(&shifted_digest, Arc::from(shifted_cvs));
        uploader
            .upload_blob_entries(vec![OutputUploadEntry {
                digest: shifted_digest.clone(),
                is_executable: true,
                is_linked_binary: true,
                rel_path: "deps/app_bin".to_string(),
                payload: OutputUploadPayload::File {
                    path: shifted_path,
                    size_bytes: shifted_bytes.len() as u64,
                },
            }])
            .await
            .unwrap();

        let delivery_v3 = uploader
            .take_binary_delta()
            .expect("expected inline BinaryDeltaDelivery for shifted edit");
        let inline_v3 = match delivery_v3.payload {
            Some(crate::proto::binary_delta_delivery::Payload::InlineBytes(bytes)) => bytes,
            other => panic!("expected InlineBytes payload, got {other:?}"),
        };
        assert!(inline_v3.starts_with(crate::binary_delta::DELTA_MAGIC_V3));

        let reconstructed_v3 = dir.path().join("reconstructed_v3");
        crate::binary_delta::decode_delta_to_file(
            &base_path,
            &base_digest,
            &shifted_digest,
            shifted_bytes.len() as u64,
            crate::binary_delta::DeltaSource::Bytes(&inline_v3),
            &crate::binary_delta::DeltaDecodeOptions::default(),
            &reconstructed_v3,
        )
        .unwrap();
        assert_eq!(std::fs::read(&reconstructed_v3).unwrap(), shifted_bytes);

        servers.http_task.abort();
        servers.grpc_task.abort();
    }
}
