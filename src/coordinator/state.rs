use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, mpsc, oneshot};
use tonic::Status;
use uuid::Uuid;

use crate::action_cache::ActionCache;
use crate::action_key::{request_needs_glibc, request_requires_host_abi};
use crate::cas::{CasKeyMode, CasStore, HotChunkCache};
use crate::config::{Config, CoordinatorConfig};
use crate::proto::{
    ActionResult, CancelJob, ClusterStatus, CoordinatorToWorker, ExecuteRequest, GlibcVersion,
    InlineBlob, JobPipelinedMetadata, ShardCompileError, ShardCompleted, ToolchainInfo,
    WorkerHeartbeat, WorkerRegister, WorkerSummary, coordinator_to_worker,
};

const AUTO_INSTALL_COOLDOWN: Duration = Duration::from_secs(300);
const MAX_PIPELINED_EVENTS_PER_JOB: u8 = 8;
const LOCAL_FIRST_RATIO: f64 = 0.75;
const DEFAULT_JOB_DURATION_REF_MS: f64 = 1_500.0;
const SHARDED_JOB_DURATION_REF_MS: f64 = 2_000.0;

#[derive(Debug)]
pub enum JobEvent {
    PipelinedMetadata(JobPipelinedMetadata),
    Completed {
        result: ActionResult,
        inline_outputs: Vec<InlineBlob>,
        duration_ms: u64,
    },
    ShardCompleted(ShardCompleted),
    ShardCompileError(ShardCompileError),
    Failed(String),
}

#[derive(Debug)]
pub struct AssignedJob {
    pub job_id: String,
    pub worker_id: String,
    pub worker_tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    pub event_rx: mpsc::UnboundedReceiver<JobEvent>,
    pub is_slow_spillover: bool,
}

#[derive(Debug)]
pub struct AssignedShard {
    pub shard_index: u32,
    pub job_id: String,
    pub worker_id: String,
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

pub fn effective_shard_speedup(k: usize) -> f64 {
    const FRONTEND_FRACTION: f64 = 0.20;
    1.0 / (FRONTEND_FRACTION + (1.0 - FRONTEND_FRACTION) / (k as f64))
}

#[derive(Debug)]
pub enum AssignDecision {
    Assigned(AssignedJob),
    PreferLocal(String),
    Busy,
    NoEligibleWorker {
        auto_install_targets: Vec<mpsc::Sender<Result<CoordinatorToWorker, Status>>>,
    },
}

#[derive(Debug)]
struct WorkerSessionEntry {
    worker_id: String,
    session_id: u64,
    cpu_cores: u32,
    max_concurrent_jobs: u32,
    toolchains: Vec<ToolchainInfo>,
    glibc_version: Option<GlibcVersion>,
    active_jobs: HashSet<String>,
    last_speed_score: f64,
    last_rtt_ms: f64,
    job_ms_ewma: Option<f64>,
    throughput_factor: f64,
    has_calibrated_speed: bool,
    auto_install_toolchains: bool,
    last_heartbeat: Instant,
    tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

#[derive(Debug)]
struct InFlightJob {
    worker_id: String,
    session_id: u64,
    event_tx: mpsc::UnboundedSender<JobEvent>,
    pipelined_sent: u8,
    is_sharded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct WaiterPriorityKey {
    rev_est_ms: std::cmp::Reverse<u64>,
    seq: u64,
}

#[derive(Debug)]
struct QueuedWaiter {
    rustc_release: String,
    rustc_commit_hash: String,
    host_triple: String,
    llvm_version: String,
    target_triple: String,
    client_glibc: Option<GlibcVersion>,
    needs_glibc: bool,
    requires_host_abi: bool,
    exclude_worker_id: Option<String>,
    notify: Arc<Notify>,
    woken: bool,
}

#[derive(Debug)]
pub struct QueueWaiterGuard {
    state: Arc<CoordinatorState>,
    key: WaiterPriorityKey,
    notify: Arc<Notify>,
}

impl QueueWaiterGuard {
    pub fn notified_owned(&self) -> tokio::sync::futures::OwnedNotified {
        Arc::clone(&self.notify).notified_owned()
    }
}

impl Drop for QueueWaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.state.inner.lock()
            && let Some(removed) = inner.wait_queue.remove(&self.key)
            && removed.woken
        {
            wake_eligible_waiters_locked(&mut inner);
        }
    }
}

#[derive(Debug, Default)]
struct RegistryInner {
    workers: HashMap<String, WorkerSessionEntry>,
    in_flight_jobs: HashMap<String, InFlightJob>,
    auto_install_history: HashMap<(String, String, String), Instant>,
    cluster_job_ms_ewma: Option<f64>,
    wait_queue: BTreeMap<WaiterPriorityKey, QueuedWaiter>,
    next_waiter_seq: u64,
}

#[derive(Debug)]
pub struct CoordinatorState {
    pub cas: Arc<CasStore>,
    pub hot_cache: Arc<HotChunkCache>,
    pub action_cache: Arc<ActionCache>,
    pub config: CoordinatorConfig,
    inner: Mutex<RegistryInner>,
    action_cache_hits: AtomicU64,
    action_cache_misses: AtomicU64,
    next_session_id: AtomicU64,
}

impl CoordinatorState {
    pub fn new(
        cas: Arc<CasStore>,
        action_cache: Arc<ActionCache>,
        config: CoordinatorConfig,
    ) -> Arc<Self> {
        let hot_cache = HotChunkCache::new(config.hot_cache_max_bytes);
        Arc::new(Self {
            cas,
            hot_cache,
            action_cache,
            config,
            inner: Mutex::new(RegistryInner::default()),
            action_cache_hits: AtomicU64::new(0),
            action_cache_misses: AtomicU64::new(0),
            next_session_id: AtomicU64::new(1),
        })
    }

    pub fn open(config: &Config) -> anyhow::Result<Arc<Self>> {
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
        Ok(Self::new(cas, action_cache, config.coordinator.clone()))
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

    pub fn queued_waiter_count(&self) -> usize {
        self.inner
            .lock()
            .expect("coordinator state mutex poisoned")
            .wait_queue
            .len()
    }

    pub fn register_queue_waiter(
        self: &Arc<Self>,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
    ) -> QueueWaiterGuard {
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);
        let notify = Arc::new(Notify::new());
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let seq = inner.next_waiter_seq;
        inner.next_waiter_seq = inner.next_waiter_seq.wrapping_add(1);
        let key = WaiterPriorityKey {
            rev_est_ms: std::cmp::Reverse(req.estimated_duration_ms),
            seq,
        };
        inner.wait_queue.insert(
            key,
            QueuedWaiter {
                rustc_release: req.rustc_release.clone(),
                rustc_commit_hash: req.rustc_commit_hash.clone(),
                host_triple: req.host_triple.clone(),
                llvm_version: req.llvm_version.clone(),
                target_triple: req.target_triple.clone(),
                client_glibc: req.client_glibc,
                needs_glibc,
                requires_host_abi,
                exclude_worker_id: exclude_worker_id.map(str::to_string),
                notify: Arc::clone(&notify),
                woken: false,
            },
        );
        QueueWaiterGuard {
            state: Arc::clone(self),
            key,
            notify,
        }
    }

    pub fn register_worker(
        &self,
        session_id: u64,
        reg: WorkerRegister,
        tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
        shutdown_tx: oneshot::Sender<()>,
    ) {
        let initial_speed = if reg.speed_score.is_finite() && reg.speed_score > 0.0 {
            reg.speed_score
        } else {
            1.0
        };
        let has_calibrated_speed = reg.speed_score.is_finite() && reg.speed_score > 0.0;
        let last_rtt_ms = if reg.rtt_ms.is_finite() && reg.rtt_ms > 0.0 {
            reg.rtt_ms
        } else {
            0.0
        };
        let (orphaned_senders, old_shutdown_tx) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            inner
                .auto_install_history
                .retain(|(wid, _, _), _| wid != &reg.worker_id);
            let new_entry = WorkerSessionEntry {
                worker_id: reg.worker_id.clone(),
                session_id,
                cpu_cores: reg.cpu_cores,
                max_concurrent_jobs: reg.max_concurrent_jobs.max(1),
                toolchains: reg.toolchains,
                glibc_version: reg.glibc_version,
                active_jobs: HashSet::new(),
                last_speed_score: initial_speed,
                last_rtt_ms,
                job_ms_ewma: None,
                throughput_factor: 1.0,
                has_calibrated_speed,
                auto_install_toolchains: reg.auto_install_toolchains,
                last_heartbeat: Instant::now(),
                tx,
                shutdown_tx: Some(shutdown_tx),
            };
            let old_entry = inner.workers.insert(reg.worker_id, new_entry);
            let mut senders = Vec::new();
            let mut old_shutdown = None;
            if let Some(mut old) = old_entry {
                old_shutdown = old.shutdown_tx.take();
                for job_id in old.active_jobs {
                    if let Some(existing) = inner.in_flight_jobs.get(&job_id)
                        && existing.session_id == old.session_id
                        && let Some(job) = inner.in_flight_jobs.remove(&job_id)
                    {
                        senders.push(job.event_tx);
                    }
                }
                recompute_throughput_factors(&mut inner);
            }
            wake_eligible_waiters_locked(&mut inner);
            (senders, old_shutdown)
        };

        if let Some(old_tx) = old_shutdown_tx {
            let _ = old_tx.send(());
        }
        for event_tx in orphaned_senders {
            let _ = event_tx.send(JobEvent::Failed("worker session replaced".to_string()));
        }
    }

    pub fn unregister_worker_session(&self, worker_id: &str, session_id: u64) {
        let orphaned_senders = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let is_owner = inner
                .workers
                .get(worker_id)
                .is_some_and(|w| w.session_id == session_id);
            if !is_owner {
                return;
            }
            let old = inner.workers.remove(worker_id).expect("checked above");
            recompute_throughput_factors(&mut inner);
            inner
                .auto_install_history
                .retain(|(wid, _, _), _| wid != worker_id);
            let mut senders = Vec::new();
            for job_id in old.active_jobs {
                if let Some(existing) = inner.in_flight_jobs.get(&job_id)
                    && existing.session_id == session_id
                    && let Some(job) = inner.in_flight_jobs.remove(&job_id)
                {
                    senders.push(job.event_tx);
                }
            }
            wake_eligible_waiters_locked(&mut inner);
            senders
        };

        for event_tx in orphaned_senders {
            let _ = event_tx.send(JobEvent::Failed("worker disconnected".to_string()));
        }
    }

    pub fn update_heartbeat(&self, worker_id: &str, session_id: u64, hb: WorkerHeartbeat) {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if let Some(worker) = inner.workers.get_mut(worker_id)
            && worker.session_id == session_id
        {
            worker.last_heartbeat = Instant::now();
            if hb.speed_score.is_finite() && hb.speed_score > 0.0 {
                worker.last_speed_score = hb.speed_score;
            }
            if hb.rtt_ms.is_finite() && hb.rtt_ms > 0.0 {
                worker.last_rtt_ms = hb.rtt_ms;
            }
        }
    }

    pub fn touch_worker_liveness(&self, worker_id: &str, session_id: u64) {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if let Some(worker) = inner.workers.get_mut(worker_id)
            && worker.session_id == session_id
        {
            worker.last_heartbeat = Instant::now();
        }
    }

    pub fn update_toolchains(
        &self,
        worker_id: &str,
        session_id: u64,
        toolchains: Vec<ToolchainInfo>,
    ) {
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if let Some(worker) = inner.workers.get_mut(worker_id)
            && worker.session_id == session_id
        {
            worker.toolchains = toolchains;
            worker.last_heartbeat = Instant::now();
            wake_eligible_waiters_locked(&mut inner);
        }
    }

    pub fn expire_stale_workers(&self, now: Instant) -> Vec<String> {
        let lease_ttl = Duration::from_secs(self.config.lease_ttl_secs.max(1));
        let (evicted_ids, shutdown_txs, orphaned_senders) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let expired_ids: Vec<String> = inner
                .workers
                .iter()
                .filter(|(_, w)| now.saturating_duration_since(w.last_heartbeat) >= lease_ttl)
                .map(|(id, _)| id.clone())
                .collect();

            let mut shutdown_txs = Vec::new();
            let mut senders = Vec::new();
            for worker_id in &expired_ids {
                if let Some(mut old) = inner.workers.remove(worker_id) {
                    if let Some(stx) = old.shutdown_tx.take() {
                        shutdown_txs.push(stx);
                    }
                    for job_id in old.active_jobs {
                        if let Some(existing) = inner.in_flight_jobs.get(&job_id)
                            && existing.session_id == old.session_id
                            && let Some(job) = inner.in_flight_jobs.remove(&job_id)
                        {
                            senders.push(job.event_tx);
                        }
                    }
                    inner
                        .auto_install_history
                        .retain(|(wid, _, _), _| wid != worker_id);
                }
            }
            if !expired_ids.is_empty() {
                recompute_throughput_factors(&mut inner);
                wake_eligible_waiters_locked(&mut inner);
            }
            (expired_ids, shutdown_txs, senders)
        };

        for stx in shutdown_txs {
            let _ = stx.send(());
        }
        for event_tx in orphaned_senders {
            let _ = event_tx.send(JobEvent::Failed(
                "worker heartbeat lease expired".to_string(),
            ));
        }
        evicted_ids
    }

    pub fn try_assign_job(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
    ) -> AssignDecision {
        self.try_assign_job_for_waiter(req, exclude_worker_id, None)
    }

    pub fn try_assign_job_for_waiter(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        waiter_guard: Option<&QueueWaiterGuard>,
    ) -> AssignDecision {
        if req.rustc_commit_hash == "unknown" || req.rustc_commit_hash.is_empty() {
            return AssignDecision::NoEligibleWorker {
                auto_install_targets: Vec::new(),
            };
        }
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);

        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let mut has_busy_match = false;
        let mut free_candidates: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                exclude_worker_id.is_none_or(|ex| w.worker_id != ex)
                    && matches_requirements(w, req, needs_glibc, requires_host_abi, false)
            })
            .filter(|w| {
                has_busy_match = true;
                w.active_jobs.len() < w.max_concurrent_jobs as usize
            })
            .collect();

        if !inner.wait_queue.is_empty() && !free_candidates.is_empty() {
            let mut free_workers = sorted_free_workers(&inner);
            let req_rev_est = std::cmp::Reverse(req.estimated_duration_ms);
            for (k, w) in &inner.wait_queue {
                let is_higher = match waiter_guard {
                    Some(g) => *k < g.key,
                    None => k.rev_est_ms <= req_rev_est,
                };
                if !is_higher {
                    break;
                }
                if let Some((_, free)) = free_workers.iter_mut().find(|(id, free)| {
                    *free > 0
                        && inner
                            .workers
                            .get(id)
                            .is_some_and(|worker| waiter_matches_worker(w, worker))
                }) {
                    *free -= 1;
                }
            }
            let avail: HashSet<&str> = free_workers
                .iter()
                .filter(|(_, free)| *free > 0)
                .map(|(id, _)| id.as_str())
                .collect();
            free_candidates.retain(|w| avail.contains(w.worker_id.as_str()));

            if free_candidates.is_empty() {
                drop(free_workers);
                if let Some(g) = waiter_guard
                    && let Some(w) = inner.wait_queue.get_mut(&g.key)
                {
                    w.woken = false;
                }
                wake_eligible_waiters_locked(&mut inner);
                return AssignDecision::Busy;
            }
        }

        let job_ref_ms = if req.estimated_duration_ms > 0 {
            req.estimated_duration_ms as f64
        } else {
            DEFAULT_JOB_DURATION_REF_MS
        };

        let pick_best = |list: &[&WorkerSessionEntry]| -> Option<String> {
            list.iter()
                .copied()
                .max_by(|a, b| {
                    let (wa, fa) = worker_weight_for(a, job_ref_ms);
                    let (wb, fb) = worker_weight_for(b, job_ref_ms);
                    wa.total_cmp(&wb)
                        .then_with(|| fa.cmp(&fb))
                        .then_with(|| b.worker_id.cmp(&a.worker_id))
                })
                .map(|w| w.worker_id.clone())
        };

        if !free_candidates.is_empty() {
            enum CandidateOutcome {
                Assign(String),
                PreferLocal(String),
            }

            let outcome = if req.local_idle_slots > 0
                && req.local_speed_score.is_finite()
                && req.local_speed_score > 0.0
            {
                let threshold = req.local_speed_score * LOCAL_FIRST_RATIO;
                let fast_enough: Vec<&WorkerSessionEntry> = free_candidates
                    .iter()
                    .copied()
                    .filter(|w| {
                        (!w.has_calibrated_speed
                            || worker_effective_cpu_speed_for(w, job_ref_ms) >= threshold)
                            && (req.estimated_duration_ms == 0
                                || !w.has_calibrated_speed
                                || w.last_rtt_ms <= 0.0
                                || (req.estimated_duration_ms as f64) >= 2.0 * w.last_rtt_ms)
                    })
                    .collect();
                if !fast_enough.is_empty() {
                    CandidateOutcome::Assign(pick_best(&fast_enough).expect("fast_enough non-empty"))
                } else {
                    let best_id = pick_best(&free_candidates).expect("free_candidates non-empty");
                    let chosen = inner.workers.get(&best_id).expect("chosen worker exists");
                    let speed_ok = !chosen.has_calibrated_speed
                        || worker_effective_cpu_speed_for(chosen, job_ref_ms) >= threshold;
                    if speed_ok
                        && req.estimated_duration_ms > 0
                        && chosen.has_calibrated_speed
                        && chosen.last_rtt_ms > 0.0
                        && (req.estimated_duration_ms as f64) < 2.0 * chosen.last_rtt_ms
                    {
                        CandidateOutcome::PreferLocal(format!(
                            "local cores idle and short crate (est_ms={} < 2 * rtt_ms={:.1}ms on {})",
                            req.estimated_duration_ms,
                            chosen.last_rtt_ms,
                            chosen.worker_id,
                        ))
                    } else {
                        CandidateOutcome::PreferLocal(format!(
                            "local cores idle and faster (local={:.2} vs remote {} effective={:.2}, rtt={:.1}ms)",
                            req.local_speed_score,
                            chosen.worker_id,
                            worker_effective_cpu_speed_for(chosen, job_ref_ms),
                            chosen.last_rtt_ms,
                        ))
                    }
                }
            } else {
                CandidateOutcome::Assign(pick_best(&free_candidates).expect("free_candidates non-empty"))
            };

            let chosen_id = match outcome {
                CandidateOutcome::PreferLocal(reason) => {
                    remove_waiter_and_maybe_wake(&mut inner, waiter_guard);
                    return AssignDecision::PreferLocal(reason);
                }
                CandidateOutcome::Assign(id) => id,
            };

            let job_id = Uuid::new_v4().to_string();
            let (event_tx, event_rx) = mpsc::unbounded_channel();
            let worker = inner.workers.get_mut(&chosen_id).expect("chosen worker exists");
            let is_slow_spillover = req.local_speed_score.is_finite()
                && req.local_speed_score > 0.0
                && worker.has_calibrated_speed
                && worker_effective_cpu_speed_for(worker, job_ref_ms)
                    < req.local_speed_score * LOCAL_FIRST_RATIO;
            worker.active_jobs.insert(job_id.clone());
            let worker_id = worker.worker_id.clone();
            let session_id = worker.session_id;
            let worker_tx = worker.tx.clone();
            inner.in_flight_jobs.insert(
                job_id.clone(),
                InFlightJob {
                    worker_id: worker_id.clone(),
                    session_id,
                    event_tx,
                    pipelined_sent: 0,
                    is_sharded: false,
                },
            );
            remove_waiter_and_maybe_wake(&mut inner, waiter_guard);
            return AssignDecision::Assigned(AssignedJob {
                job_id,
                worker_id,
                worker_tx,
                event_rx,
                is_slow_spillover,
            });
        }

        if has_busy_match {
            if let Some(g) = waiter_guard
                && let Some(w) = inner.wait_queue.get_mut(&g.key)
            {
                let was_woken = w.woken;
                w.woken = false;
                if was_woken && !inner.wait_queue.is_empty() {
                    wake_eligible_waiters_locked(&mut inner);
                }
            }
            return AssignDecision::Busy;
        }

        remove_waiter_and_maybe_wake(&mut inner, waiter_guard);

        let mut auto_install_targets = Vec::new();
        if exclude_worker_id.is_none() {
            let now = Instant::now();
            let RegistryInner {
                workers,
                auto_install_history,
                ..
            } = &mut *inner;
            auto_install_history
                .retain(|_, ts| now.saturating_duration_since(*ts) < AUTO_INSTALL_COOLDOWN);
            for w in workers.values() {
                if !w.auto_install_toolchains {
                    continue;
                }
                if needs_glibc && !glibc_at_least(w.glibc_version.as_ref(), req.client_glibc.as_ref()) {
                    continue;
                }
                if requires_host_abi
                    && !w.toolchains.is_empty()
                    && !w.toolchains.iter().any(|tc| tc.host_triple == req.host_triple)
                {
                    continue;
                }
                let key = (
                    w.worker_id.clone(),
                    req.rustc_commit_hash.clone(),
                    req.target_triple.clone(),
                );
                if let Entry::Vacant(e) = auto_install_history.entry(key) {
                    e.insert(now);
                    auto_install_targets.push(w.tx.clone());
                }
            }
        }

        AssignDecision::NoEligibleWorker {
            auto_install_targets,
        }
    }

    pub fn try_assign_sharded_job(
        &self,
        req: &ExecuteRequest,
        explicit_codegen_units: Option<u32>,
    ) -> Option<ShardedAssignment> {
        if req.rustc_commit_hash == "unknown" || req.rustc_commit_hash.is_empty() {
            return None;
        }
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);

        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if !inner.wait_queue.is_empty() {
            return None;
        }

        let mut candidates: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                matches_requirements(w, req, needs_glibc, requires_host_abi, true)
                    && w.cpu_cores > 0
                    && w.max_concurrent_jobs > 0
                    && w.active_jobs.len() < w.max_concurrent_jobs.min(w.cpu_cores) as usize
            })
            .collect();

        let shard_ref_ms = (req.estimated_duration_ms as f64).max(SHARDED_JOB_DURATION_REF_MS);
        candidates.sort_by(|a, b| {
            let sa = worker_effective_speed_for(a, shard_ref_ms);
            let sb = worker_effective_speed_for(b, shard_ref_ms);
            let fa = (a.max_concurrent_jobs.min(a.cpu_cores) as usize)
                .saturating_sub(a.active_jobs.len());
            let fb = (b.max_concurrent_jobs.min(b.cpu_cores) as usize)
                .saturating_sub(b.active_jobs.len());
            sb.total_cmp(&sa)
                .then_with(|| fb.cmp(&fa))
                .then_with(|| a.worker_id.cmp(&b.worker_id))
        });

        let mut max_k = candidates
            .len()
            .min(self.config.cgu_max_shards.clamp(2, 8) as usize);
        if let Some(cgu) = explicit_codegen_units {
            max_k = max_k.min(cgu as usize);
        }
        if max_k < 2 {
            return None;
        }

        let speed_w0 = worker_effective_speed_for(candidates[0], shard_ref_ms);
        if !speed_w0.is_finite() || speed_w0 <= 0.0 {
            return None;
        }

        let mut best: Option<(usize, f64)> = None;
        for k in 2..=max_k {
            let speed_k = worker_effective_speed_for(candidates[k - 1], shard_ref_ms);
            if !speed_k.is_finite() || speed_k <= 0.0 {
                continue;
            }
            let agg_speed = effective_shard_speedup(k) * speed_k;
            if agg_speed > speed_w0 {
                match best {
                    Some((_, best_agg)) if agg_speed <= best_agg => {}
                    _ => best = Some((k, agg_speed)),
                }
            }
        }
        let (best_k, best_agg_speed) = best?;

        if req.local_idle_slots > 0
            && req.local_speed_score.is_finite()
            && req.local_speed_score > 0.0
        {
            let threshold = req.local_speed_score * LOCAL_FIRST_RATIO;
            if candidates[..best_k].iter().any(|w| w.has_calibrated_speed)
                && best_agg_speed < threshold
            {
                return None;
            }
        }

        let chosen_ids: Vec<String> = candidates[..best_k]
            .iter()
            .map(|w| w.worker_id.clone())
            .collect();

        let parent_job_id = Uuid::new_v4().to_string();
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
            let worker_id = worker.worker_id.clone();
            let session_id = worker.session_id;
            let worker_tx = worker.tx.clone();
            inner.in_flight_jobs.insert(
                job_id.clone(),
                InFlightJob {
                    worker_id: worker_id.clone(),
                    session_id,
                    event_tx,
                    pipelined_sent: 0,
                    is_sharded: true,
                },
            );
            shards.push(AssignedShard {
                shard_index: idx as u32,
                job_id,
                worker_id,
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
        if req.rustc_commit_hash == "unknown"
            || req.rustc_commit_hash.is_empty()
            || max_remote_shards == 0
        {
            return None;
        }
        let needs_glibc = request_needs_glibc(req);
        let requires_host_abi = request_requires_host_abi(req);

        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if !inner.wait_queue.is_empty() {
            return None;
        }

        let mut candidates: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                exclude_worker_id.is_none_or(|ex| w.worker_id != ex)
                    && matches_requirements(w, req, needs_glibc, requires_host_abi, true)
                    && w.cpu_cores > 0
                    && w.max_concurrent_jobs > 0
                    && w.active_jobs.len() < w.max_concurrent_jobs.min(w.cpu_cores) as usize
            })
            .collect();

        let local_speed = if req.local_speed_score.is_finite() && req.local_speed_score > 0.0 {
            req.local_speed_score
        } else {
            1.0
        };
        let shard_ref_ms = (req.estimated_duration_ms as f64).max(SHARDED_JOB_DURATION_REF_MS);
        let candidate_speed = |w: &WorkerSessionEntry| -> f64 {
            if w.has_calibrated_speed {
                worker_effective_cpu_speed_for(w, shard_ref_ms)
            } else {
                local_speed
            }
        };

        candidates.sort_by(|a, b| {
            let sa = candidate_speed(a);
            let sb = candidate_speed(b);
            let fa = (a.max_concurrent_jobs.min(a.cpu_cores) as usize)
                .saturating_sub(a.active_jobs.len());
            let fb = (b.max_concurrent_jobs.min(b.cpu_cores) as usize)
                .saturating_sub(b.active_jobs.len());
            sb.total_cmp(&sa)
                .then_with(|| fb.cmp(&fa))
                .then_with(|| a.worker_id.cmp(&b.worker_id))
        });

        let cgu_cap = self.config.cgu_max_shards.clamp(2, 8).saturating_sub(1) as usize;
        let mut max_m = candidates
            .len()
            .min(max_remote_shards as usize)
            .min(cgu_cap);
        if let Some(cgu) = explicit_codegen_units {
            max_m = max_m.min(cgu.saturating_sub(1) as usize);
        }
        if max_m == 0 {
            return None;
        }

        let mut best: Option<(usize, f64)> = None;
        for m in 1..=max_m {
            let k = m + 1;
            let cmp_speed = candidate_speed(candidates[m - 1]);
            if !cmp_speed.is_finite() || cmp_speed <= 0.0 {
                continue;
            }
            if effective_shard_speedup(k) * cmp_speed > local_speed {
                let bottleneck = cmp_speed.min(local_speed);
                let agg = effective_shard_speedup(k) * bottleneck;
                match best {
                    Some((_, best_agg)) if agg <= best_agg => {}
                    _ => best = Some((m, agg)),
                }
            }
        }
        let (best_m, _) = best?;

        let chosen_ids: Vec<String> = candidates[..best_m]
            .iter()
            .map(|w| w.worker_id.clone())
            .collect();

        let parent_job_id = Uuid::new_v4().to_string();
        let mut shards = Vec::with_capacity(best_m);
        for (idx, wid) in chosen_ids.into_iter().enumerate() {
            let shard_index = (idx + 1) as u32;
            let job_id = Uuid::new_v4().to_string();
            let (event_tx, event_rx) = mpsc::unbounded_channel();
            let worker = inner.workers.get_mut(&wid).expect("chosen worker exists");
            worker.active_jobs.insert(job_id.clone());
            let worker_id = worker.worker_id.clone();
            let session_id = worker.session_id;
            let worker_tx = worker.tx.clone();
            inner.in_flight_jobs.insert(
                job_id.clone(),
                InFlightJob {
                    worker_id: worker_id.clone(),
                    session_id,
                    event_tx,
                    pipelined_sent: 0,
                    is_sharded: true,
                },
            );
            shards.push(AssignedShard {
                shard_index,
                job_id,
                worker_id,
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

    pub fn emit_pipelined_metadata(&self, session_id: u64, pm: JobPipelinedMetadata) {
        let event_tx = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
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
            if job.pipelined_sent >= MAX_PIPELINED_EVENTS_PER_JOB {
                return;
            }
            job.pipelined_sent += 1;
            job.event_tx.clone()
        };
        let _ = event_tx.send(JobEvent::PipelinedMetadata(pm));
    }

    pub fn finish_job(&self, session_id: u64, job_id: &str, event: JobEvent) {
        let event_tx = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(existing) = inner.in_flight_jobs.get(job_id) else {
                return;
            };
            if existing.session_id != session_id {
                return;
            }
            let job = inner.in_flight_jobs.remove(job_id).expect("checked above");
            let throughput_sample = if job.is_sharded {
                None
            } else {
                match &event {
                    JobEvent::Completed {
                        result,
                        duration_ms,
                        ..
                    } if result.exit_code == 0 && *duration_ms >= 50 => Some(*duration_ms as f64),
                    _ => None,
                }
            };
            let mut updated_worker = false;
            if let Some(worker) = inner.workers.get_mut(&job.worker_id)
                && worker.session_id == job.session_id
            {
                worker.active_jobs.remove(job_id);
                worker.last_heartbeat = Instant::now();
                if let Some(sample) = throughput_sample {
                    const WORKER_ALPHA: f64 = 0.30;
                    worker.job_ms_ewma = Some(match worker.job_ms_ewma {
                        Some(prev) => (1.0 - WORKER_ALPHA) * prev + WORKER_ALPHA * sample,
                        None => sample,
                    });
                    updated_worker = true;
                }
            }
            if updated_worker && let Some(sample) = throughput_sample {
                const CLUSTER_ALPHA: f64 = 0.15;
                inner.cluster_job_ms_ewma = Some(match inner.cluster_job_ms_ewma {
                    Some(prev) => (1.0 - CLUSTER_ALPHA) * prev + CLUSTER_ALPHA * sample,
                    None => sample,
                });
                recompute_throughput_factors(&mut inner);
            }
            wake_eligible_waiters_locked(&mut inner);
            job.event_tx
        };

        let _ = event_tx.send(event);
    }

    pub async fn cancel_job(&self, job_id: &str, reason: &str) {
        let worker_tx = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(job) = inner.in_flight_jobs.remove(job_id) else {
                return;
            };
            let tx = if let Some(worker) = inner.workers.get_mut(&job.worker_id)
                && worker.session_id == job.session_id
            {
                worker.active_jobs.remove(job_id);
                Some(worker.tx.clone())
            } else {
                None
            };
            wake_eligible_waiters_locked(&mut inner);
            tx
        };

        if let Some(tx) = worker_tx {
            let msg = CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::CancelJob(CancelJob {
                    job_id: job_id.to_string(),
                    reason: reason.to_string(),
                })),
            };
            if let Err(err) = tx.try_send(Ok(msg)) {
                tracing::warn!(%job_id, error = %err, "failed to enqueue CancelJob on worker channel");
            }
        }
    }

    pub fn cluster_status(&self, host_triple: Option<&str>) -> anyhow::Result<ClusterStatus> {
        let (workers, cluster_cores, total_active_jobs) = {
            let inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let mut workers = Vec::with_capacity(inner.workers.len());
            let mut cluster_cores = 0u32;
            let mut total_active_jobs = 0u32;

            for w in inner.workers.values() {
                let active = u32::try_from(w.active_jobs.len()).unwrap_or(u32::MAX);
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
                    speed_score: w.last_speed_score * w.throughput_factor,
                    auto_install_toolchains: w.auto_install_toolchains,
                    last_heartbeat_ms_ago: u64::try_from(w.last_heartbeat.elapsed().as_millis())
                        .unwrap_or(u64::MAX),
                    rtt_ms: w.last_rtt_ms,
                });
            }
            workers.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));
            (workers, cluster_cores, total_active_jobs)
        };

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
        })
    }
}

fn glibc_at_least(worker: Option<&GlibcVersion>, client: Option<&GlibcVersion>) -> bool {
    match (worker, client) {
        (Some(w), Some(c)) => (w.major, w.minor) >= (c.major, c.minor),
        _ => false,
    }
}

fn recompute_throughput_factors(inner: &mut RegistryInner) {
    let sampled_count = inner
        .workers
        .values()
        .filter(|w| w.job_ms_ewma.is_some())
        .count();
    if sampled_count == 0 {
        inner.cluster_job_ms_ewma = None;
    }
    let cluster_ewma = inner
        .cluster_job_ms_ewma
        .filter(|v| v.is_finite() && *v > 0.0);
    if sampled_count < 2 {
        for w in inner.workers.values_mut() {
            w.throughput_factor = 1.0;
        }
        return;
    }
    let Some(cluster_ewma) = cluster_ewma else {
        for w in inner.workers.values_mut() {
            w.throughput_factor = 1.0;
        }
        return;
    };
    for w in inner.workers.values_mut() {
        w.throughput_factor = match w.job_ms_ewma {
            Some(w_ewma) if w_ewma.is_finite() && w_ewma > 0.0 => {
                (cluster_ewma / w_ewma).clamp(0.25, 2.0)
            }
            _ => 1.0,
        };
    }
}

fn worker_effective_cpu_speed_for(w: &WorkerSessionEntry, ref_duration_ms: f64) -> f64 {
    let base = if w.last_speed_score.is_finite() && w.last_speed_score > 0.0 {
        w.last_speed_score
    } else {
        1.0
    };
    let rtt_ms = if w.last_rtt_ms.is_finite() && w.last_rtt_ms > 0.0 {
        w.last_rtt_ms
    } else {
        0.0
    };
    let denom_ms = ref_duration_ms.max(200.0);
    base / (1.0 + (2.0 * rtt_ms) / denom_ms)
}

fn worker_effective_speed_for(w: &WorkerSessionEntry, ref_duration_ms: f64) -> f64 {
    let tf = if w.throughput_factor.is_finite() && w.throughput_factor > 0.0 {
        w.throughput_factor
    } else {
        1.0
    };
    worker_effective_cpu_speed_for(w, ref_duration_ms) * tf
}

fn worker_weight_for(w: &WorkerSessionEntry, ref_duration_ms: f64) -> (f64, usize) {
    let max_jobs = w.max_concurrent_jobs.max(1) as usize;
    let free = max_jobs.saturating_sub(w.active_jobs.len());
    let ratio = (free as f64) / (max_jobs as f64);
    (
        worker_effective_speed_for(w, ref_duration_ms) * (0.5 + 0.5 * ratio),
        free,
    )
}

fn worker_weight(w: &WorkerSessionEntry) -> (f64, usize) {
    worker_weight_for(w, DEFAULT_JOB_DURATION_REF_MS)
}

#[allow(clippy::too_many_arguments)]
fn worker_matches_spec(
    worker: &WorkerSessionEntry,
    rustc_release: &str,
    rustc_commit_hash: &str,
    host_triple: &str,
    llvm_version: &str,
    target_triple: &str,
    client_glibc: Option<&GlibcVersion>,
    needs_glibc: bool,
    requires_host_abi: bool,
    require_cgu_sharding: bool,
) -> bool {
    if worker.max_concurrent_jobs == 0 {
        return false;
    }
    if rustc_commit_hash == "unknown" || rustc_commit_hash.is_empty() {
        return false;
    }
    if needs_glibc && !glibc_at_least(worker.glibc_version.as_ref(), client_glibc) {
        return false;
    }
    worker.toolchains.iter().any(|tc| {
        tc.commit_hash != "unknown"
            && tc.rustc_release == rustc_release
            && tc.commit_hash == rustc_commit_hash
            && (!requires_host_abi || tc.host_triple == host_triple)
            && tc.llvm_version == llvm_version
            && tc.target_triples.iter().any(|t| t == target_triple)
            && (!require_cgu_sharding || tc.cgu_sharding_supported)
    })
}

fn matches_requirements(
    worker: &WorkerSessionEntry,
    req: &ExecuteRequest,
    needs_glibc: bool,
    requires_host_abi: bool,
    require_cgu_sharding: bool,
) -> bool {
    worker_matches_spec(
        worker,
        &req.rustc_release,
        &req.rustc_commit_hash,
        &req.host_triple,
        &req.llvm_version,
        &req.target_triple,
        req.client_glibc.as_ref(),
        needs_glibc,
        requires_host_abi,
        require_cgu_sharding,
    )
}

fn waiter_matches_worker(waiter: &QueuedWaiter, worker: &WorkerSessionEntry) -> bool {
    waiter
        .exclude_worker_id
        .as_deref()
        .is_none_or(|ex| worker.worker_id != ex)
        && worker_matches_spec(
            worker,
            &waiter.rustc_release,
            &waiter.rustc_commit_hash,
            &waiter.host_triple,
            &waiter.llvm_version,
            &waiter.target_triple,
            waiter.client_glibc.as_ref(),
            waiter.needs_glibc,
            waiter.requires_host_abi,
            false,
        )
}

fn sorted_free_workers(inner: &RegistryInner) -> Vec<(String, usize)> {
    let mut entries: Vec<(&WorkerSessionEntry, usize)> = inner
        .workers
        .values()
        .filter_map(|w| {
            let free = (w.max_concurrent_jobs as usize).saturating_sub(w.active_jobs.len());
            (free > 0).then_some((w, free))
        })
        .collect();
    entries.sort_by(|(a, _), (b, _)| {
        let (wa, fa) = worker_weight(a);
        let (wb, fb) = worker_weight(b);
        wb.total_cmp(&wa)
            .then_with(|| fb.cmp(&fa))
            .then_with(|| a.worker_id.cmp(&b.worker_id))
    });
    entries
        .into_iter()
        .map(|(w, free)| (w.worker_id.clone(), free))
        .collect()
}

fn wake_eligible_waiters_locked(inner: &mut RegistryInner) {
    if inner.wait_queue.is_empty() {
        return;
    }
    let mut free_workers = sorted_free_workers(inner);
    let RegistryInner {
        workers,
        wait_queue,
        ..
    } = inner;
    for waiter in wait_queue.values_mut() {
        let any_matching_worker = workers.values().any(|w| waiter_matches_worker(waiter, w));
        if !any_matching_worker {
            if !waiter.woken {
                waiter.woken = true;
                waiter.notify.notify_one();
            }
            continue;
        }
        if let Some((_, free)) = free_workers.iter_mut().find(|(id, free)| {
            *free > 0
                && workers
                    .get(id)
                    .is_some_and(|worker| waiter_matches_worker(waiter, worker))
        }) {
            *free -= 1;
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
        && let Some(removed) = inner.wait_queue.remove(&g.key)
        && removed.woken
        && !inner.wait_queue.is_empty()
    {
        wake_eligible_waiters_locked(inner);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
                "/__many_rusts__/src/lib.rs".to_string(),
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
            },
            tx,
            shutdown_tx,
        );
        (session_id, rx)
    }

    #[test]
    fn coordinator_sharded_assignment_respects_queue_budget_speed_floor_and_cgu_cap() {
        let (_dir, state) = test_state();
        let req = sharding_request();

        // 1. Heterogeneous speed floor:
        // W_0 = 10.0, W_1 = 5.0 -> 1.6667 * 5.0 = 8.33 < 10.0 -> None
        let (s0, _rx0) = register_test_worker(&state, "w0", 4, 4, 10.0, true);
        let (s1, _rx1) = register_test_worker(&state, "w1", 4, 4, 5.0, true);
        assert!(state.try_assign_sharded_job(&req, None).is_none());

        // Update W_1 to 7.0 -> 1.6667 * 7.0 = 11.67 > 10.0 -> Some(K = 2)
        state.unregister_worker_session("w1", s1);
        let (s1, _rx1) = register_test_worker(&state, "w1", 4, 4, 7.0, true);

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

        // 4. Sharded finish_job does NOT update worker.job_ms_ewma or cluster_job_ms_ewma.
        state.finish_job(
            s0,
            &assigned.shards[0].job_id,
            JobEvent::Completed {
                result: ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: Vec::new(),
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
        {
            let inner = state.inner.lock().unwrap();
            assert!(inner.cluster_job_ms_ewma.is_none());
            assert!(inner.workers["w0"].job_ms_ewma.is_none());
            assert!(inner.workers["w1"].job_ms_ewma.is_none());
        }
        state.unregister_worker_session("w-nocgu", s_no_cgu);

        // 5. explicit_codegen_units = Some(2) caps 4 idle workers to K = 2.
        let (s2, _rx2) = register_test_worker(&state, "w2", 4, 4, 8.0, true);
        let (s3, _rx3) = register_test_worker(&state, "w3", 4, 4, 9.0, true);
        let capped = state
            .try_assign_sharded_job(&req, Some(2))
            .expect("4 workers with cgu=2 should assign K=2");
        assert_eq!(capped.shard_total, 2);
        assert_eq!(capped.shards[0].worker_id, "w0");
        assert_eq!(capped.shards[1].worker_id, "w3");
        for shard in &capped.shards {
            let sid = if shard.worker_id == "w0" { s0 } else { s3 };
            state.finish_job(sid, &shard.job_id, JobEvent::Failed("cleanup".to_string()));
        }

        // 6. Worker budget cap (max_concurrent_jobs = 4, cpu_cores = 2, active_jobs.len() == 2)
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
        // Only w0 has budget (w-capped is at 2/min(4,2)), so < 2 eligible workers -> None.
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

        // 7. Local-First check returns None when aggregate sharded speed < local_speed_score * 0.75.
        // Here w0=10.0, w-capped=10.0 -> effective_shard_speedup(2)*10.0 = 16.6667.
        // With local_speed_score = 30.0 (threshold = 22.5), 16.67 < 22.5 -> None.
        let mut local_faster_req = sharding_request();
        local_faster_req.local_idle_slots = 2;
        local_faster_req.local_speed_score = 30.0;
        assert!(state.try_assign_sharded_job(&local_faster_req, None).is_none());

        // With local_speed_score = 20.0 (threshold = 15.0), 16.67 >= 15.0 -> Some(K=2).
        local_faster_req.local_speed_score = 20.0;
        let ok = state
            .try_assign_sharded_job(&local_faster_req, None)
            .expect("should pass local-first when agg_speed >= 0.75 * local_speed_score");
        assert_eq!(ok.shard_total, 2);
    }

    #[test]
    fn coordinator_client_shards_respects_exclude_worker_local_speed_anchor_and_caps() {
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

        // 2. Straggler floor anchored on local_speed_score = 10.0:
        // W_1 = 5.0 -> 1.6667 * 5.0 = 8.33 < 10.0 -> None.
        let (s1, _rx1) = register_test_worker(&state, "w1", 4, 4, 5.0, true);
        assert!(
            state
                .try_assign_client_shards(&req, Some("w-local"), 4, None)
                .is_none()
        );

        // Update W_1 = 7.0 -> 1.6667 * 7.0 = 11.67 > 10.0 -> Some(shard_total = 2, shard_index = 1).
        state.unregister_worker_session("w1", s1);
        let (s1, _rx1) = register_test_worker(&state, "w1", 4, 4, 7.0, true);
        let assigned = state
            .try_assign_client_shards(&req, Some("w-local"), 4, None)
            .expect("w1=7.0 should exceed local_speed=10.0 floor at K=2");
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
    fn coordinator_wan_worker_not_penalized_as_slow_for_multi_second_crates() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&cfg).unwrap();

        // Fast WAN worker (speed=6.4, rtt=135ms) vs local (speed=5.5).
        // For ref=1500ms: eff = 6.4 / (1 + 270/1500) = 5.42 >= 5.5 * 0.75 = 4.125.
        let (s_wan, _rx_wan) = register_test_worker(&state, "w-fast-wan", 20, 20, 6.4, true);
        state.update_heartbeat(
            "w-fast-wan",
            s_wan,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 6.4,
                rtt_ms: 135.0,
                ping_seq: 0,
            },
        );

        // 1. Cold crate (estimated_duration_ms = 0) with idle local cores dispatches remotely, NOT slow spillover.
        let mut req_cold = sharding_request();
        req_cold.estimated_duration_ms = 0;
        req_cold.local_idle_slots = 4;
        req_cold.local_speed_score = 5.5;
        match state.try_assign_job(&req_cold, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-fast-wan");
                assert!(!a.is_slow_spillover, "fast WAN worker must not be slow spillover");
                state.finish_job(s_wan, &a.job_id, JobEvent::Failed("cleanup".to_string()));
            }
            other => panic!("expected Assigned on w-fast-wan for cold crate, got {other:?}"),
        }

        // 2. Multi-second crate (4000ms) dispatches remotely even if throughput_factor dipped from heavy jobs.
        {
            let mut inner = state.inner.lock().unwrap();
            inner.workers.get_mut("w-fast-wan").unwrap().throughput_factor = 0.4;
        }
        let mut req_heavy = sharding_request();
        req_heavy.estimated_duration_ms = 4_000;
        req_heavy.local_idle_slots = 4;
        req_heavy.local_speed_score = 5.5;
        match state.try_assign_job(&req_heavy, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-fast-wan");
                assert!(!a.is_slow_spillover);
                state.finish_job(s_wan, &a.job_id, JobEvent::Failed("cleanup".to_string()));
            }
            other => panic!("expected Assigned on w-fast-wan for heavy crate, got {other:?}"),
        }

        // 3. Short crate (150ms < 2 * 135ms = 270ms) with idle local cores stays local.
        let mut req_short = sharding_request();
        req_short.estimated_duration_ms = 150;
        req_short.local_idle_slots = 4;
        req_short.local_speed_score = 5.5;
        assert!(matches!(
            state.try_assign_job(&req_short, None),
            AssignDecision::PreferLocal(_)
        ));

        // 4. Genuinely slow WAN worker (speed=1.0, rtt=200ms) spilling when local is full IS slow spillover.
        state.unregister_worker_session("w-fast-wan", s_wan);
        let (s_slow, _rx_slow) = register_test_worker(&state, "w-slow-wan", 4, 4, 1.0, true);
        state.update_heartbeat(
            "w-slow-wan",
            s_slow,
            WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 1.0,
                rtt_ms: 200.0,
                ping_seq: 0,
            },
        );
        let mut req_spill = sharding_request();
        req_spill.estimated_duration_ms = 0;
        req_spill.local_idle_slots = 0;
        req_spill.local_speed_score = 4.0;
        match state.try_assign_job(&req_spill, None) {
            AssignDecision::Assigned(a) => {
                assert_eq!(a.worker_id, "w-slow-wan");
                assert!(a.is_slow_spillover, "genuinely slow worker must stay slow spillover");
                state.finish_job(s_slow, &a.job_id, JobEvent::Failed("cleanup".to_string()));
            }
            other => panic!("expected Assigned on w-slow-wan when local full, got {other:?}"),
        }
    }
}
