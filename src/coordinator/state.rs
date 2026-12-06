use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, mpsc, oneshot};
use tonic::Status;
use uuid::Uuid;

use crate::action_cache::ActionCache;
use crate::cas::{CasKeyMode, CasStore, HotChunkCache};
use crate::config::{Config, CoordinatorConfig};
use crate::proto::{
    ActionResult, CancelJob, ClusterStatus, CoordinatorToWorker, ExecuteRequest, GlibcVersion,
    InlineBlob, JobPipelinedMetadata, ToolchainInfo, WorkerHeartbeat, WorkerRegister,
    WorkerSummary, coordinator_to_worker,
};

const AUTO_INSTALL_COOLDOWN: Duration = Duration::from_secs(300);
const MAX_PIPELINED_EVENTS_PER_JOB: u8 = 8;

#[derive(Debug)]
pub enum JobEvent {
    PipelinedMetadata(JobPipelinedMetadata),
    Completed {
        result: ActionResult,
        inline_outputs: Vec<InlineBlob>,
        duration_ms: u64,
    },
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
}

#[derive(Debug, Default)]
struct RegistryInner {
    workers: HashMap<String, WorkerSessionEntry>,
    in_flight_jobs: HashMap<String, InFlightJob>,
    auto_install_history: HashMap<(String, String, String), Instant>,
    cluster_job_ms_ewma: Option<f64>,
}

#[derive(Debug)]
pub struct CoordinatorState {
    pub cas: Arc<CasStore>,
    pub hot_cache: Arc<HotChunkCache>,
    pub action_cache: Arc<ActionCache>,
    pub config: CoordinatorConfig,
    inner: Mutex<RegistryInner>,
    slot_notify: Notify,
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
            slot_notify: Notify::new(),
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

    pub fn slot_notify(&self) -> &Notify {
        &self.slot_notify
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
            (senders, old_shutdown)
        };

        if let Some(old_tx) = old_shutdown_tx {
            let _ = old_tx.send(());
        }
        for event_tx in orphaned_senders {
            let _ = event_tx.send(JobEvent::Failed("worker session replaced".to_string()));
        }
        self.slot_notify.notify_waiters();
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
            senders
        };

        for event_tx in orphaned_senders {
            let _ = event_tx.send(JobEvent::Failed("worker disconnected".to_string()));
        }
        self.slot_notify.notify_waiters();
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

    pub fn update_toolchains(
        &self,
        worker_id: &str,
        session_id: u64,
        toolchains: Vec<ToolchainInfo>,
    ) {
        let updated = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            if let Some(worker) = inner.workers.get_mut(worker_id)
                && worker.session_id == session_id
            {
                worker.toolchains = toolchains;
                worker.last_heartbeat = Instant::now();
                true
            } else {
                false
            }
        };
        if updated {
            self.slot_notify.notify_waiters();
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
        if !evicted_ids.is_empty() {
            self.slot_notify.notify_waiters();
        }
        evicted_ids
    }

    pub fn try_assign_job(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
    ) -> AssignDecision {
        if req.rustc_commit_hash == "unknown" || req.rustc_commit_hash.is_empty() {
            return AssignDecision::NoEligibleWorker {
                auto_install_targets: Vec::new(),
            };
        }
        let needs_glibc = req
            .input_manifest
            .iter()
            .any(|f| f.canonical_path.ends_with(".so"));

        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let mut has_busy_match = false;
        let free_candidates: Vec<&WorkerSessionEntry> = inner
            .workers
            .values()
            .filter(|w| {
                exclude_worker_id.is_none_or(|ex| w.worker_id != ex)
                    && matches_requirements(w, req, needs_glibc)
            })
            .filter(|w| {
                has_busy_match = true;
                w.active_jobs.len() < w.max_concurrent_jobs as usize
            })
            .collect();

        let pick_best = |list: &[&WorkerSessionEntry]| -> Option<String> {
            list.iter()
                .copied()
                .max_by(|a, b| {
                    let (wa, fa) = worker_weight(a);
                    let (wb, fb) = worker_weight(b);
                    wa.total_cmp(&wb)
                        .then_with(|| fa.cmp(&fb))
                        .then_with(|| b.worker_id.cmp(&a.worker_id))
                })
                .map(|w| w.worker_id.clone())
        };

        if !free_candidates.is_empty() {
            const LOCAL_FIRST_RATIO: f64 = 0.75;
            let chosen_id = if req.local_idle_slots > 0
                && req.local_speed_score.is_finite()
                && req.local_speed_score > 0.0
            {
                let threshold = req.local_speed_score * LOCAL_FIRST_RATIO;
                let fast_enough: Vec<&WorkerSessionEntry> = free_candidates
                    .iter()
                    .copied()
                    .filter(|w| {
                        (!w.has_calibrated_speed || worker_effective_speed(w) >= threshold)
                            && (req.estimated_duration_ms == 0
                                || !w.has_calibrated_speed
                                || w.last_rtt_ms <= 0.0
                                || (req.estimated_duration_ms as f64) >= 2.0 * w.last_rtt_ms)
                    })
                    .collect();
                if !fast_enough.is_empty() {
                    pick_best(&fast_enough).expect("fast_enough non-empty")
                } else {
                    let best_id = pick_best(&free_candidates).expect("free_candidates non-empty");
                    let chosen = inner.workers.get(&best_id).expect("chosen worker exists");
                    let speed_ok = !chosen.has_calibrated_speed
                        || worker_effective_speed(chosen) >= threshold;
                    if speed_ok
                        && req.estimated_duration_ms > 0
                        && chosen.has_calibrated_speed
                        && chosen.last_rtt_ms > 0.0
                        && (req.estimated_duration_ms as f64) < 2.0 * chosen.last_rtt_ms
                    {
                        return AssignDecision::PreferLocal(format!(
                            "local cores idle and short crate (est_ms={} < 2 * rtt_ms={:.1}ms on {})",
                            req.estimated_duration_ms,
                            chosen.last_rtt_ms,
                            chosen.worker_id,
                        ));
                    }
                    return AssignDecision::PreferLocal(format!(
                        "local cores idle and faster (local={:.2} vs remote {} effective={:.2}, rtt={:.1}ms)",
                        req.local_speed_score,
                        chosen.worker_id,
                        worker_effective_speed(chosen),
                        chosen.last_rtt_ms,
                    ));
                }
            } else {
                pick_best(&free_candidates).expect("free_candidates non-empty")
            };

            let job_id = Uuid::new_v4().to_string();
            let (event_tx, event_rx) = mpsc::unbounded_channel();
            let worker = inner.workers.get_mut(&chosen_id).expect("chosen worker exists");
            let is_slow_spillover = req.local_speed_score.is_finite()
                && req.local_speed_score > 0.0
                && worker.has_calibrated_speed
                && worker_effective_speed(worker) < req.local_speed_score * LOCAL_FIRST_RATIO;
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
                },
            );
            return AssignDecision::Assigned(AssignedJob {
                job_id,
                worker_id,
                worker_tx,
                event_rx,
                is_slow_spillover,
            });
        }

        if has_busy_match {
            return AssignDecision::Busy;
        }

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
                if !w.toolchains.is_empty()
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
            let throughput_sample = match &event {
                JobEvent::Completed {
                    result,
                    duration_ms,
                    ..
                } if result.exit_code == 0 && *duration_ms >= 50 => Some(*duration_ms as f64),
                _ => None,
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
            job.event_tx
        };

        let _ = event_tx.send(event);
        self.slot_notify.notify_waiters();
    }

    pub async fn cancel_job(&self, job_id: &str, reason: &str) {
        let (removed, worker_tx) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(job) = inner.in_flight_jobs.remove(job_id) else {
                return;
            };
            if let Some(worker) = inner.workers.get_mut(&job.worker_id)
                && worker.session_id == job.session_id
            {
                worker.active_jobs.remove(job_id);
                (true, Some(worker.tx.clone()))
            } else {
                (true, None)
            }
        };

        if removed {
            self.slot_notify.notify_waiters();
        }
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

fn worker_effective_speed(w: &WorkerSessionEntry) -> f64 {
    let base = if w.last_speed_score.is_finite() && w.last_speed_score > 0.0 {
        w.last_speed_score
    } else {
        1.0
    };
    let tf = if w.throughput_factor.is_finite() && w.throughput_factor > 0.0 {
        w.throughput_factor
    } else {
        1.0
    };
    let rtt_ms = if w.last_rtt_ms.is_finite() && w.last_rtt_ms > 0.0 {
        w.last_rtt_ms
    } else {
        0.0
    };
    (base * tf) / (1.0 + rtt_ms / 100.0)
}

fn worker_weight(w: &WorkerSessionEntry) -> (f64, usize) {
    let max_jobs = w.max_concurrent_jobs.max(1) as usize;
    let free = max_jobs.saturating_sub(w.active_jobs.len());
    let ratio = (free as f64) / (max_jobs as f64);
    (worker_effective_speed(w) * (0.5 + 0.5 * ratio), free)
}

fn matches_requirements(
    worker: &WorkerSessionEntry,
    req: &ExecuteRequest,
    needs_glibc: bool,
) -> bool {
    if worker.max_concurrent_jobs == 0 {
        return false;
    }
    if needs_glibc && !glibc_at_least(worker.glibc_version.as_ref(), req.client_glibc.as_ref()) {
        return false;
    }
    worker.toolchains.iter().any(|tc| {
        tc.commit_hash != "unknown"
            && tc.rustc_release == req.rustc_release
            && tc.commit_hash == req.rustc_commit_hash
            && tc.host_triple == req.host_triple
            && tc.llvm_version == req.llvm_version
            && tc.target_triples.iter().any(|t| t == &req.target_triple)
    })
}
