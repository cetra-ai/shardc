use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, oneshot};
use tonic::Status;
use uuid::Uuid;

use crate::action_cache::ActionCache;
use crate::cas::{CasKeyMode, CasStore};
use crate::config::{Config, CoordinatorConfig};
use crate::proto::{
    ActionResult, CancelJob, ClusterStatus, CoordinatorToWorker, ExecuteRequest, GlibcVersion,
    ToolchainInfo, WorkerHeartbeat, WorkerRegister, WorkerSummary, coordinator_to_worker,
};

#[derive(Debug)]
pub enum JobOutcome {
    Completed(ActionResult),
    Failed(String),
}

#[derive(Debug)]
pub struct AssignedJob {
    pub job_id: String,
    pub worker_tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    pub outcome_rx: oneshot::Receiver<JobOutcome>,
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
    tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

#[derive(Debug)]
struct InFlightJob {
    worker_id: String,
    session_id: u64,
    outcome_tx: oneshot::Sender<JobOutcome>,
}

#[derive(Debug, Default)]
struct RegistryInner {
    workers: HashMap<String, WorkerSessionEntry>,
    in_flight_jobs: HashMap<String, InFlightJob>,
}

#[derive(Debug)]
pub struct CoordinatorState {
    pub cas: Arc<CasStore>,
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
        Arc::new(Self {
            cas,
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

    pub fn register_worker(
        &self,
        session_id: u64,
        reg: WorkerRegister,
        tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
        shutdown_tx: oneshot::Sender<()>,
    ) {
        let (orphaned_senders, old_shutdown_tx) = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let new_entry = WorkerSessionEntry {
                worker_id: reg.worker_id.clone(),
                session_id,
                cpu_cores: reg.cpu_cores,
                max_concurrent_jobs: reg.max_concurrent_jobs,
                toolchains: reg.toolchains,
                glibc_version: reg.glibc_version,
                active_jobs: HashSet::new(),
                last_speed_score: 1.0,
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
                        senders.push(job.outcome_tx);
                    }
                }
            }
            (senders, old_shutdown)
        };

        if let Some(old_tx) = old_shutdown_tx {
            let _ = old_tx.send(());
        }
        for outcome_tx in orphaned_senders {
            let _ = outcome_tx.send(JobOutcome::Failed("worker session replaced".to_string()));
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
            let mut senders = Vec::new();
            for job_id in old.active_jobs {
                if let Some(existing) = inner.in_flight_jobs.get(&job_id)
                    && existing.session_id == session_id
                    && let Some(job) = inner.in_flight_jobs.remove(&job_id)
                {
                    senders.push(job.outcome_tx);
                }
            }
            senders
        };

        for outcome_tx in orphaned_senders {
            let _ = outcome_tx.send(JobOutcome::Failed("worker disconnected".to_string()));
        }
    }

    pub fn update_heartbeat(&self, worker_id: &str, session_id: u64, hb: WorkerHeartbeat) {
        if !hb.speed_score.is_finite() {
            return;
        }
        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        if let Some(worker) = inner.workers.get_mut(worker_id)
            && worker.session_id == session_id
        {
            worker.last_speed_score = hb.speed_score;
        }
    }

    pub fn assign_job(&self, req: &ExecuteRequest) -> Option<AssignedJob> {
        if req.rustc_commit_hash == "unknown" {
            return None;
        }
        let needs_glibc = req
            .input_manifest
            .iter()
            .any(|f| f.canonical_path.ends_with(".so"));

        let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let chosen_id = inner
            .workers
            .values()
            .filter(|w| is_worker_eligible(w, req, needs_glibc))
            .max_by(|a, b| {
                let free_a = (a.max_concurrent_jobs as usize).saturating_sub(a.active_jobs.len());
                let free_b = (b.max_concurrent_jobs as usize).saturating_sub(b.active_jobs.len());
                free_a
                    .cmp(&free_b)
                    .then_with(|| a.last_speed_score.total_cmp(&b.last_speed_score))
                    .then_with(|| b.worker_id.cmp(&a.worker_id))
            })
            .map(|w| w.worker_id.clone())?;

        let job_id = Uuid::new_v4().to_string();
        let (outcome_tx, outcome_rx) = oneshot::channel();
        let (worker_id, session_id, worker_tx) = {
            let worker = inner.workers.get_mut(&chosen_id)?;
            worker.active_jobs.insert(job_id.clone());
            (worker.worker_id.clone(), worker.session_id, worker.tx.clone())
        };
        inner.in_flight_jobs.insert(
            job_id.clone(),
            InFlightJob {
                worker_id,
                session_id,
                outcome_tx,
            },
        );

        Some(AssignedJob {
            job_id,
            worker_tx,
            outcome_rx,
        })
    }

    pub fn finish_job(&self, session_id: u64, job_id: &str, outcome: JobOutcome) {
        let outcome_tx = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(existing) = inner.in_flight_jobs.get(job_id) else {
                return;
            };
            if existing.session_id != session_id {
                return;
            }
            let job = inner.in_flight_jobs.remove(job_id).expect("checked above");
            if let Some(worker) = inner.workers.get_mut(&job.worker_id)
                && worker.session_id == job.session_id
            {
                worker.active_jobs.remove(job_id);
            }
            job.outcome_tx
        };

        let _ = outcome_tx.send(outcome);
    }

    pub async fn cancel_job(&self, job_id: &str, reason: &str) {
        let worker_tx = {
            let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
            let Some(job) = inner.in_flight_jobs.remove(job_id) else {
                return;
            };
            if let Some(worker) = inner.workers.get_mut(&job.worker_id)
                && worker.session_id == job.session_id
            {
                worker.active_jobs.remove(job_id);
                Some(worker.tx.clone())
            } else {
                None
            }
        };

        if let Some(tx) = worker_tx {
            let msg = CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::CancelJob(CancelJob {
                    job_id: job_id.to_string(),
                    reason: reason.to_string(),
                })),
            };
            let _ = tx.send(Ok(msg)).await;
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

fn is_worker_eligible(
    worker: &WorkerSessionEntry,
    req: &ExecuteRequest,
    needs_glibc: bool,
) -> bool {
    if worker.active_jobs.len() >= worker.max_concurrent_jobs as usize {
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
