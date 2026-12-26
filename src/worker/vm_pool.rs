use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::sync::Notify;

use crate::worker::erofs_store::{ErofsMountGuard, ErofsToolchainStore};
use crate::worker::guest_client::GuestDataClient;
use crate::worker::runner::WarmTenantsTracker;
use crate::worker::vm_driver::{BaseSnapshotInfo, MicroVmHandle, SingleVmFirecrackerDriver};
use crate::worker::vmm_launcher_proto::VmCgroupStatus;

pub const MAX_TOOLCHAIN_SLOTS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMemorySnapshot {
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
}

#[async_trait::async_trait]
pub trait ManagedVm: Send + Sync {
    fn vm_id(&self) -> &str;
    fn tenant_id(&self) -> &str;
    fn data_client(&self) -> GuestDataClient;
    fn is_tainted(&self) -> bool;
    async fn mount_toolchain_slot(
        &self,
        slot: u8,
        guard: ErofsMountGuard,
    ) -> anyhow::Result<String>;
    async fn unmount_toolchain_slot(&self, slot: u8) -> anyhow::Result<()>;
    async fn update_cpu_max(&self, cpu_slots: u32) -> anyhow::Result<()>;
    async fn drop_caches(&self) -> anyhow::Result<()>;
    async fn query_cgroup_status(&self) -> anyhow::Result<VmCgroupStatus>;
    async fn destroy(&self) -> anyhow::Result<()>;
}

#[async_trait::async_trait]
pub trait VmBackend: Send + Sync {
    async fn create_base_snapshot(&self) -> anyhow::Result<BaseSnapshotInfo>;
    async fn restore_tenant_vm(
        &self,
        tenant_id: &str,
        initial_cpu_slots: u32,
    ) -> anyhow::Result<Arc<dyn ManagedVm>>;
    fn read_host_memory(&self) -> Option<HostMemorySnapshot>;
}

struct TaintOnDrop<'a> {
    tainted: &'a AtomicBool,
    armed: bool,
}

impl<'a> TaintOnDrop<'a> {
    fn new(tainted: &'a AtomicBool) -> Self {
        Self {
            tainted,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TaintOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.tainted.store(true, Ordering::Release);
        }
    }
}

pub struct FirecrackerManagedVm {
    vm_id: String,
    tenant_id: String,
    data_client: GuestDataClient,
    tainted: AtomicBool,
    handle: tokio::sync::Mutex<Option<MicroVmHandle>>,
}

impl FirecrackerManagedVm {
    pub fn new(handle: MicroVmHandle) -> Self {
        let vm_id = handle.vm_id().to_string();
        let tenant_id = handle.tenant_id().to_string();
        let data_client = handle.data_client().clone();
        let tainted = AtomicBool::new(handle.is_tainted());
        Self {
            vm_id,
            tenant_id,
            data_client,
            tainted,
            handle: tokio::sync::Mutex::new(Some(handle)),
        }
    }

    fn sync_tainted_from_handle(&self, handle: &MicroVmHandle) {
        if handle.is_tainted() {
            self.tainted.store(true, Ordering::Release);
        }
    }
}

#[async_trait::async_trait]
impl ManagedVm for FirecrackerManagedVm {
    fn vm_id(&self) -> &str {
        &self.vm_id
    }

    fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    fn data_client(&self) -> GuestDataClient {
        self.data_client.clone()
    }

    fn is_tainted(&self) -> bool {
        self.tainted.load(Ordering::Acquire) || self.data_client.is_tainted()
    }

    async fn mount_toolchain_slot(
        &self,
        slot: u8,
        guard: ErofsMountGuard,
    ) -> anyhow::Result<String> {
        let mut guard_opt = self.handle.lock().await;
        let handle = guard_opt
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("microVM {} already destroyed", self.vm_id))?;
        let mut taint_guard = TaintOnDrop::new(&self.tainted);
        let res = handle.mount_toolchain_slot(slot, guard).await;
        taint_guard.disarm();
        self.sync_tainted_from_handle(handle);
        res
    }

    async fn unmount_toolchain_slot(&self, slot: u8) -> anyhow::Result<()> {
        let mut guard_opt = self.handle.lock().await;
        let handle = guard_opt
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("microVM {} already destroyed", self.vm_id))?;
        let mut taint_guard = TaintOnDrop::new(&self.tainted);
        let res = handle.unmount_toolchain_slot(slot).await;
        taint_guard.disarm();
        self.sync_tainted_from_handle(handle);
        res
    }

    async fn update_cpu_max(&self, cpu_slots: u32) -> anyhow::Result<()> {
        let guard_opt = self.handle.lock().await;
        let handle = guard_opt
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("microVM {} already destroyed", self.vm_id))?;
        let res = handle.update_cpu_max(cpu_slots).await;
        self.sync_tainted_from_handle(handle);
        res
    }

    async fn drop_caches(&self) -> anyhow::Result<()> {
        let mut guard_opt = self.handle.lock().await;
        let handle = guard_opt
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("microVM {} already destroyed", self.vm_id))?;
        let mut taint_guard = TaintOnDrop::new(&self.tainted);
        let res = handle.drop_caches().await;
        taint_guard.disarm();
        self.sync_tainted_from_handle(handle);
        res
    }

    async fn query_cgroup_status(&self) -> anyhow::Result<VmCgroupStatus> {
        let guard_opt = self.handle.lock().await;
        let handle = guard_opt
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("microVM {} already destroyed", self.vm_id))?;
        handle.query_cgroup_status().await
    }

    async fn destroy(&self) -> anyhow::Result<()> {
        let handle = {
            let mut guard_opt = self.handle.lock().await;
            guard_opt.take()
        };
        if let Some(h) = handle {
            h.destroy().await?;
        }
        Ok(())
    }
}

pub struct FirecrackerVmBackend {
    driver: SingleVmFirecrackerDriver,
}

impl FirecrackerVmBackend {
    pub fn new(driver: SingleVmFirecrackerDriver) -> Self {
        Self { driver }
    }
}

#[async_trait::async_trait]
impl VmBackend for FirecrackerVmBackend {
    async fn create_base_snapshot(&self) -> anyhow::Result<BaseSnapshotInfo> {
        self.driver.create_base_snapshot().await
    }

    async fn restore_tenant_vm(
        &self,
        tenant_id: &str,
        initial_cpu_slots: u32,
    ) -> anyhow::Result<Arc<dyn ManagedVm>> {
        let handle = self
            .driver
            .restore_tenant_vm(tenant_id, initial_cpu_slots)
            .await?;
        Ok(Arc::new(FirecrackerManagedVm::new(handle)))
    }

    fn read_host_memory(&self) -> Option<HostMemorySnapshot> {
        #[cfg(target_os = "linux")]
        {
            let contents = std::fs::read_to_string("/proc/meminfo").ok()?;
            let mem_total_bytes = crate::worker::cgroup::parse_meminfo_total_bytes(&contents)?;
            let mem_available_bytes =
                crate::worker::cgroup::parse_meminfo_available_bytes(&contents)?;
            Some(HostMemorySnapshot {
                mem_total_bytes,
                mem_available_bytes,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct MicroVmPoolConfig {
    pub vm_vcpus: u32,
    pub max_warm_vms: usize,
    pub max_total_vms: usize,
    pub idle_ttl: Duration,
    pub drop_caches_grace: Duration,
    pub pressure_evict_grace: Duration,
    pub free_ram_watermark_fraction: f64,
    pub max_lifetime: Duration,
    pub max_jobs: u64,
    pub sweeper_interval: Duration,
}

impl MicroVmPoolConfig {
    pub fn from_worker_config(
        worker: &crate::config::WorkerConfig,
        vm_vcpus: u32,
        max_concurrent_jobs: u32,
    ) -> Self {
        Self {
            vm_vcpus: vm_vcpus.clamp(1, 32),
            max_warm_vms: worker.max_warm_vms,
            max_total_vms: worker
                .max_warm_vms
                .max(max_concurrent_jobs as usize)
                .min(1024),
            idle_ttl: Duration::from_secs(worker.vm_idle_ttl_secs),
            drop_caches_grace: Duration::from_secs(worker.vm_drop_caches_grace_secs),
            pressure_evict_grace: Duration::from_secs(worker.vm_pressure_evict_grace_secs),
            free_ram_watermark_fraction: worker.vm_free_ram_watermark_fraction,
            max_lifetime: Duration::from_secs(worker.vm_max_lifetime_secs),
            max_jobs: worker.vm_max_jobs,
            sweeper_interval: Duration::from_secs(1),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MicroVmPoolStats {
    pub total_vms: usize,
    pub active_vms: usize,
    pub idle_vms: usize,
    pub retiring_vms: usize,
    pub total_restores: u64,
    pub total_destroys: u64,
    pub total_drop_caches: u64,
    pub total_gc_unmounts: u64,
}

pub struct MicroVmPoolBackgroundGuard {
    sweeper_handle: tokio::task::JoinHandle<()>,
    gc_handle: tokio::task::JoinHandle<()>,
}

impl Drop for MicroVmPoolBackgroundGuard {
    fn drop(&mut self) {
        self.sweeper_handle.abort();
        self.gc_handle.abort();
    }
}

#[derive(Debug, Default)]
struct ToolchainSlotState {
    mounted_hash: Option<String>,
    active_job_pins: u32,
    last_used_seq: u64,
    busy: bool,
}

struct VmEntryHandle {
    vm_id: String,
    tenant_id: String,
    vm_vcpus: u32,
    vm: Arc<dyn ManagedVm>,
    created_at: Instant,
    destroyed: AtomicBool,
    cpu_sync_lock: tokio::sync::Mutex<()>,
}

struct VmMutableState {
    last_used_at: Instant,
    active_jobs: u32,
    active_cpu_slots: u32,
    total_jobs: u64,
    job_seq: u64,
    slot_lru_seq: u64,
    slots: [ToolchainSlotState; MAX_TOOLCHAIN_SLOTS],
    caches_dropped_since_last_job: bool,
    pending_resumes: u32,
    tainted: bool,
    retiring: bool,
    removed: bool,
}

#[derive(Default)]
struct PoolState {
    draining: bool,
    vms: HashMap<String, Arc<VmEntryHandle>>,
    vm_states: HashMap<String, VmMutableState>,
    leases: HashMap<u64, u32>,
    next_lease_id: u64,
    in_flight_restores: usize,
    in_flight_tenant_restores: HashSet<String>,
    total_restores: u64,
    total_destroys: u64,
    total_drop_caches: u64,
    total_gc_unmounts: u64,
}

pub struct MicroVmPool {
    config: MicroVmPoolConfig,
    backend: Arc<dyn VmBackend>,
    erofs_store: Arc<ErofsToolchainStore>,
    warm_tenants: Arc<WarmTenantsTracker>,
    base_snapshot: tokio::sync::OnceCell<BaseSnapshotInfo>,
    state: Mutex<PoolState>,
    pool_wake_notify: Notify,
}

enum ExistingMountPlan {
    NoToolchain,
    FastPath {
        slot_idx: usize,
    },
    MountSlot {
        slot_idx: usize,
        needs_unmount: bool,
    },
}

struct InFlightRestoreGuard {
    pool: Arc<MicroVmPool>,
    tenant_id: String,
    armed: bool,
}

impl InFlightRestoreGuard {
    fn disarm_locked(&mut self, state: &mut PoolState) {
        if self.armed {
            self.armed = false;
            state.in_flight_restores = state.in_flight_restores.saturating_sub(1);
            state.in_flight_tenant_restores.remove(&self.tenant_id);
        }
    }
}

impl Drop for InFlightRestoreGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let mut state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        state.in_flight_restores = state.in_flight_restores.saturating_sub(1);
        state.in_flight_tenant_restores.remove(&self.tenant_id);
        self.pool.pool_wake_notify.notify_waiters();
    }
}

struct PendingResumeGuard {
    pool: Arc<MicroVmPool>,
    vm_id: String,
    armed: bool,
}

impl PendingResumeGuard {
    fn arm_locked(&mut self, state: &mut PoolState) {
        if !self.armed
            && let Some(st) = state.vm_states.get_mut(&self.vm_id)
        {
            st.pending_resumes += 1;
            self.armed = true;
        }
    }

    fn disarm_locked(&mut self, state: &mut PoolState) {
        if self.armed {
            self.armed = false;
            if let Some(st) = state.vm_states.get_mut(&self.vm_id) {
                st.pending_resumes = st.pending_resumes.saturating_sub(1);
            }
        }
    }
}

impl Drop for PendingResumeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let mut state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = state.vm_states.get_mut(&self.vm_id) {
            st.pending_resumes = st.pending_resumes.saturating_sub(1);
        }
        self.pool.pool_wake_notify.notify_waiters();
    }
}

struct RestoredVmCleanupGuard {
    vm: Option<Arc<dyn ManagedVm>>,
}

impl RestoredVmCleanupGuard {
    fn vm_ref(&self) -> &Arc<dyn ManagedVm> {
        self.vm
            .as_ref()
            .expect("RestoredVmCleanupGuard accessed after take")
    }

    fn take(&mut self) -> Arc<dyn ManagedVm> {
        self.vm
            .take()
            .expect("RestoredVmCleanupGuard taken more than once")
    }
}

impl Drop for RestoredVmCleanupGuard {
    fn drop(&mut self) {
        if let Some(vm) = self.vm.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = vm.destroy().await;
            });
        }
    }
}

struct AcquireReservationGuard {
    pool: Arc<MicroVmPool>,
    entry: Arc<VmEntryHandle>,
    req_slots: u32,
    pinned_slot: Option<usize>,
    busy_slot: Option<usize>,
    mutating_slot: bool,
    armed: bool,
}

impl AcquireReservationGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for AcquireReservationGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let taint_now = self.mutating_slot || self.entry.vm.is_tainted();
        let (destroy_entry, sync_entry) = {
            let mut guard = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
            let state = &mut *guard;
            let draining = state.draining;
            let mut destroy = false;
            let mut sync = false;
            if let Some(st) = state.vm_states.get_mut(&self.entry.vm_id) {
                st.active_jobs = st.active_jobs.saturating_sub(1);
                st.active_cpu_slots = st.active_cpu_slots.saturating_sub(self.req_slots);
                if let Some(slot_idx) = self.busy_slot {
                    st.slots[slot_idx].busy = false;
                }
                if let Some(slot_idx) = self.pinned_slot {
                    st.slots[slot_idx].active_job_pins =
                        st.slots[slot_idx].active_job_pins.saturating_sub(1);
                }
                if taint_now {
                    st.tainted = true;
                }
                if taint_now
                    || (st.active_jobs == 0
                        && (st.removed || st.tainted || st.retiring || draining))
                {
                    let remove_state = st.active_jobs == 0;
                    let removed_now = if !st.removed {
                        st.removed = true;
                        true
                    } else {
                        false
                    };
                    if remove_state {
                        state.vm_states.remove(&self.entry.vm_id);
                    }
                    if removed_now {
                        state.vms.remove(&self.entry.vm_id);
                        self.pool.sync_warm_tenants_locked(state);
                    }
                    destroy = true;
                } else if !st.removed && !st.tainted {
                    sync = true;
                }
            }
            self.pool.pool_wake_notify.notify_waiters();
            (
                destroy.then(|| Arc::clone(&self.entry)),
                sync.then(|| Arc::clone(&self.entry)),
            )
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let pool = Arc::clone(&self.pool);
            handle.spawn(async move {
                if let Some(entry) = destroy_entry {
                    pool.destroy_vm_once(&entry).await;
                } else if let Some(entry) = sync_entry {
                    let _ = pool.sync_vm_cpu_max(&entry).await;
                }
            });
        }
    }
}

struct BusySlotsGuard<'a> {
    pool: &'a MicroVmPool,
    claimed: Vec<(Arc<VmEntryHandle>, usize, bool)>,
}

impl BusySlotsGuard<'_> {
    fn mark_finished(&mut self, idx: usize) {
        if let Some(item) = self.claimed.get_mut(idx) {
            item.2 = false;
        }
    }
}

impl Drop for BusySlotsGuard<'_> {
    fn drop(&mut self) {
        let mut any_cleared = false;
        let mut state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        for (entry, slot_idx, still_busy) in &mut self.claimed {
            if *still_busy {
                *still_busy = false;
                if let Some(st) = state.vm_states.get_mut(&entry.vm_id) {
                    st.slots[*slot_idx].busy = false;
                }
                any_cleared = true;
            }
        }
        if any_cleared {
            self.pool.pool_wake_notify.notify_waiters();
        }
    }
}

enum FinishAction {
    Destroy(Arc<VmEntryHandle>),
    SyncAndEvict {
        sync_entry: Option<Arc<VmEntryHandle>>,
        evict: Vec<Arc<VmEntryHandle>>,
    },
}

impl MicroVmPool {
    pub fn new(
        config: MicroVmPoolConfig,
        backend: Arc<dyn VmBackend>,
        erofs_store: Arc<ErofsToolchainStore>,
        warm_tenants: Arc<WarmTenantsTracker>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            backend,
            erofs_store,
            warm_tenants,
            base_snapshot: tokio::sync::OnceCell::new(),
            state: Mutex::new(PoolState::default()),
            pool_wake_notify: Notify::new(),
        })
    }

    pub fn erofs_store(&self) -> Arc<ErofsToolchainStore> {
        Arc::clone(&self.erofs_store)
    }

    pub fn warm_tenants(&self) -> Arc<WarmTenantsTracker> {
        Arc::clone(&self.warm_tenants)
    }

    pub async fn initialize_base_snapshot(&self) -> anyhow::Result<BaseSnapshotInfo> {
        let info = self
            .base_snapshot
            .get_or_try_init(|| async { self.backend.create_base_snapshot().await })
            .await?;
        Ok(info.clone())
    }

    pub fn base_snapshot_info(&self) -> Option<BaseSnapshotInfo> {
        self.base_snapshot.get().cloned()
    }

    pub fn vm_vcpus(&self) -> u32 {
        self.config.vm_vcpus
    }

    pub fn spawn_background_tasks(self: &Arc<Self>) -> MicroVmPoolBackgroundGuard {
        let pool_sweep = Arc::clone(self);
        let pressure_notify = self.warm_tenants.pressure_notify();
        let sweeper_interval = self.config.sweeper_interval.max(Duration::from_millis(1));
        let sweeper_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(sweeper_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = interval.tick() => {}
                    _ = pool_sweep.pool_wake_notify.notified() => {}
                    _ = pressure_notify.notified() => {}
                }
                pool_sweep.sweep_once().await;
            }
        });

        let pool_gc = Arc::clone(self);
        let mut rx = self.erofs_store.subscribe_gc_unmounts();
        let gc_handle = tokio::spawn(async move {
            let initial = pool_gc.erofs_store.pending_gc_hashes();
            if !initial.is_empty() {
                pool_gc.proactive_gc_unmount_hashes(&initial).await;
            }
            loop {
                match rx.recv().await {
                    Ok(hash) => {
                        pool_gc.proactive_gc_unmount_hashes(&[hash]).await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let pending = pool_gc.erofs_store.pending_gc_hashes();
                        if !pending.is_empty() {
                            pool_gc.proactive_gc_unmount_hashes(&pending).await;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        MicroVmPoolBackgroundGuard {
            sweeper_handle,
            gc_handle,
        }
    }

    pub async fn acquire_lease(
        self: &Arc<Self>,
        tenant_id: &str,
        toolchain_hash: Option<&str>,
        initial_cpu_slots: u32,
    ) -> anyhow::Result<Arc<VmJobLease>> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id must not be empty");
        let req_slots = initial_cpu_slots.clamp(1, self.config.vm_vcpus);

        loop {
            let notified = self.pool_wake_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let mut tainted_to_destroy: Vec<Arc<VmEntryHandle>> = Vec::new();
            let mut idle_evict_to_destroy: Vec<Arc<VmEntryHandle>> = Vec::new();
            let mut existing_selection: Option<(Arc<VmEntryHandle>, ExistingMountPlan)> = None;
            let mut wait_notify = false;
            let mut restore_guard: Option<InFlightRestoreGuard> = None;

            {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                anyhow::ensure!(!state.draining, "microVM pool is draining");

                // Reap any idle VMs whose underlying transport became tainted asynchronously.
                let mut tainted_idle_ids = Vec::new();
                {
                    let pool_state = &mut *state;
                    for (vm_id, entry) in &pool_state.vms {
                        if let Some(st) = pool_state.vm_states.get_mut(vm_id) {
                            if entry.vm.is_tainted() {
                                st.tainted = true;
                            }
                            if st.tainted && st.active_jobs == 0 {
                                tainted_idle_ids.push(vm_id.clone());
                            }
                        }
                    }
                }
                for vm_id in tainted_idle_ids {
                    if let Some(entry) = Self::remove_vm_locked(&mut state, &vm_id) {
                        tainted_to_destroy.push(entry);
                    }
                }
                if !tainted_to_destroy.is_empty() {
                    self.sync_warm_tenants_locked(&state);
                    self.pool_wake_notify.notify_waiters();
                }

                // Try selecting an existing VM for this tenant.
                if let Some((vm_id, plan)) = self.select_existing_vm_locked(
                    &state,
                    tenant_id,
                    toolchain_hash,
                    req_slots,
                ) {
                    let entry = Arc::clone(
                        state
                            .vms
                            .get(&vm_id)
                            .expect("selected vm_id must exist in state.vms"),
                    );
                    let st = state
                        .vm_states
                        .get_mut(&vm_id)
                        .expect("selected vm_id must exist in state.vm_states");
                    st.active_jobs += 1;
                    st.active_cpu_slots += req_slots;
                    st.total_jobs += 1;
                    st.last_used_at = Instant::now();
                    st.caches_dropped_since_last_job = false;
                    if st.active_jobs == 1 {
                        st.job_seq = st.job_seq.wrapping_add(1);
                    }
                    match plan {
                        ExistingMountPlan::FastPath { slot_idx } => {
                            st.slot_lru_seq = st.slot_lru_seq.wrapping_add(1);
                            let seq = st.slot_lru_seq;
                            st.slots[slot_idx].active_job_pins += 1;
                            st.slots[slot_idx].last_used_seq = seq;
                        }
                        ExistingMountPlan::MountSlot { slot_idx, .. } => {
                            st.slots[slot_idx].busy = true;
                        }
                        ExistingMountPlan::NoToolchain => {}
                    }
                    existing_selection = Some((entry, plan));
                } else if state.in_flight_tenant_restores.contains(tenant_id) {
                    wait_notify = true;
                } else if state.vms.len() + state.in_flight_restores >= self.config.max_warm_vms
                    && let Some(evict_id) = Self::oldest_idle_vm_id_locked(&state)
                {
                    // Before restoring a new VM, evict LRU idle VMs to respect max_warm_vms.
                    while state.vms.len() + state.in_flight_restores >= self.config.max_warm_vms {
                        let Some(id) = Self::oldest_idle_vm_id_locked(&state) else {
                            break;
                        };
                        if let Some(entry) = Self::remove_vm_locked(&mut state, &id) {
                            idle_evict_to_destroy.push(entry);
                        } else {
                            break;
                        }
                    }
                    if idle_evict_to_destroy.is_empty() {
                        // Unreachable because `evict_id` existed, but keep total-cap check safe.
                        let _ = evict_id;
                    } else {
                        self.sync_warm_tenants_locked(&state);
                        self.pool_wake_notify.notify_waiters();
                    }
                } else if state.vms.len() + state.in_flight_restores >= self.config.max_total_vms {
                    wait_notify = true;
                } else {
                    state.in_flight_restores += 1;
                    state.in_flight_tenant_restores.insert(tenant_id.to_string());
                    restore_guard = Some(InFlightRestoreGuard {
                        pool: Arc::clone(self),
                        tenant_id: tenant_id.to_string(),
                        armed: true,
                    });
                }
            }

            for entry in tainted_to_destroy {
                self.destroy_vm_once(&entry).await;
            }

            if wait_notify {
                notified.await;
                continue;
            }

            if !idle_evict_to_destroy.is_empty() {
                for entry in idle_evict_to_destroy {
                    self.destroy_vm_once(&entry).await;
                }
                continue;
            }

            if let Some((entry, plan)) = existing_selection {
                return self
                    .finish_existing_vm_acquire(entry, plan, toolchain_hash, req_slots)
                    .await;
            }

            if let Some(mut r_guard) = restore_guard {
                let backend = Arc::clone(&self.backend);
                let tenant_owned = tenant_id.to_string();
                let pool_ref = Arc::clone(self);
                let (tx, rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let res = backend.restore_tenant_vm(&tenant_owned, req_slots).await;
                    if let Err(Ok(vm)) = tx.send(res) {
                        if let Err(err) = vm.destroy().await {
                            tracing::warn!(
                                vm_id = %vm.vm_id(),
                                tenant_id = %vm.tenant_id(),
                                error = %err,
                                "failed to destroy orphaned restored microVM after acquire cancellation"
                            );
                        }
                        let mut state = pool_ref.state.lock().unwrap_or_else(|e| e.into_inner());
                        state.total_destroys += 1;
                    }
                });
                let vm = rx
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("restore task exited unexpectedly for tenant {tenant_id}")
                    })?
                    .with_context(|| {
                        format!("failed restoring microVM for tenant {tenant_id}")
                    })?;
                let mut vm_cleanup = RestoredVmCleanupGuard { vm: Some(vm) };

                if let Some(hash) = toolchain_hash {
                    let mount_guard = self.erofs_store.acquire_mount(hash)?;
                    vm_cleanup
                        .vm_ref()
                        .mount_toolchain_slot(0, mount_guard)
                        .await
                        .with_context(|| {
                            format!(
                                "failed mounting initial toolchain {hash} into slot 0 of VM {}",
                                vm_cleanup.vm_ref().vm_id()
                            )
                        })?;
                }

                let reg_res = {
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if state.draining {
                        r_guard.disarm_locked(&mut state);
                        self.pool_wake_notify.notify_waiters();
                        Err("microVM pool is draining")
                    } else if vm_cleanup.vm_ref().is_tainted() {
                        r_guard.disarm_locked(&mut state);
                        self.pool_wake_notify.notify_waiters();
                        Err("restored microVM became tainted before registration")
                    } else {
                        let vm = vm_cleanup.take();
                        r_guard.disarm_locked(&mut state);
                        state.total_restores += 1;

                        let vm_id = vm.vm_id().to_string();
                        let data_client = vm.data_client();
                        let entry = Arc::new(VmEntryHandle {
                            vm_id: vm_id.clone(),
                            tenant_id: tenant_id.to_string(),
                            vm_vcpus: self.config.vm_vcpus,
                            vm,
                            created_at: Instant::now(),
                            destroyed: AtomicBool::new(false),
                            cpu_sync_lock: tokio::sync::Mutex::new(()),
                        });

                        let mut slots: [ToolchainSlotState; MAX_TOOLCHAIN_SLOTS] = Default::default();
                        let mut slot_lru_seq = 0;
                        let toolchain_slot = if let Some(hash) = toolchain_hash {
                            slot_lru_seq = 1;
                            slots[0] = ToolchainSlotState {
                                mounted_hash: Some(hash.to_string()),
                                active_job_pins: 1,
                                last_used_seq: 1,
                                busy: false,
                            };
                            Some(0u8)
                        } else {
                            None
                        };

                        let mut vm_state = VmMutableState {
                            last_used_at: Instant::now(),
                            active_jobs: 1,
                            active_cpu_slots: req_slots,
                            total_jobs: 1,
                            job_seq: 1,
                            slot_lru_seq,
                            slots,
                            caches_dropped_since_last_job: false,
                            pending_resumes: 0,
                            tainted: false,
                            retiring: false,
                            removed: false,
                        };
                        if (self.config.max_jobs > 0 && vm_state.total_jobs >= self.config.max_jobs)
                            || (!self.config.max_lifetime.is_zero()
                                && entry.created_at.elapsed() >= self.config.max_lifetime)
                        {
                            vm_state.retiring = true;
                        }

                        let lease_id = state.next_lease_id;
                        state.next_lease_id = state.next_lease_id.wrapping_add(1);
                        state.leases.insert(lease_id, req_slots);
                        state.vms.insert(vm_id.clone(), Arc::clone(&entry));
                        state.vm_states.insert(vm_id, vm_state);
                        self.sync_warm_tenants_locked(&state);
                        self.pool_wake_notify.notify_waiters();

                        Ok(Arc::new(VmJobLease::new(
                            Arc::clone(self),
                            entry,
                            lease_id,
                            req_slots,
                            toolchain_slot,
                            data_client,
                        )))
                    }
                };

                match reg_res {
                    Ok(lease) => return Ok(lease),
                    Err(msg) => {
                        if let Some(vm) = vm_cleanup.vm.take() {
                            let _ = vm.destroy().await;
                        }
                        anyhow::bail!("{msg}");
                    }
                }
            }
        }
    }

    async fn finish_existing_vm_acquire(
        self: &Arc<Self>,
        entry: Arc<VmEntryHandle>,
        plan: ExistingMountPlan,
        toolchain_hash: Option<&str>,
        req_slots: u32,
    ) -> anyhow::Result<Arc<VmJobLease>> {
        let mut res_guard = match plan {
            ExistingMountPlan::NoToolchain => AcquireReservationGuard {
                pool: Arc::clone(self),
                entry: Arc::clone(&entry),
                req_slots,
                pinned_slot: None,
                busy_slot: None,
                mutating_slot: false,
                armed: true,
            },
            ExistingMountPlan::FastPath { slot_idx } => AcquireReservationGuard {
                pool: Arc::clone(self),
                entry: Arc::clone(&entry),
                req_slots,
                pinned_slot: Some(slot_idx),
                busy_slot: None,
                mutating_slot: false,
                armed: true,
            },
            ExistingMountPlan::MountSlot { slot_idx, .. } => AcquireReservationGuard {
                pool: Arc::clone(self),
                entry: Arc::clone(&entry),
                req_slots,
                pinned_slot: None,
                busy_slot: Some(slot_idx),
                mutating_slot: false,
                armed: true,
            },
        };

        let toolchain_slot = match plan {
            ExistingMountPlan::NoToolchain => None,
            ExistingMountPlan::FastPath { slot_idx } => Some(slot_idx as u8),
            ExistingMountPlan::MountSlot {
                slot_idx,
                needs_unmount,
            } => {
                let hash = toolchain_hash.expect("MountSlot plan requires toolchain_hash");
                let mount_guard = self.erofs_store.acquire_mount(hash)?;

                res_guard.mutating_slot = true;
                if needs_unmount {
                    if let Err(err) = entry.vm.unmount_toolchain_slot(slot_idx as u8).await {
                        if entry.vm.is_tainted() {
                            self.taint_and_destroy_entry(&entry).await;
                        }
                        return Err(err);
                    }
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(st) = state.vm_states.get_mut(&entry.vm_id) {
                        st.slots[slot_idx].mounted_hash = None;
                    }
                }

                if let Err(err) = entry.vm.mount_toolchain_slot(slot_idx as u8, mount_guard).await
                {
                    if entry.vm.is_tainted() {
                        self.taint_and_destroy_entry(&entry).await;
                    }
                    return Err(err);
                }

                {
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(st) = state.vm_states.get_mut(&entry.vm_id) {
                        st.slot_lru_seq = st.slot_lru_seq.wrapping_add(1);
                        let seq = st.slot_lru_seq;
                        st.slots[slot_idx].mounted_hash = Some(hash.to_string());
                        st.slots[slot_idx].active_job_pins += 1;
                        st.slots[slot_idx].last_used_seq = seq;
                        st.slots[slot_idx].busy = false;
                    }
                    res_guard.mutating_slot = false;
                }
                res_guard.busy_slot = None;
                res_guard.pinned_slot = Some(slot_idx);
                Some(slot_idx as u8)
            }
        };

        if let Err(err) = self.sync_vm_cpu_max(&entry).await {
            if entry.vm.is_tainted() {
                self.taint_and_destroy_entry(&entry).await;
            }
            return Err(err);
        }

        let lease = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            anyhow::ensure!(!state.draining, "microVM pool is draining");
            let vm_tainted = entry.vm.is_tainted();
            let invalid = state
                .vm_states
                .get(&entry.vm_id)
                .is_none_or(|st| st.removed || st.tainted || vm_tainted);
            anyhow::ensure!(
                !invalid,
                "microVM {} became unavailable during acquire",
                entry.vm_id
            );

            res_guard.disarm();
            let lease_id = state.next_lease_id;
            state.next_lease_id = state.next_lease_id.wrapping_add(1);
            state.leases.insert(lease_id, req_slots);

            let data_client = entry.vm.data_client();
            Arc::new(VmJobLease::new(
                Arc::clone(self),
                entry,
                lease_id,
                req_slots,
                toolchain_slot,
                data_client,
            ))
        };

        Ok(lease)
    }

    fn select_existing_vm_locked(
        &self,
        state: &PoolState,
        tenant_id: &str,
        toolchain_hash: Option<&str>,
        req_slots: u32,
    ) -> Option<(String, ExistingMountPlan)> {
        let mut eligible: Vec<(&String, &Arc<VmEntryHandle>, &VmMutableState)> = state
            .vms
            .iter()
            .filter_map(|(vm_id, entry)| {
                if entry.tenant_id != tenant_id {
                    return None;
                }
                let st = state.vm_states.get(vm_id)?;
                if st.removed
                    || st.tainted
                    || st.retiring
                    || st.pending_resumes > 0
                    || entry.vm.is_tainted()
                    || st.active_cpu_slots.saturating_add(req_slots) > entry.vm_vcpus
                {
                    return None;
                }
                Some((vm_id, entry, st))
            })
            .collect();

        // Prefer most recently used VM for cache locality.
        eligible.sort_by_key(|a| std::cmp::Reverse(a.2.last_used_at));

        let Some(hash) = toolchain_hash else {
            return eligible
                .first()
                .map(|(vm_id, _, _)| ((*vm_id).clone(), ExistingMountPlan::NoToolchain));
        };

        // Pass 1: 0ms fast path (already mounted & not busy).
        for (vm_id, _, st) in &eligible {
            for (slot_idx, slot) in st.slots.iter().enumerate() {
                if !slot.busy && slot.mounted_hash.as_deref() == Some(hash) {
                    return Some((
                        (*vm_id).clone(),
                        ExistingMountPlan::FastPath { slot_idx },
                    ));
                }
            }
        }

        // Pass 2: empty non-busy slot.
        for (vm_id, _, st) in &eligible {
            for (slot_idx, slot) in st.slots.iter().enumerate() {
                if !slot.busy && slot.active_job_pins == 0 && slot.mounted_hash.is_none() {
                    return Some((
                        (*vm_id).clone(),
                        ExistingMountPlan::MountSlot {
                            slot_idx,
                            needs_unmount: false,
                        },
                    ));
                }
            }
        }

        // Pass 3: LRU unpinned non-busy slot eviction.
        for (vm_id, _, st) in &eligible {
            let lru_slot = st
                .slots
                .iter()
                .enumerate()
                .filter(|(_, slot)| !slot.busy && slot.active_job_pins == 0)
                .min_by_key(|(_, slot)| slot.last_used_seq);
            if let Some((slot_idx, slot)) = lru_slot {
                return Some((
                    (*vm_id).clone(),
                    ExistingMountPlan::MountSlot {
                        slot_idx,
                        needs_unmount: slot.mounted_hash.is_some(),
                    },
                ));
            }
        }

        None
    }

    fn oldest_idle_vm_id_locked(state: &PoolState) -> Option<String> {
        state
            .vms
            .keys()
            .filter_map(|vm_id| {
                let st = state.vm_states.get(vm_id)?;
                if st.active_jobs == 0 {
                    Some((vm_id, st.last_used_at))
                } else {
                    None
                }
            })
            .min_by_key(|(_, last_used)| *last_used)
            .map(|(vm_id, _)| vm_id.clone())
    }

    fn remove_vm_locked(state: &mut PoolState, vm_id: &str) -> Option<Arc<VmEntryHandle>> {
        let entry = state.vms.remove(vm_id)?;
        if let Some(st) = state.vm_states.get_mut(vm_id) {
            st.removed = true;
            if st.active_jobs == 0 {
                state.vm_states.remove(vm_id);
            }
        }
        Some(entry)
    }

    fn sync_warm_tenants_locked(&self, state: &PoolState) {
        let tenants = state.vms.values().map(|entry| entry.tenant_id.as_str());
        self.warm_tenants.set_warm_tenants(tenants);
    }

    async fn destroy_vm_once(&self, entry: &VmEntryHandle) {
        if !entry.destroyed.swap(true, Ordering::AcqRel) {
            if let Err(err) = entry.vm.destroy().await {
                tracing::warn!(
                    vm_id = %entry.vm_id,
                    tenant_id = %entry.tenant_id,
                    error = %err,
                    "failed to destroy microVM"
                );
            }
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.total_destroys += 1;
        }
    }

    async fn taint_and_destroy_entry(&self, entry: &Arc<VmEntryHandle>) {
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let state = &mut *guard;
            let mut removed_now = false;
            if let Some(st) = state.vm_states.get_mut(&entry.vm_id) {
                st.tainted = true;
                if !st.removed {
                    st.removed = true;
                    state.vms.remove(&entry.vm_id);
                    removed_now = true;
                }
                if st.active_jobs == 0 {
                    state.vm_states.remove(&entry.vm_id);
                }
            }
            if removed_now {
                self.sync_warm_tenants_locked(state);
            }
            self.pool_wake_notify.notify_waiters();
        }
        self.destroy_vm_once(entry).await;
    }

    async fn sync_vm_cpu_max(&self, entry: &VmEntryHandle) -> anyhow::Result<()> {
        let _cpu_guard = entry.cpu_sync_lock.lock().await;
        let target_slots = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(st) = state.vm_states.get(&entry.vm_id) else {
                return Ok(());
            };
            if st.removed || st.tainted {
                return Ok(());
            }
            st.active_cpu_slots.max(1)
        };
        entry.vm.update_cpu_max(target_slots).await
    }

    pub async fn sweep_once(&self) {
        let host_mem = self.backend.read_host_memory();
        let other_tenants_queued = self.warm_tenants.other_tenants_queued();

        let (to_destroy, drop_cache_candidates) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let state = &mut *guard;
            let draining = state.draining;
            let mut destroy_ids: Vec<String> = Vec::new();
            let mut remaining_idle: Vec<(String, Instant)> = Vec::new();

            let mut newly_tainted = false;
            for (vm_id, entry) in &state.vms {
                let Some(st) = state.vm_states.get_mut(vm_id) else {
                    continue;
                };
                if !st.tainted && entry.vm.is_tainted() {
                    st.tainted = true;
                    newly_tainted = true;
                }
                if (self.config.max_jobs > 0 && st.total_jobs >= self.config.max_jobs)
                    || (!self.config.max_lifetime.is_zero()
                        && entry.created_at.elapsed() >= self.config.max_lifetime)
                {
                    st.retiring = true;
                }

                if st.active_jobs > 0 {
                    continue;
                }

                if draining
                    || st.tainted
                    || st.retiring
                    || st.last_used_at.elapsed() >= self.config.idle_ttl
                {
                    destroy_ids.push(vm_id.clone());
                } else {
                    remaining_idle.push((vm_id.clone(), st.last_used_at));
                }
            }

            let mut to_destroy = Vec::new();
            for vm_id in destroy_ids {
                if let Some(entry) = Self::remove_vm_locked(state, &vm_id) {
                    to_destroy.push(entry);
                }
            }

            // Oldest (LRU) idle VMs first.
            remaining_idle.sort_by_key(|(_, last_used)| *last_used);
            let mut remaining_idx = 0;

            // 1. Enforce max_warm_vms cap.
            while state.vms.len() + state.in_flight_restores > self.config.max_warm_vms
                && remaining_idx < remaining_idle.len()
            {
                let vm_id = &remaining_idle[remaining_idx].0;
                remaining_idx += 1;
                if let Some(entry) = Self::remove_vm_locked(state, vm_id) {
                    to_destroy.push(entry);
                }
            }

            // 2. Enforce host free-RAM watermark (evict one LRU idle VM per sweep).
            if self.config.free_ram_watermark_fraction > 0.0
                && let Some(mem) = host_mem
                && mem.mem_total_bytes > 0
                && (mem.mem_available_bytes as f64 / mem.mem_total_bytes as f64)
                    < self.config.free_ram_watermark_fraction
                && remaining_idx < remaining_idle.len()
            {
                let vm_id = &remaining_idle[remaining_idx].0;
                remaining_idx += 1;
                if let Some(entry) = Self::remove_vm_locked(state, vm_id) {
                    to_destroy.push(entry);
                }
            }

            // 3. Enforce Coordinator queue-pressure LRU eviction past grace.
            if other_tenants_queued {
                for (vm_id, last_used) in remaining_idle.iter().skip(remaining_idx) {
                    if last_used.elapsed() >= self.config.pressure_evict_grace {
                        if let Some(entry) = Self::remove_vm_locked(state, vm_id) {
                            to_destroy.push(entry);
                        }
                        break;
                    }
                }
            }

            if !to_destroy.is_empty() {
                self.sync_warm_tenants_locked(state);
            }
            if !to_destroy.is_empty() || newly_tainted {
                self.pool_wake_notify.notify_waiters();
            }

            // 4. Collect idle drop_caches candidates.
            let mut drop_candidates = Vec::new();
            if !self.config.drop_caches_grace.is_zero() && !state.draining {
                for (vm_id, entry) in &state.vms {
                    if let Some(st) = state.vm_states.get(vm_id)
                        && st.active_jobs == 0
                        && !st.removed
                        && !st.tainted
                        && !st.caches_dropped_since_last_job
                        && st.last_used_at.elapsed() >= self.config.drop_caches_grace
                    {
                        drop_candidates.push((Arc::clone(entry), st.job_seq));
                    }
                }
            }

            (to_destroy, drop_candidates)
        };

        for entry in to_destroy {
            self.destroy_vm_once(&entry).await;
        }

        for (entry, seq_before) in drop_cache_candidates {
            let still_eligible = {
                let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                state.vm_states.get(&entry.vm_id).is_some_and(|st| {
                    !st.removed
                        && !st.tainted
                        && st.active_jobs == 0
                        && st.job_seq == seq_before
                        && !st.caches_dropped_since_last_job
                })
            };
            if !still_eligible {
                continue;
            }

            match entry.vm.drop_caches().await {
                Ok(()) => {
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.total_drop_caches += 1;
                    if let Some(st) = state.vm_states.get_mut(&entry.vm_id)
                        && st.job_seq == seq_before
                    {
                        st.caches_dropped_since_last_job = true;
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        vm_id = %entry.vm_id,
                        tenant_id = %entry.tenant_id,
                        error = %err,
                        "idle drop_caches failed on microVM"
                    );
                    if entry.vm.is_tainted() {
                        self.taint_and_destroy_entry(&entry).await;
                    }
                }
            }
        }

        let pending = self.erofs_store.pending_gc_hashes();
        if !pending.is_empty() {
            self.proactive_gc_unmount_hashes(&pending).await;
        }
    }

    pub async fn proactive_gc_unmount_hashes(&self, hashes: &[String]) {
        if hashes.is_empty() {
            return;
        }
        let target_set: HashSet<&str> = hashes.iter().map(String::as_str).collect();
        let mut busy_guard = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut claimed = Vec::new();
            let vm_ids: Vec<String> = state.vms.keys().cloned().collect();
            for vm_id in vm_ids {
                let Some(entry) = state.vms.get(&vm_id).map(Arc::clone) else {
                    continue;
                };
                let Some(st) = state.vm_states.get_mut(&vm_id) else {
                    continue;
                };
                if st.removed || st.tainted {
                    continue;
                }
                for slot_idx in 0..MAX_TOOLCHAIN_SLOTS {
                    let slot = &mut st.slots[slot_idx];
                    if !slot.busy
                        && slot.active_job_pins == 0
                        && slot
                            .mounted_hash
                            .as_deref()
                            .is_some_and(|h| target_set.contains(h))
                    {
                        slot.busy = true;
                        claimed.push((Arc::clone(&entry), slot_idx, true));
                    }
                }
            }
            BusySlotsGuard {
                pool: self,
                claimed,
            }
        };

        for idx in 0..busy_guard.claimed.len() {
            let (entry, slot_idx) = {
                let item = &busy_guard.claimed[idx];
                (Arc::clone(&item.0), item.1)
            };
            let res = entry.vm.unmount_toolchain_slot(slot_idx as u8).await;
            let mut should_taint_destroy = false;
            {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                match res {
                    Ok(()) => {
                        state.total_gc_unmounts += 1;
                        if let Some(st) = state.vm_states.get_mut(&entry.vm_id) {
                            st.slots[slot_idx].mounted_hash = None;
                            st.slots[slot_idx].busy = false;
                        }
                        self.pool_wake_notify.notify_waiters();
                    }
                    Err(ref err) => {
                        tracing::debug!(
                            vm_id = %entry.vm_id,
                            slot = slot_idx,
                            error = %err,
                            "proactive GC unmount_toolchain_slot failed"
                        );
                        if let Some(st) = state.vm_states.get_mut(&entry.vm_id) {
                            st.slots[slot_idx].busy = false;
                        }
                        if entry.vm.is_tainted() {
                            should_taint_destroy = true;
                        } else {
                            self.pool_wake_notify.notify_waiters();
                        }
                    }
                }
            }
            busy_guard.mark_finished(idx);
            if should_taint_destroy {
                self.taint_and_destroy_entry(&entry).await;
            }
        }
    }

    pub async fn begin_drain(&self) {
        let to_destroy = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.draining = true;
            let idle_ids: Vec<String> = state
                .vms
                .keys()
                .filter(|vm_id| {
                    state
                        .vm_states
                        .get(*vm_id)
                        .is_some_and(|st| st.active_jobs == 0)
                })
                .cloned()
                .collect();
            let mut destroy = Vec::with_capacity(idle_ids.len());
            for vm_id in idle_ids {
                if let Some(entry) = Self::remove_vm_locked(&mut state, &vm_id) {
                    destroy.push(entry);
                }
            }
            self.sync_warm_tenants_locked(&state);
            self.pool_wake_notify.notify_waiters();
            destroy
        };

        for entry in to_destroy {
            self.destroy_vm_once(&entry).await;
        }
    }

    pub async fn shutdown_all(&self) {
        let to_destroy = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.draining = true;
            let all_ids: Vec<String> = state.vms.keys().cloned().collect();
            let mut destroy = Vec::with_capacity(all_ids.len());
            for vm_id in all_ids {
                if let Some(entry) = Self::remove_vm_locked(&mut state, &vm_id) {
                    destroy.push(entry);
                }
            }
            self.sync_warm_tenants_locked(&state);
            self.pool_wake_notify.notify_waiters();
            destroy
        };

        for entry in to_destroy {
            self.destroy_vm_once(&entry).await;
        }
    }

    pub fn stats_snapshot(&self) -> MicroVmPoolStats {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut active_vms = 0usize;
        let mut idle_vms = 0usize;
        let mut retiring_vms = 0usize;
        for vm_id in state.vms.keys() {
            if let Some(st) = state.vm_states.get(vm_id) {
                if st.active_jobs > 0 {
                    active_vms += 1;
                } else {
                    idle_vms += 1;
                }
                if st.retiring {
                    retiring_vms += 1;
                }
            }
        }
        MicroVmPoolStats {
            total_vms: state.vms.len(),
            active_vms,
            idle_vms,
            retiring_vms,
            total_restores: state.total_restores,
            total_destroys: state.total_destroys,
            total_drop_caches: state.total_drop_caches,
            total_gc_unmounts: state.total_gc_unmounts,
        }
    }
}

pub struct VmJobLease {
    pool: Arc<MicroVmPool>,
    entry: Arc<VmEntryHandle>,
    lease_id: u64,
    cached_cpu_slots: AtomicU32,
    toolchain_slot: Option<u8>,
    data_client: GuestDataClient,
}

impl VmJobLease {
    fn new(
        pool: Arc<MicroVmPool>,
        entry: Arc<VmEntryHandle>,
        lease_id: u64,
        initial_cpu_slots: u32,
        toolchain_slot: Option<u8>,
        data_client: GuestDataClient,
    ) -> Self {
        Self {
            pool,
            entry,
            lease_id,
            cached_cpu_slots: AtomicU32::new(initial_cpu_slots),
            toolchain_slot,
            data_client,
        }
    }

    pub fn vm_id(&self) -> &str {
        &self.entry.vm_id
    }

    pub fn tenant_id(&self) -> &str {
        &self.entry.tenant_id
    }

    pub fn vm_vcpus(&self) -> u32 {
        self.entry.vm_vcpus
    }

    pub fn current_cpu_slots(&self) -> u32 {
        self.cached_cpu_slots.load(Ordering::Acquire)
    }

    pub fn data_client(&self) -> GuestDataClient {
        self.data_client.clone()
    }

    pub fn toolchain_slot(&self) -> Option<u8> {
        self.toolchain_slot
    }

    pub fn available_boost_headroom(&self) -> u32 {
        let state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&lease_slots) = state.leases.get(&self.lease_id) else {
            return 0;
        };
        if lease_slots == 0 {
            return 0;
        }
        let Some(st) = state.vm_states.get(&self.entry.vm_id) else {
            return 0;
        };
        if st.removed
            || st.tainted
            || st.pending_resumes > 0
            || self.entry.vm.is_tainted()
            || state.draining
        {
            return 0;
        }
        self.entry.vm_vcpus.saturating_sub(st.active_cpu_slots)
    }

    pub async fn release_cpu_slots(&self, delta: u32) {
        if delta == 0 {
            return;
        }
        let should_sync = {
            let mut state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(lease_slots) = state.leases.get_mut(&self.lease_id) else {
                return;
            };
            let actual = delta.min(lease_slots.saturating_sub(1));
            if actual == 0 {
                return;
            }
            *lease_slots -= actual;
            self.cached_cpu_slots
                .store(*lease_slots, Ordering::Release);
            let Some(st) = state.vm_states.get_mut(&self.entry.vm_id) else {
                self.pool.pool_wake_notify.notify_waiters();
                return;
            };
            st.active_cpu_slots = st.active_cpu_slots.saturating_sub(actual);
            self.pool.pool_wake_notify.notify_waiters();
            !st.removed && !st.tainted
        };
        if should_sync {
            let _ = self.pool.sync_vm_cpu_max(&self.entry).await;
        }
    }

    pub async fn park_cpu_slots(&self) -> u32 {
        let (parked, should_sync) = {
            let mut state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(lease_slots) = state.leases.get_mut(&self.lease_id) else {
                self.cached_cpu_slots.store(0, Ordering::Release);
                return 0;
            };
            let n = *lease_slots;
            if n == 0 {
                self.cached_cpu_slots.store(0, Ordering::Release);
                return 0;
            }
            *lease_slots = 0;
            self.cached_cpu_slots.store(0, Ordering::Release);
            let should_sync = if let Some(st) = state.vm_states.get_mut(&self.entry.vm_id) {
                st.active_cpu_slots = st.active_cpu_slots.saturating_sub(n);
                !st.removed && !st.tainted
            } else {
                false
            };
            self.pool.pool_wake_notify.notify_waiters();
            (n, should_sync)
        };
        if should_sync {
            let _ = self.pool.sync_vm_cpu_max(&self.entry).await;
        }
        parked
    }

    pub async fn resume_cpu_slots(&self, target_slots: u32) -> u32 {
        if target_slots == 0 {
            return 0;
        }

        let mut guard = PendingResumeGuard {
            pool: Arc::clone(&self.pool),
            vm_id: self.entry.vm_id.clone(),
            armed: false,
        };

        let granted = loop {
            let notified = self.pool.pool_wake_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            enum ResumeStep {
                Return(u32),
                Wait,
                Granted(u32),
            }

            let step = {
                let mut state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
                let vm_tainted = self.entry.vm.is_tainted();
                let invalid = !state.leases.contains_key(&self.lease_id)
                    || state
                        .vm_states
                        .get(&self.entry.vm_id)
                        .is_none_or(|st| st.removed || st.tainted || vm_tainted);
                if invalid {
                    guard.disarm_locked(&mut state);
                    self.pool.pool_wake_notify.notify_waiters();
                    ResumeStep::Return(0)
                } else {
                    let current_lease_slots = *state
                        .leases
                        .get(&self.lease_id)
                        .expect("lease verified present above");
                    if current_lease_slots > 0 {
                        guard.disarm_locked(&mut state);
                        self.pool.pool_wake_notify.notify_waiters();
                        ResumeStep::Return(current_lease_slots)
                    } else {
                        let active_cpu_slots = state
                            .vm_states
                            .get(&self.entry.vm_id)
                            .expect("vm_state verified present above")
                            .active_cpu_slots;
                        let avail = self.entry.vm_vcpus.saturating_sub(active_cpu_slots);
                        if avail == 0 {
                            guard.arm_locked(&mut state);
                            ResumeStep::Wait
                        } else {
                            let granted = target_slots.min(avail).max(1);
                            if let Some(lease_slots) = state.leases.get_mut(&self.lease_id) {
                                *lease_slots = granted;
                            }
                            if let Some(st) = state.vm_states.get_mut(&self.entry.vm_id) {
                                st.active_cpu_slots += granted;
                            }
                            self.cached_cpu_slots.store(granted, Ordering::Release);
                            guard.disarm_locked(&mut state);
                            self.pool.pool_wake_notify.notify_waiters();
                            ResumeStep::Granted(granted)
                        }
                    }
                }
            };

            match step {
                ResumeStep::Return(n) => return n,
                ResumeStep::Wait => notified.await,
                ResumeStep::Granted(granted) => break granted,
            }
        };

        let sync_res = self.pool.sync_vm_cpu_max(&self.entry).await;

        let mut state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        let vm_ok = sync_res.is_ok()
            && !self.entry.vm.is_tainted()
            && state
                .vm_states
                .get(&self.entry.vm_id)
                .is_some_and(|st| !st.removed && !st.tainted);
        // Check `state.leases.get_mut` FIRST so a concurrent `finish()` never double-decrements.
        let Some(lease_slots) = state.leases.get_mut(&self.lease_id) else {
            self.cached_cpu_slots.store(0, Ordering::Release);
            self.pool.pool_wake_notify.notify_waiters();
            return 0;
        };
        if vm_ok {
            *lease_slots
        } else {
            let rollback = (*lease_slots).min(granted);
            *lease_slots -= rollback;
            self.cached_cpu_slots
                .store(*lease_slots, Ordering::Release);
            if let Some(st) = state.vm_states.get_mut(&self.entry.vm_id) {
                st.active_cpu_slots = st.active_cpu_slots.saturating_sub(rollback);
            }
            if rollback > 0 {
                self.pool.pool_wake_notify.notify_waiters();
            }
            0
        }
    }

    pub async fn try_add_cpu_slots_and_raise_cpu_max(&self, delta: u32) -> bool {
        if delta == 0 {
            let state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
            return state
                .leases
                .get(&self.lease_id)
                .is_some_and(|&slots| slots > 0)
                && state
                    .vm_states
                    .get(&self.entry.vm_id)
                    .is_some_and(|st| !st.removed && !st.tainted && st.pending_resumes == 0)
                && !self.entry.vm.is_tainted()
                && !state.draining;
        }

        {
            let mut state = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.draining {
                return false;
            }
            if state
                .leases
                .get(&self.lease_id)
                .is_none_or(|&slots| slots == 0)
            {
                return false;
            }
            let vm_tainted = self.entry.vm.is_tainted();
            let Some(st) = state.vm_states.get_mut(&self.entry.vm_id) else {
                return false;
            };
            if st.removed || st.tainted || st.pending_resumes > 0 || vm_tainted {
                return false;
            }
            if st.active_cpu_slots.saturating_add(delta) > self.entry.vm_vcpus {
                return false;
            }
            st.active_cpu_slots += delta;
            let lease_slots = state
                .leases
                .get_mut(&self.lease_id)
                .expect("lease verified present above");
            *lease_slots += delta;
            self.cached_cpu_slots
                .store(*lease_slots, Ordering::Release);
        }

        let sync_res = self.pool.sync_vm_cpu_max(&self.entry).await;

        let mut guard = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = &mut *guard;
        let vm_ok = sync_res.is_ok()
            && !self.entry.vm.is_tainted()
            && state
                .vm_states
                .get(&self.entry.vm_id)
                .is_some_and(|st| !st.removed && !st.tainted);
        // Check `lease.finished` FIRST so we never double-decrement if finish() already subtracted delta.
        let Some(lease_slots) = state.leases.get_mut(&self.lease_id) else {
            return false;
        };
        if vm_ok {
            true
        } else {
            let rollback = (*lease_slots).min(delta);
            *lease_slots -= rollback;
            self.cached_cpu_slots
                .store(*lease_slots, Ordering::Release);
            if let Some(st) = state.vm_states.get_mut(&self.entry.vm_id) {
                st.active_cpu_slots = st.active_cpu_slots.saturating_sub(rollback);
            }
            if rollback > 0 {
                self.pool.pool_wake_notify.notify_waiters();
            }
            false
        }
    }

    pub async fn mark_tainted_and_probe_oom(&self) -> Option<VmCgroupStatus> {
        let cgroup_status = self.entry.vm.query_cgroup_status().await.ok();
        self.pool.taint_and_destroy_entry(&self.entry).await;
        cgroup_status
    }

    fn finish_locked(&self) -> Option<FinishAction> {
        let mut guard = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = &mut *guard;
        let draining = state.draining;
        let lease_slots = state.leases.remove(&self.lease_id)?;
        self.cached_cpu_slots.store(0, Ordering::Release);
        let Some(st) = state.vm_states.get_mut(&self.entry.vm_id) else {
            self.pool.pool_wake_notify.notify_waiters();
            return None;
        };

        st.active_jobs = st.active_jobs.saturating_sub(1);
        st.active_cpu_slots = st.active_cpu_slots.saturating_sub(lease_slots);
        st.last_used_at = Instant::now();
        if let Some(slot_idx) = self.toolchain_slot {
            st.slots[usize::from(slot_idx)].active_job_pins = st.slots[usize::from(slot_idx)]
                .active_job_pins
                .saturating_sub(1);
        }
        if self.entry.vm.is_tainted() {
            st.tainted = true;
        }
        if (self.pool.config.max_jobs > 0 && st.total_jobs >= self.pool.config.max_jobs)
            || (!self.pool.config.max_lifetime.is_zero()
                && self.entry.created_at.elapsed() >= self.pool.config.max_lifetime)
        {
            st.retiring = true;
        }

        self.pool.pool_wake_notify.notify_waiters();

        if st.active_jobs == 0 && (st.removed || st.tainted || st.retiring || draining) {
            if !st.removed {
                st.removed = true;
                state.vms.remove(&self.entry.vm_id);
                self.pool.sync_warm_tenants_locked(state);
            }
            state.vm_states.remove(&self.entry.vm_id);
            return Some(FinishAction::Destroy(Arc::clone(&self.entry)));
        }

        let mut evict = Vec::new();
        let mut entry_evicted = false;
        if st.active_jobs == 0
            && state.vms.len() + state.in_flight_restores > self.pool.config.max_warm_vms
        {
            while state.vms.len() + state.in_flight_restores > self.pool.config.max_warm_vms {
                let Some(evict_id) = MicroVmPool::oldest_idle_vm_id_locked(state) else {
                    break;
                };
                if evict_id == self.entry.vm_id {
                    entry_evicted = true;
                }
                if let Some(ev_entry) = MicroVmPool::remove_vm_locked(state, &evict_id) {
                    evict.push(ev_entry);
                } else {
                    break;
                }
            }
            if !evict.is_empty() {
                self.pool.sync_warm_tenants_locked(state);
            }
        }

        let sync_entry = if !entry_evicted {
            Some(Arc::clone(&self.entry))
        } else {
            None
        };
        Some(FinishAction::SyncAndEvict { sync_entry, evict })
    }

    pub async fn finish(&self) {
        let Some(action) = self.finish_locked() else {
            return;
        };
        match action {
            FinishAction::Destroy(entry) => {
                self.pool.destroy_vm_once(&entry).await;
            }
            FinishAction::SyncAndEvict { sync_entry, evict } => {
                if let Some(entry) = sync_entry {
                    let _ = self.pool.sync_vm_cpu_max(&entry).await;
                }
                for ev in evict {
                    self.pool.destroy_vm_once(&ev).await;
                }
            }
        }
    }
}

impl Drop for VmJobLease {
    fn drop(&mut self) {
        let Some(action) = self.finish_locked() else {
            return;
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let pool = Arc::clone(&self.pool);
            handle.spawn(async move {
                match action {
                    FinishAction::Destroy(entry) => {
                        pool.destroy_vm_once(&entry).await;
                    }
                    FinishAction::SyncAndEvict { sync_entry, evict } => {
                        if let Some(entry) = sync_entry {
                            let _ = pool.sync_vm_cpu_max(&entry).await;
                        }
                        for ev in evict {
                            pool.destroy_vm_once(&ev).await;
                        }
                    }
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::AtomicU64;

    use crate::guest_proto::{GuestCapabilities, GuestStream};
    use crate::proto::ToolchainInfo;
    use crate::worker::erofs_store::ErofsPacker;
    use crate::worker::toolchain::DiscoveredToolchain;

    use super::*;

    struct TestPacker;

    impl ErofsPacker for TestPacker {
        fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
            std::fs::write(
                output_file,
                format!("erofs:{}", source_dir.display()).as_bytes(),
            )?;
            Ok(())
        }
    }

    fn make_toolchain(sysroot: &Path, name: &str) -> DiscoveredToolchain {
        let bin_dir = sysroot.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let rustc_bin = bin_dir.join("rustc");
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();
        DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.99.0".to_string(),
                commit_hash: format!("commit-{name}"),
                commit_date: "2026-10-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "21.1.0".to_string(),
                target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: true,
                llvm_targets: vec!["x86-64".to_string()],
                parallel_frontend_supported: true,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: false,
                supports_dtlto_leader: false,
                supports_fast_rmeta: false,
            },
            rustc_bin,
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: Some(name.to_string()),
        }
    }

    fn make_store_with_toolchains(
        root: &Path,
        count: usize,
    ) -> (Arc<ErofsToolchainStore>, Vec<(String, String)>) {
        let store = Arc::new(
            ErofsToolchainStore::with_packer(root.join("erofs"), Arc::new(TestPacker)).unwrap(),
        );
        store.ensure_stub_erofs().unwrap();
        let mut out = Vec::new();
        for i in 0..count {
            let name = format!("tc-{i}");
            let tc = make_toolchain(&root.join(&name), &name);
            let outcome = store.ensure_packed_toolchain(&tc).unwrap();
            out.push((name, outcome.image.hash));
        }
        (store, out)
    }

    struct MockManagedVm {
        vm_id: String,
        tenant_id: String,
        data_client: GuestDataClient,
        peer_stream: Mutex<Option<tokio::net::UnixStream>>,
        slots: Mutex<[Option<ErofsMountGuard>; MAX_TOOLCHAIN_SLOTS]>,
        tainted: AtomicBool,
        destroyed: AtomicBool,
        mount_calls: AtomicU64,
        unmount_calls: AtomicU64,
        drop_caches_calls: AtomicU64,
        cpu_max_updates: Mutex<Vec<u32>>,
        cgroup_status: Mutex<VmCgroupStatus>,
        mount_hook: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    }

    impl MockManagedVm {
        fn new(vm_id: String, tenant_id: String) -> Self {
            let (client_stream, peer_stream) =
                tokio::net::UnixStream::pair().expect("UnixStream::pair");
            let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_stream), None);
            Self {
                vm_id,
                tenant_id,
                data_client,
                peer_stream: Mutex::new(Some(peer_stream)),
                slots: Mutex::new(Default::default()),
                tainted: AtomicBool::new(false),
                destroyed: AtomicBool::new(false),
                mount_calls: AtomicU64::new(0),
                unmount_calls: AtomicU64::new(0),
                drop_caches_calls: AtomicU64::new(0),
                cpu_max_updates: Mutex::new(Vec::new()),
                cgroup_status: Mutex::new(VmCgroupStatus {
                    oom_killed: false,
                    alive: true,
                }),
                mount_hook: Mutex::new(None),
            }
        }

        fn set_mount_hook(&self, started: Arc<Notify>, release: Arc<Notify>) {
            *self.mount_hook.lock().unwrap() = Some((started, release));
        }

        fn set_oom_killed(&self, oom: bool) {
            let mut st = self.cgroup_status.lock().unwrap();
            st.oom_killed = oom;
            st.alive = !oom;
        }

        fn cpu_max_history(&self) -> Vec<u32> {
            self.cpu_max_updates.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl ManagedVm for MockManagedVm {
        fn vm_id(&self) -> &str {
            &self.vm_id
        }

        fn tenant_id(&self) -> &str {
            &self.tenant_id
        }

        fn data_client(&self) -> GuestDataClient {
            self.data_client.clone()
        }

        fn is_tainted(&self) -> bool {
            self.tainted.load(Ordering::Acquire) || self.data_client.is_tainted()
        }

        async fn mount_toolchain_slot(
            &self,
            slot: u8,
            guard: ErofsMountGuard,
        ) -> anyhow::Result<String> {
            self.mount_calls.fetch_add(1, Ordering::SeqCst);
            let hook = self.mount_hook.lock().unwrap().clone();
            if let Some((started, release)) = hook {
                started.notify_one();
                release.notified().await;
            }
            let mut slots = self.slots.lock().unwrap();
            let idx = usize::from(slot);
            anyhow::ensure!(slots[idx].is_none(), "slot {slot} already mounted");
            slots[idx] = Some(guard);
            Ok(format!("/run/shardc-tc/tc{slot}"))
        }

        async fn unmount_toolchain_slot(&self, slot: u8) -> anyhow::Result<()> {
            self.unmount_calls.fetch_add(1, Ordering::SeqCst);
            let mut slots = self.slots.lock().unwrap();
            let idx = usize::from(slot);
            anyhow::ensure!(slots[idx].is_some(), "slot {slot} not mounted");
            slots[idx].take();
            Ok(())
        }

        async fn update_cpu_max(&self, cpu_slots: u32) -> anyhow::Result<()> {
            self.cpu_max_updates.lock().unwrap().push(cpu_slots);
            Ok(())
        }

        async fn drop_caches(&self) -> anyhow::Result<()> {
            self.drop_caches_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn query_cgroup_status(&self) -> anyhow::Result<VmCgroupStatus> {
            Ok(*self.cgroup_status.lock().unwrap())
        }

        async fn destroy(&self) -> anyhow::Result<()> {
            self.destroyed.store(true, Ordering::Release);
            *self.peer_stream.lock().unwrap() = None;
            let mut slots = self.slots.lock().unwrap();
            for s in slots.iter_mut() {
                s.take();
            }
            Ok(())
        }
    }

    struct MockVmBackend {
        restore_delay: Duration,
        allocate_before_delay: bool,
        restore_started: Option<Arc<Notify>>,
        next_id: AtomicU64,
        restore_count: AtomicU64,
        host_memory: Mutex<Option<HostMemorySnapshot>>,
        created_vms: Mutex<Vec<Arc<MockManagedVm>>>,
    }

    impl MockVmBackend {
        fn new(restore_delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                restore_delay,
                allocate_before_delay: false,
                restore_started: None,
                next_id: AtomicU64::new(1),
                restore_count: AtomicU64::new(0),
                host_memory: Mutex::new(Some(HostMemorySnapshot {
                    mem_total_bytes: 16 * 1024 * 1024 * 1024,
                    mem_available_bytes: 12 * 1024 * 1024 * 1024,
                })),
                created_vms: Mutex::new(Vec::new()),
            })
        }

        fn new_allocate_before_delay(
            restore_delay: Duration,
            restore_started: Arc<Notify>,
        ) -> Arc<Self> {
            Arc::new(Self {
                restore_delay,
                allocate_before_delay: true,
                restore_started: Some(restore_started),
                next_id: AtomicU64::new(1),
                restore_count: AtomicU64::new(0),
                host_memory: Mutex::new(Some(HostMemorySnapshot {
                    mem_total_bytes: 16 * 1024 * 1024 * 1024,
                    mem_available_bytes: 12 * 1024 * 1024 * 1024,
                })),
                created_vms: Mutex::new(Vec::new()),
            })
        }

        fn vm_by_id(&self, vm_id: &str) -> Arc<MockManagedVm> {
            self.created_vms
                .lock()
                .unwrap()
                .iter()
                .find(|v| v.vm_id == vm_id)
                .cloned()
                .expect("mock vm must exist")
        }

        fn set_host_memory(&self, mem: Option<HostMemorySnapshot>) {
            *self.host_memory.lock().unwrap() = mem;
        }
    }

    #[async_trait::async_trait]
    impl VmBackend for MockVmBackend {
        async fn create_base_snapshot(&self) -> anyhow::Result<BaseSnapshotInfo> {
            Ok(BaseSnapshotInfo {
                capabilities: GuestCapabilities {
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    glibc_major: 2,
                    glibc_minor: 35,
                    has_glibc: true,
                    supports_native_linking: true,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    supports_gnu_lld: true,
                    supports_darwin_lld: false,
                    supports_real_ws_manifest: false,
                    supports_self_contained_linking: false,
                    supports_msvc_lld: false,
                    supports_ws_extra_files: false,
                    dtlto_clang_backends: Vec::new(),
                    supports_dtlto_leader: false,
                    supports_dtlto_peer: false,
                    supports_dtlto_split_debuginfo: false,
                },
                vcpu_count: 8,
                mem_size_mib: 4096,
                boot_duration_ms: 10,
            })
        }

        async fn restore_tenant_vm(
            &self,
            tenant_id: &str,
            _initial_cpu_slots: u32,
        ) -> anyhow::Result<Arc<dyn ManagedVm>> {
            let allocate = || {
                let id = self.next_id.fetch_add(1, Ordering::SeqCst);
                self.restore_count.fetch_add(1, Ordering::SeqCst);
                let vm = Arc::new(MockManagedVm::new(
                    format!("vm-{id}"),
                    tenant_id.to_string(),
                ));
                self.created_vms.lock().unwrap().push(Arc::clone(&vm));
                vm
            };

            if self.allocate_before_delay {
                let vm = allocate();
                if let Some(ref notify) = self.restore_started {
                    notify.notify_one();
                }
                if !self.restore_delay.is_zero() {
                    tokio::time::sleep(self.restore_delay).await;
                }
                return Ok(vm);
            }

            if !self.restore_delay.is_zero() {
                tokio::time::sleep(self.restore_delay).await;
            }
            Ok(allocate())
        }

        fn read_host_memory(&self) -> Option<HostMemorySnapshot> {
            *self.host_memory.lock().unwrap()
        }
    }

    fn test_pool_config() -> MicroVmPoolConfig {
        MicroVmPoolConfig {
            vm_vcpus: 8,
            max_warm_vms: 8,
            max_total_vms: 16,
            idle_ttl: Duration::from_secs(60),
            drop_caches_grace: Duration::from_secs(10),
            pressure_evict_grace: Duration::from_secs(5),
            free_ram_watermark_fraction: 0.20,
            max_lifetime: Duration::from_secs(3600),
            max_jobs: 5000,
            sweeper_interval: Duration::from_millis(20),
        }
    }

    #[tokio::test]
    async fn pool_enforces_tenant_isolation_and_fails_closed_on_empty_tenant() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, tcs) = make_store_with_toolchains(tmp.path(), 1);
        let backend = MockVmBackend::new(Duration::ZERO);
        let warm = Arc::new(WarmTenantsTracker::new());
        let pool = MicroVmPool::new(test_pool_config(), backend.clone(), store, warm.clone());

        assert!(pool.acquire_lease("", Some(&tcs[0].1), 1).await.is_err());
        assert!(pool.acquire_lease("   \t", None, 1).await.is_err());

        let lease_a1 = pool
            .acquire_lease("tenant-a", Some(&tcs[0].1), 1)
            .await
            .unwrap();
        let lease_b1 = pool
            .acquire_lease("tenant-b", Some(&tcs[0].1), 1)
            .await
            .unwrap();
        assert_ne!(lease_a1.vm_id(), lease_b1.vm_id());
        assert_eq!(lease_a1.tenant_id(), "tenant-a");
        assert_eq!(lease_b1.tenant_id(), "tenant-b");
        assert_eq!(
            warm.snapshot(),
            vec!["tenant-a".to_string(), "tenant-b".to_string()]
        );

        lease_a1.finish().await;
        let lease_a2 = pool
            .acquire_lease("tenant-a", Some(&tcs[0].1), 1)
            .await
            .unwrap();
        assert_eq!(lease_a2.vm_id(), lease_a1.vm_id());
        assert_ne!(lease_a2.vm_id(), lease_b1.vm_id());

        lease_a2.finish().await;
        lease_b1.finish().await;
        pool.shutdown_all().await;
    }

    #[tokio::test]
    async fn pool_coalesces_concurrent_restores_for_same_tenant() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, tcs) = make_store_with_toolchains(tmp.path(), 1);
        let backend = MockVmBackend::new(Duration::from_millis(30));
        let warm = Arc::new(WarmTenantsTracker::new());
        let pool = MicroVmPool::new(test_pool_config(), backend.clone(), store, warm);

        let mut futs = Vec::new();
        for _ in 0..8 {
            let p = Arc::clone(&pool);
            let h = tcs[0].1.clone();
            futs.push(tokio::spawn(async move {
                p.acquire_lease("tenant-a", Some(&h), 1).await
            }));
        }
        let mut leases = Vec::new();
        for f in futs {
            leases.push(f.await.unwrap().unwrap());
        }

        let first_vm_id = leases[0].vm_id().to_string();
        for l in &leases {
            assert_eq!(l.vm_id(), first_vm_id);
        }
        assert_eq!(backend.restore_count.load(Ordering::SeqCst), 1);
        assert_eq!(pool.stats_snapshot().total_restores, 1);

        for l in leases {
            l.finish().await;
        }
        pool.shutdown_all().await;
    }

    #[tokio::test]
    async fn pool_spills_to_second_vm_on_vcpu_cap_and_fifth_concurrent_toolchain() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, tcs) = make_store_with_toolchains(tmp.path(), 5);
        let backend = MockVmBackend::new(Duration::ZERO);
        let warm = Arc::new(WarmTenantsTracker::new());
        let mut cfg = test_pool_config();
        cfg.vm_vcpus = 4;
        let pool = MicroVmPool::new(cfg, backend.clone(), store, warm);

        // 1. vCPU cap overflow spill (+ verify initial_cpu_slots > vm_vcpus clamps to 4).
        let l1 = pool
            .acquire_lease("tenant-a", Some(&tcs[0].1), 6)
            .await
            .unwrap();
        assert_eq!(l1.current_cpu_slots(), 4);
        let l2 = pool
            .acquire_lease("tenant-a", Some(&tcs[0].1), 1)
            .await
            .unwrap();
        assert_ne!(l1.vm_id(), l2.vm_id());
        l1.finish().await;
        l2.finish().await;
        pool.shutdown_all().await;

        // 2. 4-pinned-slot 5th-toolchain spill + update_cpu_max on VM reuse.
        let (store2, tcs2) = make_store_with_toolchains(&tmp.path().join("sub"), 5);
        let backend2 = MockVmBackend::new(Duration::ZERO);
        let mut cfg2 = test_pool_config();
        cfg2.vm_vcpus = 8;
        let pool2 = MicroVmPool::new(cfg2, backend2.clone(), store2, Arc::new(WarmTenantsTracker::new()));

        let a0 = pool2
            .acquire_lease("tenant-b", Some(&tcs2[0].1), 1)
            .await
            .unwrap();
        let vm1_id = a0.vm_id().to_string();
        let a1 = pool2
            .acquire_lease("tenant-b", Some(&tcs2[1].1), 2)
            .await
            .unwrap();
        let a2 = pool2
            .acquire_lease("tenant-b", Some(&tcs2[2].1), 1)
            .await
            .unwrap();
        let a3 = pool2
            .acquire_lease("tenant-b", Some(&tcs2[3].1), 1)
            .await
            .unwrap();
        assert_eq!(a1.vm_id(), vm1_id);
        assert_eq!(a2.vm_id(), vm1_id);
        assert_eq!(a3.vm_id(), vm1_id);

        let vm1 = backend2.vm_by_id(&vm1_id);
        assert_eq!(vm1.cpu_max_history(), vec![3, 4, 5]);

        // 5th distinct toolchain while all 4 slots are actively pinned -> spills to VM 2.
        let a4 = pool2
            .acquire_lease("tenant-b", Some(&tcs2[4].1), 1)
            .await
            .unwrap();
        assert_ne!(a4.vm_id(), vm1_id);

        a0.finish().await;
        a1.finish().await;
        a2.finish().await;
        a3.finish().await;
        a4.finish().await;
        pool2.shutdown_all().await;
    }

    #[tokio::test]
    async fn pool_toolchain_slot_reuse_lru_eviction_and_proactive_gc_unmount() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, tcs) = make_store_with_toolchains(tmp.path(), 5);
        let backend = MockVmBackend::new(Duration::ZERO);
        let warm = Arc::new(WarmTenantsTracker::new());
        let pool = MicroVmPool::new(test_pool_config(), backend.clone(), store.clone(), warm);

        // Sequentially use 4 toolchains so slots 0..4 are filled, then reuse tc0 so tc1 becomes LRU!
        for idx in [0usize, 1, 2, 3, 0] {
            let l = pool
                .acquire_lease("tenant-a", Some(&tcs[idx].1), 1)
                .await
                .unwrap();
            l.finish().await;
        }
        let vm_id = backend.created_vms.lock().unwrap()[0].vm_id.clone();
        let vm = backend.vm_by_id(&vm_id);
        assert_eq!(vm.mount_calls.load(Ordering::SeqCst), 4);
        assert_eq!(vm.unmount_calls.load(Ordering::SeqCst), 0);

        // 5th toolchain evicts LRU unpinned slot (tc1).
        let l5 = pool
            .acquire_lease("tenant-a", Some(&tcs[4].1), 1)
            .await
            .unwrap();
        assert_eq!(l5.vm_id(), vm_id);
        assert_eq!(vm.unmount_calls.load(Ordering::SeqCst), 1);
        assert_eq!(vm.mount_calls.load(Ordering::SeqCst), 5);
        l5.finish().await;

        // Verify busy slot skipping: hold slot 0 busy via proactive_gc_unmount or verify normal
        // proactive GC unmount of an idle mounted toolchain unlinks its .erofs file on disk!
        let _bg = pool.spawn_background_tasks();
        let tc2_hash = tcs[2].1.clone();
        let tc2_path = store.image_by_hash(&tc2_hash).unwrap().path;
        assert!(tc2_path.exists());
        assert_eq!(store.active_mount_count(&tc2_hash), 1);

        // Mark tc2 evicted -> background GC task receives broadcast, unmounts slot, drops guard, unlinks file.
        store.mark_toolchain_evicted(&tcs[2].0);
        for _ in 0..50 {
            if !tc2_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !tc2_path.exists(),
            "proactive GC unmount must drop ErofsMountGuard and unlink {}",
            tc2_path.display()
        );
        assert_eq!(store.active_mount_count(&tc2_hash), 0);
        assert!(pool.stats_snapshot().total_gc_unmounts >= 1);

        // Also verify busy flag skips busy slots on fast path & eviction.
        {
            let mut state = pool.state.lock().unwrap();
            let st = state.vm_states.get_mut(&vm_id).unwrap();
            for s in &mut st.slots {
                s.busy = false;
            }
            // Mark slot 0 (which has tc0) busy; acquiring tc0 must NOT take fast path on slot 0.
            st.slots[0].busy = true;
        }
        let l_busy_skip = pool
            .acquire_lease("tenant-a", Some(&tcs[0].1), 1)
            .await
            .unwrap();
        assert_ne!(l_busy_skip.toolchain_slot(), Some(0));
        l_busy_skip.finish().await;
        {
            let mut state = pool.state.lock().unwrap();
            if let Some(st) = state.vm_states.get_mut(&vm_id) {
                st.slots[0].busy = false;
            }
        }
        pool.shutdown_all().await;
    }

    #[tokio::test]
    async fn pool_idle_drop_caches_fires_once_and_resets_after_next_job() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, tcs) = make_store_with_toolchains(tmp.path(), 1);
        let backend = MockVmBackend::new(Duration::ZERO);
        let warm = Arc::new(WarmTenantsTracker::new());
        let mut cfg = test_pool_config();
        cfg.drop_caches_grace = Duration::from_millis(25);
        cfg.idle_ttl = Duration::from_secs(60);
        let pool = MicroVmPool::new(cfg, backend.clone(), store, warm);

        let l1 = pool
            .acquire_lease("tenant-a", Some(&tcs[0].1), 1)
            .await
            .unwrap();
        let vm = backend.vm_by_id(l1.vm_id());
        l1.finish().await;

        // Before grace: sweep does not drop caches.
        pool.sweep_once().await;
        assert_eq!(vm.drop_caches_calls.load(Ordering::SeqCst), 0);

        // Past grace: fires once, and subsequent sweeps do NOT repeat.
        tokio::time::sleep(Duration::from_millis(35)).await;
        pool.sweep_once().await;
        assert_eq!(vm.drop_caches_calls.load(Ordering::SeqCst), 1);
        pool.sweep_once().await;
        pool.sweep_once().await;
        assert_eq!(vm.drop_caches_calls.load(Ordering::SeqCst), 1);
        assert_eq!(pool.stats_snapshot().total_drop_caches, 1);

        // Run another job on the same VM -> resets flag; fires once again past grace.
        let l2 = pool
            .acquire_lease("tenant-a", Some(&tcs[0].1), 1)
            .await
            .unwrap();
        assert_eq!(l2.vm_id(), vm.vm_id());
        l2.finish().await;

        tokio::time::sleep(Duration::from_millis(35)).await;
        pool.sweep_once().await;
        assert_eq!(vm.drop_caches_calls.load(Ordering::SeqCst), 2);
        pool.sweep_once().await;
        assert_eq!(vm.drop_caches_calls.load(Ordering::SeqCst), 2);

        pool.shutdown_all().await;
    }

    #[tokio::test]
    async fn pool_lifecycle_evicts_idle_ttl_max_warm_ram_watermark_and_pressure_without_evicting_active()
     {
        let tmp = tempfile::tempdir().unwrap();
        let (store, _) = make_store_with_toolchains(tmp.path(), 1);
        let backend = MockVmBackend::new(Duration::ZERO);
        let warm = Arc::new(WarmTenantsTracker::new());

        let mut cfg = test_pool_config();
        cfg.max_warm_vms = 2;
        cfg.max_total_vms = 4;
        cfg.idle_ttl = Duration::from_millis(70);
        cfg.pressure_evict_grace = Duration::from_millis(25);
        cfg.drop_caches_grace = Duration::ZERO;
        cfg.free_ram_watermark_fraction = 0.20;
        let pool = MicroVmPool::new(cfg, backend.clone(), store, warm.clone());

        // 1. max_warm_vms cap: keep tenant-a active, tenant-b idle; acquiring tenant-c evicts tenant-b (not active tenant-a!).
        let active_a = pool.acquire_lease("tenant-a", None, 1).await.unwrap();
        let idle_b = pool.acquire_lease("tenant-b", None, 1).await.unwrap();
        let vm_b_id = idle_b.vm_id().to_string();
        idle_b.finish().await;

        let active_c = pool.acquire_lease("tenant-c", None, 1).await.unwrap();
        assert!(backend.vm_by_id(&vm_b_id).destroyed.load(Ordering::Acquire));
        assert!(!backend.vm_by_id(active_a.vm_id()).destroyed.load(Ordering::Acquire));
        assert_eq!(pool.stats_snapshot().active_vms, 2);

        // 2. Active VMs > max_warm_vms allowed up to max_total_vms; finishing tenant-c returns pool <= max_warm_vms immediately.
        let active_d = pool.acquire_lease("tenant-d", None, 1).await.unwrap();
        assert_eq!(pool.stats_snapshot().total_vms, 3);
        let vm_c_id = active_c.vm_id().to_string();
        active_c.finish().await;
        assert!(backend.vm_by_id(&vm_c_id).destroyed.load(Ordering::Acquire));
        assert_eq!(pool.stats_snapshot().total_vms, 2);

        // 3. RAM watermark < 20% evicts idle VM, leaves active VM alone.
        let vm_d_id = active_d.vm_id().to_string();
        active_d.finish().await;
        backend.set_host_memory(Some(HostMemorySnapshot {
            mem_total_bytes: 1000,
            mem_available_bytes: 150, // 15% < 20%
        }));
        pool.sweep_once().await;
        assert!(backend.vm_by_id(&vm_d_id).destroyed.load(Ordering::Acquire));
        assert!(!backend.vm_by_id(active_a.vm_id()).destroyed.load(Ordering::Acquire));
        backend.set_host_memory(Some(HostMemorySnapshot {
            mem_total_bytes: 1000,
            mem_available_bytes: 900,
        }));

        // 4. other_tenants_queued pressure evicts idle VM past pressure_evict_grace without waiting for idle_ttl.
        let lease_e = pool.acquire_lease("tenant-e", None, 1).await.unwrap();
        let vm_e_id = lease_e.vm_id().to_string();
        lease_e.finish().await;
        warm.set_other_tenants_queued(true);
        tokio::time::sleep(Duration::from_millis(30)).await;
        pool.sweep_once().await;
        assert!(backend.vm_by_id(&vm_e_id).destroyed.load(Ordering::Acquire));
        assert!(!backend.vm_by_id(active_a.vm_id()).destroyed.load(Ordering::Acquire));
        warm.set_other_tenants_queued(false);

        // 5. Quiet-host idle_ttl evicts idle VM while leaving active VM alone.
        let lease_f = pool.acquire_lease("tenant-f", None, 1).await.unwrap();
        let vm_f_id = lease_f.vm_id().to_string();
        lease_f.finish().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        pool.sweep_once().await;
        assert!(backend.vm_by_id(&vm_f_id).destroyed.load(Ordering::Acquire));
        assert!(!backend.vm_by_id(active_a.vm_id()).destroyed.load(Ordering::Acquire));

        active_a.finish().await;
        pool.shutdown_all().await;
    }

    #[tokio::test]
    async fn pool_rotation_taint_oom_cancel_safety_and_drain_teardown() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, _) = make_store_with_toolchains(tmp.path(), 1);
        let backend = MockVmBackend::new(Duration::ZERO);
        let warm = Arc::new(WarmTenantsTracker::new());

        // 1. vm_max_jobs rotation.
        let mut cfg = test_pool_config();
        cfg.max_jobs = 2;
        cfg.max_warm_vms = 1;
        cfg.max_total_vms = 2;
        let pool = MicroVmPool::new(cfg, backend.clone(), store.clone(), warm.clone());

        let j1 = pool.acquire_lease("tenant-a", None, 1).await.unwrap();
        let vm1_id = j1.vm_id().to_string();
        j1.finish().await;
        let j2 = pool.acquire_lease("tenant-a", None, 1).await.unwrap();
        assert_eq!(j2.vm_id(), vm1_id);
        j2.finish().await;
        assert!(backend.vm_by_id(&vm1_id).destroyed.load(Ordering::Acquire));

        let j3 = pool.acquire_lease("tenant-a", None, 1).await.unwrap();
        assert_ne!(j3.vm_id(), vm1_id);
        j3.finish().await;
        pool.shutdown_all().await;

        // 1b. vm_max_lifetime_secs rotation.
        let mut cfg_life = test_pool_config();
        cfg_life.max_lifetime = Duration::from_millis(25);
        cfg_life.max_jobs = 0;
        let backend_life = MockVmBackend::new(Duration::ZERO);
        let pool_life = MicroVmPool::new(
            cfg_life,
            backend_life.clone(),
            store.clone(),
            Arc::new(WarmTenantsTracker::new()),
        );
        let jl = pool_life.acquire_lease("tenant-life", None, 1).await.unwrap();
        let vm_life_id = jl.vm_id().to_string();
        tokio::time::sleep(Duration::from_millis(35)).await;
        jl.finish().await;
        assert!(
            backend_life
                .vm_by_id(&vm_life_id)
                .destroyed
                .load(Ordering::Acquire),
            "VM exceeding max_lifetime must be destroyed on finish"
        );
        pool_life.shutdown_all().await;

        // 2. mark_tainted_and_probe_oom immediate destroy even with a sibling active lease.
        let mut cfg2 = test_pool_config();
        cfg2.max_warm_vms = 1;
        cfg2.max_total_vms = 1;
        let backend2 = MockVmBackend::new(Duration::ZERO);
        let warm2 = Arc::new(WarmTenantsTracker::new());
        let pool2 = MicroVmPool::new(cfg2, backend2.clone(), store.clone(), warm2.clone());

        let s1 = pool2.acquire_lease("tenant-a", None, 1).await.unwrap();
        let s2 = pool2.acquire_lease("tenant-a", None, 1).await.unwrap();
        assert_eq!(s1.vm_id(), s2.vm_id());
        let shared_vm = backend2.vm_by_id(s1.vm_id());
        shared_vm.set_oom_killed(true);

        let status = s1.mark_tainted_and_probe_oom().await;
        assert_eq!(
            status,
            Some(VmCgroupStatus {
                oom_killed: true,
                alive: false
            })
        );
        assert!(shared_vm.destroyed.load(Ordering::Acquire));
        assert_eq!(pool2.stats_snapshot().total_vms, 0);
        s1.finish().await;
        s2.finish().await;

        // 3. Cancel safety during slow restore: cancelling mid-restore cleans up in_flight_restores and destroys orphaned VM.
        let backend3 = MockVmBackend::new(Duration::from_millis(40));
        let warm3 = Arc::new(WarmTenantsTracker::new());
        let mut cfg3 = test_pool_config();
        cfg3.max_warm_vms = 1;
        cfg3.max_total_vms = 1;
        let pool3 = MicroVmPool::new(cfg3, backend3.clone(), store, warm3.clone());

        assert!(
            tokio::time::timeout(
                Duration::from_millis(10),
                pool3.acquire_lease("tenant-cancel", None, 1),
            )
            .await
            .is_err()
        );
        // Wait past restore_delay so if an underlying task finished it settles, and verify subsequent acquire works!
        tokio::time::sleep(Duration::from_millis(50)).await;
        let post_cancel = pool3.acquire_lease("tenant-cancel", None, 1).await.unwrap();

        // 4. begin_drain wakes a waiter blocked at max_total_vms with an error.
        let p_wait = Arc::clone(&pool3);
        let waiter = tokio::spawn(async move { p_wait.acquire_lease("tenant-waiter", None, 1).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        pool3.begin_drain().await;
        let wait_res = waiter.await.unwrap();
        assert!(wait_res.is_err(), "drain must wake blocked waiter with error");

        // 5. shutdown_all destroys remaining active/warm VMs and clears warm_tenants.
        pool3.shutdown_all().await;
        assert_eq!(pool3.stats_snapshot().total_vms, 0);
        assert!(warm3.snapshot().is_empty());
        post_cancel.finish().await;
    }

    #[tokio::test]
    async fn pool_cancel_mid_mount_taints_and_destroys_vm() {
        let tainted_flag = AtomicBool::new(false);
        {
            let mut guard = TaintOnDrop::new(&tainted_flag);
            guard.disarm();
        }
        assert!(!tainted_flag.load(Ordering::Acquire));
        {
            let _guard = TaintOnDrop::new(&tainted_flag);
        }
        assert!(tainted_flag.load(Ordering::Acquire));

        let tmp = tempfile::tempdir().unwrap();
        let (store, tcs) = make_store_with_toolchains(tmp.path(), 1);
        let backend = MockVmBackend::new(Duration::ZERO);
        let warm = Arc::new(WarmTenantsTracker::new());
        let pool = MicroVmPool::new(test_pool_config(), backend.clone(), store, warm.clone());

        let initial = pool.acquire_lease("tenant-a", None, 1).await.unwrap();
        let vm1_id = initial.vm_id().to_string();
        initial.finish().await;

        let vm1 = backend.vm_by_id(&vm1_id);
        let mount_started = Arc::new(Notify::new());
        let mount_release = Arc::new(Notify::new());
        vm1.set_mount_hook(Arc::clone(&mount_started), Arc::clone(&mount_release));

        {
            let acq = pool.acquire_lease("tenant-a", Some(&tcs[0].1), 1);
            tokio::pin!(acq);
            tokio::select! {
                _ = &mut acq => panic!("acquire_lease must stay blocked on mount_release"),
                _ = mount_started.notified() => {}
            }
            // Dropping `acq` here cancels mid-mount_toolchain_slot.
        }

        for _ in 0..50 {
            if vm1.destroyed.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            vm1.destroyed.load(Ordering::Acquire),
            "cancelling acquire_lease mid-mount must destroy the VM"
        );
        assert_eq!(pool.stats_snapshot().total_vms, 0);
        assert_eq!(pool.stats_snapshot().total_destroys, 1);
        assert!(warm.snapshot().is_empty());

        let replacement = pool
            .acquire_lease("tenant-a", Some(&tcs[0].1), 1)
            .await
            .unwrap();
        assert_ne!(
            replacement.vm_id(),
            vm1_id,
            "tainted cancelled VM must never be reused"
        );
        replacement.finish().await;
        pool.shutdown_all().await;
    }

    #[tokio::test]
    async fn pool_cancel_mid_restore_destroys_orphaned_vm() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, tcs) = make_store_with_toolchains(tmp.path(), 1);
        let restore_started = Arc::new(Notify::new());
        let backend =
            MockVmBackend::new_allocate_before_delay(Duration::from_millis(60), restore_started.clone());
        let warm = Arc::new(WarmTenantsTracker::new());
        let pool = MicroVmPool::new(test_pool_config(), backend.clone(), store, warm.clone());

        {
            let acq = pool.acquire_lease("tenant-a", Some(&tcs[0].1), 1);
            tokio::pin!(acq);
            tokio::select! {
                _ = &mut acq => panic!("acquire_lease must stay blocked during restore delay"),
                _ = restore_started.notified() => {}
            }
            // Dropping `acq` here cancels mid-restore after MockVmBackend allocated the VM.
        }

        let created = backend.created_vms.lock().unwrap().clone();
        assert_eq!(created.len(), 1);
        let orphaned_vm = &created[0];

        for _ in 0..100 {
            if orphaned_vm.destroyed.load(Ordering::Acquire)
                && pool.stats_snapshot().total_destroys >= 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            orphaned_vm.destroyed.load(Ordering::Acquire),
            "orphaned VM allocated before restore cancellation must be destroyed"
        );
        assert_eq!(pool.stats_snapshot().total_vms, 0);
        assert_eq!(pool.stats_snapshot().total_destroys, 1);
        assert!(warm.snapshot().is_empty());

        let next = pool
            .acquire_lease("tenant-a", Some(&tcs[0].1), 1)
            .await
            .unwrap();
        assert_ne!(next.vm_id(), orphaned_vm.vm_id());
        next.finish().await;
        pool.shutdown_all().await;
    }

    #[tokio::test]
    async fn vm_job_lease_park_and_resume_allows_zero_slots_and_same_tenant_reuse() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, _tcs) = make_store_with_toolchains(tmp.path(), 1);

        // 1. Park drops active_cpu_slots to 0 while active_jobs == 1 blocks eviction;
        //    same-tenant peer acquires all vm_vcpus; pending_resumes gives priority over queued acquire_lease.
        let mut cfg = test_pool_config();
        cfg.vm_vcpus = 4;
        cfg.max_warm_vms = 1;
        cfg.max_total_vms = 1;
        cfg.idle_ttl = Duration::from_millis(10);
        let backend = MockVmBackend::new(Duration::ZERO);
        let pool = MicroVmPool::new(cfg, backend.clone(), store.clone(), Arc::new(WarmTenantsTracker::new()));

        let leader = pool.acquire_lease("tenant-a", None, 4).await.unwrap();
        let vm_id = leader.vm_id().to_string();
        let vm = backend.vm_by_id(&vm_id);
        assert_eq!(leader.current_cpu_slots(), 4);

        let parked = leader.park_cpu_slots().await;
        assert_eq!(parked, 4);
        assert_eq!(leader.current_cpu_slots(), 0);
        // Idempotent second park returns 0.
        assert_eq!(leader.park_cpu_slots().await, 0);
        // While parked: boost headroom is 0 and boost fails.
        assert_eq!(leader.available_boost_headroom(), 0);
        assert!(!leader.try_add_cpu_slots_and_raise_cpu_max(1).await);
        // sync_vm_cpu_max clamped cpu_max >= 1.
        assert_eq!(vm.cpu_max_history().last().copied(), Some(1));

        // Even past idle_ttl, active_jobs == 1 blocks sweep_once eviction.
        tokio::time::sleep(Duration::from_millis(20)).await;
        pool.sweep_once().await;
        assert!(!vm.destroyed.load(Ordering::Acquire));
        assert_eq!(pool.stats_snapshot().active_vms, 1);

        // Same-tenant peer acquires all vm_vcpus (4) on that exact same warm VM.
        let peer = pool.acquire_lease("tenant-a", None, 4).await.unwrap();
        assert_eq!(peer.vm_id(), vm_id);
        assert_eq!(peer.current_cpu_slots(), 4);
        // While peer holds all 4 slots, boost headroom is 0.
        assert_eq!(peer.available_boost_headroom(), 0);

        // Leader begins waiting in resume_cpu_slots (sets pending_resumes = 1).
        let leader_c = Arc::clone(&leader);
        let resume_task = tokio::spawn(async move { leader_c.resume_cpu_slots(4).await });
        // Give resume_task a moment to register pending_resumes = 1 and block on avail == 0.
        for _ in 0..50 {
            let pending = {
                let st = pool.state.lock().unwrap();
                st.vm_states.get(&vm_id).map(|s| s.pending_resumes).unwrap_or(0)
            };
            if pending == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            pool.state.lock().unwrap().vm_states.get(&vm_id).unwrap().pending_resumes,
            1
        );

        // Queued same-tenant acquire_lease must NOT steal slots while pending_resumes > 0.
        let pool_c = Arc::clone(&pool);
        let queued_peer = tokio::spawn(async move { pool_c.acquire_lease("tenant-a", None, 4).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!queued_peer.is_finished());

        // Release peer's slots -> resume_task MUST wake and claim all 4 slots ahead of queued_peer!
        peer.finish().await;
        let resumed = resume_task.await.unwrap();
        assert_eq!(resumed, 4);
        assert_eq!(leader.current_cpu_slots(), 4);
        assert_eq!(
            pool.state.lock().unwrap().vm_states.get(&vm_id).unwrap().pending_resumes,
            0
        );
        // Duplicate resume while already holding slots returns current slots without double-adding.
        assert_eq!(leader.resume_cpu_slots(4).await, 4);

        // queued_peer is still blocked while leader holds 4 slots.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!queued_peer.is_finished());

        // Park again and verify resume succeeds even while draining == true!
        assert_eq!(leader.park_cpu_slots().await, 4);
        pool.begin_drain().await;
        // begin_drain wakes queued_peer with an error since pool is draining.
        assert!(queued_peer.await.unwrap().is_err());
        // Parked leader can STILL resume during draining!
        assert_eq!(leader.resume_cpu_slots(2).await, 2);
        assert_eq!(leader.current_cpu_slots(), 2);

        // Park again and Drop while parked at 0 -> must not underflow and must destroy draining VM.
        assert_eq!(leader.park_cpu_slots().await, 2);
        drop(leader);
        for _ in 0..50 {
            if vm.destroyed.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(vm.destroyed.load(Ordering::Acquire));
        pool.shutdown_all().await;

        // 2. Cancel safety of resume_cpu_slots and taint immediate return 0.
        let mut cfg2 = test_pool_config();
        cfg2.vm_vcpus = 4;
        let backend2 = MockVmBackend::new(Duration::ZERO);
        let pool2 = MicroVmPool::new(cfg2, backend2.clone(), store.clone(), Arc::new(WarmTenantsTracker::new()));
        let l1 = pool2.acquire_lease("tenant-b", None, 4).await.unwrap();
        let vm2_id = l1.vm_id().to_string();
        let vm2 = backend2.vm_by_id(&vm2_id);
        assert_eq!(l1.park_cpu_slots().await, 4);
        let l2 = pool2.acquire_lease("tenant-b", None, 4).await.unwrap();

        // Cancel resume_cpu_slots mid-wait -> PendingResumeGuard cleans up pending_resumes.
        {
            let fut = l1.resume_cpu_slots(4);
            tokio::pin!(fut);
            assert!(
                tokio::time::timeout(Duration::from_millis(15), &mut fut)
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            pool2.state.lock().unwrap().vm_states.get(&vm2_id).unwrap().pending_resumes,
            0
        );

        // Taint VM -> resume_cpu_slots returns 0 immediately without hanging.
        vm2.tainted.store(true, Ordering::Release);
        assert_eq!(l1.resume_cpu_slots(4).await, 0);
        l2.finish().await;
        l1.finish().await;
        pool2.shutdown_all().await;

        // 3. sweep_once wakes parked resume_cpu_slots when active VM becomes newly tainted,
        //    and resume_cpu_slots/boost rollback clamps to lease_slots on concurrent park.
        let mut cfg3 = test_pool_config();
        cfg3.vm_vcpus = 4;
        let backend3 = MockVmBackend::new(Duration::ZERO);
        let pool3 = MicroVmPool::new(cfg3, backend3.clone(), store, Arc::new(WarmTenantsTracker::new()));
        let la = pool3.acquire_lease("tenant-c", None, 4).await.unwrap();
        let vm3_id = la.vm_id().to_string();
        let vm3 = backend3.vm_by_id(&vm3_id);
        assert_eq!(la.park_cpu_slots().await, 4);
        let lb = pool3.acquire_lease("tenant-c", None, 4).await.unwrap();

        let la_c = Arc::clone(&la);
        let wake_task = tokio::spawn(async move { la_c.resume_cpu_slots(4).await });
        for _ in 0..50 {
            let pending = pool3
                .state
                .lock()
                .unwrap()
                .vm_states
                .get(&vm3_id)
                .map(|s| s.pending_resumes)
                .unwrap_or(0);
            if pending == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }

        // Externally taint VM while active_jobs > 0 (to_destroy is empty); sweep_once must wake!
        vm3.tainted.store(true, Ordering::Release);
        pool3.sweep_once().await;
        let woke_res = tokio::time::timeout(Duration::from_secs(1), wake_task)
            .await
            .expect("sweep_once newly_tainted must notify parked resume_cpu_slots")
            .unwrap();
        assert_eq!(woke_res, 0);
        lb.finish().await;
        la.finish().await;
        pool3.shutdown_all().await;
    }
}
