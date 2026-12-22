use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};

use crate::cas::{CasBlobKey, CasStore, PinGuard};
use crate::client::sysroot::{
    SysrootFlavor, parse_sysroot_metadata_bytes, validate_sysroot_flavor_matches_target,
};
use crate::guest_proto::{
    GuestRustDriver, RunBitcodeCguJobRequest, RunClangJobRequest, RunDtltoBackendJobRequest,
    RunRustcJobRequest,
};
use crate::proto::{BitcodeShardSpec, EnvVar, GlibcVersion, InputFile, InputKind, LinkMode};
use crate::tree_bundle::{MAX_TREE_BUNDLE_EXTRACT_BYTES, TreeEntryKind, decode_tree_bundle};
use crate::worker::bwrap::{BwrapDtltoError, BwrapDtltoOutput, ClangCompileOutcome};
use crate::worker::executor::{
    ExecutionOutcome, OutputUploader, PipelinedMetadataEmit, SlotControlMsg,
};
use crate::worker::guest_client::{
    HostGuestDtltoBridge, HostGuestSlotBridge, RunRustcGuestHooks, StageInputsError,
};
use crate::worker::guest_verify::{
    GuestProtocolViolation, HostRustcVerifySpec, VerifiedBitcodeObject,
};
use crate::worker::vm_pool::{MicroVmPool, VmJobLease};
use crate::worker::vmm_launcher_proto::VmCgroupStatus;

struct KvmSlotBridgeState {
    active: bool,
    held_slots: u32,
    epoch: u64,
}

/// Bridges guest jobserver slot releases and `rust-lld` link-time boost requests to both the
/// host `SlotControlMsg` channel and the microVM's `VmJobLease` / `cpu.max` controller.
pub struct KvmSlotBridge {
    lease: Arc<VmJobLease>,
    slot_control_tx: mpsc::UnboundedSender<SlotControlMsg>,
    state: Mutex<KvmSlotBridgeState>,
    transition_lock: tokio::sync::Mutex<()>,
    closed_tx: watch::Sender<bool>,
}

impl KvmSlotBridge {
    pub fn new(
        lease: Arc<VmJobLease>,
        slot_control_tx: mpsc::UnboundedSender<SlotControlMsg>,
    ) -> Arc<Self> {
        let held_slots = lease.current_cpu_slots();
        let (closed_tx, _closed_rx) = watch::channel(false);
        Arc::new(Self {
            lease,
            slot_control_tx,
            state: Mutex::new(KvmSlotBridgeState {
                active: true,
                held_slots,
                epoch: 0,
            }),
            transition_lock: tokio::sync::Mutex::new(()),
            closed_tx,
        })
    }

    /// Marks the bridge inactive so any late detached slot callbacks become no-ops and unblocks
    /// any pending slot control RPCs immediately. Must be called before `lease.finish().await`.
    pub fn close(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active = false;
        let _ = self.closed_tx.send(true);
    }
}

#[async_trait::async_trait]
impl HostGuestSlotBridge for KvmSlotBridge {
    async fn on_slots_released(&self, _job_id: &str, released_slots: u32) {
        let _transition = self.transition_lock.lock().await;
        let (actual, expected_epoch) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active || released_slots == 0 {
                return;
            }
            let actual = released_slots.min(st.held_slots.saturating_sub(1));
            if actual == 0 {
                return;
            }
            st.held_slots -= actual;
            (actual, st.epoch)
        };
        let same_epoch = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active && st.epoch == expected_epoch
        };
        if !same_epoch {
            return;
        }
        self.lease.release_cpu_slots(actual).await;
        let _ = self.slot_control_tx.send(SlotControlMsg::Release(actual));
    }

    async fn request_link_boost(&self, _job_id: &str, desired_extra_slots: u32) -> u32 {
        let _transition = self.transition_lock.lock().await;
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active || desired_extra_slots == 0 {
                return 0;
            }
        }
        let cap = self
            .lease
            .available_boost_headroom()
            .min(desired_extra_slots);
        if cap == 0 {
            return 0;
        }

        let (reply_tx, mut reply_rx) = oneshot::channel();
        if self
            .slot_control_tx
            .send(SlotControlMsg::RequestBoost {
                desired_extra: cap,
                reply_tx,
            })
            .is_err()
        {
            return 0;
        }

        let mut closed_rx = self.closed_tx.subscribe();
        let granted = tokio::select! {
            biased;
            _ = closed_rx.wait_for(|&c| c) => {
                reply_rx.close();
                if let Ok(g) = reply_rx.try_recv()
                    && g > 0
                {
                    let _ = self.slot_control_tx.send(SlotControlMsg::Release(g));
                }
                return 0;
            }
            res = &mut reply_rx => match res {
                Ok(g) if g > 0 => g,
                _ => return 0,
            }
        };

        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active {
                let _ = self.slot_control_tx.send(SlotControlMsg::Release(granted));
                return 0;
            }
        }

        if !self.lease.try_add_cpu_slots_and_raise_cpu_max(granted).await {
            let _ = self.slot_control_tx.send(SlotControlMsg::Release(granted));
            return 0;
        }

        let still_active = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.active {
                st.held_slots = st.held_slots.saturating_add(granted);
                true
            } else {
                false
            }
        };
        if !still_active {
            self.lease.release_cpu_slots(granted).await;
            let _ = self.slot_control_tx.send(SlotControlMsg::Release(granted));
            return 0;
        }

        granted
    }

    async fn on_park_dtlto(&self, _job_id: &str) -> bool {
        let _transition = self.transition_lock.lock().await;
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active {
                return false;
            }
        }
        let (reply_tx, mut reply_rx) = oneshot::channel();
        if self
            .slot_control_tx
            .send(SlotControlMsg::ParkDtlto { reply_tx })
            .is_err()
        {
            return false;
        }
        let mut closed_rx = self.closed_tx.subscribe();
        let parked_ok = tokio::select! {
            biased;
            _ = closed_rx.wait_for(|&c| c) => {
                reply_rx.close();
                let _ = reply_rx.try_recv();
                return false;
            }
            res = &mut reply_rx => matches!(res, Ok(true)),
        };
        if !parked_ok {
            return false;
        }
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active {
                return false;
            }
        }
        self.lease.park_cpu_slots().await;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.active {
            st.held_slots = 0;
            st.epoch = st.epoch.wrapping_add(1);
            true
        } else {
            false
        }
    }

    async fn on_resume_dtlto(&self, _job_id: &str, desired_extra_slots: u32) -> u32 {
        let _transition = self.transition_lock.lock().await;
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active {
                return 0;
            }
        }
        let desired_extra = desired_extra_slots.min(self.lease.vm_vcpus().saturating_sub(1));
        let (reply_tx, mut reply_rx) = oneshot::channel();
        if self
            .slot_control_tx
            .send(SlotControlMsg::ResumeDtlto {
                desired_extra,
                reply_tx,
            })
            .is_err()
        {
            return 0;
        }
        let mut closed_rx = self.closed_tx.subscribe();
        let granted = tokio::select! {
            biased;
            _ = closed_rx.wait_for(|&c| c) => {
                reply_rx.close();
                if let Ok(g) = reply_rx.try_recv()
                    && g > 0
                {
                    let _ = self.slot_control_tx.send(SlotControlMsg::Release(g));
                }
                return 0;
            }
            res = &mut reply_rx => match res {
                Ok(g) if g > 0 => g,
                _ => return 0,
            }
        };
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active {
                let _ = self.slot_control_tx.send(SlotControlMsg::Release(granted));
                return 0;
            }
        }
        let vm_granted = self.lease.resume_cpu_slots(granted).await;
        if vm_granted == 0 {
            let active = self.state.lock().unwrap_or_else(|e| e.into_inner()).active;
            if active {
                // Re-park via SlotControlMsg::ParkDtlto so resident_permit and Coordinator
                // state are released cleanly instead of leaking via Release(granted).
                let (park_tx, mut park_rx) = oneshot::channel();
                if self
                    .slot_control_tx
                    .send(SlotControlMsg::ParkDtlto { reply_tx: park_tx })
                    .is_ok()
                {
                    let mut closed_rx = self.closed_tx.subscribe();
                    tokio::select! {
                        biased;
                        _ = closed_rx.wait_for(|&c| c) => {
                            park_rx.close();
                            let _ = park_rx.try_recv();
                        }
                        _ = &mut park_rx => {}
                    }
                }
            }
            return 0;
        }
        if vm_granted < granted {
            let _ = self
                .slot_control_tx
                .send(SlotControlMsg::Release(granted - vm_granted));
        }
        let still_active = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.active {
                st.held_slots = vm_granted;
                st.epoch = st.epoch.wrapping_add(1);
                true
            } else {
                false
            }
        };
        if !still_active {
            self.lease.park_cpu_slots().await;
            return 0;
        }
        vm_granted
    }
}

/// Resolves `HostRustcVerifySpec` directly from host CAS (without host `materialize`),
/// returning `Err(reason)` if `ClientVirtualSysroot` metadata is missing, invalid, or mismatched.
pub fn build_host_rustc_verify_spec_from_cas(
    link_mode: LinkMode,
    target_triple: &str,
    normalized_args: &[String],
    input_manifest: &[InputFile],
    host_cas: &CasStore,
    guest_glibc: Option<GlibcVersion>,
) -> Result<HostRustcVerifySpec, String> {
    if link_mode != LinkMode::ClientVirtualSysroot {
        return Ok(HostRustcVerifySpec {
            link_mode,
            target_triple: target_triple.to_string(),
            guest_glibc,
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: link_mode == LinkMode::WorkerNativeLibc,
        });
    }

    let meta_bytes = read_client_sysroot_metadata_bytes(input_manifest, host_cas)?;
    let meta = parse_sysroot_metadata_bytes(&meta_bytes)
        .map_err(|e| format!("invalid client virtual sysroot metadata: {e:#}"))?;
    validate_sysroot_flavor_matches_target(&meta, target_triple)
        .map_err(|e| format!("client virtual sysroot target mismatch: {e:#}"))?;

    let client_sysroot_glibc = meta
        .linux_client_glibc()
        .map(|(major, minor)| GlibcVersion { major, minor });
    let is_darwin = meta.flavor == SysrootFlavor::Darwin;
    let expects_darwin_dsym = is_darwin
        && crate::action_key::args_request_packed_split_debuginfo(normalized_args)
        && crate::action_key::args_enable_debuginfo(normalized_args);
    let enforce_os_dt_needed = crate::action_key::args_are_proc_macro(normalized_args);

    Ok(HostRustcVerifySpec {
        link_mode,
        target_triple: target_triple.to_string(),
        guest_glibc,
        client_sysroot_glibc,
        expects_darwin_dsym,
        enforce_os_dt_needed,
    })
}

fn read_client_sysroot_metadata_bytes(
    input_manifest: &[InputFile],
    host_cas: &CasStore,
) -> Result<Vec<u8>, String> {
    if let Some(entry) = input_manifest.iter().find(|entry| {
        InputKind::try_from(entry.kind) == Ok(InputKind::Regular)
            && entry.canonical_path == "sysroot/metadata.json"
    }) {
        return host_cas
            .read_bytes(&CasBlobKey::new(&entry.digest, entry.is_executable))
            .map_err(|e| {
                format!(
                    "failed reading split sysroot/metadata.json blob {} from host CAS: {e}",
                    entry.digest
                )
            });
    }

    if let Some(entry) = input_manifest.iter().find(|entry| {
        InputKind::try_from(entry.kind) == Ok(InputKind::TreeBundle)
            && entry.canonical_path == "sysroot"
    }) {
        let raw = host_cas
            .read_bytes(&CasBlobKey::new(&entry.digest, false))
            .map_err(|e| {
                format!(
                    "failed reading Linux sysroot TreeBundle {} from host CAS: {e}",
                    entry.digest
                )
            })?;
        let entries = decode_tree_bundle(&raw, MAX_TREE_BUNDLE_EXTRACT_BYTES).map_err(|e| {
            format!(
                "failed decoding Linux sysroot TreeBundle {}: {e:#}",
                entry.digest
            )
        })?;
        for tree_entry in entries {
            if tree_entry.rel_path == "metadata.json"
                && let TreeEntryKind::Regular { data, .. } = tree_entry.kind
            {
                return Ok(data);
            }
        }
        return Err(format!(
            "Linux sysroot TreeBundle {} missing regular metadata.json entry",
            entry.digest
        ));
    }

    Err("client virtual sysroot metadata missing from input manifest".to_string())
}

/// Formats a guest protocol violation with optional VMM cgroup OOM-kill status.
pub fn format_guest_violation(
    stage: &str,
    violation: &GuestProtocolViolation,
    cgroup: Option<VmCgroupStatus>,
) -> String {
    match cgroup {
        Some(st) if st.oom_killed => {
            format!("microVM OOM-killed during {stage} (alive={}): {violation}", st.alive)
        }
        Some(st) if !st.alive => {
            format!("microVM exited unexpectedly during {stage}: {violation}")
        }
        _ => format!("guest protocol violation during {stage}: {violation}"),
    }
}

pub struct KvmRustcJobParams {
    pub job_id: String,
    pub tenant_id: String,
    pub erofs_toolchain_hash: String,
    pub driver: GuestRustDriver,
    pub normalized_args: Vec<String>,
    pub normalized_env: Vec<EnvVar>,
    pub input_manifest: Vec<InputFile>,
    pub link_mode: LinkMode,
    pub target_triple: String,
    pub host_triple: String,
    pub rustc_release: String,
    pub parallel_frontend_threads: u32,
    pub effective_cpu_slots: u32,
    pub min_memory_bytes: u64,
    pub can_pipeline_rmeta: bool,
    pub bitcode_shard_spec: Option<BitcodeShardSpec>,
    pub guest_glibc: Option<GlibcVersion>,
    pub host_cas: Arc<CasStore>,
    pub input_pins: Vec<PinGuard>,
    pub uploader: Arc<dyn OutputUploader>,
    pub pipelined_tx: Option<mpsc::Sender<PipelinedMetadataEmit>>,
    pub bitcode_emit_tx: Option<mpsc::UnboundedSender<crate::proto::BitcodeCguEmit>>,
    pub bitcode_result_rx: Option<mpsc::UnboundedReceiver<crate::proto::BitcodeCguResult>>,
    pub slot_control_tx: Option<mpsc::UnboundedSender<SlotControlMsg>>,
    pub timeout: Duration,
    pub real_ws_manifest_root: String,
    pub thinlto_mode: i32,
    pub dtlto_enabled: bool,
    pub dtlto_llvm_major: u32,
    pub dtlto_bridge: Option<Arc<dyn HostGuestDtltoBridge>>,
}

pub struct KvmClangJobParams {
    pub job_id: String,
    pub tenant_id: String,
    pub request: crate::proto::ExecuteCRequest,
    pub preprocessed_bytes: Vec<u8>,
    pub max_object_bytes: u64,
    pub timeout: Duration,
}

pub struct KvmBitcodeJobParams {
    pub task_id: String,
    pub parent_job_id: String,
    pub tenant_id: String,
    pub erofs_toolchain_hash: String,
    pub cgu_id: String,
    pub bc_digest: String,
    pub bc_bytes: Vec<u8>,
    pub target_triple: String,
    pub codegen_spec: crate::proto::BitcodeCodeGenSpecProto,
    pub timeout: Duration,
}

async fn wait_cancel(cancel_opt: &mut Option<oneshot::Receiver<()>>) {
    match cancel_opt.as_mut() {
        Some(rx) => match rx.await {
            Ok(()) => {
                *cancel_opt = None;
            }
            Err(_) => {
                *cancel_opt = None;
                std::future::pending::<()>().await
            }
        },
        None => std::future::pending::<()>().await,
    }
}

pub async fn execute_rustc_job_in_vm(
    pool: &Arc<MicroVmPool>,
    mut params: KvmRustcJobParams,
    cancel_rx: oneshot::Receiver<()>,
) -> ExecutionOutcome {
    let verify_spec = if params.link_mode == LinkMode::ClientVirtualSysroot {
        let link_mode = params.link_mode;
        let target_triple = params.target_triple.clone();
        let normalized_args = params.normalized_args.clone();
        let input_manifest = params.input_manifest.clone();
        let host_cas = Arc::clone(&params.host_cas);
        let guest_glibc = params.guest_glibc;
        match tokio::task::spawn_blocking(move || {
            build_host_rustc_verify_spec_from_cas(
                link_mode,
                &target_triple,
                &normalized_args,
                &input_manifest,
                &host_cas,
                guest_glibc,
            )
        })
        .await
        {
            Ok(Ok(spec)) => spec,
            Ok(Err(reason)) => {
                return ExecutionOutcome::LinkFallback {
                    reason,
                    missing_native_libs: Vec::new(),
                };
            }
            Err(join_err) => {
                return ExecutionOutcome::LinkFallback {
                    reason: format!("sysroot verify task failed: {join_err}"),
                    missing_native_libs: Vec::new(),
                };
            }
        }
    } else {
        match build_host_rustc_verify_spec_from_cas(
            params.link_mode,
            &params.target_triple,
            &params.normalized_args,
            &params.input_manifest,
            &params.host_cas,
            params.guest_glibc,
        ) {
            Ok(spec) => spec,
            Err(reason) => {
                return ExecutionOutcome::LinkFallback {
                    reason,
                    missing_native_libs: Vec::new(),
                };
            }
        }
    };

    let mut cancel_opt = Some(cancel_rx);
    let lease = tokio::select! {
        biased;
        _ = wait_cancel(&mut cancel_opt) => {
            return ExecutionOutcome::ExecutionError("job cancelled before VM acquire".into());
        }
        res = pool.acquire_lease(
            &params.tenant_id,
            Some(&params.erofs_toolchain_hash),
            params.effective_cpu_slots,
        ) => match res {
            Ok(lease) => lease,
            Err(e) => {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed acquiring microVM lease: {e:#}"
                ));
            }
        }
    };

    let data_client = lease.data_client();
    let stage_timeout = params.timeout;
    let stage_res = tokio::select! {
        biased;
        _ = wait_cancel(&mut cancel_opt) => {
            drop(std::mem::take(&mut params.input_pins));
            lease.finish().await;
            return ExecutionOutcome::ExecutionError("job cancelled during VM input staging".into());
        }
        res = data_client.stage_missing_inputs(
            &params.input_manifest,
            &params.host_cas,
            stage_timeout,
        ) => res,
    };
    drop(std::mem::take(&mut params.input_pins));

    match stage_res {
        Ok(_stats) => {}
        Err(StageInputsError::HostCas(e)) => {
            lease.finish().await;
            return ExecutionOutcome::ExecutionError(format!("host CAS staging error: {e:#}"));
        }
        Err(StageInputsError::Guest(v)) => {
            let cgroup = lease.mark_tainted_and_probe_oom().await;
            lease.finish().await;
            return ExecutionOutcome::ExecutionError(format_guest_violation(
                "input staging",
                &v,
                cgroup,
            ));
        }
    }

    let leased_slots = lease.current_cpu_slots();
    let pft = params.parallel_frontend_threads.min(leased_slots);
    let effective_pft = if pft >= 2 { pft } else { 0 };
    let enable_pipelining = params.pipelined_tx.is_some()
        && params.can_pipeline_rmeta
        && params.link_mode == LinkMode::None
        && params.bitcode_shard_spec.is_none();
    let enable_slot_control = params.slot_control_tx.is_some();

    let toolchain_slot = u32::from(
        lease
            .toolchain_slot()
            .expect("acquire_lease with erofs_toolchain_hash must assign a toolchain_slot"),
    );

    let req = RunRustcJobRequest {
        job_id: params.job_id,
        toolchain_slot,
        toolchain_dir_override: String::new(),
        driver: params.driver as i32,
        normalized_args: params.normalized_args,
        normalized_env: params.normalized_env,
        input_manifest: params.input_manifest,
        timeout_ms: u64::try_from(params.timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1),
        link_mode: params.link_mode as i32,
        target_triple: params.target_triple,
        host_triple: params.host_triple,
        rustc_release: params.rustc_release,
        parallel_frontend_threads: effective_pft,
        cpu_slots: leased_slots,
        enable_pipelining,
        enable_slot_control,
        bitcode_shard_spec: params.bitcode_shard_spec,
        min_memory_bytes: params.min_memory_bytes,
        real_ws_manifest_root: params.real_ws_manifest_root,
        thinlto_mode: params.thinlto_mode,
        dtlto_enabled: params.dtlto_enabled,
        dtlto_llvm_major: params.dtlto_llvm_major,
    };

    let bridge = params
        .slot_control_tx
        .map(|tx| KvmSlotBridge::new(Arc::clone(&lease), tx));
    let hooks = RunRustcGuestHooks {
        pipelined_tx: if enable_pipelining {
            params.pipelined_tx
        } else {
            None
        },
        bitcode_emit_tx: params.bitcode_emit_tx,
        bitcode_result_rx: params.bitcode_result_rx,
        slot_bridge: bridge
            .as_ref()
            .map(|b| Arc::clone(b) as Arc<dyn HostGuestSlotBridge>),
        dtlto_bridge: params.dtlto_bridge,
    };

    let res = lease
        .data_client()
        .run_rustc_job_with_hooks(
            req,
            &verify_spec,
            params.uploader,
            hooks,
            cancel_opt.unwrap_or_else(|| oneshot::channel().1),
            params.timeout,
        )
        .await;

    if let Some(ref b) = bridge {
        b.close();
    }

    match res {
        Ok(outcome) => {
            lease.finish().await;
            outcome
        }
        Err(v) => {
            let cgroup = lease.mark_tainted_and_probe_oom().await;
            lease.finish().await;
            ExecutionOutcome::ExecutionError(format_guest_violation(
                "rustc execution",
                &v,
                cgroup,
            ))
        }
    }
}

pub async fn execute_clang_job_in_vm(
    pool: &Arc<MicroVmPool>,
    params: KvmClangJobParams,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<ClangCompileOutcome, String> {
    let mut cancel_opt = Some(cancel_rx);
    let lease = tokio::select! {
        biased;
        _ = wait_cancel(&mut cancel_opt) => {
            return Err("clang job cancelled before VM acquire".to_string());
        }
        res = pool.acquire_lease(&params.tenant_id, None, 1) => match res {
            Ok(lease) => lease,
            Err(e) => return Err(format!("failed acquiring microVM lease: {e:#}")),
        }
    };

    let req = RunClangJobRequest {
        job_id: params.job_id,
        request: Some(params.request),
        preprocessed_total_bytes: params.preprocessed_bytes.len() as u64,
        timeout_ms: u64::try_from(params.timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1),
        max_object_bytes: params.max_object_bytes,
    };

    let res = lease
        .data_client()
        .run_clang_job(
            req,
            &params.preprocessed_bytes,
            cancel_opt.unwrap_or_else(|| oneshot::channel().1),
            params.timeout,
        )
        .await;

    match res {
        Ok(Ok(outcome)) => {
            lease.finish().await;
            Ok(outcome)
        }
        Ok(Err(msg)) => {
            lease.finish().await;
            Err(msg)
        }
        Err(v) => {
            let cgroup = lease.mark_tainted_and_probe_oom().await;
            lease.finish().await;
            Err(format_guest_violation("clang execution", &v, cgroup))
        }
    }
}

pub async fn execute_bitcode_cgu_in_vm(
    pool: &Arc<MicroVmPool>,
    params: KvmBitcodeJobParams,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<VerifiedBitcodeObject, String> {
    let mut cancel_opt = Some(cancel_rx);
    let lease = tokio::select! {
        biased;
        _ = wait_cancel(&mut cancel_opt) => {
            return Err("bitcode CGU job cancelled before VM acquire".to_string());
        }
        res = pool.acquire_lease(
            &params.tenant_id,
            Some(&params.erofs_toolchain_hash),
            1,
        ) => match res {
            Ok(lease) => lease,
            Err(e) => return Err(format!("failed acquiring microVM lease: {e:#}")),
        }
    };

    let toolchain_slot = u32::from(
        lease
            .toolchain_slot()
            .expect("acquire_lease with erofs_toolchain_hash must assign a toolchain_slot"),
    );

    let req = RunBitcodeCguJobRequest {
        task_id: params.task_id,
        parent_job_id: params.parent_job_id,
        cgu_id: params.cgu_id,
        toolchain_slot,
        toolchain_dir_override: String::new(),
        target_triple: params.target_triple,
        codegen_spec: Some(params.codegen_spec),
        bc_digest: params.bc_digest,
        bc_raw_size: params.bc_bytes.len() as u64,
        timeout_ms: u64::try_from(params.timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1),
    };

    let res = lease
        .data_client()
        .run_bitcode_cgu_job(
            req,
            &params.bc_bytes,
            cancel_opt.unwrap_or_else(|| oneshot::channel().1),
            params.timeout,
        )
        .await;

    match res {
        Ok(Ok(obj)) => {
            lease.finish().await;
            Ok(obj)
        }
        Ok(Err(msg)) => {
            lease.finish().await;
            Err(msg)
        }
        Err(v) => {
            let cgroup = lease.mark_tainted_and_probe_oom().await;
            lease.finish().await;
            Err(format_guest_violation(
                "bitcode CGU execution",
                &v,
                cgroup,
            ))
        }
    }
}

pub struct KvmDtltoBackendJobParams {
    pub task: crate::proto::ThinLtoBackendTask,
    pub tenant_id: String,
    pub host_cas: Arc<CasStore>,
    pub input_pins: Vec<PinGuard>,
    pub timeout: Duration,
}

pub async fn execute_dtlto_backend_in_vm(
    pool: &Arc<MicroVmPool>,
    mut params: KvmDtltoBackendJobParams,
    cancel: oneshot::Receiver<()>,
) -> Result<BwrapDtltoOutput, BwrapDtltoError> {
    let mut cancel_opt = Some(cancel);
    let lease = tokio::select! {
        biased;
        _ = wait_cancel(&mut cancel_opt) => {
            drop(std::mem::take(&mut params.input_pins));
            return Err(BwrapDtltoError::Cancelled);
        }
        res = pool.acquire_lease(&params.tenant_id, None, 1) => match res {
            Ok(lease) => lease,
            Err(e) => {
                drop(std::mem::take(&mut params.input_pins));
                return Err(BwrapDtltoError::Failed(
                    e.context("failed acquiring microVM lease for DTLTO backend"),
                ));
            }
        }
    };

    let mut unique_digests = BTreeSet::new();
    unique_digests.insert(params.task.primary_bc_digest.clone());
    unique_digests.insert(params.task.index_bc_digest.clone());
    for imp in &params.task.imports {
        unique_digests.insert(imp.digest.clone());
    }
    let manifest: Vec<InputFile> = unique_digests
        .into_iter()
        .map(|digest| InputFile {
            canonical_path: String::new(),
            digest,
            is_executable: false,
            kind: InputKind::Regular as i32,
            symlink_target: String::new(),
        })
        .collect();

    let data_client = lease.data_client();
    let stage_res = tokio::select! {
        biased;
        _ = wait_cancel(&mut cancel_opt) => {
            drop(std::mem::take(&mut params.input_pins));
            lease.finish().await;
            return Err(BwrapDtltoError::Cancelled);
        }
        res = data_client.stage_missing_inputs(&manifest, &params.host_cas, params.timeout) => res,
    };
    drop(std::mem::take(&mut params.input_pins));

    match stage_res {
        Ok(_stats) => {}
        Err(StageInputsError::HostCas(e)) => {
            lease.finish().await;
            return Err(BwrapDtltoError::Failed(
                e.context("host CAS staging error for DTLTO backend"),
            ));
        }
        Err(StageInputsError::Guest(v)) => {
            let cgroup = lease.mark_tainted_and_probe_oom().await;
            lease.finish().await;
            let oom_killed = cgroup.as_ref().is_some_and(|st| st.oom_killed);
            let msg = format_guest_violation("DTLTO input staging", &v, cgroup);
            if oom_killed {
                return Err(BwrapDtltoError::OomKilled {
                    limit_bytes: 0,
                    stderr: msg,
                });
            }
            return Err(BwrapDtltoError::Failed(anyhow::anyhow!("{msg}")));
        }
    }

    let req = RunDtltoBackendJobRequest {
        task_id: params.task.task_id,
        batch_id: params.task.batch_id,
        parent_job_id: params.task.parent_job_id,
        llvm_major: params.task.llvm_major,
        target_triple: params.task.target_triple,
        common_backend_args: params.task.common_backend_args,
        primary_bc_name: params.task.primary_bc_name,
        primary_bc_digest: params.task.primary_bc_digest,
        index_bc_name: params.task.index_bc_name,
        index_bc_digest: params.task.index_bc_digest,
        imports: params.task.imports,
        min_memory_bytes: params.task.min_memory_bytes,
        timeout_secs: params.timeout.as_secs().max(1),
    };

    let res = data_client
        .run_dtlto_backend_job(
            req,
            params.timeout,
            cancel_opt.unwrap_or_else(|| oneshot::channel().1),
        )
        .await;

    match res {
        Ok(outcome) => {
            lease.finish().await;
            outcome
        }
        Err(violation) => {
            let cgroup = lease.mark_tainted_and_probe_oom().await;
            lease.finish().await;
            let oom_killed = cgroup.as_ref().is_some_and(|st| st.oom_killed);
            let msg = format_guest_violation("DTLTO backend execution", &violation, cgroup);
            if oom_killed {
                Err(BwrapDtltoError::OomKilled {
                    limit_bytes: 0,
                    stderr: msg,
                })
            } else {
                Err(BwrapDtltoError::Failed(anyhow::anyhow!("{msg}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use crate::cas::CasKeyMode;
    use crate::client::sysroot::SysrootMetadata;
    use crate::guest_proto::{FrameError, GuestCapabilities, GuestStream};
    use crate::tree_bundle::{TreeEntry, encode_tree_bundle};
    use crate::worker::erofs_store::{ErofsMountGuard, ErofsPacker, ErofsToolchainStore};
    use crate::worker::guest_client::GuestDataClient;
    use crate::worker::runner::WarmTenantsTracker;
    use crate::worker::vm_driver::BaseSnapshotInfo;
    use crate::worker::vm_pool::{MAX_TOOLCHAIN_SLOTS, ManagedVm, MicroVmPoolConfig, VmBackend};
    use crate::worker::vm_pool::HostMemorySnapshot;

    use super::*;

    struct DummyPacker;

    impl ErofsPacker for DummyPacker {
        fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
            std::fs::write(
                output_file,
                format!("erofs:{}", source_dir.display()).as_bytes(),
            )?;
            Ok(())
        }
    }

    struct MockExecVm {
        vm_id: String,
        tenant_id: String,
        data_client: GuestDataClient,
        _peer_stream: Mutex<Option<tokio::net::UnixStream>>,
        slots: Mutex<[Option<ErofsMountGuard>; MAX_TOOLCHAIN_SLOTS]>,
        cpu_max_updates: Mutex<Vec<u32>>,
        fail_cpu_max: AtomicBool,
        destroyed: AtomicBool,
    }

    impl MockExecVm {
        fn new(vm_id: String, tenant_id: String) -> Self {
            let (client_stream, peer_stream) =
                tokio::net::UnixStream::pair().expect("UnixStream::pair");
            let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_stream), None);
            Self {
                vm_id,
                tenant_id,
                data_client,
                _peer_stream: Mutex::new(Some(peer_stream)),
                slots: Mutex::new(Default::default()),
                cpu_max_updates: Mutex::new(Vec::new()),
                fail_cpu_max: AtomicBool::new(false),
                destroyed: AtomicBool::new(false),
            }
        }

        fn set_fail_cpu_max(&self, fail: bool) {
            self.fail_cpu_max.store(fail, Ordering::Release);
        }

        fn cpu_max_history(&self) -> Vec<u32> {
            self.cpu_max_updates.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl ManagedVm for MockExecVm {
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
            self.data_client.is_tainted()
        }

        async fn mount_toolchain_slot(
            &self,
            slot: u8,
            guard: ErofsMountGuard,
        ) -> anyhow::Result<String> {
            let mut slots = self.slots.lock().unwrap();
            slots[usize::from(slot)] = Some(guard);
            Ok(format!("/run/shardc-tc/tc{slot}"))
        }

        async fn unmount_toolchain_slot(&self, slot: u8) -> anyhow::Result<()> {
            let mut slots = self.slots.lock().unwrap();
            slots[usize::from(slot)].take();
            Ok(())
        }

        async fn update_cpu_max(&self, cpu_slots: u32) -> anyhow::Result<()> {
            if self.fail_cpu_max.load(Ordering::Acquire) {
                anyhow::bail!("injected update_cpu_max failure");
            }
            self.cpu_max_updates.lock().unwrap().push(cpu_slots);
            Ok(())
        }

        async fn drop_caches(&self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn query_cgroup_status(&self) -> anyhow::Result<VmCgroupStatus> {
            Ok(VmCgroupStatus {
                oom_killed: false,
                alive: true,
            })
        }

        async fn destroy(&self) -> anyhow::Result<()> {
            self.destroyed.store(true, Ordering::Release);
            let mut slots = self.slots.lock().unwrap();
            for s in slots.iter_mut() {
                s.take();
            }
            Ok(())
        }
    }

    struct MockExecBackend {
        next_id: AtomicU64,
        vms: Mutex<Vec<Arc<MockExecVm>>>,
    }

    impl MockExecBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                next_id: AtomicU64::new(1),
                vms: Mutex::new(Vec::new()),
            })
        }

        fn vm_by_id(&self, vm_id: &str) -> Arc<MockExecVm> {
            self.vms
                .lock()
                .unwrap()
                .iter()
                .find(|v| v.vm_id == vm_id)
                .cloned()
                .expect("mock vm must exist")
        }
    }

    #[async_trait::async_trait]
    impl VmBackend for MockExecBackend {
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
                vcpu_count: 4,
                mem_size_mib: 2048,
                boot_duration_ms: 5,
            })
        }

        async fn restore_tenant_vm(
            &self,
            tenant_id: &str,
            _initial_cpu_slots: u32,
        ) -> anyhow::Result<Arc<dyn ManagedVm>> {
            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let vm = Arc::new(MockExecVm::new(
                format!("exec-vm-{id}"),
                tenant_id.to_string(),
            ));
            self.vms.lock().unwrap().push(Arc::clone(&vm));
            Ok(vm)
        }

        fn read_host_memory(&self) -> Option<HostMemorySnapshot> {
            None
        }
    }

    fn make_test_pool(
        tmp: &Path,
        vm_vcpus: u32,
    ) -> (Arc<MicroVmPool>, Arc<MockExecBackend>) {
        let store = Arc::new(
            ErofsToolchainStore::with_packer(tmp.join("erofs"), Arc::new(DummyPacker)).unwrap(),
        );
        store.ensure_stub_erofs().unwrap();
        let backend = MockExecBackend::new();
        let cfg = MicroVmPoolConfig {
            vm_vcpus,
            max_warm_vms: 4,
            max_total_vms: 8,
            idle_ttl: Duration::from_secs(60),
            drop_caches_grace: Duration::ZERO,
            pressure_evict_grace: Duration::from_secs(5),
            free_ram_watermark_fraction: 0.0,
            max_lifetime: Duration::ZERO,
            max_jobs: 0,
            sweeper_interval: Duration::from_secs(1),
        };
        let pool = MicroVmPool::new(
            cfg,
            backend.clone(),
            store,
            Arc::new(WarmTenantsTracker::new()),
        );
        (pool, backend)
    }

    #[tokio::test]
    async fn kvm_slot_bridge_ignores_late_detached_releases_after_close() {
        let tmp = tempfile::tempdir().unwrap();
        let (pool, backend) = make_test_pool(tmp.path(), 4);
        let lease = pool.acquire_lease("tenant-a", None, 3).await.unwrap();
        let vm = backend.vm_by_id(lease.vm_id());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let bridge = KvmSlotBridge::new(Arc::clone(&lease), tx);

        bridge.close();
        bridge.on_slots_released("job-late", 2).await;

        assert!(
            rx.try_recv().is_err(),
            "late on_slots_released after close() must not send SlotControlMsg"
        );
        assert_eq!(lease.current_cpu_slots(), 3);
        assert!(
            vm.cpu_max_history().is_empty(),
            "late on_slots_released after close() must not touch cpu.max"
        );
        assert_eq!(bridge.request_link_boost("job-late", 1).await, 0);
        assert!(rx.try_recv().is_err());

        lease.finish().await;
        pool.shutdown_all().await;
    }

    #[tokio::test]
    async fn kvm_slot_bridge_caps_boost_to_vm_vcpus_and_rolls_back_on_cpu_max_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let (pool, backend) = make_test_pool(tmp.path(), 4);

        // 1. Boost capped to available_boost_headroom() and cpu.max raised before returning granted.
        let lease = pool.acquire_lease("tenant-a", None, 2).await.unwrap();
        let vm = backend.vm_by_id(lease.vm_id());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let bridge = KvmSlotBridge::new(Arc::clone(&lease), tx);

        let handler = tokio::spawn(async move {
            match rx.recv().await {
                Some(SlotControlMsg::RequestBoost {
                    desired_extra,
                    reply_tx,
                }) => {
                    assert_eq!(
                        desired_extra, 2,
                        "desired_extra must be capped to vm_vcpus - active_slots (4 - 2 = 2)"
                    );
                    let _ = reply_tx.send(desired_extra);
                }
                other => panic!("expected RequestBoost, got {other:?}"),
            }
            match rx.recv().await {
                Some(SlotControlMsg::Release(1)) => {}
                other => panic!("expected Release(1), got {other:?}"),
            }
            rx
        });

        let granted = bridge.request_link_boost("job-1", 10).await;
        assert_eq!(granted, 2);
        assert_eq!(lease.current_cpu_slots(), 4);
        assert_eq!(vm.cpu_max_history(), vec![4]);

        bridge.on_slots_released("job-1", 1).await;
        assert_eq!(lease.current_cpu_slots(), 3);
        assert_eq!(vm.cpu_max_history(), vec![4, 3]);

        let mut rx = handler.await.unwrap();
        bridge.close();
        lease.finish().await;
        // Drain any remaining messages cleanly.
        assert!(rx.try_recv().is_err());

        // 2. Rollback when update_cpu_max fails.
        let lease2 = pool.acquire_lease("tenant-b", None, 1).await.unwrap();
        let vm2 = backend.vm_by_id(lease2.vm_id());
        vm2.set_fail_cpu_max(true);

        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let bridge2 = KvmSlotBridge::new(Arc::clone(&lease2), tx2);
        let handler2 = tokio::spawn(async move {
            match rx2.recv().await {
                Some(SlotControlMsg::RequestBoost {
                    desired_extra,
                    reply_tx,
                }) => {
                    assert_eq!(desired_extra, 2);
                    let _ = reply_tx.send(2);
                }
                other => panic!("expected RequestBoost, got {other:?}"),
            }
            match rx2.recv().await {
                Some(SlotControlMsg::Release(2)) => {}
                other => panic!("expected rollback Release(2), got {other:?}"),
            }
        });

        let granted2 = bridge2.request_link_boost("job-2", 2).await;
        assert_eq!(granted2, 0);
        assert_eq!(lease2.current_cpu_slots(), 1);
        assert_eq!(lease2.available_boost_headroom(), 3);
        handler2.await.unwrap();

        bridge2.close();
        lease2.finish().await;
        pool.shutdown_all().await;
    }

    #[test]
    fn build_host_rustc_verify_spec_parses_linux_tree_bundle_and_darwin_regular_sysroot() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(tmp.path().join("cas"), CasKeyMode::DigestAndExec, 64 * 1024 * 1024)
            .unwrap();
        let guest_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });

        // 0. Non-ClientVirtualSysroot modes.
        let none_spec = build_host_rustc_verify_spec_from_cas(
            LinkMode::None,
            "x86_64-unknown-linux-gnu",
            &[],
            &[],
            &cas,
            guest_glibc,
        )
        .unwrap();
        assert_eq!(none_spec.link_mode, LinkMode::None);
        assert!(!none_spec.enforce_os_dt_needed);
        assert!(!none_spec.expects_darwin_dsym);
        assert!(none_spec.client_sysroot_glibc.is_none());

        let native_spec = build_host_rustc_verify_spec_from_cas(
            LinkMode::WorkerNativeLibc,
            "x86_64-unknown-linux-gnu",
            &[],
            &[],
            &cas,
            guest_glibc,
        )
        .unwrap();
        assert!(native_spec.enforce_os_dt_needed);

        // 1. Linux ClientVirtualSysroot from MRTB0001 TreeBundle.
        let linux_meta = SysrootMetadata {
            version: 1,
            flavor: SysrootFlavor::Linux,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            client_glibc: Some((2, 31)),
            pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            has_pie_crt: true,
            has_non_pie_crt: false,
            sdk_version: None,
            min_macos_version: None,
            arch: None,
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        let linux_meta_bytes = serde_json::to_vec(&linux_meta).unwrap();
        let mut entries = vec![TreeEntry {
            rel_path: "metadata.json".to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: linux_meta_bytes,
            },
        }];
        let bundle_bytes = encode_tree_bundle(&mut entries).unwrap();
        let bundle_digest = cas
            .put_bytes(None, false, &bundle_bytes, Duration::from_secs(60))
            .unwrap();
        let linux_manifest = vec![InputFile {
            canonical_path: "sysroot".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: bundle_digest.clone(),
            symlink_target: String::new(),
        }];

        let proc_macro_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
        ];
        let linux_spec = build_host_rustc_verify_spec_from_cas(
            LinkMode::ClientVirtualSysroot,
            "x86_64-unknown-linux-gnu",
            &proc_macro_args,
            &linux_manifest,
            &cas,
            guest_glibc,
        )
        .unwrap();
        assert_eq!(
            linux_spec.client_sysroot_glibc,
            Some(GlibcVersion {
                major: 2,
                minor: 31
            })
        );
        assert!(!linux_spec.expects_darwin_dsym);
        assert!(linux_spec.enforce_os_dt_needed);

        // Mismatched target_triple (e.g. aarch64-unknown-linux-gnu) -> Err (LinkFallback).
        assert!(
            build_host_rustc_verify_spec_from_cas(
                LinkMode::ClientVirtualSysroot,
                "aarch64-unknown-linux-gnu",
                &[],
                &linux_manifest,
                &cas,
                guest_glibc,
            )
            .is_err()
        );
        // Mismatched flavor (Darwin target with Linux metadata) -> Err.
        assert!(
            build_host_rustc_verify_spec_from_cas(
                LinkMode::ClientVirtualSysroot,
                "aarch64-apple-darwin",
                &[],
                &linux_manifest,
                &cas,
                guest_glibc,
            )
            .is_err()
        );

        // 2. Darwin ClientVirtualSysroot from regular sysroot/metadata.json.
        let darwin_meta = SysrootMetadata {
            version: 1,
            flavor: SysrootFlavor::Darwin,
            target_triple: "aarch64-apple-darwin".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("14.5".to_string()),
            min_macos_version: Some("13.0".to_string()),
            arch: Some("arm64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        let darwin_meta_bytes = serde_json::to_vec(&darwin_meta).unwrap();
        let darwin_digest = cas
            .put_bytes(None, false, &darwin_meta_bytes, Duration::from_secs(60))
            .unwrap();
        let darwin_manifest = vec![InputFile {
            canonical_path: "sysroot/metadata.json".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: darwin_digest,
            symlink_target: String::new(),
        }];
        let darwin_args = vec![
            "-Csplit-debuginfo=packed".to_string(),
            "-Cdebuginfo=2".to_string(),
        ];
        let darwin_spec = build_host_rustc_verify_spec_from_cas(
            LinkMode::ClientVirtualSysroot,
            "aarch64-apple-darwin",
            &darwin_args,
            &darwin_manifest,
            &cas,
            None,
        )
        .unwrap();
        assert!(darwin_spec.client_sysroot_glibc.is_none());
        assert!(darwin_spec.expects_darwin_dsym);
        assert!(!darwin_spec.enforce_os_dt_needed);

        // 4. WindowsMsvc split sysroot/metadata.json.
        let msvc_meta = SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::WindowsMsvc,
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("10.0.26100.0".to_string()),
            min_macos_version: None,
            arch: Some("x64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: Some("14.42.34433".to_string()),
            sdk_lib_dirs: vec!["sdk/msvc/lib/x64".to_string()],
        };
        let msvc_meta_bytes = serde_json::to_vec(&msvc_meta).unwrap();
        let msvc_digest = cas
            .put_bytes(None, false, &msvc_meta_bytes, Duration::from_secs(60))
            .unwrap();
        let msvc_manifest = vec![InputFile {
            canonical_path: "sysroot/metadata.json".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: msvc_digest,
            symlink_target: String::new(),
        }];
        let msvc_spec = build_host_rustc_verify_spec_from_cas(
            LinkMode::ClientVirtualSysroot,
            "x86_64-pc-windows-msvc",
            &[
                "-Csplit-debuginfo=packed".to_string(),
                "-Cdebuginfo=2".to_string(),
            ],
            &msvc_manifest,
            &cas,
            None,
        )
        .unwrap();
        assert_eq!(msvc_spec.link_mode, LinkMode::ClientVirtualSysroot);
        assert_eq!(msvc_spec.target_triple, "x86_64-pc-windows-msvc");
        assert!(msvc_spec.client_sysroot_glibc.is_none());
        assert!(!msvc_spec.expects_darwin_dsym);
        assert!(!msvc_spec.enforce_os_dt_needed);

        // Missing sysroot metadata in manifest -> Err.
        assert!(
            build_host_rustc_verify_spec_from_cas(
                LinkMode::ClientVirtualSysroot,
                "x86_64-unknown-linux-gnu",
                &[],
                &[],
                &cas,
                guest_glibc,
            )
            .is_err()
        );
    }

    #[test]
    fn format_guest_violation_surfaces_cgroup_oom_killed() {
        let violation = GuestProtocolViolation::Framing(FrameError::UnexpectedEof);
        let msg = format_guest_violation(
            "rustc execution",
            &violation,
            Some(VmCgroupStatus {
                oom_killed: true,
                alive: false,
            }),
        );
        assert!(
            msg.contains("microVM OOM-killed"),
            "expected 'microVM OOM-killed' in: {msg}"
        );
        assert!(msg.contains("rustc execution"));

        let non_oom = format_guest_violation(
            "clang execution",
            &violation,
            Some(VmCgroupStatus {
                oom_killed: false,
                alive: false,
            }),
        );
        assert!(!non_oom.contains("microVM OOM-killed"));
        assert!(non_oom.contains("clang execution"));
    }

    #[tokio::test]
    async fn wait_cancel_ignores_dropped_sender_without_falsely_cancelling() {
        let (tx, rx) = oneshot::channel::<()>();
        let mut cancel_opt = Some(rx);
        drop(tx);

        let res = tokio::time::timeout(
            Duration::from_millis(25),
            wait_cancel(&mut cancel_opt),
        )
        .await;
        assert!(
            res.is_err(),
            "dropping cancel_tx must not resolve wait_cancel"
        );
        assert!(cancel_opt.is_none());

        // Subsequent poll on None must also remain pending.
        let res2 = tokio::time::timeout(
            Duration::from_millis(15),
            wait_cancel(&mut cancel_opt),
        )
        .await;
        assert!(res2.is_err());

        // Explicit send(()) must resolve immediately and clear cancel_opt.
        let (tx2, rx2) = oneshot::channel::<()>();
        let mut cancel_opt2 = Some(rx2);
        tx2.send(()).unwrap();
        tokio::time::timeout(Duration::from_millis(50), wait_cancel(&mut cancel_opt2))
            .await
            .expect("explicit cancel send must resolve wait_cancel");
        assert!(cancel_opt2.is_none());
    }

    #[tokio::test]
    async fn execute_entrypoints_link_fallback_and_cancel_before_acquire_without_restoring_vm() {
        struct NoopUploader;

        #[async_trait::async_trait]
        impl OutputUploader for NoopUploader {
            async fn upload_blob(&self, _digest: &str, _data: Vec<u8>) -> anyhow::Result<()> {
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let (pool, _backend) = make_test_pool(tmp.path(), 4);
        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            16 * 1024 * 1024,
        )
        .unwrap();

        // 1. Missing ClientVirtualSysroot returns LinkFallback before touching any VM.
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let outcome = execute_rustc_job_in_vm(
            &pool,
            KvmRustcJobParams {
                job_id: "job-missing-sysroot".to_string(),
                tenant_id: "tenant-a".to_string(),
                erofs_toolchain_hash: "0".repeat(64),
                driver: GuestRustDriver::Rustc,
                normalized_args: Vec::new(),
                normalized_env: Vec::new(),
                input_manifest: Vec::new(),
                link_mode: LinkMode::ClientVirtualSysroot,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                rustc_release: "1.99.0".to_string(),
                parallel_frontend_threads: 1,
                effective_cpu_slots: 1,
                min_memory_bytes: 0,
                can_pipeline_rmeta: false,
                bitcode_shard_spec: None,
                guest_glibc: None,
                host_cas: Arc::clone(&cas),
                input_pins: Vec::new(),
                uploader: Arc::new(NoopUploader),
                pipelined_tx: None,
                bitcode_emit_tx: None,
                bitcode_result_rx: None,
                slot_control_tx: None,
                timeout: Duration::from_secs(5),
                real_ws_manifest_root: String::new(),
                thinlto_mode: 0,
                dtlto_enabled: false,
                dtlto_llvm_major: 0,
                dtlto_bridge: None,
            },
            cancel_rx,
        )
        .await;
        assert!(matches!(outcome, ExecutionOutcome::LinkFallback { .. }));
        assert_eq!(pool.stats_snapshot().total_restores, 0);

        // 2. Pre-cancelled rustc / clang / bitcode jobs cancel cleanly before VM acquire.
        let (tx_r, rx_r) = oneshot::channel();
        tx_r.send(()).unwrap();
        let outcome_r = execute_rustc_job_in_vm(
            &pool,
            KvmRustcJobParams {
                job_id: "job-cancel".to_string(),
                tenant_id: "tenant-a".to_string(),
                erofs_toolchain_hash: "0".repeat(64),
                driver: GuestRustDriver::Rustc,
                normalized_args: Vec::new(),
                normalized_env: Vec::new(),
                input_manifest: Vec::new(),
                link_mode: LinkMode::None,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                rustc_release: "1.99.0".to_string(),
                parallel_frontend_threads: 1,
                effective_cpu_slots: 1,
                min_memory_bytes: 0,
                can_pipeline_rmeta: false,
                bitcode_shard_spec: None,
                guest_glibc: None,
                host_cas: cas,
                input_pins: Vec::new(),
                uploader: Arc::new(NoopUploader),
                pipelined_tx: None,
                bitcode_emit_tx: None,
                bitcode_result_rx: None,
                slot_control_tx: None,
                timeout: Duration::from_secs(5),
                real_ws_manifest_root: String::new(),
                thinlto_mode: 0,
                dtlto_enabled: false,
                dtlto_llvm_major: 0,
                dtlto_bridge: None,
            },
            rx_r,
        )
        .await;
        assert!(matches!(outcome_r, ExecutionOutcome::ExecutionError(_)));

        let (tx_c, rx_c) = oneshot::channel();
        tx_c.send(()).unwrap();
        let err_c = execute_clang_job_in_vm(
            &pool,
            KvmClangJobParams {
                job_id: "cjob-cancel".to_string(),
                tenant_id: "tenant-a".to_string(),
                request: crate::proto::ExecuteCRequest {
                    protocol_version: 1,
                    target_triple: "x86_64-unknown-linux-gnu".to_string(),
                    deployment_target: String::new(),
                    language: "c".to_string(),
                    compile_flags: Vec::new(),
                    preprocessed_digest: "0".repeat(64),
                    preprocessed_size_bytes: 0,
                    inline_preprocessed: None,
                    output_rel_path: "foo.o".to_string(),
                    no_cache: false,
                    session_id: String::new(),
                    local_idle_slots: 0,
                    prefer_remote_queue: false,
                    msvc_compat_version: String::new(),
                },
                preprocessed_bytes: Vec::new(),
                max_object_bytes: 1024,
                timeout: Duration::from_secs(5),
            },
            rx_c,
        )
        .await
        .unwrap_err();
        assert!(err_c.contains("cancelled"));

        let (tx_b, rx_b) = oneshot::channel();
        tx_b.send(()).unwrap();
        let err_b = execute_bitcode_cgu_in_vm(
            &pool,
            KvmBitcodeJobParams {
                task_id: "bc-cancel".to_string(),
                parent_job_id: "job-parent".to_string(),
                tenant_id: "tenant-a".to_string(),
                erofs_toolchain_hash: "0".repeat(64),
                cgu_id: "cgu0".to_string(),
                bc_digest: "0".repeat(64),
                bc_bytes: vec![b'B', b'C'],
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                codegen_spec: crate::proto::BitcodeCodeGenSpecProto {
                    opt_level: "2".to_string(),
                    target_cpu: String::new(),
                    target_features: String::new(),
                    reloc_model: 0,
                    code_model: 0,
                    embed_bitcode: false,
                },
                timeout: Duration::from_secs(5),
            },
            rx_b,
        )
        .await
        .unwrap_err();
        assert!(err_b.contains("cancelled"));
        assert_eq!(pool.stats_snapshot().total_restores, 0);
    }

    #[tokio::test]
    async fn kvm_slot_bridge_close_unblocks_pending_calls_and_reparks_on_zero_vm_resume() {
        let tmp = tempfile::tempdir().unwrap();
        let (pool, backend) = make_test_pool(tmp.path(), 4);

        // 1. close() unblocks an in-flight on_resume_dtlto immediately and drops reply_rx so
        //    reply_tx.is_closed() becomes true without hanging.
        let lease = pool.acquire_lease("tenant-a", None, 2).await.unwrap();
        assert_eq!(lease.park_cpu_slots().await, 2);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let bridge = KvmSlotBridge::new(Arc::clone(&lease), tx);

        let bridge_c = Arc::clone(&bridge);
        let resume_task = tokio::spawn(async move { bridge_c.on_resume_dtlto("job-1", 2).await });

        let reply_tx = match tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("must receive ResumeDtlto")
        {
            Some(SlotControlMsg::ResumeDtlto { reply_tx, .. }) => reply_tx,
            other => panic!("expected ResumeDtlto, got {other:?}"),
        };

        bridge.close();
        let resumed = tokio::time::timeout(Duration::from_secs(1), resume_task)
            .await
            .expect("close() must unblock on_resume_dtlto immediately")
            .unwrap();
        assert_eq!(resumed, 0);
        assert!(
            reply_tx.is_closed(),
            "closing KvmSlotBridge must drop reply_rx so reply_tx.closed() fires"
        );
        lease.finish().await;

        // 2. When vm_granted == 0 (e.g. sync_vm_cpu_max fails while resuming), on_resume_dtlto
        //    re-parks via SlotControlMsg::ParkDtlto instead of sending Release(granted).
        let lease2 = pool.acquire_lease("tenant-b", None, 2).await.unwrap();
        let vm2 = backend.vm_by_id(lease2.vm_id());
        assert_eq!(lease2.park_cpu_slots().await, 2);
        vm2.set_fail_cpu_max(true);

        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let bridge2 = KvmSlotBridge::new(Arc::clone(&lease2), tx2);
        let handler2 = tokio::spawn(async move {
            match rx2.recv().await {
                Some(SlotControlMsg::ResumeDtlto { reply_tx, .. }) => {
                    let _ = reply_tx.send(3);
                }
                other => panic!("expected ResumeDtlto, got {other:?}"),
            }
            match rx2.recv().await {
                Some(SlotControlMsg::ParkDtlto { reply_tx }) => {
                    let _ = reply_tx.send(true);
                }
                other => panic!("expected ParkDtlto re-park on vm_granted==0, got {other:?}"),
            }
        });

        let resumed2 = bridge2.on_resume_dtlto("job-2", 2).await;
        assert_eq!(resumed2, 0);
        handler2.await.unwrap();
        bridge2.close();
        lease2.finish().await;
        pool.shutdown_all().await;
    }
}
