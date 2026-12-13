use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::io::AsyncReadExt;
use tokio::sync::{OnceCell, mpsc, oneshot};

use crate::cas::{CasBlobKey, CasStore, CasWriter};
use crate::coordinator::validate::{
    MAX_REMOTE_C_OBJECT_BYTES, MAX_REMOTE_C_PREPROCESSED_BYTES, validate_execute_c_request,
};
use crate::guest_proto::{
    BitcodeCguJobDone, ClangJobDone, ClangObjectChunk, DEFAULT_GUEST_BLOB_CHUNK_BYTES,
    DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES, DataRequest, DataResponse, GUEST_SCRATCH_MOUNT_DIR,
    GUEST_TOOLCHAIN_MOUNT_BASE, GUEST_TOOLCHAIN_SLOT_COUNT, GuestListenAddr, GuestListener,
    GuestRustDriver, MAX_GUEST_ERROR_REASON_BYTES, MAX_PENDING_CHUNK_STREAMS,
    MAX_QUERY_BLOBS_PER_REQUEST, QueryPresentBlobsResponse, RunClangJobRequest, RunRustcJobRequest,
    RustcJobDone, RustcOutcomeKind, RustcOutputChunk, RustcOutputHeader, RustcStdioChunk,
    StageBlobAck, StreamError, data_request, data_response, read_frame, write_frame,
};
use crate::proto::{GlibcVersion, LinkMode, MAX_INLINE_OUTPUT_FILE_BYTES};
use crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES;
use crate::worker::bwrap::{WorkerSandboxMode, run_bwrap_clang_compile_with_cgroup};
use crate::worker::cgroup::{CgroupCpuController, CgroupResourcePolicy};
use crate::worker::clang::{discover_clang, run_direct_clang_compile};
use crate::worker::executor::{
    ExecutionContext, ExecutionOutcome, Executor, LocalProcessExecutor, OutputUploadEntry,
    OutputUploadPayload, OutputUploader, SysrootLldConfig,
};
use crate::worker::sandbox::SandboxManager;
use crate::worker::seccomp::SeccompMode;
use crate::worker::toolchain::{
    detect_glibc_version, discover_darwin_dsymutil, is_darwin_target,
    probe_lld_bins_for_toolchain,
};

#[derive(Debug, Clone)]
pub struct GuestWorkerConfig {
    pub listen: GuestListenAddr,
    pub scratch_dir: PathBuf,
    pub scratch_cas_max_bytes: u64,
    pub toolchain_mount_base: PathBuf,
    pub sandbox_mode: WorkerSandboxMode,
    pub driver_bin: Option<PathBuf>,
    pub clang_bin: Option<PathBuf>,
    pub dsymutil_bin: Option<PathBuf>,
    /// MUST be `false` in production `__internal-guest-worker`; only `true` in explicit test harnesses.
    pub allow_toolchain_dir_override: bool,
    pub ready_fd: Option<i32>,
}

enum PendingStageBlob {
    Active(Box<ActiveStageBlob>),
    DrainingRejected,
}

enum ActiveStageBlob {
    Regular {
        writer: Option<Box<CasWriter>>,
        total_size_bytes: u64,
        received_bytes: u64,
    },
    TreeBundle {
        digest: String,
        total_size_bytes: u64,
        buf: Vec<u8>,
    },
}

struct ActiveClangInput {
    req: RunClangJobRequest,
    exec_req: crate::proto::ExecuteCRequest,
    effective_max_object_bytes: u64,
    buf: Vec<u8>,
}

enum PendingClangInput {
    Active(Box<ActiveClangInput>),
    DrainingRejected,
}

struct InFlightGuard {
    stream_id: u64,
    map: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.stream_id);
        }
    }
}

#[derive(Clone)]
struct WorkerSharedState {
    cfg: Arc<GuestWorkerConfig>,
    sandbox_mgr: Arc<SandboxManager>,
    effective_cas_max_bytes: u64,
    worker_glibc: Option<GlibcVersion>,
    clang_bin_cell: Arc<OnceCell<Option<PathBuf>>>,
    dsymutil_bin_cell: Arc<OnceCell<Option<PathBuf>>>,
}

fn truncate_error(msg: &str) -> String {
    if msg.len() <= MAX_GUEST_ERROR_REASON_BYTES {
        return msg.to_string();
    }
    let mut end = MAX_GUEST_ERROR_REASON_BYTES;
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    msg[..end].to_string()
}

async fn send_resp(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    payload: data_response::Payload,
) -> bool {
    resp_tx
        .send(DataResponse {
            stream_id,
            payload: Some(payload),
        })
        .await
        .is_ok()
}

async fn send_stream_error(resp_tx: &mpsc::Sender<DataResponse>, stream_id: u64, msg: &str) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::StreamError(StreamError {
            message: truncate_error(msg),
        }),
    )
    .await;
}

async fn send_stage_ack(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    ok: bool,
    error: String,
) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::StageBlobAck(StageBlobAck {
            ok,
            error: if ok {
                String::new()
            } else {
                truncate_error(&error)
            },
        }),
    )
    .await;
}

async fn send_rustc_error(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    reason: &str,
    duration_ms: u64,
) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::RustcJobDone(RustcJobDone {
            outcome_kind: RustcOutcomeKind::ExecutionError as i32,
            exit_code: 0,
            outputs: Vec::new(),
            error_or_fallback_reason: truncate_error(reason),
            missing_native_libs: Vec::new(),
            duration_ms,
        }),
    )
    .await;
}

async fn send_clang_error(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    reason: &str,
    duration_ms: u64,
) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::ClangJobDone(ClangJobDone {
            ok: false,
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            has_object: false,
            object_total_bytes: 0,
            object_blake3: String::new(),
            error: truncate_error(reason),
            duration_ms,
        }),
    )
    .await;
}

async fn stream_rustc_output_bytes(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    digest: String,
    is_executable: bool,
    bytes: &[u8],
) -> anyhow::Result<()> {
    let total_size_bytes = bytes.len() as u64;
    if !send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::RustcOutputHeader(RustcOutputHeader {
            digest,
            is_executable,
            total_size_bytes,
        }),
    )
    .await
    {
        anyhow::bail!("data response channel closed");
    }

    if !bytes.is_empty() {
        let chunks: Vec<&[u8]> = bytes.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES).collect();
        let last_idx = chunks.len() - 1;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            if !send_resp(
                resp_tx,
                stream_id,
                data_response::Payload::RustcOutputChunk(RustcOutputChunk {
                    data: chunk.to_vec(),
                    is_last: idx == last_idx,
                }),
            )
            .await
            {
                anyhow::bail!("data response channel closed");
            }
        }
    }
    Ok(())
}

async fn stream_rustc_output_file(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    digest: String,
    is_executable: bool,
    path: &Path,
    size_bytes: u64,
) -> anyhow::Result<()> {
    if !send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::RustcOutputHeader(RustcOutputHeader {
            digest,
            is_executable,
            total_size_bytes: size_bytes,
        }),
    )
    .await
    {
        anyhow::bail!("data response channel closed");
    }

    if size_bytes == 0 {
        return Ok(());
    }

    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("failed opening output file {}", path.display()))?;
    let mut buf = vec![0u8; DEFAULT_GUEST_BLOB_CHUNK_BYTES];
    let mut sent = 0u64;
    loop {
        let remaining = size_bytes - sent;
        if remaining == 0 {
            break;
        }
        let to_read = (remaining as usize).min(buf.len());
        let n = file
            .read(&mut buf[..to_read])
            .await
            .with_context(|| format!("failed reading output file {}", path.display()))?;
        if n == 0 {
            anyhow::bail!(
                "unexpected EOF reading output file {} ({sent} of {size_bytes} bytes)",
                path.display()
            );
        }
        sent += n as u64;
        let is_last = sent == size_bytes;
        if !send_resp(
            resp_tx,
            stream_id,
            data_response::Payload::RustcOutputChunk(RustcOutputChunk {
                data: buf[..n].to_vec(),
                is_last,
            }),
        )
        .await
        {
            anyhow::bail!("data response channel closed");
        }
        if is_last {
            break;
        }
    }
    Ok(())
}

struct VsockOutputUploader {
    stream_id: u64,
    resp_tx: mpsc::Sender<DataResponse>,
}

#[async_trait::async_trait]
impl OutputUploader for VsockOutputUploader {
    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
        stream_rustc_output_bytes(&self.resp_tx, self.stream_id, digest.to_string(), false, &data)
            .await
    }

    async fn upload_blob_entries(&self, entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
        for entry in entries {
            match entry.payload {
                OutputUploadPayload::Bytes(bytes) => {
                    stream_rustc_output_bytes(
                        &self.resp_tx,
                        self.stream_id,
                        entry.digest,
                        entry.is_executable,
                        &bytes,
                    )
                    .await?;
                }
                OutputUploadPayload::File { path, size_bytes } => {
                    stream_rustc_output_file(
                        &self.resp_tx,
                        self.stream_id,
                        entry.digest,
                        entry.is_executable,
                        &path,
                        size_bytes,
                    )
                    .await?;
                }
            }
        }
        Ok(())
    }
}

async fn resolve_clang_bin(state: &WorkerSharedState) -> Option<PathBuf> {
    if let Some(ref pre) = state.cfg.clang_bin {
        return Some(pre.clone());
    }
    state
        .clang_bin_cell
        .get_or_init(|| async {
            tokio::task::spawn_blocking(|| discover_clang(None).map(|d| d.clang_bin))
                .await
                .ok()
                .flatten()
        })
        .await
        .clone()
}

async fn resolve_dsymutil_bin(state: &WorkerSharedState) -> Option<PathBuf> {
    if let Some(ref pre) = state.cfg.dsymutil_bin {
        return Some(pre.clone());
    }
    state
        .dsymutil_bin_cell
        .get_or_init(|| async {
            tokio::task::spawn_blocking(|| discover_darwin_dsymutil(None))
                .await
                .ok()
                .flatten()
        })
        .await
        .clone()
}

async fn execute_rustc_job(
    state: WorkerSharedState,
    stream_id: u64,
    req: RunRustcJobRequest,
    resp_tx: mpsc::Sender<DataResponse>,
    cancel_rx: oneshot::Receiver<()>,
    in_flight_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
) {
    let _guard = InFlightGuard {
        stream_id,
        map: in_flight_cancels,
    };
    let start = Instant::now();

    if req.job_id.is_empty() {
        send_rustc_error(&resp_tx, stream_id, "job_id must not be empty", 0).await;
        return;
    }
    if req.timeout_ms == 0 {
        send_rustc_error(&resp_tx, stream_id, "timeout_ms must be > 0", 0).await;
        return;
    }
    let Ok(driver) = GuestRustDriver::try_from(req.driver) else {
        send_rustc_error(
            &resp_tx,
            stream_id,
            &format!("invalid driver enum value {}", req.driver),
            0,
        )
        .await;
        return;
    };
    let Ok(link_mode) = LinkMode::try_from(req.link_mode) else {
        send_rustc_error(
            &resp_tx,
            stream_id,
            &format!("invalid link_mode enum value {}", req.link_mode),
            0,
        )
        .await;
        return;
    };
    if req.normalized_args.iter().any(|a| a.contains('\0'))
        || req
            .normalized_env
            .iter()
            .any(|e| e.key.contains('\0') || e.value.contains('\0'))
    {
        send_rustc_error(
            &resp_tx,
            stream_id,
            "NUL byte in normalized_args or normalized_env",
            0,
        )
        .await;
        return;
    }

    let sysroot = if state.cfg.allow_toolchain_dir_override && !req.toolchain_dir_override.is_empty()
    {
        PathBuf::from(&req.toolchain_dir_override)
    } else {
        let Ok(slot) = u8::try_from(req.toolchain_slot) else {
            send_rustc_error(
                &resp_tx,
                stream_id,
                &format!("invalid toolchain_slot {}", req.toolchain_slot),
                0,
            )
            .await;
            return;
        };
        if slot >= GUEST_TOOLCHAIN_SLOT_COUNT {
            send_rustc_error(
                &resp_tx,
                stream_id,
                &format!("invalid toolchain_slot {slot}"),
                0,
            )
            .await;
            return;
        }
        state.cfg.toolchain_mount_base.join(format!("tc{slot}"))
    };

    let rustc_bin = match driver {
        GuestRustDriver::Rustc => sysroot.join("bin").join("rustc"),
        GuestRustDriver::ClippyDriver => sysroot.join("bin").join("clippy-driver"),
    };
    if !rustc_bin.is_file() {
        send_rustc_error(
            &resp_tx,
            stream_id,
            &format!("compiler binary not found at {}", rustc_bin.display()),
            start.elapsed().as_millis() as u64,
        )
        .await;
        return;
    }

    let sandbox = match tokio::task::spawn_blocking({
        let mgr = Arc::clone(&state.sandbox_mgr);
        let job_id = req.job_id.clone();
        let manifest = req.input_manifest.clone();
        move || mgr.materialize(&job_id, &manifest)
    })
    .await
    {
        Ok(Ok(sb)) => sb,
        Ok(Err(e)) => {
            send_rustc_error(
                &resp_tx,
                stream_id,
                &format!("sandbox materialize failed: {e:#}"),
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
        Err(e) => {
            send_rustc_error(
                &resp_tx,
                stream_id,
                &format!("sandbox materialize task panicked: {e}"),
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
    };

    let sysroot_lld = if link_mode == LinkMode::ClientVirtualSysroot {
        let probed = probe_lld_bins_for_toolchain(&sysroot, &req.host_triple);
        let lld_bin = if is_darwin_target(&req.target_triple) {
            probed.darwin_lld_bin
        } else {
            probed.gnu_lld_bin
        };
        match lld_bin {
            None => None,
            Some(lld_bin) => {
                let driver_bin = state.cfg.driver_bin.clone().or_else(|| {
                    let prod = PathBuf::from("/usr/local/bin/shardc-lld-driver");
                    if prod.is_file() {
                        Some(prod)
                    } else {
                        std::env::current_exe().ok()
                    }
                });
                match driver_bin {
                    None => None,
                    Some(driver_bin) => {
                        let dsymutil_bin = if is_darwin_target(&req.target_triple) {
                            resolve_dsymutil_bin(&state).await
                        } else {
                            None
                        };
                        Some(SysrootLldConfig {
                            lld_bin,
                            driver_bin,
                            target_triple: req.target_triple.clone(),
                            dsymutil_bin,
                        })
                    }
                }
            }
        }
    } else {
        None
    };

    let ctx = ExecutionContext {
        job_id: req.job_id,
        rustc_bin,
        sandbox,
        normalized_args: req.normalized_args,
        normalized_env: req.normalized_env,
        timeout: Duration::from_millis(req.timeout_ms),
        jobserver_fifo: None,
        pipelined_tx: None,
        shard_execution: None,
        link_mode,
        worker_glibc: state.worker_glibc,
        sysroot_lld,
        bitcode_shard: None,
        parallel_frontend_threads: req.parallel_frontend_threads,
        cpu_slots: req.cpu_slots.max(1),
        slot_control_tx: None,
        rustdoc_test: None,
    };

    let uploader: Arc<dyn OutputUploader> = Arc::new(VsockOutputUploader {
        stream_id,
        resp_tx: resp_tx.clone(),
    });
    let executor = LocalProcessExecutor::with_sandbox_mode(state.cfg.sandbox_mode.clone());
    let outcome = executor.execute(ctx, cancel_rx, uploader).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
        } => {
            for blob in inline_outputs {
                let is_executable = result
                    .outputs
                    .iter()
                    .find(|o| o.digest == blob.digest)
                    .is_some_and(|o| o.is_executable);
                let (digest, raw) = match crate::cas::decode_inline_blob(
                    blob,
                    MAX_INLINE_OUTPUT_FILE_BYTES,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        send_rustc_error(
                            &resp_tx,
                            stream_id,
                            &format!("failed decoding inline output blob: {e}"),
                            duration_ms,
                        )
                        .await;
                        return;
                    }
                };
                if stream_rustc_output_bytes(&resp_tx, stream_id, digest, is_executable, &raw)
                    .await
                    .is_err()
                {
                    return;
                }
            }

            if !result.stdout.is_empty() {
                for chunk in result.stdout.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES) {
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::RustcStdioChunk(RustcStdioChunk {
                            is_stderr: false,
                            data: chunk.to_vec(),
                        }),
                    )
                    .await
                    {
                        return;
                    }
                }
            }
            if !result.stderr.is_empty() {
                for chunk in result.stderr.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES) {
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::RustcStdioChunk(RustcStdioChunk {
                            is_stderr: true,
                            data: chunk.to_vec(),
                        }),
                    )
                    .await
                    {
                        return;
                    }
                }
            }

            let _ = send_resp(
                &resp_tx,
                stream_id,
                data_response::Payload::RustcJobDone(RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: result.exit_code,
                    outputs: result.outputs,
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms,
                }),
            )
            .await;
        }
        ExecutionOutcome::LinkFallback {
            reason,
            missing_native_libs,
        } => {
            let _ = send_resp(
                &resp_tx,
                stream_id,
                data_response::Payload::RustcJobDone(RustcJobDone {
                    outcome_kind: RustcOutcomeKind::LinkFallback as i32,
                    exit_code: 0,
                    outputs: Vec::new(),
                    error_or_fallback_reason: truncate_error(&reason),
                    missing_native_libs,
                    duration_ms,
                }),
            )
            .await;
        }
        ExecutionOutcome::ExecutionError(reason) => {
            send_rustc_error(&resp_tx, stream_id, &reason, duration_ms).await;
        }
        ExecutionOutcome::ShardCompleted { .. } => {
            send_rustc_error(
                &resp_tx,
                stream_id,
                "unexpected ShardCompleted outcome in guest worker",
                duration_ms,
            )
            .await;
        }
    }
}

struct ClangJobTask {
    state: WorkerSharedState,
    stream_id: u64,
    req: RunClangJobRequest,
    exec_req: crate::proto::ExecuteCRequest,
    effective_max_object_bytes: u64,
    preprocessed_bytes: Vec<u8>,
    resp_tx: mpsc::Sender<DataResponse>,
    cancel_rx: oneshot::Receiver<()>,
    in_flight_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
}

async fn execute_clang_job(task: ClangJobTask) {
    let ClangJobTask {
        state,
        stream_id,
        req,
        exec_req,
        effective_max_object_bytes,
        preprocessed_bytes,
        resp_tx,
        cancel_rx,
        in_flight_cancels,
    } = task;
    let _guard = InFlightGuard {
        stream_id,
        map: in_flight_cancels,
    };
    let start = Instant::now();

    let Some(clang_bin) = resolve_clang_bin(&state).await else {
        send_clang_error(
            &resp_tx,
            stream_id,
            "no clang >= 19 available in guest",
            start.elapsed().as_millis() as u64,
        )
        .await;
        return;
    };

    let timeout = Duration::from_millis(req.timeout_ms);
    let outcome_res = match &state.cfg.sandbox_mode {
        WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes,
            cgroup_cpu,
            seccomp_mode,
            ..
        } => {
            run_bwrap_clang_compile_with_cgroup(
                bwrap_bin,
                &clang_bin,
                &exec_req,
                &preprocessed_bytes,
                timeout,
                *max_job_fsize_bytes,
                effective_max_object_bytes,
                cgroup_cpu,
                *seccomp_mode,
                cancel_rx,
            )
            .await
        }
        WorkerSandboxMode::None => {
            run_direct_clang_compile(
                &clang_bin,
                &exec_req,
                &preprocessed_bytes,
                timeout,
                effective_max_object_bytes,
                cancel_rx,
            )
            .await
        }
    };

    let outcome = match outcome_res {
        Ok(o) => o,
        Err(e) => {
            send_clang_error(
                &resp_tx,
                stream_id,
                &format!("{e:#}"),
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
    };

    let (has_object, object_total_bytes, object_blake3) =
        if let Some(obj_bytes) = outcome.object_bytes {
            let total = obj_bytes.len() as u64;
            let digest = blake3::hash(&obj_bytes).to_hex().to_string();
            if !obj_bytes.is_empty() {
                let chunks: Vec<&[u8]> =
                    obj_bytes.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES).collect();
                let last_idx = chunks.len() - 1;
                for (idx, chunk) in chunks.into_iter().enumerate() {
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::ClangObjectChunk(ClangObjectChunk {
                            data: chunk.to_vec(),
                            is_last: idx == last_idx,
                        }),
                    )
                    .await
                    {
                        return;
                    }
                }
            }
            (true, total, digest)
        } else {
            (false, 0, String::new())
        };

    let _ = send_resp(
        &resp_tx,
        stream_id,
        data_response::Payload::ClangJobDone(ClangJobDone {
            ok: true,
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            has_object,
            object_total_bytes,
            object_blake3,
            error: String::new(),
            duration_ms: outcome.duration_ms,
        }),
    )
    .await;
}

async fn handle_query_present_blobs(
    state: &WorkerSharedState,
    stream_id: u64,
    req: crate::guest_proto::QueryPresentBlobsRequest,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    if req.blobs.len() > MAX_QUERY_BLOBS_PER_REQUEST {
        send_stream_error(
            resp_tx,
            stream_id,
            &format!(
                "QueryPresentBlobs count {} exceeds max {MAX_QUERY_BLOBS_PER_REQUEST}",
                req.blobs.len()
            ),
        )
        .await;
        return;
    }
    for blob in &req.blobs {
        if let Err(e) = CasStore::validate_digest(&blob.digest) {
            send_stream_error(resp_tx, stream_id, &format!("invalid digest: {e}")).await;
            return;
        }
    }

    let mgr = Arc::clone(&state.sandbox_mgr);
    let blobs = req.blobs;
    let res = tokio::task::spawn_blocking(move || {
        let regular_keys: Vec<CasBlobKey> = blobs
            .iter()
            .filter(|b| !b.is_tree_bundle)
            .map(|b| CasBlobKey::new(b.digest.clone(), b.is_executable))
            .collect();
        let missing_regular: HashSet<CasBlobKey> = if regular_keys.is_empty() {
            HashSet::new()
        } else {
            mgr.cas.find_missing(&regular_keys).into_iter().collect()
        };

        blobs
            .iter()
            .map(|b| {
                if b.is_tree_bundle {
                    mgr.tree_cache
                        .contains_and_touch(&b.digest, Duration::from_secs(120))
                } else {
                    !missing_regular.contains(&CasBlobKey::new(b.digest.clone(), b.is_executable))
                }
            })
            .collect::<Vec<bool>>()
    })
    .await;

    match res {
        Ok(present) => {
            let _ = send_resp(
                resp_tx,
                stream_id,
                data_response::Payload::QueryPresentBlobsResp(QueryPresentBlobsResponse {
                    present,
                }),
            )
            .await;
        }
        Err(e) => {
            send_stream_error(
                resp_tx,
                stream_id,
                &format!("QueryPresentBlobs task panicked: {e}"),
            )
            .await;
        }
    }
}

async fn handle_stage_blob_header(
    state: &WorkerSharedState,
    stream_id: u64,
    hdr: crate::guest_proto::StageBlobHeader,
    pending_stage_blobs: &mut HashMap<u64, PendingStageBlob>,
    pending_clang_inputs: &HashMap<u64, PendingClangInput>,
    in_flight_cancels: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let already_in_stage = pending_stage_blobs.contains_key(&stream_id);
    let already_in_other = pending_clang_inputs.contains_key(&stream_id)
        || in_flight_cancels
            .lock()
            .map(|g| g.contains_key(&stream_id))
            .unwrap_or(false);
    if already_in_stage || already_in_other {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!("duplicate active stream_id {stream_id} for StageBlobHeader"),
        )
        .await;
        if !already_in_stage && hdr.total_size_bytes > 0 {
            pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
        }
        return;
    }

    if pending_stage_blobs.len() + pending_clang_inputs.len() >= MAX_PENDING_CHUNK_STREAMS {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!("pending chunk stream limit ({MAX_PENDING_CHUNK_STREAMS}) reached"),
        )
        .await;
        return;
    }

    let Some(spec) = hdr.blob else {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            "StageBlobHeader missing blob spec".to_string(),
        )
        .await;
        if hdr.total_size_bytes > 0 {
            pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
        }
        return;
    };

    if let Err(e) = CasStore::validate_digest(&spec.digest) {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!("StageBlobHeader invalid digest: {e}"),
        )
        .await;
        if hdr.total_size_bytes > 0 {
            pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
        }
        return;
    }

    let max_size = if spec.is_tree_bundle {
        MAX_TREE_BUNDLE_EXTRACT_BYTES
    } else {
        state.effective_cas_max_bytes
    };
    if hdr.total_size_bytes > max_size {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!(
                "StageBlobHeader total_size_bytes {} exceeds limit {max_size}",
                hdr.total_size_bytes
            ),
        )
        .await;
        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
        return;
    }

    // 0-byte framing invariant: zero chunks follow; finalize immediately.
    if hdr.total_size_bytes == 0 {
        let mgr = Arc::clone(&state.sandbox_mgr);
        let digest = spec.digest;
        let is_executable = spec.is_executable;
        let is_tree_bundle = spec.is_tree_bundle;
        let res = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            if is_tree_bundle {
                let _pin = mgr.tree_cache.put_bundle(
                    &digest,
                    &[],
                    Duration::from_secs(120),
                    &mgr.cas,
                )?;
            } else {
                let writer = mgr.cas.begin_write(digest, is_executable)?;
                writer.commit(Duration::from_secs(120))?;
            }
            Ok(())
        })
        .await;

        match res {
            Ok(Ok(())) => send_stage_ack(resp_tx, stream_id, true, String::new()).await,
            Ok(Err(e)) => send_stage_ack(resp_tx, stream_id, false, format!("{e:#}")).await,
            Err(e) => send_stage_ack(
                resp_tx,
                stream_id,
                false,
                format!("stage 0-byte task panicked: {e}"),
            )
            .await,
        }
        return;
    }

    if spec.is_tree_bundle {
        let prealloc = usize::try_from(hdr.total_size_bytes)
            .unwrap_or(0)
            .min(1024 * 1024);
        pending_stage_blobs.insert(
            stream_id,
            PendingStageBlob::Active(Box::new(ActiveStageBlob::TreeBundle {
                digest: spec.digest,
                total_size_bytes: hdr.total_size_bytes,
                buf: Vec::with_capacity(prealloc),
            })),
        );
    } else {
        let mgr = Arc::clone(&state.sandbox_mgr);
        let digest = spec.digest;
        let is_executable = spec.is_executable;
        let res = tokio::task::spawn_blocking(move || mgr.cas.begin_write(digest, is_executable))
            .await;
        match res {
            Ok(Ok(writer)) => {
                pending_stage_blobs.insert(
                    stream_id,
                    PendingStageBlob::Active(Box::new(ActiveStageBlob::Regular {
                        writer: Some(Box::new(writer)),
                        total_size_bytes: hdr.total_size_bytes,
                        received_bytes: 0,
                    })),
                );
            }
            Ok(Err(e)) => {
                send_stage_ack(resp_tx, stream_id, false, format!("begin_write failed: {e}"))
                    .await;
                pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
            }
            Err(e) => {
                send_stage_ack(
                    resp_tx,
                    stream_id,
                    false,
                    format!("begin_write task panicked: {e}"),
                )
                .await;
                pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
            }
        }
    }
}

async fn handle_stage_blob_chunk(
    state: &WorkerSharedState,
    stream_id: u64,
    chunk: crate::guest_proto::StageBlobChunk,
    pending_stage_blobs: &mut HashMap<u64, PendingStageBlob>,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let Some(entry) = pending_stage_blobs.get_mut(&stream_id) else {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!("unexpected StageBlobChunk without active StageBlobHeader for stream {stream_id}"),
        )
        .await;
        return;
    };

    if matches!(entry, PendingStageBlob::DrainingRejected) {
        if chunk.is_last {
            pending_stage_blobs.remove(&stream_id);
        }
        return;
    }

    if chunk.data.is_empty() || chunk.data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!(
                "invalid StageBlobChunk size {} (expected 1..={DEFAULT_GUEST_BLOB_CHUNK_BYTES})",
                chunk.data.len()
            ),
        )
        .await;
        if chunk.is_last {
            pending_stage_blobs.remove(&stream_id);
        } else {
            pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
        }
        return;
    }

    let is_last = chunk.is_last;
    match entry {
        PendingStageBlob::DrainingRejected => unreachable!(),
        PendingStageBlob::Active(active) => match active.as_mut() {
            ActiveStageBlob::Regular {
                writer,
                total_size_bytes,
                received_bytes,
            } => {
                let Some(next_received) = received_bytes.checked_add(chunk.data.len() as u64)
                else {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        "StageBlobChunk size overflow".into(),
                    )
                    .await;
                    if is_last {
                        pending_stage_blobs.remove(&stream_id);
                    } else {
                        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
                    }
                    return;
                };
                if next_received > *total_size_bytes
                    || (is_last && next_received != *total_size_bytes)
                {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        format!(
                            "StageBlobChunk byte count mismatch: received {next_received}, declared {}, is_last={is_last}",
                            *total_size_bytes
                        ),
                    )
                    .await;
                    if is_last {
                        pending_stage_blobs.remove(&stream_id);
                    } else {
                        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
                    }
                    return;
                }
                *received_bytes = next_received;

                let Some(mut w) = writer.take() else {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        "internal error: missing CasWriter".to_string(),
                    )
                    .await;
                    pending_stage_blobs.remove(&stream_id);
                    return;
                };

                let data = chunk.data;
                let res = tokio::task::spawn_blocking(
                    move || -> anyhow::Result<Option<Box<CasWriter>>> {
                        w.write_chunk(&data)?;
                        if is_last {
                            w.commit(Duration::from_secs(120))?;
                            Ok(None)
                        } else {
                            Ok(Some(w))
                        }
                    },
                )
                .await;

                match res {
                    Ok(Ok(Some(w_back))) => {
                        if let Some(PendingStageBlob::Active(active)) =
                            pending_stage_blobs.get_mut(&stream_id)
                            && let ActiveStageBlob::Regular { writer, .. } = active.as_mut()
                        {
                            *writer = Some(w_back);
                        }
                    }
                    Ok(Ok(None)) => {
                        pending_stage_blobs.remove(&stream_id);
                        send_stage_ack(resp_tx, stream_id, true, String::new()).await;
                    }
                    Ok(Err(e)) => {
                        send_stage_ack(resp_tx, stream_id, false, format!("{e:#}")).await;
                        if is_last {
                            pending_stage_blobs.remove(&stream_id);
                        } else {
                            pending_stage_blobs
                                .insert(stream_id, PendingStageBlob::DrainingRejected);
                        }
                    }
                    Err(e) => {
                        send_stage_ack(
                            resp_tx,
                            stream_id,
                            false,
                            format!("stage write/commit task panicked: {e}"),
                        )
                        .await;
                        if is_last {
                            pending_stage_blobs.remove(&stream_id);
                        } else {
                            pending_stage_blobs
                                .insert(stream_id, PendingStageBlob::DrainingRejected);
                        }
                    }
                }
            }
            ActiveStageBlob::TreeBundle {
                total_size_bytes,
                buf,
                ..
            } => {
                let Some(next_received) = (buf.len() as u64).checked_add(chunk.data.len() as u64)
                else {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        "TreeBundle size overflow".to_string(),
                    )
                    .await;
                    if is_last {
                        pending_stage_blobs.remove(&stream_id);
                    } else {
                        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
                    }
                    return;
                };
                if next_received > *total_size_bytes
                    || (is_last && next_received != *total_size_bytes)
                {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        format!(
                            "TreeBundle chunk byte count mismatch: received {next_received}, declared {}, is_last={is_last}",
                            *total_size_bytes
                        ),
                    )
                    .await;
                    if is_last {
                        pending_stage_blobs.remove(&stream_id);
                    } else {
                        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
                    }
                    return;
                }
                buf.extend_from_slice(&chunk.data);

                if is_last {
                    let Some(PendingStageBlob::Active(active)) =
                        pending_stage_blobs.remove(&stream_id)
                    else {
                        return;
                    };
                    let ActiveStageBlob::TreeBundle { digest, buf, .. } = *active else {
                        return;
                    };
                    let mgr = Arc::clone(&state.sandbox_mgr);
                    let res = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                        let _pin = mgr.tree_cache.put_bundle(
                            &digest,
                            &buf,
                            Duration::from_secs(120),
                            &mgr.cas,
                        )?;
                        Ok(())
                    })
                    .await;

                    match res {
                        Ok(Ok(())) => send_stage_ack(resp_tx, stream_id, true, String::new()).await,
                        Ok(Err(e)) => {
                            send_stage_ack(resp_tx, stream_id, false, format!("{e:#}")).await
                        }
                        Err(e) => {
                            send_stage_ack(
                                resp_tx,
                                stream_id,
                                false,
                                format!("put_bundle task panicked: {e}"),
                            )
                            .await
                        }
                    }
                }
            }
        },
    }
}

async fn handle_run_clang_job(
    stream_id: u64,
    req: RunClangJobRequest,
    pending_stage_blobs: &HashMap<u64, PendingStageBlob>,
    pending_clang_inputs: &mut HashMap<u64, PendingClangInput>,
    in_flight_cancels: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let already_in_clang = pending_clang_inputs.contains_key(&stream_id);
    let already_in_other = pending_stage_blobs.contains_key(&stream_id)
        || in_flight_cancels
            .lock()
            .map(|g| g.contains_key(&stream_id))
            .unwrap_or(false);
    if already_in_clang || already_in_other {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!("duplicate active stream_id {stream_id} for RunClangJob"),
            0,
        )
        .await;
        if !already_in_clang && req.preprocessed_total_bytes > 0 {
            pending_clang_inputs.insert(stream_id, PendingClangInput::DrainingRejected);
        }
        return;
    }

    if pending_stage_blobs.len() + pending_clang_inputs.len() >= MAX_PENDING_CHUNK_STREAMS {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!("pending chunk stream limit ({MAX_PENDING_CHUNK_STREAMS}) reached"),
            0,
        )
        .await;
        return;
    }

    let validate_res: Result<(crate::proto::ExecuteCRequest, u64), String> = (|| {
        if req.job_id.is_empty() {
            return Err("RunClangJob job_id must not be empty".to_string());
        }
        if req.timeout_ms == 0 {
            return Err("RunClangJob timeout_ms must be > 0".to_string());
        }
        let Some(exec_req) = req.request.clone() else {
            return Err("RunClangJob missing ExecuteCRequest".to_string());
        };
        validate_execute_c_request(&exec_req)?;
        if req.preprocessed_total_bytes == 0
            || req.preprocessed_total_bytes > MAX_REMOTE_C_PREPROCESSED_BYTES
        {
            return Err(format!(
                "RunClangJob preprocessed_total_bytes ({}) must be in 1..={MAX_REMOTE_C_PREPROCESSED_BYTES}",
                req.preprocessed_total_bytes
            ));
        }
        if req.preprocessed_total_bytes != exec_req.preprocessed_size_bytes {
            return Err(format!(
                "RunClangJob preprocessed_total_bytes ({}) != request.preprocessed_size_bytes ({})",
                req.preprocessed_total_bytes, exec_req.preprocessed_size_bytes
            ));
        }
        let effective_max_object_bytes = if req.max_object_bytes == 0 {
            MAX_REMOTE_C_OBJECT_BYTES
        } else {
            req.max_object_bytes.min(MAX_REMOTE_C_OBJECT_BYTES)
        };
        Ok((exec_req, effective_max_object_bytes))
    })();

    match validate_res {
        Ok((exec_req, effective_max_object_bytes)) => {
            let prealloc = usize::try_from(req.preprocessed_total_bytes)
                .unwrap_or(0)
                .min(1024 * 1024);
            pending_clang_inputs.insert(
                stream_id,
                PendingClangInput::Active(Box::new(ActiveClangInput {
                    req,
                    exec_req,
                    effective_max_object_bytes,
                    buf: Vec::with_capacity(prealloc),
                })),
            );
        }
        Err(err) => {
            send_clang_error(resp_tx, stream_id, &err, 0).await;
            if req.preprocessed_total_bytes > 0 {
                pending_clang_inputs.insert(stream_id, PendingClangInput::DrainingRejected);
            }
        }
    }
}

async fn handle_run_clang_input_chunk(
    state: &WorkerSharedState,
    stream_id: u64,
    chunk: crate::guest_proto::RunClangInputChunk,
    pending_clang_inputs: &mut HashMap<u64, PendingClangInput>,
    in_flight_cancels: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let Some(entry) = pending_clang_inputs.get_mut(&stream_id) else {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!(
                "unexpected RunClangInputChunk without active RunClangJob for stream {stream_id}"
            ),
            0,
        )
        .await;
        return;
    };

    if matches!(entry, PendingClangInput::DrainingRejected) {
        if chunk.is_last {
            pending_clang_inputs.remove(&stream_id);
        }
        return;
    }

    let is_last = chunk.is_last;
    if chunk.data.is_empty() || chunk.data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!(
                "invalid RunClangInputChunk size {} (expected 1..={DEFAULT_GUEST_BLOB_CHUNK_BYTES})",
                chunk.data.len()
            ),
            0,
        )
        .await;
        if is_last {
            pending_clang_inputs.remove(&stream_id);
        } else {
            pending_clang_inputs.insert(stream_id, PendingClangInput::DrainingRejected);
        }
        return;
    }

    let PendingClangInput::Active(active) = entry else {
        unreachable!();
    };
    let req = &active.req;
    let buf = &mut active.buf;
    let Some(next_len) = (buf.len() as u64).checked_add(chunk.data.len() as u64) else {
        send_clang_error(resp_tx, stream_id, "RunClangInputChunk size overflow", 0).await;
        if is_last {
            pending_clang_inputs.remove(&stream_id);
        } else {
            pending_clang_inputs.insert(stream_id, PendingClangInput::DrainingRejected);
        }
        return;
    };
    if next_len > req.preprocessed_total_bytes
        || (is_last && next_len != req.preprocessed_total_bytes)
    {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!(
                "RunClangInputChunk byte count mismatch: received {next_len}, declared {}, is_last={is_last}",
                req.preprocessed_total_bytes
            ),
            0,
        )
        .await;
        if is_last {
            pending_clang_inputs.remove(&stream_id);
        } else {
            pending_clang_inputs.insert(stream_id, PendingClangInput::DrainingRejected);
        }
        return;
    }

    buf.extend_from_slice(&chunk.data);

    if is_last {
        let Some(PendingClangInput::Active(active)) = pending_clang_inputs.remove(&stream_id)
        else {
            return;
        };
        let ActiveClangInput {
            req,
            exec_req,
            effective_max_object_bytes,
            buf,
        } = *active;

        let actual_digest = blake3::hash(&buf).to_hex().to_string();
        if actual_digest != exec_req.preprocessed_digest {
            send_clang_error(
                resp_tx,
                stream_id,
                &format!(
                    "preprocessed input digest mismatch: expected {}, got {actual_digest}",
                    exec_req.preprocessed_digest
                ),
                0,
            )
            .await;
            return;
        }

        let (cancel_tx, cancel_rx) = oneshot::channel();
        {
            let mut guard = in_flight_cancels.lock().unwrap();
            guard.insert(stream_id, cancel_tx);
        }
        let state_c = state.clone();
        let resp_tx_c = resp_tx.clone();
        let cancels_c = Arc::clone(in_flight_cancels);
        tokio::spawn(async move {
            execute_clang_job(ClangJobTask {
                state: state_c,
                stream_id,
                req,
                exec_req,
                effective_max_object_bytes,
                preprocessed_bytes: buf,
                resp_tx: resp_tx_c,
                cancel_rx,
                in_flight_cancels: cancels_c,
            })
            .await;
        });
    }
}

async fn handle_data_connection(
    stream: crate::guest_proto::GuestStream,
    state: WorkerSharedState,
    shutdown_rx: &mut oneshot::Receiver<()>,
) -> bool {
    let (mut reader, mut writer) = stream.into_split();
    let (resp_tx, mut resp_rx) = mpsc::channel::<DataResponse>(128);
    let writer_task = tokio::spawn(async move {
        while let Some(resp) = resp_rx.recv().await {
            if let Err(e) = write_frame(&mut writer, &resp).await {
                tracing::debug!(error = %e, "guest worker response write failed");
                break;
            }
        }
    });

    let mut pending_stage_blobs: HashMap<u64, PendingStageBlob> = HashMap::new();
    let mut pending_clang_inputs: HashMap<u64, PendingClangInput> = HashMap::new();
    let in_flight_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let mut should_shutdown = false;
    loop {
        let frame = tokio::select! {
            _ = &mut *shutdown_rx => {
                should_shutdown = true;
                break;
            }
            res = read_frame::<_, DataRequest>(&mut reader) => res,
        };
        let req = match frame {
            Ok(Some(req)) => req,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(error = %e, "guest worker data frame read error; closing connection");
                break;
            }
        };

        let stream_id = req.stream_id;
        if stream_id == 0 {
            send_stream_error(&resp_tx, 0, "stream_id must be non-zero").await;
            continue;
        }
        let Some(payload) = req.payload else {
            send_stream_error(&resp_tx, stream_id, "missing DataRequest payload").await;
            continue;
        };

        match payload {
            data_request::Payload::QueryPresentBlobs(query_req) => {
                handle_query_present_blobs(&state, stream_id, query_req, &resp_tx).await;
            }
            data_request::Payload::StageBlobHeader(hdr) => {
                handle_stage_blob_header(
                    &state,
                    stream_id,
                    hdr,
                    &mut pending_stage_blobs,
                    &pending_clang_inputs,
                    &in_flight_cancels,
                    &resp_tx,
                )
                .await;
            }
            data_request::Payload::StageBlobChunk(chunk) => {
                handle_stage_blob_chunk(
                    &state,
                    stream_id,
                    chunk,
                    &mut pending_stage_blobs,
                    &resp_tx,
                )
                .await;
            }
            data_request::Payload::RunRustcJob(rustc_req) => {
                let duplicate = pending_stage_blobs.contains_key(&stream_id)
                    || pending_clang_inputs.contains_key(&stream_id)
                    || in_flight_cancels
                        .lock()
                        .map(|g| g.contains_key(&stream_id))
                        .unwrap_or(false);
                if duplicate {
                    send_rustc_error(
                        &resp_tx,
                        stream_id,
                        &format!("duplicate active stream_id {stream_id} for RunRustcJob"),
                        0,
                    )
                    .await;
                    continue;
                }
                let (cancel_tx, cancel_rx) = oneshot::channel();
                {
                    let mut guard = in_flight_cancels.lock().unwrap();
                    guard.insert(stream_id, cancel_tx);
                }
                let state_c = state.clone();
                let resp_tx_c = resp_tx.clone();
                let cancels_c = Arc::clone(&in_flight_cancels);
                tokio::spawn(async move {
                    execute_rustc_job(
                        state_c,
                        stream_id,
                        rustc_req,
                        resp_tx_c,
                        cancel_rx,
                        cancels_c,
                    )
                    .await;
                });
            }
            data_request::Payload::RunClangJob(clang_req) => {
                handle_run_clang_job(
                    stream_id,
                    clang_req,
                    &pending_stage_blobs,
                    &mut pending_clang_inputs,
                    &in_flight_cancels,
                    &resp_tx,
                )
                .await;
            }
            data_request::Payload::RunClangInputChunk(chunk) => {
                handle_run_clang_input_chunk(
                    &state,
                    stream_id,
                    chunk,
                    &mut pending_clang_inputs,
                    &in_flight_cancels,
                    &resp_tx,
                )
                .await;
            }
            data_request::Payload::CancelStream(cancel_req) => {
                let target = cancel_req.target_stream_id;
                let maybe_tx = {
                    let mut guard = in_flight_cancels.lock().unwrap();
                    guard.remove(&target)
                };
                if let Some(tx) = maybe_tx {
                    let _ = tx.send(());
                } else if let Some(entry) = pending_clang_inputs.remove(&target) {
                    if !matches!(entry, PendingClangInput::DrainingRejected) {
                        send_clang_error(&resp_tx, target, "cancelled", 0).await;
                    }
                } else {
                    pending_stage_blobs.remove(&target);
                }
            }
            data_request::Payload::RustcSlotBoostGrant(_)
            | data_request::Payload::RustcBitcodeCguResultHeader(_)
            | data_request::Payload::RustcBitcodeCguResultChunk(_)
            | data_request::Payload::RustcBitcodeResultsClosed(_) => {}
            data_request::Payload::RunBitcodeCguJob(_)
            | data_request::Payload::RunBitcodeCguInputChunk(_) => {
                let _ = send_resp(
                    &resp_tx,
                    stream_id,
                    data_response::Payload::BitcodeCguJobDone(BitcodeCguJobDone {
                        ok: false,
                        error: "not implemented yet".to_string(),
                        obj_digest: String::new(),
                        obj_raw_size: 0,
                        duration_ms: 0,
                    }),
                )
                .await;
            }
        }
    }

    // Cancel all in-flight jobs and drop all active staging writers/buffers immediately.
    {
        let mut guard = in_flight_cancels.lock().unwrap();
        for (_, tx) in guard.drain() {
            let _ = tx.send(());
        }
    }
    pending_stage_blobs.clear();
    pending_clang_inputs.clear();
    drop(resp_tx);
    let _ = writer_task.await;
    should_shutdown
}

pub async fn run_guest_worker_server(
    cfg: GuestWorkerConfig,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let effective_cas_max_bytes = if cfg.scratch_cas_max_bytes == 0 {
        DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES
    } else {
        cfg.scratch_cas_max_bytes
    };

    let cas_dir = cfg.scratch_dir.join("cas");
    let work_dir = cfg.scratch_dir.join("work");
    let tmp_dir = cfg.scratch_dir.join("tmp");
    std::fs::create_dir_all(&cas_dir)
        .with_context(|| format!("failed creating {}", cas_dir.display()))?;
    std::fs::create_dir_all(&work_dir)
        .with_context(|| format!("failed creating {}", work_dir.display()))?;
    std::fs::create_dir_all(&tmp_dir)
        .with_context(|| format!("failed creating {}", tmp_dir.display()))?;

    let sandbox_mgr = Arc::new(SandboxManager::new(
        cas_dir,
        work_dir,
        effective_cas_max_bytes,
        false,
    )?);
    let worker_glibc = tokio::task::spawn_blocking(detect_glibc_version)
        .await
        .unwrap_or(None);
    let listener = GuestListener::bind(&cfg.listen)?;

    #[cfg(unix)]
    if let Some(fd) = cfg.ready_fd {
        use std::io::Write as _;
        use std::os::fd::FromRawFd;
        // SAFETY: `ready_fd` is owned exclusively by this worker process to signal readiness.
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        f.write_all(b"READY\n")
            .context("failed writing READY\\n to readiness pipe")?;
        f.flush()
            .context("failed flushing readiness pipe")?;
        drop(f);
    }

    let state = WorkerSharedState {
        cfg: Arc::new(cfg),
        sandbox_mgr,
        effective_cas_max_bytes,
        worker_glibc,
        clang_bin_cell: Arc::new(OnceCell::new()),
        dsymutil_bin_cell: Arc::new(OnceCell::new()),
    };

    loop {
        let stream = tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            res = listener.accept() => {
                match res {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "guest worker listener accept failed");
                        continue;
                    }
                }
            }
        };

        if handle_data_connection(stream, state.clone(), &mut shutdown_rx).await {
            break;
        }
    }

    Ok(())
}

/// Validates `--sandbox-mode` for in-guest processes (`shardc-guest-init` and
/// `__internal-guest-worker`), accepting only `"linux-ns"` and `"none"` and failing closed on
/// `"kvm-microvm"` or unknown values.
pub(crate) fn parse_guest_sandbox_mode(mode: &str) -> anyhow::Result<String> {
    let normalized = mode.trim().to_ascii_lowercase();
    match normalized.as_str() {
        crate::config::SANDBOX_MODE_LINUX_NS => Ok(crate::config::SANDBOX_MODE_LINUX_NS.to_string()),
        crate::config::SANDBOX_MODE_NONE => Ok(crate::config::SANDBOX_MODE_NONE.to_string()),
        crate::config::SANDBOX_MODE_KVM_MICROVM => anyhow::bail!(
            "unsupported guest --sandbox-mode {mode:?}: \"kvm-microvm\" is a host-level mode; guest supports only \"linux-ns\" or \"none\""
        ),
        _ => anyhow::bail!(
            "invalid guest --sandbox-mode {mode:?}: expected \"linux-ns\" or \"none\""
        ),
    }
}

/// CLI entry for `shardc __internal-guest-worker`.
pub fn run_internal_guest_worker_cli(args: &[String]) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    let mut listen_vsock: Option<u32> = None;
    #[cfg(not(target_os = "linux"))]
    let listen_vsock: Option<u32> = None;
    let mut listen_uds: Option<PathBuf> = None;
    let mut scratch_dir = PathBuf::from(GUEST_SCRATCH_MOUNT_DIR);
    let mut scratch_cas_max_bytes: u64 = DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES;
    let mut toolchain_mount_base = PathBuf::from(GUEST_TOOLCHAIN_MOUNT_BASE);
    let mut cgroup_root: Option<PathBuf> = None;
    let mut cgroup_cpu_mode: Option<String> = None;
    let mut sandbox_mode_str = crate::config::SANDBOX_MODE_LINUX_NS.to_string();
    let mut seccomp_mode_str = crate::config::SECCOMP_MODE_ENFORCE.to_string();
    let mut driver_bin: Option<PathBuf> = None;
    let mut allow_toolchain_dir_override = false;
    let mut ready_fd: Option<i32> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--allow-toolchain-dir-override" => {
                allow_toolchain_dir_override = true;
                idx += 1;
            }
            flag @ ("--listen-vsock"
            | "--listen-uds"
            | "--scratch-dir"
            | "--scratch-cas-max-bytes"
            | "--toolchain-mount-base"
            | "--cgroup-root"
            | "--cgroup-cpu-mode"
            | "--sandbox-mode"
            | "--seccomp-mode"
            | "--driver-bin"
            | "--ready-fd") => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))?;
                anyhow::ensure!(!val.is_empty(), "empty value for {flag}");
                match flag {
                    "--listen-vsock" => {
                        #[cfg(target_os = "linux")]
                        {
                            listen_vsock = Some(val.parse::<u32>().with_context(|| {
                                format!("invalid --listen-vsock port {val:?}")
                            })?);
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            anyhow::bail!("--listen-vsock is only supported on Linux");
                        }
                    }
                    "--listen-uds" => listen_uds = Some(PathBuf::from(val)),
                    "--scratch-dir" => scratch_dir = PathBuf::from(val),
                    "--scratch-cas-max-bytes" => {
                        scratch_cas_max_bytes = val.parse::<u64>().with_context(|| {
                            format!("invalid --scratch-cas-max-bytes {val:?}")
                        })?;
                    }
                    "--toolchain-mount-base" => toolchain_mount_base = PathBuf::from(val),
                    "--cgroup-root" => cgroup_root = Some(PathBuf::from(val)),
                    "--cgroup-cpu-mode" => {
                        cgroup_cpu_mode = Some(
                            crate::config::normalize_and_validate_cgroup_cpu_mode(val)?,
                        );
                    }
                    "--sandbox-mode" => {
                        sandbox_mode_str = parse_guest_sandbox_mode(val)?;
                    }
                    "--seccomp-mode" => {
                        seccomp_mode_str =
                            crate::config::normalize_and_validate_seccomp_mode(val)?;
                    }
                    "--driver-bin" => driver_bin = Some(PathBuf::from(val)),
                    "--ready-fd" => {
                        let parsed = val
                            .parse::<i32>()
                            .with_context(|| format!("invalid --ready-fd {val:?}"))?;
                        anyhow::ensure!(parsed >= 0, "--ready-fd must be >= 0");
                        #[cfg(unix)]
                        {
                            // Restore FD_CLOEXEC so child probe processes (`bwrap`, `getconf`,
                            // `ldd`) spawned before signaling readiness never inherit the pipe
                            // write end.
                            if unsafe { libc::fcntl(parsed, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                                return Err(std::io::Error::last_os_error()).with_context(|| {
                                    format!("failed setting FD_CLOEXEC on --ready-fd {parsed}")
                                });
                            }
                        }
                        ready_fd = Some(parsed);
                    }
                    _ => unreachable!(),
                }
                idx += 1;
            }
            other => anyhow::bail!("unknown argument for __internal-guest-worker: {other:?}"),
        }
    }

    let listen = match (listen_vsock, listen_uds) {
        #[cfg(target_os = "linux")]
        (Some(port), None) => GuestListenAddr::Vsock { port },
        (None, Some(path)) => GuestListenAddr::Unix { path },
        (Some(_), Some(_)) => anyhow::bail!("specify only one of --listen-vsock or --listen-uds"),
        (None, None) => anyhow::bail!("missing required --listen-vsock or --listen-uds"),
        #[cfg(not(target_os = "linux"))]
        (Some(_), None) => anyhow::bail!("--listen-vsock is only supported on Linux"),
    };

    if std::env::var_os("TMPDIR").is_none() {
        let tmp_dir = scratch_dir.join("tmp");
        std::fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("failed creating {}", tmp_dir.display()))?;
        // SAFETY: Called strictly single-threaded before constructing the Tokio runtime.
        unsafe {
            std::env::set_var("TMPDIR", &tmp_dir);
        }
    }

    let sandbox_mode = match sandbox_mode_str.as_str() {
        crate::config::SANDBOX_MODE_LINUX_NS => {
            let seccomp_mode = SeccompMode::parse(&seccomp_mode_str)?;
            let bwrap_bin =
                crate::worker::bwrap::probe_bwrap_sandbox_with_seccomp(None, seccomp_mode)?;
            let effective_cgroup_mode =
                cgroup_cpu_mode.as_deref().unwrap_or(if cgroup_root.is_some() {
                    crate::config::CGROUP_CPU_MODE_REQUIRED
                } else {
                    crate::config::CGROUP_CPU_MODE_AUTO
                });
            let cgroup_cpu = CgroupCpuController::probe_with_policy(
                effective_cgroup_mode,
                cgroup_root.as_deref(),
                CgroupResourcePolicy::default(),
            )?;
            WorkerSandboxMode::LinuxNs {
                bwrap_bin,
                max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                helper_exe: None,
                cgroup_cpu,
                seccomp_mode,
            }
        }
        crate::config::SANDBOX_MODE_NONE => WorkerSandboxMode::None,
        other => anyhow::bail!("unsupported guest sandbox mode {other:?}"),
    };

    let cfg = GuestWorkerConfig {
        listen,
        scratch_dir,
        scratch_cas_max_bytes,
        toolchain_mount_base,
        sandbox_mode,
        driver_bin,
        clang_bin: None,
        dsymutil_bin: None,
        allow_toolchain_dir_override,
        ready_fd,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let (_shutdown_tx, shutdown_rx) = oneshot::channel();
    rt.block_on(run_guest_worker_server(cfg, shutdown_rx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_proto::{
        BlobKeySpec, CancelStreamRequest, QueryPresentBlobsRequest, StageBlobChunk, StageBlobHeader,
    };
    use crate::proto::EMPTY_BLAKE3_HEX;
    use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
    use tokio::net::UnixStream;

    async fn send_data(stream: &mut UnixStream, req: DataRequest) -> DataResponse {
        write_frame(stream, &req).await.unwrap();
        read_frame::<_, DataResponse>(stream)
            .await
            .unwrap()
            .expect("expected DataResponse")
    }

    #[tokio::test]
    async fn guest_worker_query_and_stage_blobs_handles_regular_exec_zero_byte_and_tree_bundles() {
        let dir = tempfile::tempdir().unwrap();
        let uds = dir.path().join("worker.sock");
        let cfg = GuestWorkerConfig {
            listen: GuestListenAddr::Unix { path: uds.clone() },
            scratch_dir: dir.path().join("scratch"),
            scratch_cas_max_bytes: 32 * 1024 * 1024,
            toolchain_mount_base: dir.path().join("tc"),
            sandbox_mode: WorkerSandboxMode::None,
            driver_bin: None,
            clang_bin: None,
            dsymutil_bin: None,
            allow_toolchain_dir_override: true,
            ready_fd: None,
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(run_guest_worker_server(cfg, shutdown_rx));

        for _ in 0..50 {
            if uds.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut client = UnixStream::connect(&uds).await.unwrap();

        let regular_bytes = b"hello regular blob".to_vec();
        let regular_digest = blake3::hash(&regular_bytes).to_hex().to_string();
        let exec_bytes = b"#!/bin/sh\necho exec\n".to_vec();
        let exec_digest = blake3::hash(&exec_bytes).to_hex().to_string();

        let bundle_bytes = encode_tree_bundle(&mut [TreeEntry {
            rel_path: "lib.rs".to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: b"pub fn x() {}\n".to_vec(),
            },
        }])
        .unwrap();
        let bundle_digest = blake3::hash(&bundle_bytes).to_hex().to_string();

        // 1. Query initially -> all missing.
        let q1 = send_data(
            &mut client,
            DataRequest {
                stream_id: 1,
                payload: Some(data_request::Payload::QueryPresentBlobs(
                    QueryPresentBlobsRequest {
                        blobs: vec![
                            BlobKeySpec {
                                digest: regular_digest.clone(),
                                is_executable: false,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: regular_digest.clone(),
                                is_executable: true,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: exec_digest.clone(),
                                is_executable: true,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: EMPTY_BLAKE3_HEX.to_string(),
                                is_executable: false,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: bundle_digest.clone(),
                                is_executable: false,
                                is_tree_bundle: true,
                            },
                        ],
                    },
                )),
            },
        )
        .await;
        assert_eq!(q1.stream_id, 1);
        match q1.payload {
            Some(data_response::Payload::QueryPresentBlobsResp(r)) => {
                assert_eq!(r.present, vec![false, false, false, false, false]);
            }
            other => panic!("expected QueryPresentBlobsResp, got {other:?}"),
        }

        // 2. Stage 0-byte blob (zero chunks!).
        let ack_zero = send_data(
            &mut client,
            DataRequest {
                stream_id: 2,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: EMPTY_BLAKE3_HEX.to_string(),
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: 0,
                })),
            },
        )
        .await;
        match ack_zero.payload {
            Some(data_response::Payload::StageBlobAck(ack)) => {
                assert!(ack.ok, "zero-byte stage failed: {}", ack.error);
            }
            other => panic!("expected StageBlobAck, got {other:?}"),
        }

        // 3. Stage regular non-exec and exec blobs.
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 3,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: regular_digest.clone(),
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: regular_bytes.len() as u64,
                })),
            },
        )
        .await
        .unwrap();
        let ack_reg = send_data(
            &mut client,
            DataRequest {
                stream_id: 3,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: regular_bytes.clone(),
                    is_last: true,
                })),
            },
        )
        .await;
        assert!(matches!(
            ack_reg.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: true, .. }))
        ));

        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 4,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: exec_digest.clone(),
                        is_executable: true,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: exec_bytes.len() as u64,
                })),
            },
        )
        .await
        .unwrap();
        let ack_exec = send_data(
            &mut client,
            DataRequest {
                stream_id: 4,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: exec_bytes,
                    is_last: true,
                })),
            },
        )
        .await;
        assert!(matches!(
            ack_exec.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: true, .. }))
        ));

        // 4. Stage TreeBundle in two chunks.
        let mid = bundle_bytes.len() / 2;
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 5,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: bundle_digest.clone(),
                        is_executable: false,
                        is_tree_bundle: true,
                    }),
                    total_size_bytes: bundle_bytes.len() as u64,
                })),
            },
        )
        .await
        .unwrap();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 5,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: bundle_bytes[..mid].to_vec(),
                    is_last: false,
                })),
            },
        )
        .await
        .unwrap();
        let ack_tree = send_data(
            &mut client,
            DataRequest {
                stream_id: 5,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: bundle_bytes[mid..].to_vec(),
                    is_last: true,
                })),
            },
        )
        .await;
        assert!(matches!(
            ack_tree.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: true, .. }))
        ));

        // 5. Query again: regular(non-exec) present, regular(exec) still missing (DigestAndExec separation),
        //    exec present, 0-byte present, tree bundle present.
        let q2 = send_data(
            &mut client,
            DataRequest {
                stream_id: 6,
                payload: Some(data_request::Payload::QueryPresentBlobs(
                    QueryPresentBlobsRequest {
                        blobs: vec![
                            BlobKeySpec {
                                digest: regular_digest.clone(),
                                is_executable: false,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: regular_digest.clone(),
                                is_executable: true,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: exec_digest.clone(),
                                is_executable: true,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: EMPTY_BLAKE3_HEX.to_string(),
                                is_executable: false,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: bundle_digest.clone(),
                                is_executable: false,
                                is_tree_bundle: true,
                            },
                        ],
                    },
                )),
            },
        )
        .await;
        match q2.payload {
            Some(data_response::Payload::QueryPresentBlobsResp(r)) => {
                assert_eq!(r.present, vec![true, false, true, true, true]);
            }
            other => panic!("expected QueryPresentBlobsResp, got {other:?}"),
        }

        // 6. Digest mismatch rejection returns StageBlobAck { ok: false, .. } (never StreamError).
        let wrong_digest = blake3::hash(b"wrong").to_hex().to_string();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 7,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: wrong_digest,
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: 5,
                })),
            },
        )
        .await
        .unwrap();
        let ack_mismatch = send_data(
            &mut client,
            DataRequest {
                stream_id: 7,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: b"abcde".to_vec(),
                    is_last: true,
                })),
            },
        )
        .await;
        match ack_mismatch.payload {
            Some(data_response::Payload::StageBlobAck(ack)) => {
                assert!(!ack.ok);
                assert!(!ack.error.is_empty());
            }
            other => panic!("expected StageBlobAck(false), got {other:?}"),
        }

        // 7. Header rejection + DrainingRejected drains remaining chunks cleanly without affecting sibling streams,
        //    and CancelStream on an active StageBlob drains remaining chunks cleanly.
        let ack_bad_hdr = send_data(
            &mut client,
            DataRequest {
                stream_id: 8,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: "bad-digest".to_string(),
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: 10,
                })),
            },
        )
        .await;
        assert!(matches!(
            ack_bad_hdr.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: false, .. }))
        ));
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 8,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: b"12345".to_vec(),
                    is_last: false,
                })),
            },
        )
        .await
        .unwrap();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 8,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: b"67890".to_vec(),
                    is_last: true,
                })),
            },
        )
        .await
        .unwrap();

        // CancelStream on active staging stream 9 removes it immediately; any stray trailing chunk
        // receives StageBlobAck { ok: false, .. }.
        let c_digest = blake3::hash(b"123456").to_hex().to_string();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 9,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: c_digest,
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: 6,
                })),
            },
        )
        .await
        .unwrap();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 10,
                payload: Some(data_request::Payload::CancelStream(CancelStreamRequest {
                    target_stream_id: 9,
                    reason: "abort".to_string(),
                })),
            },
        )
        .await
        .unwrap();
        let ack_after_cancel = send_data(
            &mut client,
            DataRequest {
                stream_id: 9,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: b"123456".to_vec(),
                    is_last: true,
                })),
            },
        )
        .await;
        assert_eq!(ack_after_cancel.stream_id, 9);
        assert!(matches!(
            ack_after_cancel.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: false, .. }))
        ));

        // Verify sibling QueryPresentBlobs still responds cleanly on stream 11.
        let q3 = send_data(
            &mut client,
            DataRequest {
                stream_id: 11,
                payload: Some(data_request::Payload::QueryPresentBlobs(
                    QueryPresentBlobsRequest {
                        blobs: vec![BlobKeySpec {
                            digest: regular_digest,
                            is_executable: false,
                            is_tree_bundle: false,
                        }],
                    },
                )),
            },
        )
        .await;
        assert_eq!(q3.stream_id, 11);
        assert!(matches!(
            q3.payload,
            Some(data_response::Payload::QueryPresentBlobsResp(
                QueryPresentBlobsResponse { present }
            )) if present == vec![true]
        ));

        drop(client);
        let _ = shutdown_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn guest_worker_cancel_stream_frees_pending_slots_without_hitting_cap() {
        let dir = tempfile::tempdir().unwrap();
        let uds = dir.path().join("worker-cancel.sock");
        let cfg = GuestWorkerConfig {
            listen: GuestListenAddr::Unix { path: uds.clone() },
            scratch_dir: dir.path().join("scratch"),
            scratch_cas_max_bytes: 32 * 1024 * 1024,
            toolchain_mount_base: dir.path().join("tc"),
            sandbox_mode: WorkerSandboxMode::None,
            driver_bin: None,
            clang_bin: None,
            dsymutil_bin: None,
            allow_toolchain_dir_override: true,
            ready_fd: None,
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(run_guest_worker_server(cfg, shutdown_rx));

        for _ in 0..50 {
            if uds.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut client = UnixStream::connect(&uds).await.unwrap();
        let payload = b"cancelled payload".to_vec();
        let digest = blake3::hash(&payload).to_hex().to_string();

        // Exceed MAX_PENDING_CHUNK_STREAMS sequentially, cancelling each before sending any chunks.
        let iterations = MAX_PENDING_CHUNK_STREAMS + 10;
        let mut next_sid: u64 = 1;
        for _ in 0..iterations {
            let stage_sid = next_sid;
            let cancel_sid = next_sid + 1;
            next_sid += 2;

            write_frame(
                &mut client,
                &DataRequest {
                    stream_id: stage_sid,
                    payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                        blob: Some(BlobKeySpec {
                            digest: digest.clone(),
                            is_executable: false,
                            is_tree_bundle: false,
                        }),
                        total_size_bytes: payload.len() as u64,
                    })),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut client,
                &DataRequest {
                    stream_id: cancel_sid,
                    payload: Some(data_request::Payload::CancelStream(CancelStreamRequest {
                        target_stream_id: stage_sid,
                        reason: "abort".to_string(),
                    })),
                },
            )
            .await
            .unwrap();
        }

        // A subsequent full upload must succeed (slots were freed, never leaked).
        let final_sid = next_sid;
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: final_sid,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest,
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: payload.len() as u64,
                })),
            },
        )
        .await
        .unwrap();
        let ack = send_data(
            &mut client,
            DataRequest {
                stream_id: final_sid,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: payload,
                    is_last: true,
                })),
            },
        )
        .await;
        assert_eq!(ack.stream_id, final_sid);
        match ack.payload {
            Some(data_response::Payload::StageBlobAck(a)) => {
                assert!(a.ok, "final stage after cancelled uploads failed: {}", a.error);
            }
            other => panic!("expected StageBlobAck, got {other:?}"),
        }

        drop(client);
        let _ = shutdown_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn guest_sandbox_mode_rejects_kvm_microvm_and_unknown_values() {
        assert_eq!(parse_guest_sandbox_mode("linux-ns").unwrap(), "linux-ns");
        assert_eq!(parse_guest_sandbox_mode("  LINUX-NS ").unwrap(), "linux-ns");
        assert_eq!(parse_guest_sandbox_mode("none").unwrap(), "none");
        assert_eq!(parse_guest_sandbox_mode("  None ").unwrap(), "none");

        for bad in ["kvm-microvm", "  KVM-MICROVM ", "", "   ", "bogus"] {
            assert!(
                parse_guest_sandbox_mode(bad).is_err(),
                "expected error for guest sandbox mode {bad:?}"
            );
        }

        let err = run_internal_guest_worker_cli(&[
            "--sandbox-mode".to_string(),
            "kvm-microvm".to_string(),
        ])
        .unwrap_err();
        assert!(format!("{err:#}").contains("kvm-microvm"));
    }
}
