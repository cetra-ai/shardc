use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};
use uuid::Uuid;

use crate::cas::{CasBlobKey, CasStore, PinGuard, decompress_chunk, encode_blob_chunks};
use crate::config::Config;
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::worker_service_client::WorkerServiceClient;
use crate::proto::{
    DownloadBlobRequest, ExecuteRequest, FindMissingBlobsRequest, InputFile, InputKind,
    JobCompleted, JobExecutionError, MAX_GRPC_MESSAGE_BYTES, WorkerHeartbeat, WorkerRegister,
    WorkerToCoordinator, coordinator_to_worker, worker_to_coordinator,
};
use crate::worker::executor::{
    ExecutionContext, ExecutionOutcome, Executor, LocalProcessExecutor, OutputUploader,
};
use crate::worker::sandbox::SandboxManager;
use crate::worker::toolchain::{DiscoveredToolchain, detect_glibc_version, discover_toolchains};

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

struct GrpcOutputUploader {
    cas_client: CasServiceClient<Channel>,
}

#[async_trait::async_trait]
impl OutputUploader for GrpcOutputUploader {
    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
        let mut client = self.cas_client.clone();
        let missing_resp = client
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![digest.to_string()],
            })
            .await?
            .into_inner();
        if !missing_resp.missing_digests.iter().any(|d| d == digest) {
            return Ok(());
        }
        let chunks = encode_blob_chunks(digest, &data)?;
        client.upload_blob(tokio_stream::iter(chunks)).await?;
        Ok(())
    }
}

pub async fn run_worker(config: &Config) -> anyhow::Result<()> {
    let (_tx, rx) = oneshot::channel();
    run_worker_with_shutdown(config, rx).await
}

pub async fn run_worker_with_shutdown(
    config: &Config,
    mut shutdown: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let worker_id = Uuid::new_v4().to_string();
    let discovered = discover_toolchains();
    if discovered.is_empty() {
        tracing::warn!("no rustc toolchains discovered on worker");
    }
    let toolchain_infos: Vec<_> = discovered.iter().map(|tc| tc.info.clone()).collect();
    let toolchains = Arc::new(discovered);
    let glibc_version = detect_glibc_version();

    let sandbox_mgr = Arc::new(SandboxManager::new(
        config.worker_cas_dir(),
        config.worker_work_dir(),
        config.worker.cas_max_bytes,
        config.worker.allow_root,
    )?);

    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let max_concurrent_jobs = config.worker.max_concurrent_jobs.max(1);
    let semaphore = Arc::new(Semaphore::new(max_concurrent_jobs as usize));
    let active_jobs = Arc::new(AtomicU32::new(0));
    let job_timeout = Duration::from_secs(config.worker.job_timeout_secs.max(1));
    let executor: Arc<dyn Executor> = Arc::new(LocalProcessExecutor);

    let endpoint = Endpoint::from_shared(config.worker.coordinator_url.clone())?
        .connect_timeout(Duration::from_secs(5));

    let mut backoff = Duration::from_millis(500);
    let max_backoff = Duration::from_secs(5);

    loop {
        match shutdown.try_recv() {
            Ok(()) | Err(oneshot::error::TryRecvError::Closed) => return Ok(()),
            Err(oneshot::error::TryRecvError::Empty) => {}
        }

        let channel = tokio::select! {
            res = endpoint.connect() => res,
            _ = &mut shutdown => return Ok(()),
        };

        let channel = match channel {
            Ok(ch) => ch,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    url = %config.worker.coordinator_url,
                    "failed to connect to coordinator; retrying"
                );
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
        };

        let mut worker_client = WorkerServiceClient::new(channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let cas_client = CasServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let (out_tx, out_rx) = mpsc::channel::<WorkerToCoordinator>(128);
        let reg_msg = WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.clone(),
                cpu_cores,
                max_concurrent_jobs,
                toolchains: toolchain_infos.clone(),
                glibc_version,
                auto_install_toolchains: config.worker.auto_install_toolchains,
                speed_score: 0.0,
            })),
        };
        if out_tx.send(reg_msg).await.is_err() {
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = &mut shutdown => return Ok(()),
            }
            backoff = (backoff * 2).min(max_backoff);
            continue;
        }

        let session_res = tokio::select! {
            res = worker_client.worker_session(ReceiverStream::new(out_rx)) => res,
            _ = &mut shutdown => return Ok(()),
        };
        let mut inbound = match session_res {
            Ok(resp) => resp.into_inner(),
            Err(err) => {
                tracing::warn!(error = %err, "WorkerSession RPC failed; retrying");
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
        };

        let first_msg = tokio::select! {
            res = inbound.message() => res,
            _ = &mut shutdown => return Ok(()),
        };
        let registered = match first_msg {
            Ok(Some(msg)) => match msg.msg {
                Some(coordinator_to_worker::Msg::Registered(reg)) => reg,
                other => {
                    tracing::warn!("expected WorkerRegistered, got {other:?}; retrying");
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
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
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
            Err(err) => {
                tracing::warn!(error = %err, "error reading WorkerRegistered; retrying");
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = &mut shutdown => return Ok(()),
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
        };

        backoff = Duration::from_millis(500);
        tracing::info!(
            worker_id = %registered.worker_id,
            toolchains = toolchain_infos.len(),
            max_concurrent_jobs,
            "worker registered with coordinator"
        );

        let hb_ms = registered.heartbeat_interval_ms.max(100);
        let mut hb_interval = tokio::time::interval(Duration::from_millis(hb_ms));
        hb_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        hb_interval.tick().await;

        let active_cancels: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut job_tasks: JoinSet<()> = JoinSet::new();
        let mut should_shutdown = false;

        loop {
            while job_tasks.try_join_next().is_some() {}

            tokio::select! {
                _ = &mut shutdown => {
                    should_shutdown = true;
                    break;
                }
                _ = hb_interval.tick() => {
                    let hb = WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                            active_jobs: active_jobs.load(Ordering::Relaxed),
                            speed_score: 1.0,
                        })),
                    };
                    if out_tx.send(hb).await.is_err() {
                        break;
                    }
                }
                inbound_res = inbound.message() => {
                    match inbound_res {
                        Ok(Some(msg)) => match msg.msg {
                            Some(coordinator_to_worker::Msg::AssignJob(assign)) => {
                                let job_id = assign.job_id;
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

                                let (cancel_tx, cancel_rx) = oneshot::channel();
                                active_cancels
                                    .lock()
                                    .expect("active_cancels mutex poisoned")
                                    .insert(job_id.clone(), cancel_tx);

                                let cas_client_c = cas_client.clone();
                                let sandbox_mgr_c = Arc::clone(&sandbox_mgr);
                                let toolchains_c = Arc::clone(&toolchains);
                                let semaphore_c = Arc::clone(&semaphore);
                                let active_jobs_c = Arc::clone(&active_jobs);
                                let active_cancels_c = Arc::clone(&active_cancels);
                                let executor_c = Arc::clone(&executor);
                                let out_tx_c = out_tx.clone();

                                job_tasks.spawn(async move {
                                    run_assigned_job(
                                        job_id,
                                        req,
                                        cancel_rx,
                                        cas_client_c,
                                        sandbox_mgr_c,
                                        toolchains_c,
                                        semaphore_c,
                                        active_jobs_c,
                                        active_cancels_c,
                                        executor_c,
                                        out_tx_c,
                                        job_timeout,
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
                            Some(coordinator_to_worker::Msg::Registered(_))
                            | Some(coordinator_to_worker::Msg::InstallToolchain(_))
                            | None => {}
                        },
                        Ok(None) => {
                            tracing::info!("coordinator closed WorkerSession stream");
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "WorkerSession stream error");
                            break;
                        }
                    }
                }
            }
        }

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
        while job_tasks.join_next().await.is_some() {}

        if should_shutdown {
            return Ok(());
        }

        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = &mut shutdown => return Ok(()),
        }
        backoff = (backoff * 2).min(max_backoff);
    }
}

async fn recv_cancel(rx: &mut oneshot::Receiver<()>) {
    if rx.await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_assigned_job(
    job_id: String,
    req: ExecuteRequest,
    mut cancel_rx: oneshot::Receiver<()>,
    cas_client: CasServiceClient<Channel>,
    sandbox_mgr: Arc<SandboxManager>,
    toolchains: Arc<Vec<DiscoveredToolchain>>,
    semaphore: Arc<Semaphore>,
    active_jobs: Arc<AtomicU32>,
    active_cancels: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
    executor: Arc<dyn Executor>,
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    job_timeout: Duration,
) {
    let permit = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => {
            remove_cancel(&active_cancels, &job_id);
            send_job_error(&out_tx, job_id, "job cancelled before execution".to_string()).await;
            return;
        }
        res = semaphore.acquire() => match res {
            Ok(p) => p,
            Err(_) => {
                remove_cancel(&active_cancels, &job_id);
                send_job_error(&out_tx, job_id, "worker semaphore closed".to_string()).await;
                return;
            }
        },
    };
    let _permit = permit;
    let _active_guard = ActiveJobGuard::new(active_jobs);

    let Some(rustc_bin) = find_matching_toolchain(&toolchains, &req) else {
        remove_cancel(&active_cancels, &job_id);
        send_job_error(
            &out_tx,
            job_id,
            format!(
                "no matching toolchain for {} ({}) host={} target={} llvm={}",
                req.rustc_release,
                req.rustc_commit_hash,
                req.host_triple,
                req.target_triple,
                req.llvm_version
            ),
        )
        .await;
        return;
    };

    let pull_res = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => None,
        res = pull_missing_inputs(&cas_client, &sandbox_mgr.cas, &req.input_manifest) => Some(res),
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

    let job_id_clone = job_id.clone();
    let manifest = req.input_manifest;
    let sandbox_mgr_c = Arc::clone(&sandbox_mgr);
    let materialize_res = tokio::task::spawn_blocking(move || {
        sandbox_mgr_c.materialize(&job_id_clone, &manifest)
    })
    .await;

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

    let uploader: Arc<dyn OutputUploader> = Arc::new(GrpcOutputUploader { cas_client });
    let start = Instant::now();
    let outcome = executor
        .execute(
            ExecutionContext {
                job_id: job_id.clone(),
                rustc_bin,
                sandbox,
                normalized_args: req.normalized_args,
                normalized_env: req.normalized_env,
                timeout: job_timeout,
            },
            cancel_rx,
            uploader,
        )
        .await;
    let duration_ms = start.elapsed().as_millis() as u64;

    remove_cancel(&active_cancels, &job_id);

    let msg = match outcome {
        ExecutionOutcome::Completed(result) => WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id,
                result: Some(result),
                duration_ms,
            })),
        },
        ExecutionOutcome::ExecutionError(reason) => WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobError(
                JobExecutionError { job_id, reason },
            )),
        },
    };
    let _ = out_tx.send(msg).await;
}

fn remove_cancel(
    active_cancels: &Mutex<HashMap<String, oneshot::Sender<()>>>,
    job_id: &str,
) {
    let _ = active_cancels
        .lock()
        .expect("active_cancels mutex poisoned")
        .remove(job_id);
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

fn find_matching_toolchain(
    toolchains: &[DiscoveredToolchain],
    req: &ExecuteRequest,
) -> Option<PathBuf> {
    if req.rustc_commit_hash == "unknown" {
        return None;
    }
    toolchains
        .iter()
        .find(|tc| {
            tc.info.rustc_release == req.rustc_release
                && tc.info.commit_hash == req.rustc_commit_hash
                && tc.info.host_triple == req.host_triple
                && tc.info.llvm_version == req.llvm_version
                && tc
                    .info
                    .target_triples
                    .iter()
                    .any(|t| t == &req.target_triple)
        })
        .map(|tc| tc.rustc_bin.clone())
}

const CAS_PIN_GRACE: Duration = Duration::from_secs(60);

async fn pull_missing_inputs(
    cas_client: &CasServiceClient<Channel>,
    cas: &Arc<CasStore>,
    manifest: &[InputFile],
) -> anyhow::Result<Vec<PinGuard>> {
    let mut seen = HashSet::new();
    let mut keys = Vec::new();
    for entry in manifest {
        let kind = InputKind::try_from(entry.kind)
            .map_err(|_| anyhow::anyhow!("unknown InputKind value: {}", entry.kind))?;
        if kind == InputKind::Regular {
            CasStore::validate_digest(&entry.digest)?;
            let key = CasBlobKey::new(&entry.digest, entry.is_executable);
            if seen.insert(key.clone()) {
                keys.push(key);
            }
        }
    }

    let mut pins = Vec::with_capacity(keys.len());
    for key in keys {
        match cas.pin(&key, CAS_PIN_GRACE) {
            Ok(pin) => pins.push(pin),
            Err(_) => {
                download_blob_into_cas(cas_client.clone(), cas, &key).await?;
                let pin = cas.pin(&key, CAS_PIN_GRACE)?;
                pins.push(pin);
            }
        }
    }
    Ok(pins)
}

async fn download_blob_into_cas(
    mut cas_client: CasServiceClient<Channel>,
    cas: &Arc<CasStore>,
    key: &CasBlobKey,
) -> anyhow::Result<()> {
    let mut stream = cas_client
        .download_blob(DownloadBlobRequest {
            digest: key.digest.clone(),
        })
        .await?
        .into_inner();

    let mut writer = cas.begin_write(key.digest.clone(), key.is_executable)?;
    let mut chunk_idx = 0usize;
    let mut expected_total = 0u64;
    let mut expected_offset = 0u64;

    while let Some(chunk) = stream.message().await? {
        if chunk_idx == 0 {
            if chunk.digest != key.digest {
                anyhow::bail!(
                    "DownloadBlob chunk 0 digest mismatch: expected {}, got {}",
                    key.digest,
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
        } else {
            if !chunk.digest.is_empty() && chunk.digest != key.digest {
                anyhow::bail!(
                    "DownloadBlob chunk {chunk_idx} digest mismatch: expected {}, got {}",
                    key.digest,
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
                    key.digest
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
            .ok_or_else(|| anyhow::anyhow!("DownloadBlob size overflow for {}", key.digest))?;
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
        anyhow::bail!("empty DownloadBlob stream for {}", key.digest);
    }
    if expected_offset != expected_total {
        anyhow::bail!(
            "DownloadBlob truncated for {}: expected {} bytes, got {}",
            key.digest,
            expected_total,
            expected_offset
        );
    }

    writer.commit(CAS_PIN_GRACE)?;
    Ok(())
}
