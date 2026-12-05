use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status, Streaming};

use crate::cas::{CasBlobKey, CasError, CasStore, PinGuard, decompress_chunk, encode_blob_chunks};
use crate::config::Config;
use crate::coordinator::state::{CoordinatorState, JobOutcome};
use crate::proto::cas_service_server::{CasService, CasServiceServer};
use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use crate::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use crate::proto::{
    AssignJob, BlobChunk, ClusterStatus, CoordinatorToWorker, DownloadBlobRequest, ExecuteEvent,
    ExecuteRequest, FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
    GetActionResultResponse, GetClusterStatusRequest, InputKind, MAX_GRPC_MESSAGE_BYTES,
    MissingBlobsEvent, OutputFile, PROTOCOL_VERSION, UploadBlobResponse, WorkerRegistered,
    WorkerToCoordinator, coordinator_to_worker, execute_event, worker_to_coordinator,
};

const CAS_PIN_GRACE: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct CasServiceImpl {
    state: Arc<CoordinatorState>,
}

#[derive(Clone)]
struct ExecutionServiceImpl {
    state: Arc<CoordinatorState>,
}

#[derive(Clone)]
struct WorkerServiceImpl {
    state: Arc<CoordinatorState>,
}

fn cas_err_to_status(err: CasError) -> Status {
    match err {
        CasError::InvalidDigest(msg) | CasError::Codec(msg) => Status::invalid_argument(msg),
        CasError::DigestMismatch { expected, actual } => {
            Status::invalid_argument(format!("digest mismatch: expected {expected}, got {actual}"))
        }
        CasError::NotFound(msg) => Status::not_found(msg),
        CasError::Io(e) => Status::internal(format!("cas io error: {e}")),
    }
}

fn verify_and_pin_outputs(
    cas: &Arc<CasStore>,
    outputs: &[OutputFile],
) -> Result<Vec<PinGuard>, CasError> {
    let mut pins = Vec::with_capacity(outputs.len());
    for output in outputs {
        let key = CasBlobKey::new(output.digest.clone(), false);
        pins.push(cas.pin(&key, CAS_PIN_GRACE)?);
    }
    Ok(pins)
}

async fn send_execute_event(
    tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
    event: execute_event::Event,
) -> bool {
    tx.send(Ok(ExecuteEvent { event: Some(event) }))
        .await
        .is_ok()
}

#[tonic::async_trait]
impl CasService for CasServiceImpl {
    async fn find_missing_blobs(
        &self,
        request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        let keys: Vec<CasBlobKey> = request
            .into_inner()
            .digests
            .into_iter()
            .map(|d| CasBlobKey::new(d, false))
            .collect();
        let missing_digests = self
            .state
            .cas
            .find_missing(&keys)
            .into_iter()
            .map(|k| k.digest)
            .collect();
        Ok(Response::new(FindMissingBlobsResponse { missing_digests }))
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        let mut stream = request.into_inner();
        let first = stream
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("empty upload stream"))?;

        CasStore::validate_digest(&first.digest)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        if first.offset != 0 {
            return Err(Status::invalid_argument(format!(
                "first chunk offset must be 0, got {}",
                first.offset
            )));
        }

        let expected_digest = first.digest.clone();
        let expected_total_size = first.total_size;
        let mut writer = self
            .state
            .cas
            .begin_write(expected_digest.clone(), false)
            .map_err(cas_err_to_status)?;

        let mut expected_offset = 0u64;
        let mut chunk_idx = 0usize;
        let mut next_chunk = Some(first);

        while let Some(chunk) = next_chunk {
            if !chunk.digest.is_empty() && chunk.digest != expected_digest {
                return Err(Status::invalid_argument(format!(
                    "chunk {chunk_idx} digest mismatch: expected {expected_digest}, got {}",
                    chunk.digest
                )));
            }
            if chunk.offset != expected_offset {
                return Err(Status::invalid_argument(format!(
                    "non-contiguous offset at chunk {chunk_idx}: expected {expected_offset}, got {}",
                    chunk.offset
                )));
            }
            if chunk_idx > 0 && chunk.total_size != 0 && chunk.total_size != expected_total_size {
                return Err(Status::invalid_argument(format!(
                    "chunk {chunk_idx} total_size mismatch: expected {expected_total_size}, got {}",
                    chunk.total_size
                )));
            }
            if chunk_idx > 0 && (expected_total_size == 0 || chunk.raw_len == 0) {
                return Err(Status::invalid_argument(format!(
                    "unexpected empty or trailing chunk {chunk_idx}"
                )));
            }

            let raw_len = usize::try_from(chunk.raw_len)
                .map_err(|_| Status::invalid_argument("chunk raw_len overflow"))?;
            let raw = decompress_chunk(&chunk.zstd_data, raw_len).map_err(cas_err_to_status)?;

            let next_offset = expected_offset
                .checked_add(raw.len() as u64)
                .ok_or_else(|| Status::invalid_argument("blob size overflow"))?;
            if next_offset > expected_total_size {
                return Err(Status::invalid_argument(format!(
                    "uploaded byte count {next_offset} exceeds declared total_size {expected_total_size}"
                )));
            }

            writer.write_chunk(&raw).map_err(cas_err_to_status)?;
            expected_offset = next_offset;
            chunk_idx += 1;
            next_chunk = stream.message().await?;
        }

        if expected_offset != expected_total_size {
            return Err(Status::invalid_argument(format!(
                "incomplete upload: expected {expected_total_size} bytes, got {expected_offset}"
            )));
        }

        let committed_bytes = writer.commit(CAS_PIN_GRACE).map_err(cas_err_to_status)?;
        Ok(Response::new(UploadBlobResponse {
            digest: expected_digest,
            committed_bytes,
        }))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

    async fn download_blob(
        &self,
        request: Request<DownloadBlobRequest>,
    ) -> Result<Response<Self::DownloadBlobStream>, Status> {
        let digest = request.into_inner().digest;
        let data = self
            .state
            .cas
            .read_bytes(&CasBlobKey::new(digest.clone(), false))
            .map_err(cas_err_to_status)?;
        let chunks = encode_blob_chunks(&digest, &data).map_err(cas_err_to_status)?;

        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            for chunk in chunks {
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

#[tonic::async_trait]
impl ExecutionService for ExecutionServiceImpl {
    async fn get_cluster_status(
        &self,
        request: Request<GetClusterStatusRequest>,
    ) -> Result<Response<ClusterStatus>, Status> {
        let req = request.into_inner();
        let status = self
            .state
            .cluster_status(req.host_triple.as_deref())
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(status))
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        let action_key = request.into_inner().action_key;
        let maybe = self
            .state
            .action_cache
            .get(&action_key)
            .map_err(|e| Status::internal(e.to_string()))?;

        let Some(result) = maybe else {
            self.state.record_cache_miss();
            return Ok(Response::new(GetActionResultResponse {
                hit: false,
                result: None,
            }));
        };

        match verify_and_pin_outputs(&self.state.cas, &result.outputs) {
            Ok(_pins) => {
                self.state.record_cache_hit();
                Ok(Response::new(GetActionResultResponse {
                    hit: true,
                    result: Some(result),
                }))
            }
            Err(_) => {
                let _ = self.state.action_cache.delete(&action_key);
                self.state.record_cache_miss();
                Ok(Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                }))
            }
        }
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, Status>>;

    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        let req = request.into_inner();
        if req.protocol_version != PROTOCOL_VERSION {
            return Err(Status::invalid_argument(format!(
                "unsupported protocol_version {}, expected {}",
                req.protocol_version, PROTOCOL_VERSION
            )));
        }
        for entry in &req.input_manifest {
            let kind = InputKind::try_from(entry.kind).map_err(|_| {
                Status::invalid_argument(format!(
                    "unknown input kind {} for {}",
                    entry.kind, entry.canonical_path
                ))
            })?;
            if kind == InputKind::Regular {
                CasStore::validate_digest(&entry.digest).map_err(|e| {
                    Status::invalid_argument(format!(
                        "invalid digest for {}: {e}",
                        entry.canonical_path
                    ))
                })?;
            }
        }

        let action_key = crate::action_key::compute_action_key(&req);
        let (tx, rx) = mpsc::channel(16);
        let state = Arc::clone(&self.state);

        tokio::spawn(async move {
            run_execute_task(state, req, action_key, tx).await;
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

async fn run_execute_task(
    state: Arc<CoordinatorState>,
    req: ExecuteRequest,
    action_key: String,
    tx: mpsc::Sender<Result<ExecuteEvent, Status>>,
) {
    if !req.no_cache {
        match state.action_cache.get(&action_key) {
            Ok(Some(cached)) => match verify_and_pin_outputs(&state.cas, &cached.outputs) {
                Ok(_pins) => {
                    state.record_cache_hit();
                    let _ = send_execute_event(&tx, execute_event::Event::Completed(cached)).await;
                    return;
                }
                Err(_) => {
                    let _ = state.action_cache.delete(&action_key);
                    state.record_cache_miss();
                }
            },
            Ok(None) => {
                state.record_cache_miss();
            }
            Err(e) => {
                tracing::warn!(%action_key, error = %e, "action cache lookup failed");
            }
        }
    }

    let mut seen_digests = HashSet::new();
    let mut input_pins = Vec::new();
    let mut missing_digests = Vec::new();

    for entry in &req.input_manifest {
        let Ok(InputKind::Regular) = InputKind::try_from(entry.kind) else {
            continue;
        };
        if !seen_digests.insert(entry.digest.clone()) {
            continue;
        }
        let key = CasBlobKey::new(entry.digest.clone(), false);
        match state.cas.pin(&key, CAS_PIN_GRACE) {
            Ok(pin) => input_pins.push(pin),
            Err(_) => missing_digests.push(entry.digest.clone()),
        }
    }

    if !missing_digests.is_empty() {
        let _ = send_execute_event(
            &tx,
            execute_event::Event::MissingBlobs(MissingBlobsEvent {
                digests: missing_digests,
            }),
        )
        .await;
        return;
    }

    let Some(assigned) = state.assign_job(&req) else {
        let _ = send_execute_event(
            &tx,
            execute_event::Event::UnavailableReason(
                "no eligible online worker available".to_string(),
            ),
        )
        .await;
        return;
    };

    if !send_execute_event(&tx, execute_event::Event::AcceptedJobId(assigned.job_id.clone())).await
    {
        state
            .cancel_job(&assigned.job_id, "client disconnected")
            .await;
        return;
    }

    let assign_msg = CoordinatorToWorker {
        msg: Some(coordinator_to_worker::Msg::AssignJob(AssignJob {
            job_id: assigned.job_id.clone(),
            request: Some(req.clone()),
        })),
    };
    if assigned.worker_tx.send(Ok(assign_msg)).await.is_err() {
        state
            .cancel_job(&assigned.job_id, "worker channel closed")
            .await;
        let _ = send_execute_event(
            &tx,
            execute_event::Event::UnavailableReason("worker channel closed".to_string()),
        )
        .await;
        return;
    }

    let outcome = tokio::select! {
        res = assigned.outcome_rx => {
            match res {
                Ok(outcome) => outcome,
                Err(_) => JobOutcome::Failed("worker job channel dropped".to_string()),
            }
        }
        _ = tx.closed() => {
            state.cancel_job(&assigned.job_id, "client disconnected").await;
            return;
        }
    };

    // Keep input_pins alive until after output verification/emission.
    let _pins_guard = input_pins;

    match outcome {
        JobOutcome::Completed(result) => {
            if result.exit_code == 0 {
                match verify_and_pin_outputs(&state.cas, &result.outputs) {
                    Ok(_output_pins) => {
                        if !req.no_cache
                            && let Err(e) = state.action_cache.put(&action_key, &result)
                        {
                            tracing::warn!(%action_key, error = %e, "failed to store action cache entry");
                        }
                        let _ =
                            send_execute_event(&tx, execute_event::Event::Completed(result)).await;
                    }
                    Err(e) => {
                        tracing::warn!(%action_key, error = %e, "completed job outputs missing from CAS");
                        let _ = send_execute_event(
                            &tx,
                            execute_event::Event::UnavailableReason(
                                "job outputs missing from CAS".to_string(),
                            ),
                        )
                        .await;
                    }
                }
            } else {
                let _ = send_execute_event(&tx, execute_event::Event::Completed(result)).await;
            }
        }
        JobOutcome::Failed(reason) => {
            let _ = send_execute_event(&tx, execute_event::Event::UnavailableReason(reason)).await;
        }
    }
}

#[tonic::async_trait]
impl WorkerService for WorkerServiceImpl {
    type WorkerSessionStream = ReceiverStream<Result<CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let mut in_stream = request.into_inner();
        let session_id = self.state.alloc_session_id();

        let first_msg = in_stream
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("worker stream closed before WorkerRegister"))?;
        let reg = match first_msg.msg {
            Some(worker_to_coordinator::Msg::Register(reg)) => reg,
            _ => {
                return Err(Status::invalid_argument(
                    "first message in WorkerSession must be WorkerRegister",
                ));
            }
        };
        if reg.worker_id.is_empty() {
            return Err(Status::invalid_argument("worker_id must not be empty"));
        }

        let worker_id = reg.worker_id.clone();
        let (tx, rx) = mpsc::channel(256);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        self.state
            .register_worker(session_id, reg, tx.clone(), shutdown_tx);

        let heartbeat_interval_ms = self.state.config.heartbeat_interval_secs.saturating_mul(1000);
        let registered = CoordinatorToWorker {
            msg: Some(coordinator_to_worker::Msg::Registered(WorkerRegistered {
                worker_id: worker_id.clone(),
                heartbeat_interval_ms,
            })),
        };
        if tx.send(Ok(registered)).await.is_err() {
            self.state
                .unregister_worker_session(&worker_id, session_id);
            return Err(Status::internal("failed to send WorkerRegistered"));
        }

        let state = Arc::clone(&self.state);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    _ = tx.closed() => {
                        break;
                    }
                    msg_res = in_stream.message() => {
                        match msg_res {
                            Ok(Some(msg)) => match msg.msg {
                                Some(worker_to_coordinator::Msg::Heartbeat(hb)) => {
                                    state.update_heartbeat(&worker_id, session_id, hb);
                                }
                                Some(worker_to_coordinator::Msg::JobCompleted(done)) => {
                                    let outcome = match done.result {
                                        Some(res) => JobOutcome::Completed(res),
                                        None => JobOutcome::Failed(
                                            "worker sent JobCompleted without result".to_string(),
                                        ),
                                    };
                                    state.finish_job(session_id, &done.job_id, outcome);
                                }
                                Some(worker_to_coordinator::Msg::JobError(err)) => {
                                    state.finish_job(
                                        session_id,
                                        &err.job_id,
                                        JobOutcome::Failed(err.reason),
                                    );
                                }
                                Some(worker_to_coordinator::Msg::Register(_)) => {
                                    tracing::warn!(
                                        %worker_id,
                                        session_id,
                                        "ignoring duplicate WorkerRegister on active session"
                                    );
                                }
                                None => {}
                            },
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
            }
            drop(tx);
            state.unregister_worker_session(&worker_id, session_id);
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

pub async fn run_coordinator(config: &Config) -> anyhow::Result<()> {
    let state = CoordinatorState::open(config)?;
    let listener = TcpListener::bind(&config.coordinator.listen_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind coordinator on {}",
                config.coordinator.listen_addr
            )
        })?;
    tracing::info!(addr = %listener.local_addr()?, "coordinator listening");
    serve_coordinator_on_listener(listener, state).await
}

pub async fn serve_coordinator_on_listener(
    listener: TcpListener,
    state: Arc<CoordinatorState>,
) -> anyhow::Result<()> {
    let cas_svc = CasServiceServer::new(CasServiceImpl {
        state: Arc::clone(&state),
    })
    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let exec_svc = ExecutionServiceServer::new(ExecutionServiceImpl {
        state: Arc::clone(&state),
    })
    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let worker_svc = WorkerServiceServer::new(WorkerServiceImpl { state })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let incoming = TcpListenerStream::new(listener);
    tonic::transport::Server::builder()
        .add_service(cas_svc)
        .add_service(exec_svc)
        .add_service(worker_svc)
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_key::compute_action_key;
    use crate::proto::cas_service_client::CasServiceClient;
    use crate::proto::execution_service_client::ExecutionServiceClient;
    use crate::proto::worker_service_client::WorkerServiceClient;
    use crate::proto::{
        ActionResult, EMPTY_BLAKE3_HEX, GlibcVersion, InputFile, JobCompleted, PROTOCOL_VERSION,
        ToolchainInfo, WorkerRegister,
    };
    use tempfile::TempDir;
    use tokio::task::JoinHandle;
    use tonic::Code;
    use tonic::transport::{Channel, Endpoint};

    struct TestCoordinator {
        _dir: TempDir,
        state: Arc<CoordinatorState>,
        channel: Channel,
        server_task: JoinHandle<()>,
    }

    impl Drop for TestCoordinator {
        fn drop(&mut self) {
            self.server_task.abort();
        }
    }

    async fn spawn_test_coordinator() -> TestCoordinator {
        let dir = TempDir::new().unwrap();
        let config = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();

        TestCoordinator {
            _dir: dir,
            state,
            channel,
            server_task,
        }
    }

    fn cas_client(ch: Channel) -> CasServiceClient<Channel> {
        CasServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn exec_client(ch: Channel) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn worker_client(ch: Channel) -> WorkerServiceClient<Channel> {
        WorkerServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn sample_toolchain() -> ToolchainInfo {
        ToolchainInfo {
            rustc_release: "1.85.0".to_string(),
            commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
            commit_date: "2025-02-17".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "19.1".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        }
    }

    fn sample_execute_request(manifest: Vec<InputFile>, client_glibc: Option<GlibcVersion>) -> ExecuteRequest {
        ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: "1.85.0".to_string(),
            rustc_commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "19.1".to_string(),
            normalized_args: vec![
                "--crate-type".to_string(),
                "rlib".to_string(),
                "/__many_rusts__/src/lib.rs".to_string(),
            ],
            normalized_env: Vec::new(),
            input_manifest: manifest,
            no_cache: false,
            client_glibc,
            local_idle_slots: 0,
            rustup_toolchain_hint: None,
        }
    }

    async fn connect_mock_worker(
        ch: Channel,
        worker_id: &str,
        glibc_version: Option<GlibcVersion>,
    ) -> (
        mpsc::Sender<WorkerToCoordinator>,
        tonic::Streaming<CoordinatorToWorker>,
    ) {
        let mut client = worker_client(ch);
        let (tx, rx) = mpsc::channel(32);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 1,
                toolchains: vec![sample_toolchain()],
                glibc_version,
                auto_install_toolchains: false,
            })),
        })
        .await
        .unwrap();

        let mut resp_stream = client
            .worker_session(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();

        let first = resp_stream.message().await.unwrap().unwrap();
        match first.msg {
            Some(coordinator_to_worker::Msg::Registered(reg)) => {
                assert_eq!(reg.worker_id, worker_id);
            }
            other => panic!("expected WorkerRegistered, got {other:?}"),
        }

        (tx, resp_stream)
    }

    #[tokio::test]
    async fn coordinator_cas_upload_download_and_missing() {
        let coord = spawn_test_coordinator().await;
        let mut client = cas_client(coord.channel.clone());

        let payload_len = 2 * 1024 * 1024 + 128 * 1024;
        let multi_payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect();
        let multi_digest = blake3::hash(&multi_payload).to_hex().to_string();

        // Both empty and multi-chunk blobs are initially missing.
        let missing = client
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![EMPTY_BLAKE3_HEX.to_string(), multi_digest.clone()],
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            missing.missing_digests,
            vec![EMPTY_BLAKE3_HEX.to_string(), multi_digest.clone()]
        );

        // Upload 0-byte blob.
        let empty_chunks = encode_blob_chunks(EMPTY_BLAKE3_HEX, b"").unwrap();
        let empty_up = client
            .upload_blob(tokio_stream::iter(empty_chunks))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(empty_up.digest, EMPTY_BLAKE3_HEX);
        assert_eq!(empty_up.committed_bytes, 0);

        // Upload multi-chunk blob.
        let multi_chunks = encode_blob_chunks(&multi_digest, &multi_payload).unwrap();
        assert!(multi_chunks.len() > 1);
        let multi_up = client
            .upload_blob(tokio_stream::iter(multi_chunks))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(multi_up.digest, multi_digest);
        assert_eq!(multi_up.committed_bytes, payload_len as u64);

        // FindMissingBlobs now returns empty.
        let missing_after = client
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![EMPTY_BLAKE3_HEX.to_string(), multi_digest.clone()],
            })
            .await
            .unwrap()
            .into_inner();
        assert!(missing_after.missing_digests.is_empty());

        // Download 0-byte blob.
        let mut dl_empty = client
            .download_blob(DownloadBlobRequest {
                digest: EMPTY_BLAKE3_HEX.to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        let mut empty_out = Vec::new();
        while let Some(c) = dl_empty.message().await.unwrap() {
            let raw = decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap();
            empty_out.extend_from_slice(&raw);
        }
        assert!(empty_out.is_empty());

        // Download multi-chunk blob.
        let mut dl_multi = client
            .download_blob(DownloadBlobRequest {
                digest: multi_digest.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        let mut multi_out = Vec::new();
        while let Some(c) = dl_multi.message().await.unwrap() {
            let raw = decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap();
            multi_out.extend_from_slice(&raw);
        }
        assert_eq!(multi_out, multi_payload);

        // Download errors: missing -> NotFound, bad digest -> InvalidArgument.
        let err_missing = client
            .download_blob(DownloadBlobRequest {
                digest: "f".repeat(64),
            })
            .await
            .unwrap_err();
        assert_eq!(err_missing.code(), Code::NotFound);

        let err_invalid_dl = client
            .download_blob(DownloadBlobRequest {
                digest: "bad".to_string(),
            })
            .await
            .unwrap_err();
        assert_eq!(err_invalid_dl.code(), Code::InvalidArgument);

        // Reject empty upload stream.
        let err_empty_stream = client
            .upload_blob(tokio_stream::iter(Vec::<BlobChunk>::new()))
            .await
            .unwrap_err();
        assert_eq!(err_empty_stream.code(), Code::InvalidArgument);

        // Reject bad offset.
        let mut bad_offset = encode_blob_chunks(EMPTY_BLAKE3_HEX, b"").unwrap();
        bad_offset[0].offset = 10;
        let err_bad_offset = client
            .upload_blob(tokio_stream::iter(bad_offset))
            .await
            .unwrap_err();
        assert_eq!(err_bad_offset.code(), Code::InvalidArgument);

        // Reject bad digest / mismatch.
        let bad_digest_chunk = vec![BlobChunk {
            digest: "not-a-digest".to_string(),
            total_size: 0,
            offset: 0,
            zstd_data: Vec::new(),
            raw_len: 0,
        }];
        let err_bad_digest = client
            .upload_blob(tokio_stream::iter(bad_digest_chunk))
            .await
            .unwrap_err();
        assert_eq!(err_bad_digest.code(), Code::InvalidArgument);

        let wrong_digest = "0".repeat(64);
        let mismatch_chunks = encode_blob_chunks(&wrong_digest, b"abc").unwrap();
        let err_mismatch = client
            .upload_blob(tokio_stream::iter(mismatch_chunks))
            .await
            .unwrap_err();
        assert_eq!(err_mismatch.code(), Code::InvalidArgument);
    }

    #[tokio::test]
    async fn coordinator_stale_action_cache_deletes_row_on_evicted_output() {
        let coord = spawn_test_coordinator().await;
        let mut client = exec_client(coord.channel.clone());

        let missing_output_digest = "b".repeat(64);
        let req = sample_execute_request(vec![], None);
        let action_key = compute_action_key(&req);
        let stale_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "libfoo.rlib".to_string(),
                digest: missing_output_digest,
                size_bytes: 100,
                is_executable: false,
            }],
        };

        coord.state.action_cache.put(&action_key, &stale_result).unwrap();
        assert_eq!(coord.state.action_cache.entry_count().unwrap(), 1);

        let resp = client
            .get_action_result(GetActionResultRequest {
                action_key: action_key.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!resp.hit);
        assert!(resp.result.is_none());

        assert_eq!(coord.state.action_cache.entry_count().unwrap(), 0);
        let status = client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.action_cache_entries, 0);
        assert_eq!(status.action_cache_hits, 0);
        assert_eq!(status.action_cache_misses, 1);
    }

    #[tokio::test]
    async fn coordinator_execute_emits_missing_blobs() {
        let coord = spawn_test_coordinator().await;
        let mut client = exec_client(coord.channel.clone());

        let missing_digest = "c".repeat(64);
        let req = sample_execute_request(
            vec![
                InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: missing_digest.clone(),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src/lib_dup.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: missing_digest.clone(),
                    symlink_target: String::new(),
                },
            ],
            None,
        );

        let mut stream = client.execute(req).await.unwrap().into_inner();
        let ev = stream.message().await.unwrap().unwrap();
        match ev.event {
            Some(execute_event::Event::MissingBlobs(mb)) => {
                assert_eq!(mb.digests, vec![missing_digest]);
            }
            other => panic!("expected MissingBlobsEvent, got {other:?}"),
        }
        assert!(stream.message().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn coordinator_execute_glibc_matching() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let rs_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"pub fn f() {}", Duration::from_secs(60))
            .unwrap();
        let so_digest = coord
            .state
            .cas
            .put_bytes(None, true, b"\x7fELF", Duration::from_secs(60))
            .unwrap();

        let (worker_tx, mut worker_rx) = connect_mock_worker(
            coord.channel.clone(),
            "worker-glibc-235",
            Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
        )
        .await;

        // 1. Job with .so requiring glibc 2.40 is rejected with Unavailable.
        let req_so = sample_execute_request(
            vec![
                InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: rs_digest.clone(),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "deps/0/libproc.so".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: true,
                    digest: so_digest,
                    symlink_target: String::new(),
                },
            ],
            Some(GlibcVersion {
                major: 2,
                minor: 40,
            }),
        );
        let mut stream_so = exec.execute(req_so).await.unwrap().into_inner();
        let ev_so = stream_so.message().await.unwrap().unwrap();
        assert!(matches!(
            ev_so.event,
            Some(execute_event::Event::UnavailableReason(_))
        ));
        assert!(stream_so.message().await.unwrap().is_none());

        // 2. Job without .so is accepted even with client glibc 2.40.
        let req_no_so = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: rs_digest,
                symlink_target: String::new(),
            }],
            Some(GlibcVersion {
                major: 2,
                minor: 40,
            }),
        );
        let mut stream_ok = exec.execute(req_no_so).await.unwrap().into_inner();
        let ev1 = stream_ok.message().await.unwrap().unwrap();
        let job_id = match ev1.event {
            Some(execute_event::Event::AcceptedJobId(id)) => id,
            other => panic!("expected AcceptedJobId, got {other:?}"),
        };

        let assign = worker_rx.message().await.unwrap().unwrap();
        match assign.msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => {
                assert_eq!(aj.job_id, job_id);
            }
            other => panic!("expected AssignJob, got {other:?}"),
        }

        let out_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"rlib-bytes", Duration::from_secs(60))
            .unwrap();
        worker_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libfoo.rlib".to_string(),
                            digest: out_digest,
                            size_bytes: 10,
                            is_executable: false,
                        }],
                    }),
                    duration_ms: 5,
                })),
            })
            .await
            .unwrap();

        let ev2 = stream_ok.message().await.unwrap().unwrap();
        match ev2.event {
            Some(execute_event::Event::Completed(res)) => {
                assert_eq!(res.exit_code, 0);
                assert_eq!(res.outputs.len(), 1);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn coordinator_duplicate_worker_id_replaces_stale_session() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let rs_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"pub fn dup() {}", Duration::from_secs(60))
            .unwrap();

        let (w1_tx, mut w1_rx) = connect_mock_worker(coord.channel.clone(), "w1", None).await;

        let req1 = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: rs_digest.clone(),
                symlink_target: String::new(),
            }],
            None,
        );
        let mut s1 = exec.execute(req1).await.unwrap().into_inner();
        let _accepted1 = s1.message().await.unwrap().unwrap();
        let _assign1 = w1_rx.message().await.unwrap().unwrap();

        // Reconnect with same worker_id "w1".
        let (_w2_tx, _w2_rx) = connect_mock_worker(coord.channel.clone(), "w1", None).await;

        // Orphaned job on old session must fail with Unavailable.
        let ev_old = s1.message().await.unwrap().unwrap();
        assert!(matches!(
            ev_old.event,
            Some(execute_event::Event::UnavailableReason(_))
        ));

        // Closing old session stream must NOT remove the newly registered session.
        drop(w1_tx);
        drop(w1_rx);
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.workers.len(), 1);
        assert_eq!(status.workers[0].worker_id, "w1");
        assert_eq!(status.workers[0].active_jobs, 0);
        assert_eq!(status.total_active_jobs, 0);
    }

    #[tokio::test]
    async fn coordinator_client_disconnect_sends_cancel_job() {
        let coord = spawn_test_coordinator().await;
        let mut exec = exec_client(coord.channel.clone());

        let rs_digest = coord
            .state
            .cas
            .put_bytes(None, false, b"pub fn cancel() {}", Duration::from_secs(60))
            .unwrap();

        let (_w_tx, mut w_rx) = connect_mock_worker(coord.channel.clone(), "w-cancel", None).await;

        let req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: rs_digest,
                symlink_target: String::new(),
            }],
            None,
        );
        let mut exec_stream = exec.execute(req).await.unwrap().into_inner();
        let ev1 = exec_stream.message().await.unwrap().unwrap();
        let job_id = match ev1.event {
            Some(execute_event::Event::AcceptedJobId(id)) => id,
            other => panic!("expected AcceptedJobId, got {other:?}"),
        };
        let assign = w_rx.message().await.unwrap().unwrap();
        assert!(matches!(
            assign.msg,
            Some(coordinator_to_worker::Msg::AssignJob(_))
        ));

        // Drop client response stream to trigger cancellation.
        drop(exec_stream);

        let cancel_msg = tokio::time::timeout(Duration::from_secs(2), w_rx.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match cancel_msg.msg {
            Some(coordinator_to_worker::Msg::CancelJob(cj)) => {
                assert_eq!(cj.job_id, job_id);
            }
            other => panic!("expected CancelJob, got {other:?}"),
        }

        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.workers.len(), 1);
        assert_eq!(status.workers[0].active_jobs, 0);
        assert_eq!(status.total_active_jobs, 0);
    }
}
