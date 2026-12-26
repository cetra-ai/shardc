use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

use crate::cas::CasBlobKey;
use crate::coordinator::auth::AuthRole;
use crate::coordinator::service::{
    register_principal_cas_quota, require_min_client_version, require_not_suspended, require_roles,
    require_trial_within_limits,
};
use crate::coordinator::state::CoordinatorState;
use crate::proto::client_dtlto_service_server::ClientDtltoService;
use crate::proto::{
    ClientDtltoBatchPlan, ClientDtltoJobResult, ClientDtltoToCoordinator, CoordinatorToClientDtlto,
    MAX_GRPC_MESSAGE_BYTES, ThinLtoJobResult, client_dtlto_to_coordinator,
    coordinator_to_client_dtlto,
};
use crate::transport::extract_principal;

const CLIENT_DTLTO_MAX_CONCURRENT_S3_HEADS: usize = 32;
const CLIENT_DTLTO_INLINE_OBJ_MAX_WIRE_BYTES: usize = MAX_GRPC_MESSAGE_BYTES - 1024 * 1024;
const CLIENT_DTLTO_MAX_PENDING_CONTROL: usize = 8;

#[derive(Clone)]
pub(crate) struct ClientDtltoServiceImpl {
    pub(crate) state: Arc<CoordinatorState>,
}

struct ClientDtltoSessionGuard {
    state: Arc<CoordinatorState>,
    session_id: Option<String>,
}

impl ClientDtltoSessionGuard {
    fn new(state: Arc<CoordinatorState>, session_id: String) -> Self {
        Self {
            state,
            session_id: Some(session_id),
        }
    }

    async fn close_async(&mut self) {
        if let Some(session_id) = self.session_id.take() {
            let state = Arc::clone(&self.state);
            let _ = tokio::task::spawn_blocking(move || {
                state.close_client_dtlto_session(&session_id);
            })
            .await;
        }
    }
}

impl Drop for ClientDtltoSessionGuard {
    fn drop(&mut self) {
        if let Some(session_id) = self.session_id.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let state = Arc::clone(&self.state);
                handle.spawn_blocking(move || {
                    state.close_client_dtlto_session(&session_id);
                });
            } else {
                self.state.close_client_dtlto_session(&session_id);
            }
        }
    }
}

async fn convert_dtlto_result_for_client(
    state: &Arc<CoordinatorState>,
    res: ThinLtoJobResult,
) -> ClientDtltoJobResult {
    if res.compile_locally {
        return ClientDtltoJobResult {
            batch_id: res.batch_id,
            job_index: res.job_index,
            compile_locally: true,
            obj_digest: res.obj_digest,
            obj_raw_size: res.obj_raw_size,
            obj_zstd_inline: Vec::new(),
            obj_presigned_get_url: String::new(),
            error: res.error,
            from_cache: res.from_cache,
        };
    }

    if !res.obj_zstd_inline.is_empty() {
        return ClientDtltoJobResult {
            batch_id: res.batch_id,
            job_index: res.job_index,
            compile_locally: false,
            obj_digest: res.obj_digest,
            obj_raw_size: res.obj_raw_size,
            obj_zstd_inline: res.obj_zstd_inline,
            obj_presigned_get_url: String::new(),
            error: String::new(),
            from_cache: res.from_cache,
        };
    }

    if !res.transient_obj_presigned_get_url.is_empty() {
        return ClientDtltoJobResult {
            batch_id: res.batch_id,
            job_index: res.job_index,
            compile_locally: false,
            obj_digest: res.obj_digest,
            obj_raw_size: res.obj_raw_size,
            obj_zstd_inline: Vec::new(),
            obj_presigned_get_url: res.transient_obj_presigned_get_url,
            error: String::new(),
            from_cache: res.from_cache,
        };
    }

    if let Some(ref s3) = state.s3_cas
        && s3.get_meta(&res.obj_digest).is_some()
        && let Ok(presigned) = s3.presign_get(&res.obj_digest)
    {
        return ClientDtltoJobResult {
            batch_id: res.batch_id,
            job_index: res.job_index,
            compile_locally: false,
            obj_digest: res.obj_digest,
            obj_raw_size: res.obj_raw_size,
            obj_zstd_inline: Vec::new(),
            obj_presigned_get_url: presigned.url,
            error: String::new(),
            from_cache: res.from_cache,
        };
    }

    let st = Arc::clone(state);
    let digest = res.obj_digest.clone();
    let inline_res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let raw = st
            .cas
            .read_bytes(&CasBlobKey::new(&digest, false))
            .map_err(|err| format!("failed to read CAS DTLTO object {digest}: {err}"))?;
        let compressed = zstd::bulk::compress(&raw, 1)
            .map_err(|err| format!("failed to Zstd-1 compress CAS DTLTO object {digest}: {err}"))?;
        if compressed.len() > CLIENT_DTLTO_INLINE_OBJ_MAX_WIRE_BYTES {
            return Err(format!(
                "CAS DTLTO object {digest} compressed size ({}) exceeds inline limit ({CLIENT_DTLTO_INLINE_OBJ_MAX_WIRE_BYTES})",
                compressed.len()
            ));
        }
        Ok(compressed)
    })
    .await;

    match inline_res {
        Ok(Ok(obj_zstd_inline)) => ClientDtltoJobResult {
            batch_id: res.batch_id,
            job_index: res.job_index,
            compile_locally: false,
            obj_digest: res.obj_digest,
            obj_raw_size: res.obj_raw_size,
            obj_zstd_inline,
            obj_presigned_get_url: String::new(),
            error: String::new(),
            from_cache: res.from_cache,
        },
        Ok(Err(err)) => ClientDtltoJobResult {
            batch_id: res.batch_id,
            job_index: res.job_index,
            compile_locally: true,
            obj_digest: String::new(),
            obj_raw_size: 0,
            obj_zstd_inline: Vec::new(),
            obj_presigned_get_url: String::new(),
            error: err,
            from_cache: false,
        },
        Err(err) => ClientDtltoJobResult {
            batch_id: res.batch_id,
            job_index: res.job_index,
            compile_locally: true,
            obj_digest: String::new(),
            obj_raw_size: 0,
            obj_zstd_inline: Vec::new(),
            obj_presigned_get_url: String::new(),
            error: format!("CAS DTLTO object inline read task failed: {err}"),
            from_cache: false,
        },
    }
}

#[tonic::async_trait]
impl ClientDtltoService for ClientDtltoServiceImpl {
    type RunClientDtltoBatchStream =
        Pin<Box<dyn Stream<Item = Result<CoordinatorToClientDtlto, Status>> + Send>>;

    async fn run_client_dtlto_batch(
        &self,
        request: Request<Streaming<ClientDtltoToCoordinator>>,
    ) -> Result<Response<Self::RunClientDtltoBatchStream>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant],
            "ClientDtltoService/RunClientDtltoBatch",
        )?;
        require_not_suspended(&principal)?;
        require_trial_within_limits(&self.state, &principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        register_principal_cas_quota(&self.state, &principal);
        let access = self.state.dispatch_access_for_principal(&principal);

        let client_session_id = match self.state.open_client_dtlto_session(&access.namespace) {
            Ok(id) => id,
            Err(msg) => {
                return Err(if self.state.s3_cas.is_none() {
                    Status::unimplemented(msg)
                } else {
                    Status::resource_exhausted(msg)
                });
            }
        };

        let mut guard =
            ClientDtltoSessionGuard::new(Arc::clone(&self.state), client_session_id.clone());
        let mut inbound = request.into_inner();
        let (out_tx, out_rx) = mpsc::channel::<Result<CoordinatorToClientDtlto, Status>>(256);
        let state = Arc::clone(&self.state);

        tokio::spawn(async move {
            let (tx, mut result_rx) = mpsc::unbounded_channel::<ThinLtoJobResult>();
            let mut result_tx = Some(tx);
            let mut pending_control: VecDeque<CoordinatorToClientDtlto> = VecDeque::new();
            let mut pending_result: Option<CoordinatorToClientDtlto> = None;
            let mut inbound_closed = false;
            let mut results_closed = false;
            let mut submitted = false;

            loop {
                if inbound_closed
                    && results_closed
                    && pending_result.is_none()
                    && pending_control.is_empty()
                {
                    break;
                }

                tokio::select! {
                    biased;
                    _ = out_tx.closed() => break,
                    reserve_res = out_tx.reserve(), if !pending_control.is_empty() => {
                        match reserve_res {
                            Ok(permit) => {
                                permit.send(Ok(pending_control.pop_front().expect("checked non-empty")));
                            }
                            Err(_) => break,
                        }
                    }
                    inbound_msg = inbound.next(), if !inbound_closed && pending_control.len() < CLIENT_DTLTO_MAX_PENDING_CONTROL => {
                        match inbound_msg {
                            Some(Ok(ClientDtltoToCoordinator { msg: Some(client_dtlto_to_coordinator::Msg::Submit(submit)) })) => {
                                if submitted {
                                    pending_control.push_back(CoordinatorToClientDtlto {
                                        msg: Some(coordinator_to_client_dtlto::Msg::BatchPlan(
                                            ClientDtltoBatchPlan {
                                                batch_id: String::new(),
                                                rejected_reason: "stream already submitted a batch".to_string(),
                                                upload_items: Vec::new(),
                                                cache_hit_count: 0,
                                                miss_job_count: 0,
                                            },
                                        )),
                                    });
                                    continue;
                                }
                                submitted = true;
                                let Some(tx) = result_tx.take() else {
                                    break;
                                };
                                let tx_for_batch = tx.clone();
                                let st = Arc::clone(&state);
                                let sid = client_session_id.clone();
                                let acc = access.clone();
                                let res = tokio::task::spawn_blocking(move || {
                                    st.submit_client_dtlto_batch(&sid, acc, tx_for_batch, submit)
                                })
                                .await;
                                let Ok((plan, hit_results)) = res else {
                                    guard.close_async().await;
                                    let _ = out_tx.send(Err(Status::internal("client DTLTO submit task failed"))).await;
                                    break;
                                };
                                pending_control.push_back(CoordinatorToClientDtlto {
                                    msg: Some(coordinator_to_client_dtlto::Msg::BatchPlan(plan)),
                                });
                                for hit in hit_results {
                                    let _ = tx.send(hit);
                                }
                                drop(tx);
                            }
                            Some(Ok(ClientDtltoToCoordinator { msg: Some(client_dtlto_to_coordinator::Msg::RequestUploadUrls(req)) })) => {
                                let st = Arc::clone(&state);
                                let sid = client_session_id.clone();
                                let res = tokio::task::spawn_blocking(move || {
                                    st.request_client_dtlto_upload_urls(&sid, req)
                                })
                                .await;
                                let Ok(urls_resp) = res else {
                                    guard.close_async().await;
                                    let _ = out_tx.send(Err(Status::internal("client DTLTO upload URL task failed"))).await;
                                    break;
                                };
                                pending_control.push_back(CoordinatorToClientDtlto {
                                    msg: Some(coordinator_to_client_dtlto::Msg::UploadUrls(urls_resp)),
                                });
                            }
                            Some(Ok(ClientDtltoToCoordinator { msg: Some(client_dtlto_to_coordinator::Msg::InputsReady(ready)) })) => {
                                let batch_id = ready.batch_id;
                                let st = Arc::clone(&state);
                                let sid = client_session_id.clone();
                                let bid = batch_id.clone();
                                let begin_res = tokio::task::spawn_blocking(move || {
                                    st.begin_verify_client_dtlto_s3_inputs(&sid, &bid)
                                })
                                .await;
                                let items = match begin_res {
                                    Ok(Ok(items)) => items,
                                    Ok(Err(reason)) => {
                                        guard.close_async().await;
                                        let _ = out_tx.send(Err(Status::failed_precondition(reason))).await;
                                        break;
                                    }
                                    Err(err) => {
                                        guard.close_async().await;
                                        let _ = out_tx.send(Err(Status::internal(format!("client DTLTO begin verify failed: {err}")))).await;
                                        break;
                                    }
                                };

                                let Some(s3) = state.s3_cas.clone() else {
                                    let reason = "S3 CAS not configured for client DTLTO".to_string();
                                    let st = Arc::clone(&state);
                                    let sid = client_session_id.clone();
                                    let bid = batch_id.clone();
                                    let r = reason.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        st.cancel_client_dtlto_batch(&sid, &bid, &r);
                                    })
                                    .await;
                                    guard.close_async().await;
                                    let _ = out_tx.send(Err(Status::failed_precondition(reason))).await;
                                    break;
                                };

                                let s3_verify = Arc::clone(&s3);
                                let items_verify = items.clone();
                                let verify_fut = async move {
                                    let sem = Arc::new(tokio::sync::Semaphore::new(
                                        CLIENT_DTLTO_MAX_CONCURRENT_S3_HEADS,
                                    ));
                                    let mut join_set = tokio::task::JoinSet::new();
                                    let mut head_err: Option<String> = None;
                                    for (item_id, s3_key, expected_compressed_bytes) in items_verify {
                                        while let Some(res) = join_set.try_join_next() {
                                            match res {
                                                Ok(Ok(())) => {}
                                                Ok(Err(e)) => {
                                                    head_err = Some(e);
                                                    break;
                                                }
                                                Err(e) => {
                                                    head_err = Some(format!(
                                                        "client DTLTO S3 HEAD task failed: {e}"
                                                    ));
                                                    break;
                                                }
                                            }
                                        }
                                        if head_err.is_some() {
                                            break;
                                        }
                                        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                                            head_err = Some(
                                                "client DTLTO S3 HEAD semaphore closed".to_string(),
                                            );
                                            break;
                                        };
                                        let s3_item = Arc::clone(&s3_verify);
                                        join_set.spawn(async move {
                                            let _permit = permit;
                                            match s3_item.head_key(&s3_key).await {
                                                Ok(Some(actual_len))
                                                    if actual_len == expected_compressed_bytes =>
                                                {
                                                    Ok(())
                                                }
                                                Ok(Some(actual_len)) => Err(format!(
                                                    "S3 transient item {item_id} ({s3_key}) length mismatch: expected {expected_compressed_bytes}, got {actual_len}"
                                                )),
                                                Ok(None) => Err(format!(
                                                    "S3 transient item {item_id} ({s3_key}) is missing"
                                                )),
                                                Err(err) => Err(format!(
                                                    "S3 HEAD failed for transient item {item_id} ({s3_key}): {err}"
                                                )),
                                            }
                                        });
                                    }
                                    if head_err.is_none() {
                                        while let Some(res) = join_set.join_next().await {
                                            match res {
                                                Ok(Ok(())) => {}
                                                Ok(Err(e)) => {
                                                    head_err = Some(e);
                                                    break;
                                                }
                                                Err(e) => {
                                                    head_err = Some(format!(
                                                        "client DTLTO S3 HEAD task failed: {e}"
                                                    ));
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    if head_err.is_some() {
                                        join_set.abort_all();
                                    }
                                    match head_err {
                                        Some(err) => Err(err),
                                        None => Ok(()),
                                    }
                                };

                                let head_res = tokio::select! {
                                    _ = out_tx.closed() => {
                                        let st = Arc::clone(&state);
                                        let sid = client_session_id.clone();
                                        let bid = batch_id.clone();
                                        let _ = tokio::task::spawn_blocking(move || {
                                            st.cancel_client_dtlto_batch(
                                                &sid,
                                                &bid,
                                                "client disconnected during S3 verification",
                                            );
                                        })
                                        .await;
                                        break;
                                    }
                                    res = verify_fut => res,
                                };

                                if let Err(reason) = head_res {
                                    let st = Arc::clone(&state);
                                    let sid = client_session_id.clone();
                                    let bid = batch_id.clone();
                                    let r = reason.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        st.cancel_client_dtlto_batch(&sid, &bid, &r);
                                    })
                                    .await;
                                    guard.close_async().await;
                                    let _ = out_tx.send(Err(Status::failed_precondition(reason))).await;
                                    break;
                                }

                                let mut presigned_gets = Vec::with_capacity(items.len());
                                let mut sign_err: Option<String> = None;
                                for (item_id, s3_key, _) in &items {
                                    match s3.presign_get_key(s3_key) {
                                        Ok(p) => presigned_gets.push((
                                            item_id.clone(),
                                            p.url,
                                            p.expires_at_unix_secs,
                                        )),
                                        Err(err) => {
                                            sign_err = Some(format!(
                                                "failed to presign client DTLTO S3 GET for {item_id}: {err}"
                                            ));
                                            break;
                                        }
                                    }
                                }
                                if let Some(reason) = sign_err {
                                    let st = Arc::clone(&state);
                                    let sid = client_session_id.clone();
                                    let bid = batch_id.clone();
                                    let r = reason.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        st.cancel_client_dtlto_batch(&sid, &bid, &r);
                                    })
                                    .await;
                                    guard.close_async().await;
                                    let _ = out_tx.send(Err(Status::failed_precondition(reason))).await;
                                    break;
                                }

                                let st = Arc::clone(&state);
                                let sid = client_session_id.clone();
                                let bid = batch_id.clone();
                                let fin_res = tokio::task::spawn_blocking(move || {
                                    st.finish_verify_client_dtlto_s3_inputs_and_start(
                                        &sid,
                                        &bid,
                                        presigned_gets,
                                    )
                                })
                                .await;
                                let fin_res = match fin_res {
                                    Ok(r) => r,
                                    Err(err) => Err(format!(
                                        "client DTLTO S3 finish task failed: {err}"
                                    )),
                                };
                                if let Err(reason) = fin_res {
                                    let st = Arc::clone(&state);
                                    let sid = client_session_id.clone();
                                    let bid = batch_id.clone();
                                    let r = reason.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        st.cancel_client_dtlto_batch(&sid, &bid, &r);
                                    })
                                    .await;
                                    guard.close_async().await;
                                    let _ = out_tx.send(Err(Status::failed_precondition(reason))).await;
                                    break;
                                }
                            }
                            Some(Ok(ClientDtltoToCoordinator { msg: Some(client_dtlto_to_coordinator::Msg::Cancel(cancel)) })) => {
                                let st = Arc::clone(&state);
                                let sid = client_session_id.clone();
                                let reason = if cancel.reason.is_empty() {
                                    "canceled by client".to_string()
                                } else {
                                    cancel.reason
                                };
                                let _ = tokio::task::spawn_blocking(move || {
                                    st.cancel_client_dtlto_batch(&sid, &cancel.batch_id, &reason);
                                })
                                .await;
                                break;
                            }
                            Some(Ok(ClientDtltoToCoordinator { msg: None })) => {}
                            Some(Err(_)) => break,
                            None => {
                                drop(result_tx.take());
                                inbound_closed = true;
                                let st = Arc::clone(&state);
                                let sid = client_session_id.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    st.cancel_client_dtlto_batch_if_unstarted(
                                        &sid,
                                        "client closed stream before inputs ready",
                                    );
                                })
                                .await;
                            }
                        }
                    }
                    reserve_res = out_tx.reserve(), if pending_result.is_some() => {
                        match reserve_res {
                            Ok(permit) => {
                                permit.send(Ok(pending_result.take().expect("checked is_some")));
                            }
                            Err(_) => break,
                        }
                    }
                    maybe_res = result_rx.recv(), if !results_closed && pending_result.is_none() => {
                        match maybe_res {
                            Some(res) => {
                                let converted = convert_dtlto_result_for_client(&state, res).await;
                                pending_result = Some(CoordinatorToClientDtlto {
                                    msg: Some(coordinator_to_client_dtlto::Msg::JobResult(converted)),
                                });
                            }
                            None => {
                                results_closed = true;
                            }
                        }
                    }
                }
            }

            guard.close_async().await;
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;
    use tonic::Code;
    use tonic::service::interceptor::InterceptedService;
    use tonic::transport::Endpoint;

    use super::*;
    use crate::config::{Config, SANDBOX_MODE_LINUX_NS};
    use crate::coordinator::auth::CreateTokenParams;
    use crate::coordinator::service::serve_coordinator_on_listener;
    use crate::proto::client_dtlto_service_client::ClientDtltoServiceClient;
    use crate::proto::worker_service_client::WorkerServiceClient;
    use crate::proto::{
        ClientDtltoInputsReady, ClientDtltoRequestUploadUrls, ClientDtltoSubmit,
        ClientDtltoToCoordinator, ClientDtltoUploadSize, DtltoClangBackend, DtltoInputSize,
        ThinLtoBackendDone, ThinLtoJobSpec, ToolchainInfo, WorkerRegister,
        client_dtlto_to_coordinator, coordinator_to_client_dtlto, coordinator_to_worker,
        worker_to_coordinator,
    };
    use crate::transport::{AuthTokenSecret, BearerAuthInterceptor};

    async fn read_http_request(
        sock: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            let n = sock.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&buf[..header_end]);
        let first_line = header_str.lines().next()?;
        let mut parts = first_line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?;
        let path = target.split('?').next()?.trim_start_matches('/').to_string();
        let content_len: usize = header_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = sock.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = buf[header_end..buf.len().min(header_end + content_len)].to_vec();
        Some((method, path, body))
    }

    #[tokio::test]
    async fn rejects_worker_and_admin_tokens_and_enforces_exact_head_length() {
        let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let head_len_override: Arc<Mutex<HashMap<String, u64>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let objects_srv = Arc::clone(&objects);
        let head_override_srv = Arc::clone(&head_len_override);

        let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s3_addr = s3_listener.local_addr().unwrap();
        let s3_handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = s3_listener.accept().await else {
                    break;
                };
                let objects_conn = Arc::clone(&objects_srv);
                let head_conn = Arc::clone(&head_override_srv);
                tokio::spawn(async move {
                    let Some((method, path, body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    match method.as_str() {
                        "PUT" => {
                            objects_conn.lock().unwrap().insert(path, body);
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        "HEAD" => {
                            let override_len = head_conn.lock().unwrap().get(&path).copied();
                            let stored_len = objects_conn
                                .lock()
                                .unwrap()
                                .get(&path)
                                .map(|b| b.len() as u64);
                            if let Some(len) = override_len.or(stored_len) {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            } else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        "GET" => {
                            let maybe_data = objects_conn.lock().unwrap().get(&path).cloned();
                            if let Some(data) = maybe_data {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = sock.write_all(hdr.as_bytes()).await;
                                let _ = sock.write_all(&data).await;
                            } else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        "DELETE" => {
                            objects_conn.lock().unwrap().remove(&path);
                            let _ = sock
                                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        _ => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(false);
        cfg.coordinator.s3_bucket = Some("test-bucket".to_string());
        cfg.coordinator.s3_region = "us-east-1".to_string();
        cfg.coordinator.s3_endpoint_url = Some(format!("http://{s3_addr}"));
        cfg.coordinator.s3_access_key_id = Some("AKIAIOSFODNN7EXAMPLE".to_string());
        cfg.coordinator.s3_secret_access_key = Some(
            AuthTokenSecret::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string()).unwrap(),
        );

        let state = CoordinatorState::open(&cfg).unwrap();
        let coord_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_addr = coord_listener.local_addr().unwrap();
        let srv_state = Arc::clone(&state);
        let coord_handle = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(coord_listener, srv_state).await;
        });
        let channel = Endpoint::from_shared(format!("http://{coord_addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();

        let store = state.auth_store.as_ref().unwrap();
        let worker_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "worker".to_string(),
            })
            .unwrap();
        let admin_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Admin,
                tenant_id: None,
                allowed_pools: Vec::new(),
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "admin".to_string(),
            })
            .unwrap();
        let tenant_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("tenant-a".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "tenant-a".to_string(),
            })
            .unwrap();

        let client_for = |secret: &AuthTokenSecret| {
            ClientDtltoServiceClient::new(InterceptedService::new(
                channel.clone(),
                BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap(),
            ))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        };

        // 1. Worker and Admin roles must be rejected with PermissionDenied.
        for bad_secret in [&worker_tok.plaintext_token, &admin_tok.plaintext_token] {
            let mut cli = client_for(bad_secret);
            let (_tx, rx) = mpsc::channel::<ClientDtltoToCoordinator>(4);
            let err = cli
                .run_client_dtlto_batch(ReceiverStream::new(rx))
                .await
                .unwrap_err();
            assert_eq!(err.code(), Code::PermissionDenied);
        }

        // 2. Mismatched S3 HEAD length cancels batch with FailedPrecondition.
        let mut tenant_cli = client_for(&tenant_tok.plaintext_token);
        let bc_miss = b"miss-bc-bytes".to_vec();
        let idx_miss = b"miss-idx-bytes".to_vec();
        let bc_miss_d = blake3::hash(&bc_miss).to_hex().to_string();
        let idx_miss_d = blake3::hash(&idx_miss).to_hex().to_string();
        {
            let (tx, rx) = mpsc::channel::<ClientDtltoToCoordinator>(8);
            let mut resp_rx = tenant_cli
                .run_client_dtlto_batch(ReceiverStream::new(rx))
                .await
                .unwrap()
                .into_inner();
            tx.send(ClientDtltoToCoordinator {
                msg: Some(client_dtlto_to_coordinator::Msg::Submit(ClientDtltoSubmit {
                    llvm_major: 22,
                    target_triple: "x86_64-unknown-linux-gnu".to_string(),
                    common_backend_args: vec!["-O2".to_string()],
                    jobs: vec![ThinLtoJobSpec {
                        job_index: 0,
                        primary_bc_name: format!("{bc_miss_d}.0.bc"),
                        primary_bc_digest: bc_miss_d.clone(),
                        index_bc_name: format!("{idx_miss_d}.0.thinlto.bc"),
                        index_bc_digest: idx_miss_d.clone(),
                        imports: Vec::new(),
                        primary_bc_raw_size: bc_miss.len() as u64,
                        cluster_affinity_digest: String::new(),
                        dwo_file_name: String::new(),
                        canonical_index_digest: String::new(),
                    }],
                    input_sizes: vec![
                        DtltoInputSize {
                            digest: bc_miss_d.clone(),
                            raw_size: bc_miss.len() as u64,
                        },
                        DtltoInputSize {
                            digest: idx_miss_d.clone(),
                            raw_size: idx_miss.len() as u64,
                        },
                    ],
                })),
            })
            .await
            .unwrap();

            let plan = match tokio::time::timeout(Duration::from_secs(5), resp_rx.message())
                .await
                .expect("step 2 BatchPlan timed out")
                .unwrap()
                .unwrap()
                .msg
                .unwrap()
            {
                coordinator_to_client_dtlto::Msg::BatchPlan(p) => p,
                other => panic!("expected BatchPlan, got {other:?}"),
            };
            assert!(plan.rejected_reason.is_empty());
            assert_eq!(plan.upload_items.len(), 1);
            let item_id = plan.upload_items[0].item_id.clone();

            tx.send(ClientDtltoToCoordinator {
                msg: Some(client_dtlto_to_coordinator::Msg::RequestUploadUrls(
                    ClientDtltoRequestUploadUrls {
                        batch_id: plan.batch_id.clone(),
                        items: vec![ClientDtltoUploadSize {
                            item_id: item_id.clone(),
                            compressed_bytes: 64,
                        }],
                    },
                )),
            })
            .await
            .unwrap();
            let urls = match tokio::time::timeout(Duration::from_secs(5), resp_rx.message())
                .await
                .expect("step 2 UploadUrls timed out")
                .unwrap()
                .unwrap()
                .msg
                .unwrap()
            {
                coordinator_to_client_dtlto::Msg::UploadUrls(u) => u,
                other => panic!("expected UploadUrls, got {other:?}"),
            };
            assert!(urls.rejected_reason.is_empty());

            // Extract S3 path and override HEAD length to 63 (mismatching signed 64).
            let put_url = &urls.urls[0].presigned_put_url;
            let url_path = put_url
                .split(&format!("http://{s3_addr}/"))
                .nth(1)
                .unwrap()
                .split('?')
                .next()
                .unwrap()
                .to_string();
            head_len_override.lock().unwrap().insert(url_path, 63);

            tx.send(ClientDtltoToCoordinator {
                msg: Some(client_dtlto_to_coordinator::Msg::InputsReady(
                    ClientDtltoInputsReady {
                        batch_id: plan.batch_id.clone(),
                    },
                )),
            })
            .await
            .unwrap();

            let err = tokio::time::timeout(Duration::from_secs(5), resp_rx.message())
                .await
                .expect("step 2 FailedPrecondition timed out")
                .unwrap_err();
            assert_eq!(err.code(), Code::FailedPrecondition);
            assert!(err.message().contains("length mismatch"));
            drop(tx);
        }
        head_len_override.lock().unwrap().clear();

        // 3. Register a peer worker and test:
        //    - local-only CAS .o hits (>512 KiB) via obj_zstd_inline
        //    - S3-resident CAS .o hits via obj_presigned_get_url
        //    - 2,500 cache hits do not deadlock RequestUploadUrls
        //    - 1 miss job executes on peer worker
        let mut worker_cli = WorkerServiceClient::new(InterceptedService::new(
            channel.clone(),
            BearerAuthInterceptor::from_optional_token(Some(&worker_tok.plaintext_token)).unwrap(),
        ));
        let (w_tx, w_rx) = mpsc::channel(64);
        w_tx.send(crate::proto::WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "w-m6b-peer".to_string(),
                tenant_pool: "default".to_string(),
                sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![ToolchainInfo {
                    rustc_release: "1.99.0-nightly".to_string(),
                    commit_hash: "abcdef1234567890".to_string(),
                    commit_date: "2026-11-03".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    llvm_version: "22.0".to_string(),
                    target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                    cgu_sharding_supported: true,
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
                    supports_fast_rmeta: false,
                }],
                dtlto_clang_backends: vec![DtltoClangBackend {
                    llvm_major: 22,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                }],
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let mut w_stream = worker_cli
            .worker_session(ReceiverStream::new(w_rx))
            .await
            .unwrap()
            .into_inner();
        let _registered = tokio::time::timeout(Duration::from_secs(5), w_stream.message())
            .await
            .expect("worker Registered timed out")
            .unwrap()
            .unwrap();

        let vis = state.cas_visibility.as_ref().unwrap();
        let s3 = state.s3_cas.as_ref().unwrap();

        // Local-only CAS .o (>512 KiB).
        let local_obj = vec![0xA5u8; 600 * 1024];
        let (local_obj_digest, pin_local) = state
            .cas
            .put_bytes_and_pin(None, false, &local_obj, Duration::ZERO)
            .unwrap();
        drop(pin_local);
        vis.record_dtlto_blob("tenant-a", &local_obj_digest, local_obj.len() as u64)
            .unwrap();

        // S3-resident CAS .o.
        let s3_obj = b"\x7fELF-s3-cached-object".to_vec();
        let s3_obj_digest = blake3::hash(&s3_obj).to_hex().to_string();
        let s3_obj_zst = zstd::bulk::compress(&s3_obj, 1).unwrap();
        s3.record_uploaded(&s3_obj_digest, s3_obj.len() as u64, s3_obj_zst.len() as u64)
            .unwrap();
        vis.record_dtlto_blob("tenant-a", &s3_obj_digest, s3_obj.len() as u64)
            .unwrap();

        let hit_bc_a = blake3::hash(b"hit-bc-a").to_hex().to_string();
        let hit_idx_a = blake3::hash(b"hit-idx-a").to_hex().to_string();
        let hit_bc_b = blake3::hash(b"hit-bc-b").to_hex().to_string();
        let hit_idx_b = blake3::hash(b"hit-idx-b").to_hex().to_string();
        let args = vec!["-O2".to_string()];

        let hit_spec_a = ThinLtoJobSpec {
            job_index: 0,
            primary_bc_name: "hit_a.bc".to_string(),
            primary_bc_digest: hit_bc_a.clone(),
            index_bc_name: "hit_a.thinlto.bc".to_string(),
            index_bc_digest: hit_idx_a.clone(),
            imports: Vec::new(),
            primary_bc_raw_size: 128,
            cluster_affinity_digest: String::new(),
            dwo_file_name: String::new(),
            canonical_index_digest: String::new(),
        };
        let hit_spec_b = ThinLtoJobSpec {
            job_index: 1,
            primary_bc_name: "hit_b.bc".to_string(),
            primary_bc_digest: hit_bc_b.clone(),
            index_bc_name: "hit_b.thinlto.bc".to_string(),
            index_bc_digest: hit_idx_b.clone(),
            imports: Vec::new(),
            primary_bc_raw_size: 128,
            cluster_affinity_digest: String::new(),
            dwo_file_name: String::new(),
            canonical_index_digest: String::new(),
        };
        let ka = crate::dtlto_validate::compute_dtlto_object_cache_key(
            "tenant-a",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &hit_spec_a,
        )
        .unwrap();
        let kb = crate::dtlto_validate::compute_dtlto_object_cache_key(
            "tenant-a",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &hit_spec_b,
        )
        .unwrap();
        state
            .action_cache
            .put_dtlto_object(
                "tenant-a",
                &ka,
                &local_obj_digest,
                local_obj.len() as u64,
                None,
                1000,
                100_000_000,
            )
            .unwrap();
        state
            .action_cache
            .put_dtlto_object(
                "tenant-a",
                &kb,
                &s3_obj_digest,
                s3_obj.len() as u64,
                None,
                1000,
                100_000_000,
            )
            .unwrap();

        let mut many_jobs = Vec::with_capacity(2501);
        for i in 0..2500u32 {
            let mut spec = if i % 10 == 0 {
                hit_spec_a.clone()
            } else {
                hit_spec_b.clone()
            };
            spec.job_index = i;
            many_jobs.push(spec);
        }
        many_jobs.push(ThinLtoJobSpec {
            job_index: 2500,
            primary_bc_name: format!("{bc_miss_d}.2500.bc"),
            primary_bc_digest: bc_miss_d.clone(),
            index_bc_name: format!("{idx_miss_d}.2500.thinlto.bc"),
            index_bc_digest: idx_miss_d.clone(),
            imports: Vec::new(),
            primary_bc_raw_size: bc_miss.len() as u64,
            cluster_affinity_digest: String::new(),
            dwo_file_name: String::new(),
            canonical_index_digest: String::new(),
        });

        let (tx, rx) = mpsc::channel::<ClientDtltoToCoordinator>(8);
        let mut resp_rx = tenant_cli
            .run_client_dtlto_batch(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        tx.send(ClientDtltoToCoordinator {
            msg: Some(client_dtlto_to_coordinator::Msg::Submit(ClientDtltoSubmit {
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: args,
                jobs: many_jobs,
                input_sizes: vec![
                    DtltoInputSize {
                        digest: hit_bc_a,
                        raw_size: 128,
                    },
                    DtltoInputSize {
                        digest: hit_idx_a,
                        raw_size: 64,
                    },
                    DtltoInputSize {
                        digest: hit_bc_b,
                        raw_size: 128,
                    },
                    DtltoInputSize {
                        digest: hit_idx_b,
                        raw_size: 64,
                    },
                    DtltoInputSize {
                        digest: bc_miss_d,
                        raw_size: bc_miss.len() as u64,
                    },
                    DtltoInputSize {
                        digest: idx_miss_d,
                        raw_size: idx_miss.len() as u64,
                    },
                ],
            })),
        })
        .await
        .unwrap();

        let plan = match tokio::time::timeout(Duration::from_secs(5), resp_rx.message())
            .await
            .expect("step 3 BatchPlan timed out")
            .unwrap()
            .unwrap()
            .msg
            .unwrap()
        {
            coordinator_to_client_dtlto::Msg::BatchPlan(p) => p,
            other => panic!("expected BatchPlan, got {other:?}"),
        };
        assert!(plan.rejected_reason.is_empty());
        assert_eq!(plan.cache_hit_count, 2500);
        assert_eq!(plan.miss_job_count, 1);
        assert_eq!(plan.upload_items.len(), 1);

        // Give the server select! loop a moment to fill out_tx with hit JobResults before sending RequestUploadUrls.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let upload_body = zstd::bulk::compress(b"packed-miss-inputs", 1).unwrap();
        tx.send(ClientDtltoToCoordinator {
            msg: Some(client_dtlto_to_coordinator::Msg::RequestUploadUrls(
                ClientDtltoRequestUploadUrls {
                    batch_id: plan.batch_id.clone(),
                    items: vec![ClientDtltoUploadSize {
                        item_id: plan.upload_items[0].item_id.clone(),
                        compressed_bytes: upload_body.len() as u64,
                    }],
                },
            )),
        })
        .await
        .unwrap();

        // Drain JobResults as they arrive until UploadUrls comes through (verifying no deadlock!).
        let mut received_results: Vec<ClientDtltoJobResult> = Vec::with_capacity(2501);
        let urls = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match resp_rx.message().await.unwrap().unwrap().msg.unwrap() {
                    coordinator_to_client_dtlto::Msg::UploadUrls(u) => break u,
                    coordinator_to_client_dtlto::Msg::JobResult(r) => received_results.push(r),
                    other => panic!("unexpected message while waiting for UploadUrls: {other:?}"),
                }
            }
        })
        .await
        .expect("thousands of cache hits must not deadlock RequestUploadUrls");
        assert!(urls.rejected_reason.is_empty());

        let put_resp = tokio::time::timeout(
            Duration::from_secs(5),
            reqwest::Client::new()
                .put(&urls.urls[0].presigned_put_url)
                .body(upload_body)
                .send(),
        )
        .await
        .expect("step 3 S3 PUT timed out")
        .unwrap();
        assert!(put_resp.status().is_success());

        tx.send(ClientDtltoToCoordinator {
            msg: Some(client_dtlto_to_coordinator::Msg::InputsReady(
                ClientDtltoInputsReady {
                    batch_id: plan.batch_id.clone(),
                },
            )),
        })
        .await
        .unwrap();

        // Peer receives miss task 2500 and completes it inline.
        let task = loop {
            match tokio::time::timeout(Duration::from_secs(5), w_stream.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .msg
                .unwrap()
            {
                coordinator_to_worker::Msg::ThinLtoBackendTask(t) => break t,
                _ => continue,
            }
        };
        let miss_obj = b"\x7fELF-miss-2500".to_vec();
        let miss_obj_digest = blake3::hash(&miss_obj).to_hex().to_string();
        let miss_obj_zst = zstd::bulk::compress(&miss_obj, 1).unwrap();
        w_tx.send(crate::proto::WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBackendDone(
                ThinLtoBackendDone {
                    task_id: task.task_id,
                    batch_id: task.batch_id,
                    parent_job_id: task.parent_job_id,
                    job_index: task.job_index,
                    ok: true,
                    obj_digest: miss_obj_digest.clone(),
                    obj_raw_size: miss_obj.len() as u64,
                    obj_zstd_inline: miss_obj_zst,
                    error: String::new(),
                    duration_ms: 3,
                    oom_killed: false,
                    oom_limit_bytes: 0,
                    obj_is_transient_s3: false,
                    dwo_digest: String::new(),
                    dwo_raw_size: 0,
                },
            )),
        })
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            while received_results.len() < 2501 {
                match resp_rx.message().await.unwrap().unwrap().msg.unwrap() {
                    coordinator_to_client_dtlto::Msg::JobResult(r) => received_results.push(r),
                    other => panic!("expected JobResult, got {other:?}"),
                }
            }
        })
        .await
        .expect("must receive all 2501 JobResults");

        // Close client outbound stream (EOF) -> server closes session cleanly and response stream reaches EOF.
        drop(tx);
        let eof = tokio::time::timeout(Duration::from_secs(5), resp_rx.message())
            .await
            .unwrap()
            .unwrap();
        assert!(eof.is_none());

        let mut local_hit_seen = false;
        let mut s3_hit_seen = false;
        let mut miss_seen = false;
        for r in received_results {
            assert!(!r.compile_locally, "unexpected local fallback: {}", r.error);
            if r.job_index == 2500 {
                assert!(!r.from_cache);
                assert_eq!(r.obj_digest, miss_obj_digest);
                assert!(!r.obj_zstd_inline.is_empty());
                miss_seen = true;
            } else if r.job_index % 10 == 0 {
                assert!(r.from_cache);
                assert_eq!(r.obj_digest, local_obj_digest);
                assert!(
                    !r.obj_zstd_inline.is_empty(),
                    "local-only CAS .o (>512 KiB) must deliver via obj_zstd_inline"
                );
                assert!(r.obj_presigned_get_url.is_empty());
                let decoded = zstd::bulk::decompress(&r.obj_zstd_inline, local_obj.len()).unwrap();
                assert_eq!(decoded, local_obj);
                local_hit_seen = true;
            } else {
                assert!(r.from_cache);
                assert_eq!(r.obj_digest, s3_obj_digest);
                assert!(r.obj_zstd_inline.is_empty());
                assert!(
                    !r.obj_presigned_get_url.is_empty(),
                    "S3-resident .o hit must deliver via obj_presigned_get_url"
                );
                s3_hit_seen = true;
            }
        }
        assert!(local_hit_seen && s3_hit_seen && miss_seen);

        drop(w_tx);
        coord_handle.abort();
        s3_handle.abort();
    }

    #[tokio::test]
    async fn half_closing_inbound_after_submit_with_misses_frees_session_and_exits() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(false);
        cfg.coordinator.max_client_dtlto_streams_per_tenant = 1;
        cfg.coordinator.s3_bucket = Some("test-bucket".to_string());
        cfg.coordinator.s3_region = "us-east-1".to_string();
        cfg.coordinator.s3_endpoint_url = Some("http://127.0.0.1:1".to_string());
        cfg.coordinator.s3_access_key_id = Some("AKIAIOSFODNN7EXAMPLE".to_string());
        cfg.coordinator.s3_secret_access_key = Some(
            AuthTokenSecret::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string()).unwrap(),
        );

        let state = CoordinatorState::open(&cfg).unwrap();
        let coord_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_addr = coord_listener.local_addr().unwrap();
        let srv_state = Arc::clone(&state);
        let coord_handle = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(coord_listener, srv_state).await;
        });
        let channel = Endpoint::from_shared(format!("http://{coord_addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();

        let tenant_tok = state
            .auth_store
            .as_ref()
            .unwrap()
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("tenant-eof".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "tenant-eof".to_string(),
            })
            .unwrap();

        let mut client = ClientDtltoServiceClient::new(InterceptedService::new(
            channel,
            BearerAuthInterceptor::from_optional_token(Some(&tenant_tok.plaintext_token)).unwrap(),
        ));

        let bc_bytes = b"eof-miss-bc".to_vec();
        let idx_bytes = b"eof-miss-idx".to_vec();
        let bc_d = blake3::hash(&bc_bytes).to_hex().to_string();
        let idx_d = blake3::hash(&idx_bytes).to_hex().to_string();
        let submit_msg = ClientDtltoToCoordinator {
            msg: Some(client_dtlto_to_coordinator::Msg::Submit(ClientDtltoSubmit {
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: vec!["-O2".to_string()],
                jobs: vec![ThinLtoJobSpec {
                    job_index: 0,
                    primary_bc_name: format!("{bc_d}.0.bc"),
                    primary_bc_digest: bc_d.clone(),
                    index_bc_name: format!("{idx_d}.0.thinlto.bc"),
                    index_bc_digest: idx_d.clone(),
                    imports: Vec::new(),
                    primary_bc_raw_size: bc_bytes.len() as u64,
                    cluster_affinity_digest: String::new(),
                    dwo_file_name: String::new(),
                    canonical_index_digest: String::new(),
                }],
                input_sizes: vec![
                    DtltoInputSize {
                        digest: bc_d,
                        raw_size: bc_bytes.len() as u64,
                    },
                    DtltoInputSize {
                        digest: idx_d,
                        raw_size: idx_bytes.len() as u64,
                    },
                ],
            })),
        };

        let (tx1, rx1) = mpsc::channel::<ClientDtltoToCoordinator>(4);
        let mut resp_rx1 = client
            .run_client_dtlto_batch(ReceiverStream::new(rx1))
            .await
            .unwrap()
            .into_inner();
        tx1.send(submit_msg.clone()).await.unwrap();
        let plan1 = match tokio::time::timeout(Duration::from_secs(5), resp_rx1.message())
            .await
            .expect("first BatchPlan timed out")
            .unwrap()
            .unwrap()
            .msg
            .unwrap()
        {
            coordinator_to_client_dtlto::Msg::BatchPlan(p) => p,
            other => panic!("expected BatchPlan, got {other:?}"),
        };
        assert!(plan1.rejected_reason.is_empty());
        assert_eq!(plan1.miss_job_count, 1);

        // Half-close inbound right after Submit (with misses): server must cancel the unstarted
        // batch, close the response stream with EOF, and immediately free the session slot.
        drop(tx1);
        let eof = tokio::time::timeout(Duration::from_secs(5), resp_rx1.message())
            .await
            .expect("response stream did not reach EOF after inbound half-close")
            .unwrap();
        assert!(eof.is_none());

        // With max_client_dtlto_streams_per_tenant = 1, opening a second stream immediately succeeds.
        let (tx2, rx2) = mpsc::channel::<ClientDtltoToCoordinator>(4);
        let mut resp_rx2 = client
            .run_client_dtlto_batch(ReceiverStream::new(rx2))
            .await
            .expect("second stream must succeed because first ClientDtltoSession slot was freed")
            .into_inner();
        tx2.send(submit_msg).await.unwrap();
        let plan2 = match tokio::time::timeout(Duration::from_secs(5), resp_rx2.message())
            .await
            .expect("second BatchPlan timed out")
            .unwrap()
            .unwrap()
            .msg
            .unwrap()
        {
            coordinator_to_client_dtlto::Msg::BatchPlan(p) => p,
            other => panic!("expected BatchPlan, got {other:?}"),
        };
        assert!(plan2.rejected_reason.is_empty());
        drop(tx2);
        let eof2 = tokio::time::timeout(Duration::from_secs(5), resp_rx2.message())
            .await
            .expect("second stream did not reach EOF")
            .unwrap();
        assert!(eof2.is_none());

        coord_handle.abort();
    }
}
