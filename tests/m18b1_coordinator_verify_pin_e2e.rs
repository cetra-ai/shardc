#![cfg(unix)]

use std::net::SocketAddr;
use std::sync::Arc;

use shardc::cas::encode_blob_chunks;
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    MAX_GRPC_MESSAGE_BYTES, PurgeTenantCacheRequest, RenewSessionLeaseRequest,
    SetTenantSuspendedRequest, UpdateTenantQuotasRequest, VerifyAndPinOutputsRequest,
};
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::version::CLIENT_VERSION_HEADER;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tonic::metadata::MetadataValue;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request};

type AuthedChannel = InterceptedService<Channel, BearerAuthInterceptor>;

struct MultiTenantCoord {
    _dir: TempDir,
    state: Arc<CoordinatorState>,
    channel: Channel,
    server_task: JoinHandle<()>,
}

impl Drop for MultiTenantCoord {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

impl MultiTenantCoord {
    async fn start(configure: impl FnOnce(&mut Config)) -> Self {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(false);
        cfg.coordinator.enable_bitcode_sharding = false;
        configure(&mut cfg);

        let state = CoordinatorState::open(&cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });
        let channel = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();

        Self {
            _dir: dir,
            state,
            channel,
            server_task,
        }
    }

    fn authed(&self, secret: &AuthTokenSecret) -> AuthedChannel {
        InterceptedService::new(
            self.channel.clone(),
            BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap(),
        )
    }

    fn admin_client(&self, secret: &AuthTokenSecret) -> AdminServiceClient<AuthedChannel> {
        AdminServiceClient::new(self.authed(secret))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn cas_client(&self, secret: &AuthTokenSecret) -> CasServiceClient<AuthedChannel> {
        CasServiceClient::new(self.authed(secret))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn exec_client(&self, secret: &AuthTokenSecret) -> ExecutionServiceClient<AuthedChannel> {
        ExecutionServiceClient::new(self.authed(secret))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

async fn upload_cas_blob(
    cas: &mut CasServiceClient<AuthedChannel>,
    session_id: &str,
    data: &[u8],
) -> String {
    let digest = blake3::hash(data).to_hex().to_string();
    let mut chunks = encode_blob_chunks(&digest, data).unwrap();
    if !session_id.is_empty() && !chunks.is_empty() {
        chunks[0].session_id = session_id.to_string();
    }
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
    digest
}

fn with_client_version<T>(inner: T, ver: &'static str) -> Request<T> {
    let mut req = Request::new(inner);
    req.metadata_mut()
        .insert(CLIENT_VERSION_HEADER, MetadataValue::from_static(ver));
    req
}

#[tokio::test]
async fn m18b1_verify_and_pin_lifecycle_purge_epoch_and_auth_guards() {
    let coord = MultiTenantCoord::start(|cfg| {
        cfg.coordinator.max_cached_binary_bytes = 64 * 1024 * 1024;
        cfg.coordinator.min_client_version = Some("0.3.6".to_string());
    })
    .await;
    let store = coord.state.auth_store.as_ref().unwrap();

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
    let tenant_a_tok = store
        .create_token(CreateTokenParams {
            role: AuthRole::Tenant,
            tenant_id: Some("tenant_a".to_string()),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: Some(TenantQuotas::starter()),
            expires_at_unix_secs: None,
            label: "tenant-a".to_string(),
        })
        .unwrap();
    let tenant_b_tok = store
        .create_token(CreateTokenParams {
            role: AuthRole::Tenant,
            tenant_id: Some("tenant_b".to_string()),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: Some(TenantQuotas::starter()),
            expires_at_unix_secs: None,
            label: "tenant-b".to_string(),
        })
        .unwrap();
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

    let mut admin = coord.admin_client(&admin_tok.plaintext_token);
    let mut cas_a = coord.cas_client(&tenant_a_tok.plaintext_token);
    let mut cas_b = coord.cas_client(&tenant_b_tok.plaintext_token);
    let mut exec_a = coord.exec_client(&tenant_a_tok.plaintext_token);
    let mut exec_b = coord.exec_client(&tenant_b_tok.plaintext_token);
    let mut exec_worker = coord.exec_client(&worker_tok.plaintext_token);

    // Worker role is rejected with PermissionDenied.
    let role_err = exec_worker
        .verify_and_pin_outputs(VerifyAndPinOutputsRequest {
            session_id: "sess-w".to_string(),
            known_cache_epoch: String::new(),
            digests: Vec::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(role_err.code(), Code::PermissionDenied);

    // 1. Cold VerifyAndPinOutputs(digests=[]) creates lease and returns E1 + cap.
    let boot_a = exec_a
        .verify_and_pin_outputs(with_client_version(
            VerifyAndPinOutputsRequest {
                session_id: "sess-a".to_string(),
                known_cache_epoch: String::new(),
                digests: Vec::new(),
            },
            "0.3.6",
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(boot_a.lease_created);
    assert!(!boot_a.epoch_mismatch);
    assert!(!boot_a.cache_epoch.is_empty());
    assert!(boot_a.ttl_secs > 0);
    assert_eq!(boot_a.max_cached_binary_bytes, 64 * 1024 * 1024);
    let epoch_a1 = boot_a.cache_epoch.clone();

    let boot_b = exec_b
        .verify_and_pin_outputs(with_client_version(
            VerifyAndPinOutputsRequest {
                session_id: "sess-b".to_string(),
                known_cache_epoch: String::new(),
                digests: Vec::new(),
            },
            "0.3.6",
        ))
        .await
        .unwrap()
        .into_inner();
    let epoch_b1 = boot_b.cache_epoch.clone();
    assert_ne!(epoch_a1, epoch_b1);

    // 2. Upload blobs for tenant_a and tenant_b (without session pinning so VerifyAndPinOutputs
    //    pins a1 fresh). Verify cross-tenant isolation: b1 and missing_d appear in missing_digests.
    let a1 = upload_cas_blob(&mut cas_a, "", b"tenant-a-output-1").await;
    let b1 = upload_cas_blob(&mut cas_b, "", b"tenant-b-output-1").await;
    let missing_d = blake3::hash(b"never-uploaded").to_hex().to_string();

    let pin_a = exec_a
        .verify_and_pin_outputs(with_client_version(
            VerifyAndPinOutputsRequest {
                session_id: "sess-a".to_string(),
                known_cache_epoch: epoch_a1.clone(),
                digests: vec![a1.clone(), b1.clone(), missing_d.clone()],
            },
            "0.3.6",
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(!pin_a.lease_created);
    assert!(!pin_a.epoch_mismatch);
    assert_eq!(pin_a.cache_epoch, epoch_a1);
    assert_eq!(pin_a.pinned_count, 1);
    assert_eq!(pin_a.missing_digests, vec![b1, missing_d]);
    assert!(pin_a.unpinned_digests.is_empty());

    // 3. Admin runs PurgeTenantCache("tenant_a") -> tenant_a's epoch rotates (epoch_mismatch = true),
    //    while tenant_b's epoch is unaffected.
    admin
        .purge_tenant_cache(PurgeTenantCacheRequest {
            tenant_id: "tenant_a".to_string(),
        })
        .await
        .unwrap();

    let after_purge_a = exec_a
        .verify_and_pin_outputs(with_client_version(
            VerifyAndPinOutputsRequest {
                session_id: "sess-a".to_string(),
                known_cache_epoch: epoch_a1.clone(),
                digests: vec![a1.clone()],
            },
            "0.3.6",
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(after_purge_a.epoch_mismatch);
    assert_ne!(after_purge_a.cache_epoch, epoch_a1);
    assert_eq!(after_purge_a.pinned_count, 0);
    assert!(after_purge_a.ttl_secs > 0);
    assert!(after_purge_a.missing_digests.is_empty());
    assert!(after_purge_a.unpinned_digests.is_empty());

    let after_purge_b = exec_b
        .verify_and_pin_outputs(with_client_version(
            VerifyAndPinOutputsRequest {
                session_id: "sess-b".to_string(),
                known_cache_epoch: epoch_b1.clone(),
                digests: Vec::new(),
            },
            "0.3.6",
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(!after_purge_b.epoch_mismatch);
    assert_eq!(after_purge_b.cache_epoch, epoch_b1);

    // 4. Suspend tenant_a -> VerifyAndPinOutputs returns PermissionDenied;
    //    after unsuspend, RenewSessionLease returns lease_created = true.
    admin
        .set_tenant_suspended(SetTenantSuspendedRequest {
            tenant_id: "tenant_a".to_string(),
            suspended: true,
        })
        .await
        .unwrap();

    let susp_err = exec_a
        .verify_and_pin_outputs(with_client_version(
            VerifyAndPinOutputsRequest {
                session_id: "sess-a".to_string(),
                known_cache_epoch: after_purge_a.cache_epoch.clone(),
                digests: Vec::new(),
            },
            "0.3.6",
        ))
        .await
        .unwrap_err();
    assert_eq!(susp_err.code(), Code::PermissionDenied);

    admin
        .set_tenant_suspended(SetTenantSuspendedRequest {
            tenant_id: "tenant_a".to_string(),
            suspended: false,
        })
        .await
        .unwrap();

    let renew_after_unsuspend = cas_a
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-a".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(renew_after_unsuspend.lease_created);
    assert!(renew_after_unsuspend.ttl_secs > 0);

    // 5. Min client version header check (FailedPrecondition) and expired trial (ResourceExhausted).
    //    Use a raw Channel client (without BearerAuthInterceptor, which injects CARGO_PKG_VERSION)
    //    to verify missing and older x-shardc-client-version headers are rejected.
    let mut raw_exec_a = ExecutionServiceClient::new(coord.channel.clone());
    let bearer_a = MetadataValue::try_from(format!(
        "Bearer {}",
        tenant_a_tok.plaintext_token.as_str()
    ))
    .unwrap();

    let mut missing_ver_req = Request::new(VerifyAndPinOutputsRequest {
        session_id: "sess-a".to_string(),
        known_cache_epoch: String::new(),
        digests: Vec::new(),
    });
    missing_ver_req
        .metadata_mut()
        .insert("authorization", bearer_a.clone());
    let missing_ver_err = raw_exec_a
        .verify_and_pin_outputs(missing_ver_req)
        .await
        .unwrap_err();
    assert_eq!(missing_ver_err.code(), Code::FailedPrecondition);

    let mut old_ver_req = Request::new(VerifyAndPinOutputsRequest {
        session_id: "sess-a".to_string(),
        known_cache_epoch: String::new(),
        digests: Vec::new(),
    });
    old_ver_req.metadata_mut().insert("authorization", bearer_a);
    old_ver_req
        .metadata_mut()
        .insert(CLIENT_VERSION_HEADER, MetadataValue::from_static("0.3.5"));
    let old_ver_err = raw_exec_a
        .verify_and_pin_outputs(old_ver_req)
        .await
        .unwrap_err();
    assert_eq!(old_ver_err.code(), Code::FailedPrecondition);

    let mut expired_quotas = TenantQuotas::starter();
    expired_quotas.trial_expires_at_unix_secs = Some(1);
    admin
        .update_tenant_quotas(UpdateTenantQuotasRequest {
            tenant_id: "tenant_a".to_string(),
            quotas: Some(expired_quotas.to_proto()),
        })
        .await
        .unwrap();

    let trial_err = exec_a
        .verify_and_pin_outputs(with_client_version(
            VerifyAndPinOutputsRequest {
                session_id: "sess-a".to_string(),
                known_cache_epoch: String::new(),
                digests: Vec::new(),
            },
            "0.3.6",
        ))
        .await
        .unwrap_err();
    assert_eq!(trial_err.code(), Code::ResourceExhausted);
}

#[tokio::test]
async fn m18b1_verify_and_pin_speculative_cap_and_warm_zero_cost() {
    let coord = MultiTenantCoord::start(|_| {}).await;
    let store = coord.state.auth_store.as_ref().unwrap();

    // Tight per-tenant max_session_pin_bytes = 2_000 -> 50% speculative ceiling = 1_000 bytes.
    let mut quotas = TenantQuotas::starter();
    quotas.max_session_pin_bytes = 2_000;
    let tenant_tok = store
        .create_token(CreateTokenParams {
            role: AuthRole::Tenant,
            tenant_id: Some("acme".to_string()),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: Some(quotas),
            expires_at_unix_secs: None,
            label: "acme-tight".to_string(),
        })
        .unwrap();

    let mut cas = coord.cas_client(&tenant_tok.plaintext_token);
    let mut exec = coord.exec_client(&tenant_tok.plaintext_token);

    // 1. Bootstrap session "sess-cap" and upload:
    //    - blob1 (700 B) NOT pinned yet
    //    - blob2 (700 B) NOT pinned yet
    //    - blob3 (600 B) ALREADY pinned in "sess-cap" via UploadBlob(session_id="sess-cap")
    let boot = exec
        .verify_and_pin_outputs(VerifyAndPinOutputsRequest {
            session_id: "sess-cap".to_string(),
            known_cache_epoch: String::new(),
            digests: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(boot.lease_created);

    let blob1 = upload_cas_blob(&mut cas, "", &vec![0x11u8; 700]).await;
    let blob2 = upload_cas_blob(&mut cas, "", &vec![0x22u8; 700]).await;
    let blob3 = upload_cas_blob(&mut cas, "sess-cap", &vec![0x33u8; 600]).await;
    assert_eq!(coord.state.session_lease_pinned_bytes_in("acme"), 600);

    // 2. Verify [blob3 (warm 600 B), blob1 (new 700 B), blob2 (new 700 B)]:
    //    - blob3: already in session -> pinned_count += 1 (0 marginal bytes)
    //    - blob1: 600 + 700 = 1300 > 1000 (50% of 2000)! So blob1 AND blob2 go to unpinned_digests.
    let res1 = exec
        .verify_and_pin_outputs(VerifyAndPinOutputsRequest {
            session_id: "sess-cap".to_string(),
            known_cache_epoch: boot.cache_epoch.clone(),
            digests: vec![blob3.clone(), blob1.clone(), blob2.clone()],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!res1.lease_created);
    assert!(!res1.epoch_mismatch);
    assert_eq!(res1.pinned_count, 1);
    assert!(res1.missing_digests.is_empty());
    assert_eq!(res1.unpinned_digests, vec![blob1.clone(), blob2.clone()]);

    // 3. Also pin blob1 directly into "sess-cap" (600 + 700 = 1300 > 1000 speculative cap, <= 2000 hard cap),
    //    and verify warm digests already in session stay counted in pinned_count while new blob2
    //    is placed in unpinned_digests (not missing_digests).
    let blob1_warm = upload_cas_blob(&mut cas, "sess-cap", &vec![0x11u8; 700]).await;
    assert_eq!(blob1_warm, blob1);
    assert_eq!(coord.state.session_lease_pinned_bytes_in("acme"), 1300);

    let res2 = exec
        .verify_and_pin_outputs(VerifyAndPinOutputsRequest {
            session_id: "sess-cap".to_string(),
            known_cache_epoch: boot.cache_epoch,
            digests: vec![blob1.clone(), blob3.clone(), blob2.clone()],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(res2.pinned_count, 2);
    assert!(res2.missing_digests.is_empty());
    assert_eq!(res2.unpinned_digests, vec![blob2]);
}
