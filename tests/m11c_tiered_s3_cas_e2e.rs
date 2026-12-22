use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shardc::cas::{CasBlobKey, decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    ConfirmPresignedUploadsRequest, DownloadBlobRequest, FindMissingBlobsRequest,
    GetClusterStatusRequest, GetPresignedDownloadUrlsRequest, MAX_GRPC_MESSAGE_BYTES,
    PresignedUploadItem, RequestPresignedUploadUrlsRequest,
};
use shardc::s3_cas::s3_object_key;
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::Code;
use tonic::transport::{Channel, Endpoint};
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");
const TEST_S3_BUCKET: &str = "test-s3-cas-bucket";
const TEST_S3_PREFIX: &str = "cas/";
const TEST_S3_ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const TEST_S3_SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

const SANITIZED_ENV_VARS: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_INCREMENTAL",
    "CARGO_BUILD_INCREMENTAL",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_JOBS",
    "SHARDC_DISABLE",
    "SHARDC_NO_CACHE",
    "SHARDC_SPLIT_DEBUGINFO",
    "SHARDC_CONFIG",
    "SHARDC_WRAPPER_MODE",
    "SHARDC_COLOCATED_WORKER",
    "SHARDC_MAX_LOCAL_JOBS",
    "SHARDC_MAX_CARGO_JOBS",
    "SHARDC_MAX_SOURCE_BYTES",
    "SHARDC_HEDGE_DELAY_MS",
    "SHARDC_COORDINATOR",
    "SHARDC_COORDINATOR_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_S3_BUCKET",
    "SHARDC_COORDINATOR_S3_REGION",
    "SHARDC_COORDINATOR_S3_ENDPOINT_URL",
    "SHARDC_COORDINATOR_S3_PREFIX",
    "SHARDC_COORDINATOR_S3_TIER_THRESHOLD_BYTES",
    "SHARDC_COORDINATOR_S3_PRESIGN_TTL_SECS",
    "SHARDC_COORDINATOR_S3_ACCESS_KEY_ID",
    "SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY",
    "SHARDC_COORDINATOR_S3_SESSION_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_TRACE_FILE",
    "SHARDC_TLS_CA_CERT",
    "SHARDC_CLIENT_TLS_CA_CERT",
    "SHARDC_AUTH_TOKEN_FILE",
    "SHARDC_CLIENT_AUTH_TOKEN_FILE",
    "SHARDC_AUTH_TOKEN",
    "RUSTDOC",
    "SHARDC_REAL_RUSTDOC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "MAKEFLAGS",
    "CARGO_MAKEFLAGS",
    "MFLAGS",
    "CARGO_MANIFEST_DIR",
    "OUT_DIR",
];

#[derive(Clone, Debug)]
struct RecordedS3Request {
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
}

impl RecordedS3Request {
    fn has_header_sigv4(&self) -> bool {
        let has_auth = self
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v.starts_with("AWS4-HMAC-SHA256 "));
        let has_date = self.headers.iter().any(|(k, _)| k == "x-amz-date");
        let has_sha = self
            .headers
            .iter()
            .any(|(k, _)| k == "x-amz-content-sha256");
        has_auth && has_date && has_sha
    }

    fn has_presigned_sigv4(&self) -> bool {
        let Some(ref q) = self.query else {
            return false;
        };
        q.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256")
            && q.contains("X-Amz-Credential=")
            && q.contains("X-Amz-Date=")
            && q.contains("X-Amz-Expires=")
            && q.contains("X-Amz-SignedHeaders=host")
            && q.contains("X-Amz-Signature=")
    }
}

struct MockS3Server {
    endpoint_url: String,
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    requests: Arc<Mutex<Vec<RecordedS3Request>>>,
    task: JoinHandle<()>,
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockS3Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint_url = format!("http://{addr}");
        let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let requests: Arc<Mutex<Vec<RecordedS3Request>>> = Arc::new(Mutex::new(Vec::new()));

        let objects_srv = Arc::clone(&objects);
        let requests_srv = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let objects = Arc::clone(&objects_srv);
                let requests = Arc::clone(&requests_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 8192];
                    let header_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };

                    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = header_text.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("");
                    let (path, query) = match target.split_once('?') {
                        Some((p, q)) => (p.to_string(), Some(q.to_string())),
                        None => (target.to_string(), None),
                    };

                    let mut headers = Vec::new();
                    let mut content_length = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim().to_string();
                            if kl == "content-length" {
                                content_length = vt.parse().unwrap_or(0);
                            }
                            headers.push((kl, vt));
                        }
                    }

                    while buf.len() < header_end + content_length {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    if buf.len() < header_end + content_length {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                    let body = buf[header_end..header_end + content_length].to_vec();

                    requests.lock().unwrap().push(RecordedS3Request {
                        method: method.clone(),
                        path: path.clone(),
                        query,
                        headers,
                    });

                    match method.as_str() {
                        "PUT" => {
                            objects.lock().unwrap().insert(path, body);
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                        "HEAD" => {
                            let len = objects.lock().unwrap().get(&path).map(|v| v.len());
                            if let Some(len) = len {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            } else {
                                let _ = sock
                                    .write_all(
                                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                            }
                        }
                        "GET" => {
                            let data = objects.lock().unwrap().get(&path).cloned();
                            if let Some(data) = data {
                                let resp_hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = sock.write_all(resp_hdr.as_bytes()).await;
                                let _ = sock.write_all(&data).await;
                            } else {
                                let _ = sock
                                    .write_all(
                                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                            }
                        }
                        "DELETE" => {
                            objects.lock().unwrap().remove(&path);
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                        _ => {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                    }
                });
            }
        });

        Self {
            endpoint_url,
            objects,
            requests,
            task,
        }
    }

    fn object_path(digest: &str) -> String {
        let key = s3_object_key(TEST_S3_PREFIX, digest).unwrap();
        format!("/{TEST_S3_BUCKET}/{key}")
    }

    fn insert_zstd_object(&self, digest: &str, raw_bytes: &[u8]) {
        let compressed = zstd::bulk::compress(raw_bytes, 3).unwrap();
        self.objects
            .lock()
            .unwrap()
            .insert(Self::object_path(digest), compressed);
    }

    fn requests_for(&self, method: &str, digest: &str) -> Vec<RecordedS3Request> {
        let expected_path = Self::object_path(digest);
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == method && r.path == expected_path)
            .cloned()
            .collect()
    }
}

fn configure_s3_on_coordinator(cfg: &mut Config, endpoint_url: &str, tier_threshold_bytes: u64) {
    cfg.coordinator.s3_bucket = Some(TEST_S3_BUCKET.to_string());
    cfg.coordinator.s3_region = "us-east-1".to_string();
    cfg.coordinator.s3_endpoint_url = Some(endpoint_url.to_string());
    cfg.coordinator.s3_prefix = TEST_S3_PREFIX.to_string();
    cfg.coordinator.s3_tier_threshold_bytes = tier_threshold_bytes;
    cfg.coordinator.s3_presign_ttl_secs = 300;
    cfg.coordinator.s3_access_key_id = Some(TEST_S3_ACCESS_KEY.to_string());
    cfg.coordinator.s3_secret_access_key =
        Some(AuthTokenSecret::new(TEST_S3_SECRET_KEY.to_string()).unwrap());
}

fn run_openssl(args: &[&str], context: &str) {
    let out = std::process::Command::new("openssl")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to invoke openssl ({context}): {e}"));
    assert!(
        out.status.success(),
        "openssl {context} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn generate_ephemeral_test_pki(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    fs::create_dir_all(dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let server_key = dir.join("server.key");
    let server_csr = dir.join("server.csr");
    let server_ext = dir.join("server.ext");
    let server_pem = dir.join("server.pem");

    run_openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_pem.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=shardc-m11c-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        "generate test CA",
    );

    run_openssl(
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            server_key.to_str().unwrap(),
            "-out",
            server_csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ],
        "generate server CSR",
    );

    fs::write(
        &server_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            server_csr.to_str().unwrap(),
            "-CA",
            ca_pem.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            server_pem.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            server_ext.to_str().unwrap(),
        ],
        "sign server leaf cert",
    );

    (ca_pem, server_pem, server_key)
}

struct LegacyCoordinator {
    _coord_dir: TempDir,
    coord_url: String,
    state: Arc<CoordinatorState>,
    channel: Channel,
    coord_task: JoinHandle<()>,
}

impl Drop for LegacyCoordinator {
    fn drop(&mut self) {
        self.coord_task.abort();
    }
}

impl LegacyCoordinator {
    async fn start_with_s3(endpoint_url: &str, tier_threshold_bytes: u64) -> Self {
        let coord_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        configure_s3_on_coordinator(&mut coord_cfg, endpoint_url, tier_threshold_bytes);

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();

        Self {
            _coord_dir: coord_dir,
            coord_url,
            state,
            channel,
            coord_task,
        }
    }

    fn exec_client(&self) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn cas_client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_worker_count(&self, expected: usize) {
        let mut exec = self.exec_client();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let st = exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap()
                .into_inner();
            if st.workers.len() == expected {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {expected} worker(s), saw {}",
                st.workers.len()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

struct MultiTenantCoordinator {
    coord_url: String,
    ca_pem: PathBuf,
    state: Arc<CoordinatorState>,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for MultiTenantCoordinator {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl MultiTenantCoordinator {
    async fn start_at_dir(
        data_dir: PathBuf,
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        endpoint_url: &str,
        tier_threshold_bytes: u64,
    ) -> Self {
        let mut coord_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        configure_s3_on_coordinator(&mut coord_cfg, endpoint_url, tier_threshold_bytes);

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            coord_url,
            ca_pem,
            state,
            coord_task: Some(coord_task),
        }
    }

    async fn connect_channel(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(Some(&self.ca_pem), None, Some(secret), false).unwrap();
        transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap()
    }

    fn cas_client(channel: CoordinatorChannel) -> CasServiceClient<CoordinatorChannel> {
        CasServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

struct WritableTempDir(TempDir);

impl WritableTempDir {
    fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

impl Drop for WritableTempDir {
    fn drop(&mut self) {
        for entry in WalkDir::new(self.0.path())
            .follow_links(false)
            .contents_first(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_dir()
                && let Ok(meta) = entry.metadata()
            {
                let mode = meta.permissions().mode();
                if (mode & 0o700) != 0o700 {
                    let _ = fs::set_permissions(
                        entry.path(),
                        fs::Permissions::from_mode(mode | 0o700),
                    );
                }
            }
        }
    }
}

struct RealWorkerHandle {
    _owned_dir: WritableTempDir,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for RealWorkerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl RealWorkerHandle {
    fn spawn(coord_url: &str, worker_id: &str, max_concurrent_jobs: u32) -> Self {
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();

        let mut worker_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        Self {
            _owned_dir: owned,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle
                .await
                .expect("real worker task panicked")
                .expect("real worker exited with error");
        }
    }
}

fn send_sync_daemon_shutdown(socket_path: &Path) {
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(socket_path) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let Ok(payload) = serde_json::to_vec(&DaemonRequest::Shutdown) else {
        return;
    };
    let Ok(len) = u32::try_from(payload.len()) else {
        return;
    };
    if stream.write_all(&len.to_be_bytes()).is_err() {
        return;
    }
    if stream.write_all(&payload).is_err() {
        return;
    }
    let _ = stream.flush();
    let mut ack = [0u8; 64];
    let _ = stream.read(&mut ack);
}

struct ClientTestEnv {
    _client_dir: TempDir,
    client_data_dir: PathBuf,
    daemon_socket: PathBuf,
    xdg_config_home: PathBuf,
    cargo_home: PathBuf,
    pin_stable_toolchain: bool,
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    async fn new() -> Self {
        let client_dir = TempDir::new().unwrap();
        let client_data_dir = client_dir.path().join("data");
        let daemon_socket = client_dir.path().join("daemon.sock");
        let xdg_config_home = client_dir.path().join("xdg_config");
        let cargo_home = client_dir.path().join("cargo_home");
        fs::create_dir_all(&client_data_dir).unwrap();
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        let pin_stable_toolchain = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await
            .is_ok_and(|out| out.status.success());

        Self {
            _client_dir: client_dir,
            client_data_dir,
            daemon_socket,
            xdg_config_home,
            cargo_home,
            pin_stable_toolchain,
        }
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "0")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        if self.pin_stable_toolchain {
            cmd.env("RUSTUP_TOOLCHAIN", "stable");
        }
        cmd
    }

    async fn shutdown_daemon(&self) {
        let _ = DaemonClient::for_socket(&self.daemon_socket)
            .shutdown()
            .await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if !self.daemon_socket.exists()
                || tokio::net::UnixStream::connect(&self.daemon_socket)
                    .await
                    .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn write_file_bytes(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_file(path: &Path, contents: &str) {
    write_file_bytes(path, contents.as_bytes());
}

fn make_pseudorandom_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    };
    let mut buf = Vec::with_capacity(len);
    while buf.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        buf.extend_from_slice(&state.to_le_bytes());
    }
    buf.truncate(len);
    buf
}

fn assert_output_ok(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn find_rlib_files(dir: &Path, crate_prefix: &str) -> Vec<PathBuf> {
    let mut matches = Vec::new();
    for entry in WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && let Some(name) = entry.file_name().to_str()
            && name.starts_with(crate_prefix)
            && name.ends_with(".rlib")
        {
            matches.push(entry.into_path());
        }
    }
    matches.sort();
    matches
}

async fn upload_blob_via_grpc<T>(cas: &mut CasServiceClient<T>, digest: &str, payload: &[u8]) -> u64
where
    T: tonic::client::GrpcService<tonic::body::Body> + Send + Sync + Clone + 'static,
    T::Error: Into<tonic::codegen::StdError>,
    T::ResponseBody:
        tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error:
        Into<tonic::codegen::StdError> + Send,
{
    let chunks = encode_blob_chunks(digest, payload).unwrap();
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
    assert_eq!(resp.committed_bytes, payload.len() as u64);
    resp.committed_bytes
}

async fn download_blob_via_grpc<T>(cas: &mut CasServiceClient<T>, digest: &str) -> Vec<u8>
where
    T: tonic::client::GrpcService<tonic::body::Body> + Send + Sync + Clone + 'static,
    T::Error: Into<tonic::codegen::StdError>,
    T::ResponseBody:
        tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error:
        Into<tonic::codegen::StdError> + Send,
{
    let mut stream = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await
        .unwrap()
        .into_inner();

    let mut out = Vec::new();
    let mut idx = 0usize;
    let mut expected_total = 0u64;
    let mut expected_offset = 0u64;
    while let Some(chunk) = stream.message().await.unwrap() {
        if idx == 0 {
            assert_eq!(chunk.digest, digest);
            expected_total = chunk.total_size;
        } else {
            assert!(chunk.digest.is_empty());
            assert_eq!(chunk.total_size, 0);
        }
        assert_eq!(chunk.offset, expected_offset);
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
        out.extend_from_slice(&raw);
        expected_offset += raw.len() as u64;
        idx += 1;
    }
    assert!(idx > 0, "expected at least 1 chunk");
    assert_eq!(out.len() as u64, expected_total);
    assert_eq!(blake3::hash(&out).to_hex().as_str(), digest);
    out
}

async fn wait_for_s3_index(state: &CoordinatorState, digest: &str) {
    let s3 = state.s3_cas.as_ref().expect("s3_cas must be configured");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if s3.contains(digest) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for S3 spill of {digest}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_s3_cas_worker_direct_put_and_get_bypassing_coordinator_grpc() {
    let mock_s3 = MockS3Server::start().await;
    let coord = LegacyCoordinator::start_with_s3(&mock_s3.endpoint_url, 128 * 1024).await;
    let worker1 = RealWorkerHandle::spawn(&coord.coord_url, "w-s3-put-1", 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    let payload_len = 300 * 1024; // 300 KiB (> 128 KiB S3 threshold and > 256 KiB inline cap)
    let payload = make_pseudorandom_bytes(payload_len, 0x5331_0001);

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"s3_lib\", \"s3_bin\"]\n\n[profile.dev]\nsplit-debuginfo = \"off\"\n",
    );
    write_file(
        &ws.path().join("s3_lib/Cargo.toml"),
        "[package]\nname = \"s3_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file_bytes(&ws.path().join("s3_lib/src/payload.bin"), &payload);
    write_file(
        &ws.path().join("s3_lib/src/lib.rs"),
        "pub static PAYLOAD: &[u8] = include_bytes!(\"payload.bin\");\npub fn payload_len() -> usize {\n    PAYLOAD.len()\n}\n",
    );
    write_file(
        &ws.path().join("s3_bin/Cargo.toml"),
        "[package]\nname = \"s3_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ns3_lib = { path = \"../s3_lib\" }\n",
    );
    write_file(
        &ws.path().join("s3_bin/src/main.rs"),
        "fn main() {\n    println!(\"v1:{}\", s3_lib::payload_len());\n}\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = false\ncgu_sharding = false\nspeculative_hedge_delay_ms = 0\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Worker 1 builds s3_lib + s3_bin and uploads >= 128 KiB artifacts directly to mock S3.
    let build1 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&build1, "initial S3 workspace build");

    let rlibs = find_rlib_files(&ws.path().join("target/debug"), "libs3_lib");
    assert!(!rlibs.is_empty(), "expected libs3_lib*.rlib");
    let rlib_bytes = fs::read(&rlibs[0]).unwrap();
    assert!(
        rlib_bytes.len() >= payload_len,
        "expected rlib >= {payload_len} bytes, got {}",
        rlib_bytes.len()
    );
    let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();

    // Verify S3 index has the rlib AND Coordinator's local Tier-1 SSD was bypassed!
    let s3_store = coord.state.s3_cas.as_ref().unwrap();
    assert!(
        s3_store.contains(&rlib_digest),
        "S3CasStore must track worker-uploaded rlib digest {rlib_digest}"
    );
    assert!(
        coord
            .state
            .cas
            .pin(&CasBlobKey::new(rlib_digest.clone(), false), Duration::ZERO)
            .is_err(),
        "Coordinator Tier-1 SSD must NOT contain direct-to-S3 worker output {rlib_digest}"
    );

    let put_reqs_1 = mock_s3.requests_for("PUT", &rlib_digest);
    let head_reqs_1 = mock_s3.requests_for("HEAD", &rlib_digest);
    let get_reqs_1 = mock_s3.requests_for("GET", &rlib_digest);
    assert!(
        !put_reqs_1.is_empty() && put_reqs_1.iter().all(|r| r.has_presigned_sigv4()),
        "expected presigned SigV4 PUT for rlib, got {put_reqs_1:?}"
    );
    assert!(
        !head_reqs_1.is_empty() && head_reqs_1.iter().all(|r| r.has_header_sigv4()),
        "expected header-signed SigV4 HEAD during ConfirmPresignedUploads, got {head_reqs_1:?}"
    );
    assert!(
        !get_reqs_1.is_empty() && get_reqs_1.iter().all(|r| r.has_presigned_sigv4()),
        "expected presigned SigV4 GET from client for rlib, got {get_reqs_1:?}"
    );
    let get_count_after_build1 = get_reqs_1.len();

    let bin_path = ws.path().join("target/debug/s3_bin");
    let run1 = Command::new(&bin_path).output().await.unwrap();
    assert_output_ok(&run1, "running s3_bin v1");
    assert_eq!(
        String::from_utf8_lossy(&run1.stdout).trim(),
        format!("v1:{payload_len}")
    );

    // 2. Shut down Worker 1 and bring up a fresh Worker 2 with an empty local CAS.
    // Switch to thin_target = true so s3_bin executes remotely on Worker 2 (which must fetch
    // libs3_lib*.rlib directly from S3 via GetPresignedDownloadUrls + GET), then hydrate s3_bin.
    worker1.shutdown().await;
    let worker2 = RealWorkerHandle::spawn(&coord.coord_url, "w-s3-get-2", 2);
    coord.wait_for_worker_count(1).await;

    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\ncgu_sharding = false\nspeculative_hedge_delay_ms = 0\n",
            coord.coord_url
        ),
    );
    write_file(
        &ws.path().join("s3_bin/src/main.rs"),
        "fn main() {\n    println!(\"v2:{}\", s3_lib::payload_len());\n}\n",
    );
    let build2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&build2, "second S3 workspace build on Worker 2");

    let hydrate2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "hydrate"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&hydrate2, "hydrate s3_bin after Worker 2 build");

    let get_reqs_2 = mock_s3.requests_for("GET", &rlib_digest);
    assert!(
        get_reqs_2.len() > get_count_after_build1,
        "expected Worker 2 to fetch rlib via presigned S3 GET (before={}, after={})",
        get_count_after_build1,
        get_reqs_2.len()
    );
    assert!(
        get_reqs_2.iter().all(|r| r.has_presigned_sigv4()),
        "all GETs must carry valid presigned SigV4 params"
    );

    let bin_path_v2 = ws.path().join("target/shardc/debug/s3_bin");
    let run2 = Command::new(&bin_path_v2).output().await.unwrap();
    assert_output_ok(&run2, "running s3_bin v2");
    assert_eq!(
        String::from_utf8_lossy(&run2.stdout).trim(),
        format!("v2:{payload_len}"),
    );

    env.shutdown_daemon().await;
    worker2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_s3_cas_spill_ssd_eviction_and_transparent_grpc_download_fallback() {
    let mock_s3 = MockS3Server::start().await;
    let coord = LegacyCoordinator::start_with_s3(&mock_s3.endpoint_url, 128 * 1024).await;
    let mut cas = coord.cas_client();

    // Multi-chunk blob (> 2 * CHUNK_SIZE_BYTES = 512 KiB) so S3 re-chunking emits multiple BlobChunks.
    let payload = make_pseudorandom_bytes(600 * 1024, 0x5332_0002);
    let digest = blake3::hash(&payload).to_hex().to_string();

    upload_blob_via_grpc(&mut cas, &digest, &payload).await;
    wait_for_s3_index(&coord.state, &digest).await;

    let put_reqs = mock_s3.requests_for("PUT", &digest);
    assert!(
        !put_reqs.is_empty() && put_reqs.iter().all(|r| r.has_header_sigv4()),
        "Coordinator spill must upload via header-signed SigV4 PUT: {put_reqs:?}"
    );

    // Evict Coordinator Tier-1 SSD completely (past CAS_PIN_GRACE) and clear hot_cache.
    let future = Instant::now() + Duration::from_secs(120);
    coord.state.cas.evict_to_bytes_at(0, future);
    coord.state.hot_cache.remove(&digest);
    assert!(
        coord
            .state
            .cas
            .pin(&CasBlobKey::new(digest.clone(), false), Duration::ZERO)
            .is_err(),
        "local Tier-1 SSD must be empty after eviction"
    );

    // FindMissingBlobs must still report a hit from Tier-2 S3.
    let missing = cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![digest.clone()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .missing_digests;
    assert!(
        missing.is_empty(),
        "S3-backed blob must be reported present in FindMissingBlobs: {missing:?}"
    );

    // Transparent gRPC DownloadBlob fallback streams from S3, re-chunks, verifies BLAKE3, and matches byte-for-byte.
    let downloaded = download_blob_via_grpc(&mut cas, &digest).await;
    assert_eq!(downloaded, payload);

    let get_reqs = mock_s3.requests_for("GET", &digest);
    assert!(
        !get_reqs.is_empty() && get_reqs.iter().all(|r| r.has_header_sigv4()),
        "transparent gRPC DownloadBlob fallback must read via header-signed SigV4 GET: {get_reqs:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_s3_cas_survives_coordinator_restart_with_visibility_intact() {
    let mock_s3 = MockS3Server::start().await;
    let coord_dir = TempDir::new().unwrap();
    let pki_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(pki_dir.path());

    let payload = make_pseudorandom_bytes(220 * 1024, 0x5333_0003);
    let digest = blake3::hash(&payload).to_hex().to_string();

    let (acme_secret, globex_secret) = {
        let coord1 = MultiTenantCoordinator::start_at_dir(
            coord_dir.path().to_path_buf(),
            ca_pem.clone(),
            server_pem.clone(),
            server_key.clone(),
            &mock_s3.endpoint_url,
            128 * 1024,
        )
        .await;
        let store = coord1.state.auth_store.as_ref().unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme-tenant".to_string(),
            })
            .unwrap();
        let globex_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("globex".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "globex-tenant".to_string(),
            })
            .unwrap();

        let acme_ch = coord1.connect_channel(&acme_tok.plaintext_token).await;
        let mut acme_cas = MultiTenantCoordinator::cas_client(acme_ch);
        upload_blob_via_grpc(&mut acme_cas, &digest, &payload).await;
        wait_for_s3_index(&coord1.state, &digest).await;

        coord1.shutdown();
        (acme_tok.plaintext_token, globex_tok.plaintext_token)
    };

    // Wipe local Tier-1 SSD CAS completely before Coordinator restart.
    let mut cfg = Config {
        data_dir: Some(coord_dir.path().to_path_buf()),
        ..Config::default()
    };
    let cas_dir = cfg.coordinator_cas_dir();
    assert!(cas_dir.exists());
    fs::remove_dir_all(&cas_dir).unwrap();
    fs::create_dir_all(&cas_dir).unwrap();
    configure_s3_on_coordinator(&mut cfg, &mock_s3.endpoint_url, 128 * 1024);

    // Restart Coordinator on the same data_dir with an empty Tier-1 SSD and populated s3_cas_index.db.
    let coord2 = MultiTenantCoordinator::start_at_dir(
        coord_dir.path().to_path_buf(),
        ca_pem,
        server_pem,
        server_key,
        &mock_s3.endpoint_url,
        128 * 1024,
    )
    .await;

    assert!(
        coord2
            .state
            .cas
            .pin(&CasBlobKey::new(digest.clone(), false), Duration::ZERO)
            .is_err(),
        "restarted Tier-1 SSD must be empty"
    );
    assert!(
        coord2.state.s3_cas.as_ref().unwrap().contains(&digest),
        "s3_cas_index.db must reload S3 digest across restart"
    );

    let acme_ch = coord2.connect_channel(&acme_secret).await;
    let mut acme_cas = MultiTenantCoordinator::cas_client(acme_ch);
    let acme_missing = acme_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![digest.clone()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .missing_digests;
    assert!(
        acme_missing.is_empty(),
        "acme tenant visibility for S3-backed blob must survive restart: {acme_missing:?}"
    );

    let downloaded = download_blob_via_grpc(&mut acme_cas, &digest).await;
    assert_eq!(downloaded, payload);

    // Unrelated tenant must still see a miss.
    let globex_ch = coord2.connect_channel(&globex_secret).await;
    let mut globex_cas = MultiTenantCoordinator::cas_client(globex_ch);
    let globex_missing = globex_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![digest.clone()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .missing_digests;
    assert_eq!(globex_missing, vec![digest]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_s3_cas_presigned_download_and_upload_auth_isolation() {
    let mock_s3 = MockS3Server::start().await;
    let coord_dir = TempDir::new().unwrap();
    let pki_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(pki_dir.path());

    let coord = MultiTenantCoordinator::start_at_dir(
        coord_dir.path().to_path_buf(),
        ca_pem,
        server_pem,
        server_key,
        &mock_s3.endpoint_url,
        128 * 1024,
    )
    .await;

    let store = coord.state.auth_store.as_ref().unwrap();
    let tenant_a = store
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
    let tenant_b = store
        .create_token(CreateTokenParams {
            role: AuthRole::Tenant,
            tenant_id: Some("tenant-b".to_string()),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: None,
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
            label: "worker-1".to_string(),
        })
        .unwrap();

    let payload_a = make_pseudorandom_bytes(192 * 1024, 0x5334_0004);
    let digest_a = blake3::hash(&payload_a).to_hex().to_string();

    let ch_a = coord.connect_channel(&tenant_a.plaintext_token).await;
    let mut cas_a = MultiTenantCoordinator::cas_client(ch_a);
    upload_blob_via_grpc(&mut cas_a, &digest_a, &payload_a).await;
    wait_for_s3_index(&coord.state, &digest_a).await;

    // 1. Tenant A gets a pre-signed download URL; Tenant B gets none.
    let urls_a = cas_a
        .get_presigned_download_urls(GetPresignedDownloadUrlsRequest {
            digests: vec![digest_a.clone()],
        })
        .await
        .unwrap()
        .into_inner()
        .urls;
    assert_eq!(urls_a.len(), 1);
    assert_eq!(urls_a[0].digest, digest_a);
    assert_eq!(urls_a[0].raw_size_bytes, payload_a.len() as u64);

    let ch_b = coord.connect_channel(&tenant_b.plaintext_token).await;
    let mut cas_b = MultiTenantCoordinator::cas_client(ch_b);
    let urls_b = cas_b
        .get_presigned_download_urls(GetPresignedDownloadUrlsRequest {
            digests: vec![digest_a.clone()],
        })
        .await
        .unwrap()
        .into_inner()
        .urls;
    assert!(
        urls_b.is_empty(),
        "Tenant B must NOT obtain pre-signed download URL for Tenant A's private S3 blob"
    );

    // 2. Unauthorized Worker gets no pre-signed download URL for an unassigned digest.
    let ch_w = coord.connect_channel(&worker_tok.plaintext_token).await;
    let mut cas_w = MultiTenantCoordinator::cas_client(ch_w);
    let urls_w_unauth = cas_w
        .get_presigned_download_urls(GetPresignedDownloadUrlsRequest {
            digests: vec![digest_a.clone()],
        })
        .await
        .unwrap()
        .into_inner()
        .urls;
    assert!(
        urls_w_unauth.is_empty(),
        "unauthorized worker must NOT obtain pre-signed download URL"
    );

    // Authorize the worker for digest_a via a job lease, verify access is granted, then drop lease.
    {
        let _lease = coord
            .state
            .authorize_worker_digests(&worker_tok.record.token_id, std::slice::from_ref(&digest_a));
        let urls_w_auth = cas_w
            .get_presigned_download_urls(GetPresignedDownloadUrlsRequest {
                digests: vec![digest_a.clone()],
            })
            .await
            .unwrap()
            .into_inner()
            .urls;
        assert_eq!(urls_w_auth.len(), 1);
    }
    let urls_w_after_drop = cas_w
        .get_presigned_download_urls(GetPresignedDownloadUrlsRequest {
            digests: vec![digest_a.clone()],
        })
        .await
        .unwrap()
        .into_inner()
        .urls;
    assert!(urls_w_after_drop.is_empty());

    // 3. Tenant caller receives PermissionDenied on RequestPresignedUploadUrls and ConfirmPresignedUploads.
    let req_err = cas_a
        .request_presigned_upload_urls(RequestPresignedUploadUrlsRequest {
            items: vec![PresignedUploadItem {
                digest: digest_a.clone(),
                raw_size_bytes: payload_a.len() as u64,
            }],
        })
        .await
        .unwrap_err();
    assert_eq!(req_err.code(), Code::PermissionDenied);

    let confirm_err = cas_a
        .confirm_presigned_uploads(ConfirmPresignedUploadsRequest {
            items: vec![PresignedUploadItem {
                digest: digest_a.clone(),
                raw_size_bytes: payload_a.len() as u64,
            }],
        })
        .await
        .unwrap_err();
    assert_eq!(confirm_err.code(), Code::PermissionDenied);

    // 4. Worker cannot confirm a digest without a valid pending upload ticket.
    let unsolicited_payload = make_pseudorandom_bytes(160 * 1024, 0x5334_9999);
    let unsolicited_digest = blake3::hash(&unsolicited_payload).to_hex().to_string();
    mock_s3.insert_zstd_object(&unsolicited_digest, &unsolicited_payload);

    let confirm_no_ticket = cas_w
        .confirm_presigned_uploads(ConfirmPresignedUploadsRequest {
            items: vec![PresignedUploadItem {
                digest: unsolicited_digest.clone(),
                raw_size_bytes: unsolicited_payload.len() as u64,
            }],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(confirm_no_ticket.confirmed_digests.is_empty());
    assert_eq!(
        confirm_no_ticket.missing_digests,
        vec![unsolicited_digest.clone()]
    );
    assert!(
        !coord
            .state
            .s3_cas
            .as_ref()
            .unwrap()
            .contains(&unsolicited_digest),
        "unsolicited digest without ticket must NOT be recorded in S3CasStore"
    );

    // 5. Worker ticket size mismatch is also rejected and consumes the ticket.
    let req_ticket = cas_w
        .request_presigned_upload_urls(RequestPresignedUploadUrlsRequest {
            items: vec![PresignedUploadItem {
                digest: unsolicited_digest.clone(),
                raw_size_bytes: unsolicited_payload.len() as u64,
            }],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(req_ticket.upload_urls.len(), 1);

    let confirm_bad_size = cas_w
        .confirm_presigned_uploads(ConfirmPresignedUploadsRequest {
            items: vec![PresignedUploadItem {
                digest: unsolicited_digest.clone(),
                raw_size_bytes: unsolicited_payload.len() as u64 + 1,
            }],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(confirm_bad_size.confirmed_digests.is_empty());
    assert_eq!(confirm_bad_size.missing_digests, vec![unsolicited_digest]);
}
