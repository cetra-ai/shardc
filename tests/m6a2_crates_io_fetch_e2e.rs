use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use many_rusts::cas::CasBlobKey;
use many_rusts::client::classify::lexical_normalize;
use many_rusts::client::daemon::{DaemonClient, run_daemon_with_shutdown};
use many_rusts::client::wrap::run_wrap_with_daemon;
use many_rusts::config::{Config, CoordinatorConfig};
use many_rusts::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use many_rusts::proto::cas_service_client::CasServiceClient;
use many_rusts::proto::execution_service_client::ExecutionServiceClient;
use many_rusts::proto::{
    ClusterStatus, CratesIoHint, FindMissingBlobsRequest, GetClusterStatusRequest,
    MAX_GRPC_MESSAGE_BYTES,
};
use many_rusts::tree_bundle::{TreePackExclusions, pack_directory};
use many_rusts::worker::run_worker_with_shutdown;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint};
use walkdir::WalkDir;

const REGISTRY_CRATES_IO: &str = "index.crates.io-6f17d22bba15001f";

fn write_file_bytes(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_file(path: &Path, contents: &str) {
    write_file_bytes(path, contents.as_bytes());
}

fn sha256_lower_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn base_test_env() -> HashMap<String, String> {
    let mut env = HashMap::new();
    for key in [
        "HOME",
        "PATH",
        "RUSTUP_TOOLCHAIN",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "TMPDIR",
        "LD_LIBRARY_PATH",
    ] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }
    env
}

fn crate_env(manifest_dir: &Path, crate_name: &str, crate_version: &str) -> HashMap<String, String> {
    let mut env = base_test_env();
    env.insert(
        "CARGO_MANIFEST_DIR".to_string(),
        manifest_dir.to_string_lossy().into_owned(),
    );
    env.insert("CARGO_PKG_NAME".to_string(), crate_name.to_string());
    env.insert("CARGO_PKG_VERSION".to_string(), crate_version.to_string());
    env
}

fn vec_args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn build_crate_tarball(crate_dir: &Path, crate_name: &str, crate_version: &str) -> (Vec<u8>, String) {
    let mut rel_files = Vec::new();
    for entry in WalkDir::new(crate_dir).follow_links(false) {
        let entry = entry.unwrap();
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry.path().strip_prefix(crate_dir).unwrap();
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if matches!(rel_str.as_str(), ".cargo-ok" | ".cargo-checksum.json") {
            continue;
        }
        rel_files.push((rel_str, entry.into_path()));
    }
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = tar::Builder::new(gz);
    let root_prefix = format!("{crate_name}-{crate_version}");

    for (rel_str, abs_path) in rel_files {
        let data = fs::read(&abs_path).unwrap();
        let mode = fs::metadata(&abs_path).unwrap().permissions().mode() & 0o777;
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        header.set_cksum();
        let tar_path = format!("{root_prefix}/{rel_str}");
        builder
            .append_data(&mut header, tar_path, std::io::Cursor::new(data))
            .unwrap();
    }

    let gz = builder.into_inner().unwrap();
    let tarball_gz = gz.finish().unwrap();
    let sha256 = sha256_lower_hex(&tarball_gz);
    (tarball_gz, sha256)
}

fn compute_crate_bundle_digest(crate_dir: &Path, max_file_bytes: u64) -> String {
    let norm = lexical_normalize(crate_dir);
    pack_directory(
        &norm,
        &TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs: Vec::new(),
            ..Default::default()
        },
        Some("src/lib.rs"),
        max_file_bytes,
    )
    .unwrap()
    .expect("crate directory should pack into TreeBundle")
    .digest
}

struct RegistryCrateFixture {
    crate_dir: PathBuf,
    tarball_gz: Vec<u8>,
    package_sha256: String,
    bundle_digest: String,
}

fn create_registry_crate(
    cargo_home: &Path,
    registry_name: &str,
    crate_name: &str,
    crate_version: &str,
    files: &[(&str, &[u8])],
    write_cargo_ok: bool,
    max_file_bytes: u64,
) -> RegistryCrateFixture {
    let dir_name = format!("{crate_name}-{crate_version}");
    let crate_dir = cargo_home
        .join("registry")
        .join("src")
        .join(registry_name)
        .join(&dir_name);
    fs::create_dir_all(&crate_dir).unwrap();

    for (rel, contents) in files {
        write_file_bytes(&crate_dir.join(rel), contents);
    }

    let (tarball_gz, package_sha256) = build_crate_tarball(&crate_dir, crate_name, crate_version);

    let cache_crate = cargo_home
        .join("registry")
        .join("cache")
        .join(registry_name)
        .join(format!("{dir_name}.crate"));
    write_file_bytes(&cache_crate, &tarball_gz);

    if write_cargo_ok {
        write_file(&crate_dir.join(".cargo-ok"), "");
    }

    let bundle_digest = compute_crate_bundle_digest(&crate_dir, max_file_bytes);

    RegistryCrateFixture {
        crate_dir,
        tarball_gz,
        package_sha256,
        bundle_digest,
    }
}

#[derive(Clone)]
enum MockHttpResponse {
    Ok(Vec<u8>),
}

struct MockCratesIoServer {
    addr: std::net::SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    routes: Arc<Mutex<HashMap<String, MockHttpResponse>>>,
    task: JoinHandle<()>,
}

impl Drop for MockCratesIoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockCratesIoServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let routes: Arc<Mutex<HashMap<String, MockHttpResponse>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let requests_srv = Arc::clone(&requests);
        let routes_srv = Arc::clone(&routes);

        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let requests_c = Arc::clone(&requests_srv);
                let routes_c = Arc::clone(&routes_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(2048);
                    let mut tmp = [0u8; 1024];
                    loop {
                        let Ok(Ok(n)) =
                            tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await
                        else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16 * 1024 {
                            break;
                        }
                    }

                    let req_text = String::from_utf8_lossy(&buf);
                    let path = req_text
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();

                    requests_c.lock().unwrap().push(path.clone());

                    let route = routes_c.lock().unwrap().get(&path).cloned();
                    match route {
                        Some(MockHttpResponse::Ok(body)) => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                        }
                        None => {
                            let hdr = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(hdr.as_bytes()).await;
                        }
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        Self {
            addr,
            requests,
            routes,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}/crates", self.addr)
    }

    fn serve_crate(&self, crate_name: &str, crate_version: &str, body: Vec<u8>) {
        let path = format!("/crates/{crate_name}/{crate_name}-{crate_version}.crate");
        self.routes
            .lock()
            .unwrap()
            .insert(path, MockHttpResponse::Ok(body));
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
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

struct TestCoordinator {
    _coord_dir: TempDir,
    state: Arc<CoordinatorState>,
    coord_url: String,
    channel: Channel,
    exec_client: ExecutionServiceClient<Channel>,
    coord_task: JoinHandle<()>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        self.coord_task.abort();
    }
}

impl TestCoordinator {
    async fn start_with_config(coordinator_cfg: CoordinatorConfig) -> Self {
        let coord_dir = TempDir::new().unwrap();
        let coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            coordinator: coordinator_cfg,
            ..Config::default()
        };
        let state = CoordinatorState::open(&coord_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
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
        let exec_client = ExecutionServiceClient::new(channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _coord_dir: coord_dir,
            state,
            coord_url,
            channel,
            exec_client,
            coord_task,
        }
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    async fn wait_for_worker_count(&mut self, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let st = self.status().await;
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

    fn cas_client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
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
    fn spawn(coord_url: &str, worker_id: Option<&str>, max_concurrent_jobs: u32) -> Self {
        let owned = WritableTempDir::new();
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = worker_id.map(ToString::to_string);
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

struct TestDaemon {
    _dir: TempDir,
    cfg: Config,
    client: DaemonClient,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl TestDaemon {
    async fn start(coord_url: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("daemon.sock");
        let mut cfg = Config {
            data_dir: Some(dir.path().join("data")),
            ..Config::default()
        };
        cfg.client.coordinator_url = coord_url.to_string();
        cfg.client.colocated_worker = false;
        cfg.client.speculative_hedge_delay_ms = 0;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_cfg = cfg.clone();
        let daemon_sock = sock_path.clone();
        let task = tokio::spawn(async move {
            run_daemon_with_shutdown(&daemon_cfg, daemon_sock, Duration::from_secs(60), shutdown_rx)
                .await
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while tokio::net::UnixStream::connect(&sock_path).await.is_err() {
            assert!(Instant::now() < deadline, "daemon socket never became ready");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let client = DaemonClient::for_socket(&sock_path);
        Self {
            _dir: dir,
            cfg,
            client,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

async fn compile_rlib_remote(
    daemon: &TestDaemon,
    crate_dir: &Path,
    crate_name_ident: &str,
    pkg_name: &str,
    pkg_version: &str,
    out_dir: &Path,
) -> PathBuf {
    fs::create_dir_all(out_dir).unwrap();
    let out_dir_str = out_dir.to_string_lossy().into_owned();
    let args = vec_args(&[
        "--crate-name",
        crate_name_ident,
        "--crate-type",
        "rlib",
        "--edition",
        "2021",
        "--out-dir",
        &out_dir_str,
        "src/lib.rs",
    ]);
    let env = crate_env(crate_dir, pkg_name, pkg_version);
    let res = run_wrap_with_daemon(
        &daemon.cfg,
        Path::new("rustc"),
        &args,
        crate_dir,
        &env,
        Some(&daemon.client),
    )
    .await
    .unwrap();
    assert_eq!(
        res.exit_code,
        0,
        "remote rlib compilation failed for {pkg_name} {pkg_version}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&res.stdout),
        String::from_utf8_lossy(&res.stderr),
    );
    let rlib_path = out_dir.join(format!("lib{crate_name_ident}.rlib"));
    assert!(
        rlib_path.is_file(),
        "expected compiled rlib at {}",
        rlib_path.display()
    );
    rlib_path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_crates_io_fetch_zero_upload_happy_path() {
    let mock = MockCratesIoServer::start().await;

    let coord_cfg = CoordinatorConfig {
        crates_io_fetch: true,
        crates_io_base_url: mock.base_url(),
        ..CoordinatorConfig::default()
    };
    let mut coord = TestCoordinator::start_with_config(coord_cfg).await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-crates-io-happy"), 2);
    coord.wait_for_worker_count(1).await;

    let st = coord.status().await;
    assert!(st.supports_crates_io_fetch);

    let ws = TempDir::new().unwrap();
    let cargo_home = ws.path().join("cargo-home");

    let crate_a = create_registry_crate(
        &cargo_home,
        REGISTRY_CRATES_IO,
        "first-dep",
        "0.4.2+meta.1",
        &[
            (
                "Cargo.toml",
                b"[package]\nname = \"first-dep\"\nversion = \"0.4.2+meta.1\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", b"pub fn alpha() -> i32 { 11 }\n"),
        ],
        true,
        Config::default().client.max_source_bytes,
    );
    assert!(!crate_a.crate_dir.join(".cargo-checksum.json").exists());
    assert!(crate_a.crate_dir.join(".cargo-ok").is_file());
    mock.serve_crate("first-dep", "0.4.2+meta.1", crate_a.tarball_gz.clone());

    let crate_b = create_registry_crate(
        &cargo_home,
        REGISTRY_CRATES_IO,
        "my-dep",
        "1.2.3+zstd.1",
        &[
            (
                "Cargo.toml",
                b"[package]\nname = \"my-dep\"\nversion = \"1.2.3+zstd.1\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", b"pub fn beta() -> i32 { 22 }\n"),
        ],
        true,
        Config::default().client.max_source_bytes,
    );
    assert!(!crate_b.crate_dir.join(".cargo-checksum.json").exists());
    assert!(crate_b.crate_dir.join(".cargo-ok").is_file());
    mock.serve_crate("my-dep", "1.2.3+zstd.1", crate_b.tarball_gz.clone());

    // 1. Direct FindMissingBlobs against empty CAS proves zero client upload bytes are needed.
    let mut cas = coord.cas_client();
    let find_resp = cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![crate_a.bundle_digest.clone()],
            crates_io_hints: vec![CratesIoHint {
                bundle_digest: crate_a.bundle_digest.clone(),
                crate_name: "first-dep".to_string(),
                crate_version: "0.4.2+meta.1".to_string(),
                package_sha256: crate_a.package_sha256.clone(),
            }],
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        find_resp.missing_digests.is_empty(),
        "expected FindMissingBlobs to fetch Crate A directly, still missing: {:?}",
        find_resp.missing_digests
    );
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&crate_a.bundle_digest, false))
    );

    // 2. Full cold build of Crate B through Daemon + Coordinator + Worker.
    assert!(
        !coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&crate_b.bundle_digest, false))
    );
    let daemon = TestDaemon::start(&coord.coord_url).await;
    let out_dir = ws.path().join("target/debug/deps");
    compile_rlib_remote(
        &daemon,
        &crate_b.crate_dir,
        "my_dep",
        "my-dep",
        "1.2.3+zstd.1",
        &out_dir,
    )
    .await;

    let crate_b_path = "/crates/my-dep/my-dep-1.2.3+zstd.1.crate";
    let crate_b_hits = mock
        .requests()
        .into_iter()
        .filter(|p| p == crate_b_path)
        .count();
    assert_eq!(
        crate_b_hits, 1,
        "expected mock server to receive {crate_b_path} exactly once"
    );
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&crate_b.bundle_digest, false))
    );
    let st_after = coord.status().await;
    assert_eq!(st_after.action_cache_entries, 1);

    daemon.shutdown().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_crates_io_fetch_sha256_and_locally_patched_bundle_fallback() {
    let mock = MockCratesIoServer::start().await;

    let coord_cfg = CoordinatorConfig {
        crates_io_fetch: true,
        crates_io_base_url: mock.base_url(),
        ..CoordinatorConfig::default()
    };
    let mut coord = TestCoordinator::start_with_config(coord_cfg).await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-crates-io-fallback"), 2);
    coord.wait_for_worker_count(1).await;

    let daemon = TestDaemon::start(&coord.coord_url).await;
    let ws = TempDir::new().unwrap();
    let cargo_home = ws.path().join("cargo-home");
    let max_bytes = Config::default().client.max_source_bytes;

    // Case A: SHA-256 mismatch -> Coordinator rejects corrupted tarball, client uploads local TreeBundle.
    let case_a = create_registry_crate(
        &cargo_home,
        REGISTRY_CRATES_IO,
        "sha-mismatch-dep",
        "0.1.0",
        &[
            (
                "Cargo.toml",
                b"[package]\nname = \"sha-mismatch-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", b"pub fn val() -> i32 { 7 }\n"),
        ],
        true,
        max_bytes,
    );
    mock.serve_crate(
        "sha-mismatch-dep",
        "0.1.0",
        b"corrupted-crates-io-tarball-bytes".to_vec(),
    );

    let out_a = ws.path().join("out_a");
    compile_rlib_remote(
        &daemon,
        &case_a.crate_dir,
        "sha_mismatch_dep",
        "sha-mismatch-dep",
        "0.1.0",
        &out_a,
    )
    .await;
    assert!(
        mock.requests()
            .iter()
            .any(|p| p == "/crates/sha-mismatch-dep/sha-mismatch-dep-0.1.0.crate")
    );
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&case_a.bundle_digest, false))
    );
    assert_eq!(coord.status().await.action_cache_entries, 1);

    // Case B: Locally patched registry crate -> server serves original tarball (SHA-256 matches),
    // Coordinator rejects bundle_digest mismatch, client uploads patched TreeBundle, binary prints 99.
    let case_b = create_registry_crate(
        &cargo_home,
        REGISTRY_CRATES_IO,
        "patched-dep",
        "0.2.0",
        &[
            (
                "Cargo.toml",
                b"[package]\nname = \"patched-dep\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", b"pub fn answer() -> i32 { 42 }\n"),
        ],
        true,
        max_bytes,
    );
    mock.serve_crate("patched-dep", "0.2.0", case_b.tarball_gz.clone());

    // Patch unpacked src/lib.rs on disk without touching sibling cache/.crate.
    write_file(
        &case_b.crate_dir.join("src/lib.rs"),
        "pub fn answer() -> i32 { 99 }\n",
    );
    let patched_digest = compute_crate_bundle_digest(&case_b.crate_dir, max_bytes);
    assert_ne!(patched_digest, case_b.bundle_digest);

    let out_b = ws.path().join("out_b");
    let patched_rlib = compile_rlib_remote(
        &daemon,
        &case_b.crate_dir,
        "patched_dep",
        "patched-dep",
        "0.2.0",
        &out_b,
    )
    .await;
    assert!(
        mock.requests()
            .iter()
            .any(|p| p == "/crates/patched-dep/patched-dep-0.2.0.crate")
    );
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&patched_digest, false))
    );
    assert!(
        !coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&case_b.bundle_digest, false)),
        "original unpatched TreeBundle must not be committed on digest mismatch"
    );
    assert_eq!(coord.status().await.action_cache_entries, 2);

    let bin_dir = ws.path().join("bin_check");
    let main_rs = bin_dir.join("main.rs");
    let bin_path = bin_dir.join("check_patched");
    write_file(
        &main_rs,
        "fn main() {\n    println!(\"{}\", patched_dep::answer());\n}\n",
    );
    let link_out = std::process::Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--extern")
        .arg(format!("patched_dep={}", patched_rlib.display()))
        .arg("-o")
        .arg(&bin_path)
        .arg(&main_rs)
        .output()
        .unwrap();
    assert!(
        link_out.status.success(),
        "linking patched_dep failed: {}",
        String::from_utf8_lossy(&link_out.stderr)
    );
    let run_out = std::process::Command::new(&bin_path).output().unwrap();
    assert!(run_out.status.success());
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "99");

    daemon.shutdown().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_private_registry_and_cargo_vendor_never_leak_to_crates_io() {
    let mock = MockCratesIoServer::start().await;

    let coord_cfg = CoordinatorConfig {
        crates_io_fetch: true,
        crates_io_base_url: mock.base_url(),
        ..CoordinatorConfig::default()
    };
    let mut coord = TestCoordinator::start_with_config(coord_cfg).await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-no-leak"), 2);
    coord.wait_for_worker_count(1).await;

    let daemon = TestDaemon::start(&coord.coord_url).await;
    let ws = TempDir::new().unwrap();
    let cargo_home = ws.path().join("cargo-home");
    let max_bytes = Config::default().client.max_source_bytes;

    // 1. Private registry layout with .cargo-ok + sibling cache/*.crate.
    let private_crate = create_registry_crate(
        &cargo_home,
        "internal.corp-12345678",
        "secret-crate",
        "0.1.0",
        &[
            (
                "Cargo.toml",
                b"[package]\nname = \"secret-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", b"pub fn secret() -> i32 { 101 }\n"),
        ],
        true,
        max_bytes,
    );

    // 2. cargo vendor layout with .cargo-ok + .cargo-checksum.json.
    let vendored_dir = ws.path().join("vendor").join("secret-vendored-0.1.0");
    write_file(
        &vendored_dir.join("Cargo.toml"),
        "[package]\nname = \"secret-vendored\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &vendored_dir.join("src/lib.rs"),
        "pub fn vendored() -> i32 { 202 }\n",
    );
    write_file(&vendored_dir.join(".cargo-ok"), "");
    write_file(
        &vendored_dir.join(".cargo-checksum.json"),
        "{\"files\":{\"src/lib.rs\":\"deadbeef\"}}",
    );

    let out_dir = ws.path().join("out");
    compile_rlib_remote(
        &daemon,
        &private_crate.crate_dir,
        "secret_crate",
        "secret-crate",
        "0.1.0",
        &out_dir,
    )
    .await;
    compile_rlib_remote(
        &daemon,
        &vendored_dir,
        "secret_vendored",
        "secret-vendored",
        "0.1.0",
        &out_dir,
    )
    .await;

    assert_eq!(coord.status().await.action_cache_entries, 2);
    assert!(
        mock.requests().is_empty(),
        "private registry or vendored crate leaked HTTP requests: {:?}",
        mock.requests()
    );

    daemon.shutdown().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_offline_circuit_breaker_short_circuits_and_falls_back() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let drop_addr = listener.local_addr().unwrap();
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted_conns);
    let drop_task = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });

    let coord_cfg = CoordinatorConfig {
        crates_io_fetch: true,
        crates_io_base_url: format!("http://{drop_addr}/crates"),
        ..CoordinatorConfig::default()
    };
    let mut coord = TestCoordinator::start_with_config(coord_cfg).await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-circuit-breaker"), 2);
    coord.wait_for_worker_count(1).await;

    let daemon = TestDaemon::start(&coord.coord_url).await;
    let ws = TempDir::new().unwrap();
    let cargo_home = ws.path().join("cargo-home");
    let max_bytes = Config::default().client.max_source_bytes;

    let fetcher = coord.state.crates_io_fetcher.as_ref().unwrap();
    assert!(!fetcher.is_circuit_open());

    for idx in 0..5usize {
        if idx < 3 {
            assert!(
                !fetcher.is_circuit_open(),
                "circuit breaker must remain closed before failure 3 (idx={idx})"
            );
        }
        let pkg_name = format!("cb-dep-{idx}");
        let ident = format!("cb_dep_{idx}");
        let lib_src = format!("pub fn val_{idx}() -> usize {{ {idx} }}\n");
        let toml_src =
            format!("[package]\nname = \"{pkg_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
        let fixture = create_registry_crate(
            &cargo_home,
            REGISTRY_CRATES_IO,
            &pkg_name,
            "0.1.0",
            &[
                ("Cargo.toml", toml_src.as_bytes()),
                ("src/lib.rs", lib_src.as_bytes()),
            ],
            true,
            max_bytes,
        );

        let out_dir = ws.path().join(format!("out_{idx}"));
        compile_rlib_remote(
            &daemon,
            &fixture.crate_dir,
            &ident,
            &pkg_name,
            "0.1.0",
            &out_dir,
        )
        .await;

        if idx >= 2 {
            assert!(
                fetcher.is_circuit_open(),
                "circuit breaker must be open after build {} (idx={idx})",
                idx + 1
            );
        }
    }

    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        3,
        "expected exactly 3 TCP connections before circuit breaker short-circuited builds 4 and 5"
    );
    assert_eq!(coord.status().await.action_cache_entries, 5);

    daemon.shutdown().await;
    worker.shutdown().await;
    drop_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_zip_bomb_exceeding_coordinator_max_source_bytes_falls_back_safely() {
    let mock = MockCratesIoServer::start().await;

    let coord_cfg = CoordinatorConfig {
        crates_io_fetch: true,
        crates_io_base_url: mock.base_url(),
        max_source_bytes: 8192,
        ..CoordinatorConfig::default()
    };
    let mut coord = TestCoordinator::start_with_config(coord_cfg).await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-zip-bomb"), 2);
    coord.wait_for_worker_count(1).await;

    let ws = TempDir::new().unwrap();
    let cargo_home = ws.path().join("cargo-home");
    let client_max_bytes = Config::default().client.max_source_bytes;
    let zeros_128k = vec![0u8; 128 * 1024];

    let bomb_crate = create_registry_crate(
        &cargo_home,
        REGISTRY_CRATES_IO,
        "zip-bomb-dep",
        "0.1.0",
        &[
            (
                "Cargo.toml",
                b"[package]\nname = \"zip-bomb-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/blob.txt", &zeros_128k),
            (
                "src/lib.rs",
                b"pub const BLOB_LEN: usize = include_bytes!(\"blob.txt\").len();\n",
            ),
        ],
        true,
        client_max_bytes,
    );
    assert!(
        bomb_crate.tarball_gz.len() < 512,
        "expected compressed zip-bomb tarball < 512 bytes, got {}",
        bomb_crate.tarball_gz.len()
    );
    mock.serve_crate("zip-bomb-dep", "0.1.0", bomb_crate.tarball_gz.clone());

    // 1. Direct FindMissingBlobs rejects zip-bomb cleanly without committing to CAS.
    let mut cas = coord.cas_client();
    let find_resp = cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![bomb_crate.bundle_digest.clone()],
            crates_io_hints: vec![CratesIoHint {
                bundle_digest: bomb_crate.bundle_digest.clone(),
                crate_name: "zip-bomb-dep".to_string(),
                crate_version: "0.1.0".to_string(),
                package_sha256: bomb_crate.package_sha256.clone(),
            }],
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        find_resp.missing_digests,
        vec![bomb_crate.bundle_digest.clone()]
    );
    assert!(
        !coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&bomb_crate.bundle_digest, false))
    );
    assert_eq!(
        mock.requests(),
        vec!["/crates/zip-bomb-dep/zip-bomb-dep-0.1.0.crate"]
    );

    // 2. Normal client upload path completes the build cleanly.
    let daemon = TestDaemon::start(&coord.coord_url).await;
    let out_dir = ws.path().join("out");
    compile_rlib_remote(
        &daemon,
        &bomb_crate.crate_dir,
        "zip_bomb_dep",
        "zip-bomb-dep",
        "0.1.0",
        &out_dir,
    )
    .await;

    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&bomb_crate.bundle_digest, false))
    );
    assert_eq!(coord.status().await.action_cache_entries, 1);

    daemon.shutdown().await;
    worker.shutdown().await;
}
