#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use shardc::cas::{ZSTD_LEVEL_DEFAULT, decompress_chunk, encode_blob_chunks};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener_with_shutdown};
use shardc::dtlto_validate::DTLTO_CANONICAL_DIR;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::dtlto_service_client::DtltoServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, BatchDownloadBlobsRequest, BlobChunk, CANONICAL_PREFIX, CoordinatorToWorker,
    DownloadBlobRequest, DtltoClangBackend, DtltoLeaderParkRequest, DtltoLeaderResumeRequest,
    DtltoTransientChunk, ExecuteEvent, ExecuteRequest, JobCompleted, LinkMode, PROTOCOL_VERSION,
    ThinLtoBackendDone, ThinLtoBatchCancel, ThinLtoBatchInputsReady, ThinLtoBatchSubmit,
    ThinLtoImportInput, ThinLtoJobResult, ThinLtoJobSpec, ToolchainInfo, WorkerRegister,
    WorkerToCoordinator, batch_download_blob_event, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::worker::bitcode::decompress_bitcode_inline;
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::clang::{
    DiscoveredDtltoClang, discover_dtlto_clang_backends, is_valid_object_for_target,
};
use shardc::worker::run_worker_with_drain;
use shardc::worker::toolchain::discover_toolchains;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Streaming};
use walkdir::WalkDir;

const GIB: u64 = 1024 * 1024 * 1024;
const LEADER_RUSTC_RELEASE: &str = "1.85.0-dtlto-leader";
const LEADER_COMMIT_HASH: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
const PEER_RUSTC_RELEASE: &str = "1.85.0-dtlto-peer-only";
const PEER_COMMIT_HASH: &str = "cafebabecafebabecafebabecafebabecafebabe";

struct TestCoordinator {
    dir: TempDir,
    state: Arc<CoordinatorState>,
    addr: SocketAddr,
    channel: Channel,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl TestCoordinator {
    async fn shutdown(mut self) {
        self.state.shutdown_all_workers();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.server_task.take() {
            let res = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("coordinator shutdown timed out")
                .expect("coordinator task panicked");
            assert!(res.is_ok(), "coordinator exited with error: {res:?}");
        }
    }
}

async fn spawn_test_coordinator(configure: impl FnOnce(&mut Config)) -> TestCoordinator {
    let dir = TempDir::new().expect("tempdir for coordinator");
    let mut cfg = Config {
        data_dir: Some(dir.path().to_path_buf()),
        ..Config::default()
    };
    cfg.coordinator.multi_tenant = true;
    cfg.coordinator.lease_ttl_secs = 20;
    cfg.coordinator.heartbeat_interval_secs = 3;
    configure(&mut cfg);

    let state = CoordinatorState::open(&cfg).expect("CoordinatorState::open");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind coordinator listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_state = Arc::clone(&state);
    let server_task = tokio::spawn(async move {
        serve_coordinator_on_listener_with_shutdown(listener, server_state, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let channel = Endpoint::from_shared(format!("http://{addr}"))
        .expect("valid coordinator endpoint")
        .connect()
        .await
        .expect("connect to test coordinator");

    TestCoordinator {
        dir,
        state,
        addr,
        channel,
        shutdown_tx: Some(shutdown_tx),
        server_task: Some(server_task),
    }
}

fn issue_token(
    state: &CoordinatorState,
    role: AuthRole,
    tenant_id: Option<&str>,
    quotas: Option<TenantQuotas>,
    label: &str,
) -> (String, AuthTokenSecret) {
    let store = state.auth_store.as_ref().expect("multi-tenant auth_store");
    let created = store
        .create_token(CreateTokenParams {
            role,
            tenant_id: tenant_id.map(str::to_string),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .expect("create auth token");
    (created.record.token_id, created.plaintext_token)
}

fn ic(secret: &AuthTokenSecret) -> BearerAuthInterceptor {
    BearerAuthInterceptor::from_optional_token(Some(secret)).expect("valid bearer interceptor")
}

fn host_triple_str() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64-unknown-linux-gnu"
    }
}

fn leader_toolchain(target_triple: &str) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: LEADER_RUSTC_RELEASE.to_string(),
        commit_hash: LEADER_COMMIT_HASH.to_string(),
        commit_date: "2025-02-17".to_string(),
        host_triple: target_triple.to_string(),
        llvm_version: "22.0".to_string(),
        target_triples: vec![target_triple.to_string()],
        supports_dtlto_leader: true,
        supports_bundled_rust_lld: true,
        supports_sysroot_lld_linking: true,
        ..Default::default()
    }
}

fn peer_only_toolchain(target_triple: &str) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: PEER_RUSTC_RELEASE.to_string(),
        commit_hash: PEER_COMMIT_HASH.to_string(),
        commit_date: "2025-02-17".to_string(),
        host_triple: target_triple.to_string(),
        llvm_version: "22.0".to_string(),
        target_triples: vec![target_triple.to_string()],
        ..Default::default()
    }
}

fn leader_execute_request(target_triple: &str, crate_name: &str) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: LEADER_RUSTC_RELEASE.to_string(),
        rustc_commit_hash: LEADER_COMMIT_HASH.to_string(),
        rustc_commit_date: "2025-02-17".to_string(),
        host_triple: target_triple.to_string(),
        target_triple: target_triple.to_string(),
        llvm_version: "22.0".to_string(),
        normalized_args: vec![
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ],
        link_mode: LinkMode::None as i32,
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_mock_worker(
    channel: Channel,
    secret: &AuthTokenSecret,
    worker_id: &str,
    slots: u32,
    max_job_memory_bytes: u64,
    speed_score: f64,
    toolchains: Vec<ToolchainInfo>,
    dtlto_clang_backends: Vec<DtltoClangBackend>,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    Streaming<CoordinatorToWorker>,
) {
    let mut client = WorkerServiceClient::new(InterceptedService::new(channel, ic(secret)));
    let (tx, rx) = mpsc::channel(64);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: slots,
            max_concurrent_jobs: slots,
            toolchains,
            speed_score,
            sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
            tenant_pool: "default".to_string(),
            max_job_memory_bytes,
            dtlto_clang_backends,
            ..Default::default()
        })),
    })
    .await
    .expect("send WorkerRegister");

    let mut stream = client
        .worker_session(ReceiverStream::new(rx))
        .await
        .expect("worker_session RPC")
        .into_inner();
    match tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("timed out waiting for WorkerRegistered")
        .expect("worker stream error")
        .expect("worker stream closed")
        .msg
    {
        Some(coordinator_to_worker::Msg::Registered(reg)) => {
            assert_eq!(reg.worker_id, worker_id);
        }
        other => panic!("expected WorkerRegistered, got {other:?}"),
    }
    (tx, stream)
}

async fn recv_worker_msg(
    stream: &mut Streaming<CoordinatorToWorker>,
    label: &str,
) -> coordinator_to_worker::Msg {
    tokio::time::timeout(Duration::from_secs(10), stream.message())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
        .unwrap_or_else(|e| panic!("stream error waiting for {label}: {e}"))
        .unwrap_or_else(|| panic!("stream closed waiting for {label}"))
        .msg
        .unwrap_or_else(|| panic!("empty CoordinatorToWorker waiting for {label}"))
}

async fn recv_terminal_execute_event(
    stream: &mut Streaming<ExecuteEvent>,
    label: &str,
) -> execute_event::Event {
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(ev) = stream
            .message()
            .await
            .unwrap_or_else(|e| panic!("Execute stream error ({label}): {e}"))
        {
            match ev.event {
                Some(
                    execute_event::Event::AcceptedJobId(_)
                    | execute_event::Event::InstallingToolchain(_),
                ) => continue,
                Some(other) => return other,
                None => panic!("ExecuteEvent with None ({label})"),
            }
        }
        panic!("Execute stream ended without terminal event ({label})");
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for terminal ExecuteEvent ({label})"))
}

fn make_transient_chunks(batch_id: &str, digest: &str, data: &[u8]) -> Vec<DtltoTransientChunk> {
    let total_size = data.len() as u64;
    encode_blob_chunks(digest, data)
        .expect("encode_blob_chunks")
        .into_iter()
        .enumerate()
        .map(|(idx, c)| DtltoTransientChunk {
            batch_id: if idx == 0 {
                batch_id.to_string()
            } else {
                String::new()
            },
            digest: if idx == 0 {
                digest.to_string()
            } else {
                String::new()
            },
            total_size: if idx == 0 { total_size } else { 0 },
            offset: c.offset,
            zstd_data: c.zstd_data,
            raw_len: u64::from(c.raw_len),
        })
        .collect()
}

fn make_minimal_et_rel_elf64(target_triple: &str) -> Vec<u8> {
    let mut bytes = vec![0u8; 64];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // ELFDATA2LSB
    bytes[6] = 1; // EV_CURRENT
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    let e_machine: u16 = match target_triple {
        "aarch64-unknown-linux-gnu" => 183,
        _ => 62,
    };
    bytes[18..20].copy_from_slice(&e_machine.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes
}

fn find_executable_in_path(name: &Path) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
}

fn append_base_system_ro_mounts(args: &mut Vec<OsString>) -> Vec<PathBuf> {
    const BASE_SYSTEM_ENTRIES: &[&str] = &["/lib", "/lib64", "/bin", "/sbin"];
    const BASE_ETC_TRY_MOUNTS: &[&str] = &[
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
    ];

    args.push(OsString::from("--ro-bind"));
    args.push(OsString::from("/usr"));
    args.push(OsString::from("/usr"));

    let mut mounted = vec![PathBuf::from("/usr")];
    for path_str in BASE_SYSTEM_ENTRIES {
        let p = Path::new(path_str);
        if let Ok(meta) = std::fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(p).expect("read_link base system entry");
                args.push(OsString::from("--symlink"));
                args.push(target.into_os_string());
                args.push(OsString::from(path_str));
                mounted.push(p.to_path_buf());
            } else if meta.is_dir() {
                args.push(OsString::from("--ro-bind"));
                args.push(OsString::from(path_str));
                args.push(OsString::from(path_str));
                mounted.push(p.to_path_buf());
            }
        }
    }
    for path_str in BASE_ETC_TRY_MOUNTS {
        args.push(OsString::from("--ro-bind-try"));
        args.push(OsString::from(path_str));
        args.push(OsString::from(path_str));
    }
    mounted
}

fn is_forbidden_mount_root(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/" | "/tmp" | "/var" | "/home" | "/opt" | "/usr" | "/etc" | "/run")
    ) || path.as_os_str().is_empty()
}

fn maybe_mount_ro_dir(args: &mut Vec<OsString>, mounted_ro: &mut Vec<PathBuf>, dir: &Path) {
    if dir == Path::new("/") || dir.as_os_str().is_empty() {
        return;
    }
    if mounted_ro.iter().any(|root| dir.starts_with(root)) {
        return;
    }
    if !dir.is_dir() {
        return;
    }
    args.push(OsString::from("--ro-bind"));
    args.push(dir.as_os_str().to_os_string());
    args.push(dir.as_os_str().to_os_string());
    mounted_ro.push(dir.to_path_buf());
}

fn push_tmpfs_tmp_mount(args: &mut Vec<OsString>, bwrap_bin: &Path, tmpfs_cap: u64) {
    let supports_size = Command::new(bwrap_bin)
        .arg("--help")
        .env_clear()
        .output()
        .map(|out| {
            String::from_utf8_lossy(&out.stdout).contains("--size")
                || String::from_utf8_lossy(&out.stderr).contains("--size")
        })
        .unwrap_or(false);
    if supports_size {
        args.push(OsString::from("--size"));
        args.push(OsString::from(tmpfs_cap.to_string()));
    }
    args.push(OsString::from("--tmpfs"));
    args.push(OsString::from("/tmp"));
}

fn select_matching_clang_and_lld(
    host_triple: &str,
) -> Option<(DiscoveredDtltoClang, PathBuf, Option<PathBuf>)> {
    let lld_matches_major = |lld_bin: &Path, major: u32| -> bool {
        let Ok(out) = Command::new(lld_bin)
            .args(["-flavor", "gnu", "--version"])
            .output()
        else {
            return false;
        };
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains(&format!("LLD {major}."))
    };

    let clangs = discover_dtlto_clang_backends();
    let toolchains = discover_toolchains();

    for clang in clangs {
        if !clang.info.supported_targets.iter().any(|t| t == host_triple) {
            continue;
        }
        let major = clang.info.llvm_major;
        if let Some((lld, sysroot)) = toolchains.iter().find_map(|tc| {
            let tc_major = tc
                .info
                .llvm_version
                .split('.')
                .next()
                .and_then(|s| s.parse::<u32>().ok())?;
            if tc_major != major {
                return None;
            }
            let lld = tc.lld_bin.as_ref()?;
            lld_matches_major(lld, major).then(|| (lld.clone(), tc.sysroot().map(Path::to_path_buf)))
        }) {
            return Some((clang, lld, sysroot));
        }

        for name in [format!("ld.lld-{major}"), "ld.lld".to_string()] {
            if let Some(lld) = find_executable_in_path(Path::new(&name))
                && lld_matches_major(&lld, major)
            {
                return Some((clang, lld, None));
            }
        }
    }
    None
}

struct RealThinLtoInputs {
    llvm_major: u32,
    a_bc: Vec<u8>,
    b_bc: Vec<u8>,
    a_idx: Vec<u8>,
    b_idx: Vec<u8>,
}

fn generate_real_2module_thinlto_inputs(host_triple: &str) -> Option<RealThinLtoInputs> {
    let bwrap_bin = probe_bwrap_sandbox(None).ok()?;
    let (clang, lld_bin, maybe_sysroot) = select_matching_clang_and_lld(host_triple)?;

    let bc_dir = tempfile::tempdir().expect("tempdir for ThinLTO bitcode");
    let a_c = bc_dir.path().join("a.c");
    let b_c = bc_dir.path().join("b.c");
    let a_bc_path = bc_dir.path().join("a.bc");
    let b_bc_path = bc_dir.path().join("b.bc");
    std::fs::write(
        &a_c,
        b"extern int helper(int x);\nint entry(int x) { return helper(x) * 2; }\n",
    )
    .expect("write a.c");
    std::fs::write(&b_c, b"int helper(int x) { return x + 1; }\n").expect("write b.c");

    for (src, dst) in [(&a_c, &a_bc_path), (&b_c, &b_bc_path)] {
        let out = Command::new(&clang.clang_bin)
            .args([
                "-flto=thin",
                "-c",
                "-O2",
                "-fpic",
                &format!("--target={host_triple}"),
            ])
            .arg(src)
            .arg("-o")
            .arg(dst)
            .output()
            .expect("run clang -flto=thin");
        assert!(
            out.status.success(),
            "clang -flto=thin failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let canon_bc_dir = std::fs::canonicalize(bc_dir.path()).expect("canonicalize bc_dir");
    let canon_lld = std::fs::canonicalize(&lld_bin).unwrap_or_else(|_| lld_bin.clone());
    let mut lld_args = vec![
        OsString::from("--unshare-all"),
        OsString::from("--cap-drop"),
        OsString::from("ALL"),
        OsString::from("--hostname"),
        OsString::from("shardc"),
        OsString::from("--die-with-parent"),
        OsString::from("--new-session"),
        OsString::from("--clearenv"),
    ];
    let mut mounted_ro = append_base_system_ro_mounts(&mut lld_args);
    push_tmpfs_tmp_mount(&mut lld_args, &bwrap_bin, 64 * 1024 * 1024);
    lld_args.extend([
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--dev"),
        OsString::from("/dev"),
    ]);
    if let Some(sysroot) = &maybe_sysroot {
        let canon_sysroot = std::fs::canonicalize(sysroot).unwrap_or_else(|_| sysroot.clone());
        if !is_forbidden_mount_root(sysroot) && !is_forbidden_mount_root(&canon_sysroot) {
            maybe_mount_ro_dir(&mut lld_args, &mut mounted_ro, sysroot);
            if canon_sysroot != *sysroot {
                maybe_mount_ro_dir(&mut lld_args, &mut mounted_ro, &canon_sysroot);
            }
        }
    }
    for dir in [lld_bin.parent(), canon_lld.parent()].into_iter().flatten() {
        let canon_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if !is_forbidden_mount_root(dir) && !is_forbidden_mount_root(&canon_dir) {
            maybe_mount_ro_dir(&mut lld_args, &mut mounted_ro, dir);
        }
    }
    lld_args.extend([
        OsString::from("--dir"),
        OsString::from(CANONICAL_PREFIX),
        OsString::from("--bind"),
        canon_bc_dir.into_os_string(),
        OsString::from(DTLTO_CANONICAL_DIR),
        OsString::from("--chdir"),
        OsString::from(DTLTO_CANONICAL_DIR),
        OsString::from("--setenv"),
        OsString::from("TMPDIR"),
        OsString::from("/tmp"),
        OsString::from("--setenv"),
        OsString::from("PATH"),
        OsString::from("/usr/bin:/bin"),
        OsString::from("--"),
        lld_bin.into_os_string(),
        OsString::from("-flavor"),
        OsString::from("gnu"),
        OsString::from("-r"),
        OsString::from("--thinlto-index-only"),
        OsString::from(format!("{DTLTO_CANONICAL_DIR}/a.bc")),
        OsString::from(format!("{DTLTO_CANONICAL_DIR}/b.bc")),
    ]);
    let thinlink_out = Command::new(&bwrap_bin)
        .args(&lld_args)
        .env_clear()
        .output()
        .expect("run bwrap lld --thinlto-index-only");
    assert!(
        thinlink_out.status.success(),
        "bwrap ThinLink failed ({}): {}",
        thinlink_out.status,
        String::from_utf8_lossy(&thinlink_out.stderr)
    );

    Some(RealThinLtoInputs {
        llvm_major: clang.info.llvm_major,
        a_bc: std::fs::read(&a_bc_path).expect("read a.bc"),
        b_bc: std::fs::read(&b_bc_path).expect("read b.bc"),
        a_idx: std::fs::read(bc_dir.path().join("a.bc.thinlto.bc")).expect("read a.bc.thinlto.bc"),
        b_idx: std::fs::read(bc_dir.path().join("b.bc.thinlto.bc")).expect("read b.bc.thinlto.bc"),
    })
}

async fn download_cas_blob(
    cas_cli: &mut CasServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    digest: &str,
) -> Vec<u8> {
    let mut dl = cas_cli
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await
        .expect("download_blob RPC")
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = dl.message().await.expect("download_blob chunk") {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
            .expect("decompress downloaded chunk");
        out.extend_from_slice(&raw);
    }
    out
}

async fn batch_download_cas_blobs(
    cas_cli: &mut CasServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    digests: Vec<String>,
) -> HashMap<String, Vec<u8>> {
    let mut dl = cas_cli
        .batch_download_blobs(BatchDownloadBlobsRequest {
            digests,
            preferred_zstd_level: 0,
        })
        .await
        .expect("batch_download_blobs RPC")
        .into_inner();
    let mut out: HashMap<String, Vec<u8>> = HashMap::new();
    let mut current_digest = String::new();
    while let Some(ev) = dl.message().await.expect("batch_download_blobs event") {
        match ev.event {
            Some(batch_download_blob_event::Event::Chunk(chunk)) => {
                if !chunk.digest.is_empty() {
                    current_digest = chunk.digest;
                }
                let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                    .expect("decompress batch chunk");
                out.entry(current_digest.clone()).or_default().extend_from_slice(&raw);
            }
            Some(batch_download_blob_event::Event::NotFoundDigest(d)) => {
                panic!("unexpected NotFoundDigest({d}) in BatchDownloadBlobs");
            }
            other => panic!("unexpected BatchDownloadBlobEvent: {other:?}"),
        }
    }
    out
}

async fn upload_cas_blob(
    cas_cli: &mut CasServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    digest: &str,
    data: &[u8],
) {
    let chunks: Vec<BlobChunk> = encode_blob_chunks(digest, data).expect("encode_blob_chunks");
    let resp = cas_cli
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .expect("upload_blob RPC")
        .into_inner();
    assert_eq!(resp.digest, digest);
    assert_eq!(resp.committed_bytes, data.len() as u64);
}

#[tokio::test]
async fn m2a2_end_to_end_two_phase_dtlto_compiles_real_thinlto_objects_across_peer_and_cleans_transient()
 {
    let target_triple = host_triple_str();
    let real_inputs = generate_real_2module_thinlto_inputs(target_triple);
    let llvm_major = real_inputs.as_ref().map_or(22, |r| r.llvm_major);

    let (a_bc, b_bc, a_idx, b_idx) = match real_inputs {
        Some(ref r) => (r.a_bc.clone(), r.b_bc.clone(), r.a_idx.clone(), r.b_idx.clone()),
        None => (
            b"synthetic-primary-a-bc".to_vec(),
            b"synthetic-import-b-bc".to_vec(),
            b"synthetic-index-a".to_vec(),
            b"synthetic-index-b".to_vec(),
        ),
    };
    let use_real_peer = real_inputs.is_some();

    let a_bc_digest = blake3::hash(&a_bc).to_hex().to_string();
    let b_bc_digest = blake3::hash(&b_bc).to_hex().to_string();
    let a_idx_digest = blake3::hash(&a_idx).to_hex().to_string();
    let b_idx_digest = blake3::hash(&b_idx).to_hex().to_string();

    let coord = spawn_test_coordinator(|cfg| {
        cfg.coordinator.cas_max_bytes = 1024 * 1024;
        cfg.coordinator.dtlto_transient_cas_max_bytes = 16 * 1024 * 1024;
        cfg.coordinator.dtlto_max_parked_leaders_per_worker = 2;
    })
    .await;

    let (_, tenant_secret) = issue_token(
        &coord.state,
        AuthRole::Tenant,
        Some("acme"),
        Some(TenantQuotas::pro()),
        "tenant-acme",
    );
    let (leader_tok_id, leader_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "leader-worker");
    let (_, peer_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "peer-worker-1");
    let (_, cas_peer_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "peer-worker-2");

    // 1. Connect Link Leader and dispatch parent ExecuteRequest onto it.
    let (leader_tx, mut leader_rx) = connect_mock_worker(
        coord.channel.clone(),
        &leader_secret,
        "w-m2a2-leader",
        2,
        4 * GIB,
        10.0,
        vec![leader_toolchain(target_triple)],
        Vec::new(),
    )
    .await;

    let mut exec_cli = ExecutionServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_secret),
    ));
    let mut exec_stream = exec_cli
        .execute(leader_execute_request(target_triple, "m2a2_real_link"))
        .await
        .expect("Execute RPC")
        .into_inner();

    let parent_job_id = match recv_worker_msg(&mut leader_rx, "AssignJob").await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj.job_id,
        other => panic!("expected AssignJob, got {other:?}"),
    };

    // 2. Connect real linux-ns Peer Worker (if host supports bwrap + clang) or mock peer worker.
    let mut real_peer_shutdown: Option<oneshot::Sender<()>> = None;
    let mut real_peer_handle: Option<JoinHandle<anyhow::Result<()>>> = None;
    let mut _real_peer_dir: Option<TempDir> = None;
    let mut mock_peer_handle: Option<JoinHandle<()>> = None;
    let mut mock_peer_tx: Option<mpsc::Sender<WorkerToCoordinator>> = None;

    if use_real_peer {
        let peer_dir = TempDir::new().expect("real peer tempdir");
        let mut peer_cfg = Config {
            data_dir: Some(peer_dir.path().to_path_buf()),
            ..Config::default()
        };
        peer_cfg.worker.coordinator_url = format!("http://{}", coord.addr);
        peer_cfg.worker.worker_id = Some("w-m2a2-real-peer".to_string());
        peer_cfg.worker.auth_token_env = Some(peer_secret.clone());
        peer_cfg.worker.allow_insecure_http_token = true;
        peer_cfg.worker.sandbox_mode = SANDBOX_MODE_LINUX_NS.to_string();
        peer_cfg.worker.max_concurrent_jobs = 2;
        peer_cfg.worker.tenant_pool = "default".to_string();
        peer_cfg.worker.drain_timeout_secs = 15;

        let (sd_tx, sd_rx) = oneshot::channel();
        let (_dr_tx, dr_rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(async move { run_worker_with_drain(&peer_cfg, sd_rx, dr_rx).await });
        real_peer_shutdown = Some(sd_tx);
        real_peer_handle = Some(handle);
        _real_peer_dir = Some(peer_dir);

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if coord
                    .state
                    .list_workers_admin()
                    .workers
                    .iter()
                    .any(|w| w.worker_id == "w-m2a2-real-peer")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("real linux-ns peer did not register with Coordinator");
    } else {
        let (peer_tx, mut peer_rx) = connect_mock_worker(
            coord.channel.clone(),
            &peer_secret,
            "w-m2a2-mock-peer",
            2,
            4 * GIB,
            10.0,
            vec![peer_only_toolchain(target_triple)],
            vec![DtltoClangBackend {
                llvm_major,
                supported_targets: vec![target_triple.to_string()],
            }],
        )
        .await;
        let peer_tx_c = peer_tx.clone();
        let ch = coord.channel.clone();
        let sec = peer_secret.clone();
        let tt = target_triple.to_string();
        let handle = tokio::spawn(async move {
            let mut peer_cas = CasServiceClient::new(InterceptedService::new(ch, ic(&sec)));
            for _ in 0..2 {
                let task = match recv_worker_msg(&mut peer_rx, "mock ThinLtoBackendTask").await {
                    coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
                    other => panic!("expected ThinLtoBackendTask, got {other:?}"),
                };
                let mut digests = vec![task.primary_bc_digest.clone(), task.index_bc_digest.clone()];
                for imp in &task.imports {
                    digests.push(imp.digest.clone());
                }
                let downloaded = batch_download_cas_blobs(&mut peer_cas, digests).await;
                assert!(downloaded.contains_key(&task.primary_bc_digest));
                assert!(downloaded.contains_key(&task.index_bc_digest));

                let obj = make_minimal_et_rel_elf64(&tt);
                let obj_digest = blake3::hash(&obj).to_hex().to_string();
                let obj_inline =
                    zstd::bulk::compress(&obj, ZSTD_LEVEL_DEFAULT).expect("zstd compress obj");
                peer_tx_c
                    .send(WorkerToCoordinator {
                        msg: Some(proto_done_ok(
                            &task,
                            obj_digest,
                            obj.len() as u64,
                            obj_inline,
                        )),
                    })
                    .await
                    .expect("send ThinLtoBackendDone");
            }
        });
        mock_peer_tx = Some(peer_tx);
        mock_peer_handle = Some(handle);
    }

    // 3. Submit 2-module ThinLTO batch.
    let batch_id = "batch-m2a2-real-2crate";
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: batch_id.to_string(),
                    parent_job_id: parent_job_id.clone(),
                    llvm_major,
                    target_triple: target_triple.to_string(),
                    common_backend_args: vec![
                        format!("--target={target_triple}"),
                        "-O2".to_string(),
                        "-fpic".to_string(),
                    ],
                    jobs: vec![
                        ThinLtoJobSpec {
                            job_index: 0,
                            primary_bc_name: "a.bc".to_string(),
                            primary_bc_digest: a_bc_digest.clone(),
                            index_bc_name: "a.bc.thinlto.bc".to_string(),
                            index_bc_digest: a_idx_digest.clone(),
                            imports: vec![ThinLtoImportInput {
                                name: "b.bc".to_string(),
                                digest: b_bc_digest.clone(),
                            }],
                            primary_bc_raw_size: 0,
                            cluster_affinity_digest: String::new(),
                            dwo_file_name: String::new(),
                            canonical_index_digest: String::new(),
                        },
                        ThinLtoJobSpec {
                            job_index: 1,
                            primary_bc_name: "b.bc".to_string(),
                            primary_bc_digest: b_bc_digest.clone(),
                            index_bc_name: "b.bc.thinlto.bc".to_string(),
                            index_bc_digest: b_idx_digest.clone(),
                            imports: Vec::new(),
                            primary_bc_raw_size: 0,
                            cluster_affinity_digest: String::new(),
                            dwo_file_name: String::new(),
                            canonical_index_digest: String::new(),
                        },
                    ],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send ThinLtoBatchSubmit");

    let missing_digests = match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(req.batch_id, batch_id);
            assert!(
                req.rejected_reason.is_empty(),
                "unexpected rejection: {}",
                req.rejected_reason
            );
            assert_eq!(req.missing_digests.len(), 4);
            req.missing_digests
        }
        other => panic!("expected ThinLtoRequestBlobs, got {other:?}"),
    };

    let mut payload_map = HashMap::new();
    payload_map.insert(a_bc_digest.clone(), a_bc.clone());
    payload_map.insert(b_bc_digest.clone(), b_bc.clone());
    payload_map.insert(a_idx_digest.clone(), a_idx.clone());
    payload_map.insert(b_idx_digest.clone(), b_idx.clone());

    let mut upload_chunks = Vec::new();
    let mut expected_uploaded_bytes = 0u64;
    for d in &missing_digests {
        let data = payload_map.get(d).expect("missing digest in payload map");
        expected_uploaded_bytes += data.len() as u64;
        upload_chunks.extend(make_transient_chunks(batch_id, d, data));
    }

    let mut dtlto_cli = DtltoServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&leader_secret),
    ));
    let up_resp = dtlto_cli
        .upload_transient_blobs(tokio_stream::iter(upload_chunks))
        .await
        .expect("UploadTransientBlobs")
        .into_inner();
    assert_eq!(up_resp.blobs_uploaded, 4);
    assert_eq!(up_resp.bytes_uploaded, expected_uploaded_bytes);

    // Transient blobs live only in dtlto_transient; persistent CAS/hot_cache untouched.
    assert_eq!(coord.state.dtlto_transient.live_bytes(), expected_uploaded_bytes);
    assert_eq!(coord.state.cas.stats().blob_count, 0);
    assert_eq!(coord.state.cas.stats().total_bytes, 0);
    assert_eq!(coord.state.cas_eviction_seq(), 0);
    assert_eq!(coord.state.hot_cache.stats().entries, 0);

    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: batch_id.to_string(),
                    parent_job_id: parent_job_id.clone(),
                },
            )),
        })
        .await
        .expect("send ThinLtoBatchInputsReady");

    // 4. Receive both compiled ThinLtoJobResult objects and verify valid ET_REL ELF64.
    let mut results_by_idx: HashMap<u32, ThinLtoJobResult> = HashMap::new();
    while results_by_idx.len() < 2 {
        match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult").await {
            coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
                assert_eq!(res.batch_id, batch_id);
                assert_eq!(res.parent_job_id, parent_job_id);
                assert!(!res.compile_locally, "unexpected fallback: {}", res.error);
                assert!(!res.from_cache);
                results_by_idx.insert(res.job_index, res);
            }
            other => panic!("expected ThinLtoJobResult, got {other:?}"),
        }
    }

    let mut leader_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&leader_secret),
    ));
    let mut compiled_objs: Vec<Vec<u8>> = Vec::with_capacity(2);
    for idx in [0u32, 1u32] {
        let res = results_by_idx.remove(&idx).expect("missing job_index result");
        let obj_bytes = if !res.obj_zstd_inline.is_empty() {
            decompress_bitcode_inline(&res.obj_zstd_inline, res.obj_raw_size as usize)
                .expect("decompress inline ThinLTO .o")
        } else {
            download_cas_blob(&mut leader_cas, &res.obj_digest).await
        };
        assert_eq!(obj_bytes.len() as u64, res.obj_raw_size);
        assert_eq!(blake3::hash(&obj_bytes).to_hex().to_string(), res.obj_digest);
        assert!(
            is_valid_object_for_target(&obj_bytes, target_triple),
            "expected valid ET_REL ELF64 object for {target_triple}"
        );
        compiled_objs.push(obj_bytes);
    }

    // Wait for immediate transient cleanup after batch completion; transient inputs must never
    // enter persistent CAS (only the 2 compiled `.o` outputs are persisted for M3's Cloud ThinLTO
    // Object Cache), and neither CAS eviction nor hot_cache are touched.
    tokio::time::timeout(Duration::from_secs(3), async {
        while coord.state.dtlto_transient.live_bytes() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("transient blobs must be deleted immediately after batch completion");
    for input_digest in [&a_bc_digest, &b_bc_digest, &a_idx_digest, &b_idx_digest] {
        assert!(
            !coord
                .state
                .cas
                .contains_and_touch(&shardc::cas::CasBlobKey::new(input_digest, false)),
            "transient DTLTO input {input_digest} must never be persisted in CAS"
        );
    }
    assert_eq!(coord.state.cas.stats().blob_count, 2);
    assert_eq!(coord.state.cas_eviction_seq(), 0);
    assert_eq!(coord.state.hot_cache.stats().entries, 0);

    // Shut down the batch-1 peer before running batch-2 CAS-backed .o pin lifetime verification.
    if let Some(tx) = real_peer_shutdown.take() {
        let _ = tx.send(());
    }
    if let Some(h) = real_peer_handle.take() {
        let res = tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("real peer shutdown timeout")
            .expect("real peer task panic");
        assert!(res.is_ok(), "real peer error: {res:?}");
    }
    drop(mock_peer_tx.take());
    if let Some(h) = mock_peer_handle.take() {
        h.await.expect("mock peer task");
    }

    // 5. Verify CAS-backed .o output pin + leader download lifetime until finish_job.
    let (cas_peer_tx, mut cas_peer_rx) = connect_mock_worker(
        coord.channel.clone(),
        &cas_peer_secret,
        "w-m2a2-cas-peer",
        1,
        4 * GIB,
        10.0,
        vec![peer_only_toolchain(target_triple)],
        vec![DtltoClangBackend {
            llvm_major,
            supported_targets: vec![target_triple.to_string()],
        }],
    )
    .await;

    let batch2_id = "batch-m2a2-cas-obj";
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: batch2_id.to_string(),
                    parent_job_id: parent_job_id.clone(),
                    llvm_major,
                    target_triple: target_triple.to_string(),
                    common_backend_args: vec!["-O2".to_string()],
                    jobs: vec![ThinLtoJobSpec {
                        job_index: 0,
                        primary_bc_name: "a.bc".to_string(),
                        primary_bc_digest: a_bc_digest.clone(),
                        index_bc_name: "a.bc.thinlto.bc".to_string(),
                        index_bc_digest: a_idx_digest.clone(),
                        imports: Vec::new(),
                        primary_bc_raw_size: 0,
                        cluster_affinity_digest: String::new(),
                        dwo_file_name: String::new(),
                        canonical_index_digest: String::new(),
                    }],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send ThinLtoBatchSubmit #2");
    match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs #2").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(req.batch_id, batch2_id);
            assert_eq!(req.missing_digests.len(), 2);
        }
        other => panic!("expected ThinLtoRequestBlobs #2, got {other:?}"),
    }
    let mut up2 = make_transient_chunks(batch2_id, &a_bc_digest, &a_bc);
    up2.extend(make_transient_chunks(batch2_id, &a_idx_digest, &a_idx));
    dtlto_cli
        .upload_transient_blobs(tokio_stream::iter(up2))
        .await
        .expect("UploadTransientBlobs #2");

    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: batch2_id.to_string(),
                    parent_job_id: parent_job_id.clone(),
                },
            )),
        })
        .await
        .expect("send ThinLtoBatchInputsReady #2");

    let task2 = match recv_worker_msg(&mut cas_peer_rx, "ThinLtoBackendTask #2").await {
        coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
        other => panic!("expected ThinLtoBackendTask #2, got {other:?}"),
    };
    let mut cas_peer_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&cas_peer_secret),
    ));
    let dl2 = batch_download_cas_blobs(
        &mut cas_peer_cas,
        vec![task2.primary_bc_digest.clone(), task2.index_bc_digest.clone()],
    )
    .await;
    assert_eq!(dl2[&a_bc_digest], a_bc);
    assert_eq!(dl2[&a_idx_digest], a_idx);

    let cas_obj = compiled_objs[0].clone();
    let cas_obj_digest = blake3::hash(&cas_obj).to_hex().to_string();
    upload_cas_blob(&mut cas_peer_cas, &cas_obj_digest, &cas_obj).await;
    cas_peer_tx
        .send(WorkerToCoordinator {
            msg: Some(proto_done_ok(
                &task2,
                cas_obj_digest.clone(),
                cas_obj.len() as u64,
                Vec::new(),
            )),
        })
        .await
        .expect("send ThinLtoBackendDone #2");

    match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult #2").await {
        coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
            assert_eq!(res.batch_id, batch2_id);
            assert!(!res.compile_locally);
            assert_eq!(res.obj_digest, cas_obj_digest);
            assert!(res.obj_zstd_inline.is_empty());
        }
        other => panic!("expected ThinLtoJobResult #2, got {other:?}"),
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord.state.dtlto_transient.live_bytes() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("transient blobs must be deleted after batch #2 completion");

    // Leader's .o pin and download authorization persist until parent JobCompleted (finish_job).
    assert!(coord.state.cas.is_pinned(&cas_obj_digest));
    assert!(
        coord
            .state
            .can_worker_download_digest(&leader_tok_id, &cas_obj_digest)
    );
    let downloaded_obj = download_cas_blob(&mut leader_cas, &cas_obj_digest).await;
    assert_eq!(downloaded_obj, cas_obj);

    // Finish parent job -> pin and leader CAS authorization are released!
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: parent_job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    ..Default::default()
                }),
                duration_ms: 25,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .expect("send JobCompleted");
    assert!(matches!(
        recv_terminal_execute_event(&mut exec_stream, "m2a2_real_link").await,
        execute_event::Event::Completed(ref c) if c.exit_code == 0
    ));

    assert!(!coord.state.cas.is_pinned(&cas_obj_digest));
    assert!(
        !coord
            .state
            .can_worker_download_digest(&leader_tok_id, &cas_obj_digest)
    );
    let post_finish_err = leader_cas
        .download_blob(DownloadBlobRequest {
            digest: cas_obj_digest,
            preferred_zstd_level: 0,
        })
        .await
        .expect_err("leader .o download must fail after finish_job");
    assert_eq!(post_finish_err.code(), Code::NotFound);

    drop(leader_tx);
    drop(cas_peer_tx);
    coord.shutdown().await;
}

#[tokio::test]
async fn m2a2_zero_slot_parking_avoids_deadlock_with_cap_one_and_oom_retries_on_higher_ram_peer() {
    let target_triple = host_triple_str();
    let coord = spawn_test_coordinator(|cfg| {
        cfg.coordinator.dtlto_transient_cas_max_bytes = 16 * 1024 * 1024;
        cfg.coordinator.dtlto_max_parked_leaders_per_worker = 2;
        cfg.coordinator.queue_wait_ms = 5000;
        cfg.coordinator.max_cpu_slots_per_job = 2;
    })
    .await;

    let tenant_quotas = TenantQuotas {
        max_concurrent_jobs: 1,
        ..TenantQuotas::pro()
    };
    let (_, tenant_secret) = issue_token(
        &coord.state,
        AuthRole::Tenant,
        Some("acme"),
        Some(tenant_quotas),
        "tenant-cap1",
    );
    let (_, leader_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "leader-1slot");
    let (_, low_ram_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "peer-4g");
    let (_, high_ram_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "peer-8g");

    // 1. Connect 1-slot Link Leader and two peers (4 GiB low-RAM faster, 8 GiB high-RAM slower).
    let (leader_tx, mut leader_rx) = connect_mock_worker(
        coord.channel.clone(),
        &leader_secret,
        "w-leader-1slot",
        1,
        4 * GIB,
        10.0,
        vec![leader_toolchain(target_triple)],
        Vec::new(),
    )
    .await;

    let (low_tx, mut low_rx) = connect_mock_worker(
        coord.channel.clone(),
        &low_ram_secret,
        "w-peer-4g",
        1,
        4 * GIB,
        100.0,
        vec![peer_only_toolchain(target_triple)],
        vec![DtltoClangBackend {
            llvm_major: 22,
            supported_targets: vec![target_triple.to_string()],
        }],
    )
    .await;

    let (high_tx, mut high_rx) = connect_mock_worker(
        coord.channel.clone(),
        &high_ram_secret,
        "w-peer-8g",
        1,
        8 * GIB,
        5.0,
        vec![peer_only_toolchain(target_triple)],
        vec![DtltoClangBackend {
            llvm_major: 22,
            supported_targets: vec![target_triple.to_string()],
        }],
    )
    .await;

    let mut exec_cli = ExecutionServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_secret),
    ));
    let mut exec1_stream = exec_cli
        .execute(leader_execute_request(target_triple, "oom_park_crate_1"))
        .await
        .expect("Execute #1")
        .into_inner();
    let parent_job_id = match recv_worker_msg(&mut leader_rx, "AssignJob #1").await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj.job_id,
        other => panic!("expected AssignJob #1, got {other:?}"),
    };

    // 2. Submit DTLTO batch & mark inputs ready BEFORE parking:
    //    with tenant max_concurrent_jobs = 1, task MUST stay queued (no deadlock escape) until park!
    let bc = b"oom-primary-bc".to_vec();
    let idx = b"oom-index-bc".to_vec();
    let bc_digest = blake3::hash(&bc).to_hex().to_string();
    let idx_digest = blake3::hash(&idx).to_hex().to_string();

    let batch_id = "batch-oom-park";
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: batch_id.to_string(),
                    parent_job_id: parent_job_id.clone(),
                    llvm_major: 22,
                    target_triple: target_triple.to_string(),
                    common_backend_args: vec!["-O2".to_string()],
                    jobs: vec![ThinLtoJobSpec {
                        job_index: 0,
                        primary_bc_name: "a.bc".to_string(),
                        primary_bc_digest: bc_digest.clone(),
                        index_bc_name: "a.bc.thinlto.bc".to_string(),
                        index_bc_digest: idx_digest.clone(),
                        imports: Vec::new(),
                        primary_bc_raw_size: 0,
                        cluster_affinity_digest: String::new(),
                        dwo_file_name: String::new(),
                        canonical_index_digest: String::new(),
                    }],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send ThinLtoBatchSubmit");
    match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(req.missing_digests.len(), 2);
        }
        other => panic!("expected ThinLtoRequestBlobs, got {other:?}"),
    }
    let mut chunks = make_transient_chunks(batch_id, &bc_digest, &bc);
    chunks.extend(make_transient_chunks(batch_id, &idx_digest, &idx));
    let mut dtlto_cli = DtltoServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&leader_secret),
    ));
    dtlto_cli
        .upload_transient_blobs(tokio_stream::iter(chunks))
        .await
        .expect("UploadTransientBlobs");

    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: batch_id.to_string(),
                    parent_job_id: parent_job_id.clone(),
                },
            )),
        })
        .await
        .expect("send ThinLtoBatchInputsReady");

    // Verify neither peer receives the task while leader still holds the tenant's sole slot.
    assert!(
        tokio::time::timeout(Duration::from_millis(80), low_rx.message())
            .await
            .is_err(),
        "low-RAM peer must not run DTLTO task while unparked leader holds tenant cap=1"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(40), high_rx.message())
            .await
            .is_err(),
        "high-RAM peer must not run DTLTO task while unparked leader holds tenant cap=1"
    );

    // 3. Park Link Leader at 0 slots -> DTLTO task immediately dispatches to w-peer-4g!
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::DtltoLeaderPark(
                DtltoLeaderParkRequest {
                    job_id: parent_job_id.clone(),
                },
            )),
        })
        .await
        .expect("send DtltoLeaderPark");
    match recv_worker_msg(&mut leader_rx, "DtltoLeaderParkAck").await {
        coordinator_to_worker::Msg::DtltoLeaderParkAck(ack) => {
            assert_eq!(ack.job_id, parent_job_id);
            assert!(ack.parked, "expected parked=true, got {}", ack.reason);
        }
        other => panic!("expected DtltoLeaderParkAck, got {other:?}"),
    }

    let attempt1 = match recv_worker_msg(&mut low_rx, "attempt 1 on w-peer-4g").await {
        coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
        other => panic!("expected ThinLtoBackendTask on w-peer-4g, got {other:?}"),
    };
    assert_eq!(attempt1.batch_id, batch_id);
    assert_eq!(attempt1.min_memory_bytes, 0);

    // 4. Simulate cgroup OOM on 4 GiB peer -> retries automatically on 8 GiB peer with > 4 GiB floor!
    low_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBackendDone(
                ThinLtoBackendDone {
                    task_id: attempt1.task_id,
                    batch_id: attempt1.batch_id,
                    parent_job_id: attempt1.parent_job_id,
                    job_index: attempt1.job_index,
                    ok: false,
                    error: "killed by cgroup OOM".to_string(),
                    oom_killed: true,
                    oom_limit_bytes: 4 * GIB,
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("send OOM ThinLtoBackendDone");

    let attempt2 = match recv_worker_msg(&mut high_rx, "OOM retry on w-peer-8g").await {
        coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
        other => panic!("expected ThinLtoBackendTask retry on w-peer-8g, got {other:?}"),
    };
    assert_eq!(attempt2.batch_id, batch_id);
    assert!(
        attempt2.min_memory_bytes > 4 * GIB,
        "expected escalated min_memory_bytes > 4 GiB, got {}",
        attempt2.min_memory_bytes
    );
    assert_eq!(attempt2.min_memory_bytes, 8 * GIB);

    // 5. While w-peer-8g holds the tenant's 1 slot, request leader resume AND enqueue a 2nd job.
    //    Leader resume MUST queue and then win strictly ahead of the queued 2nd job!
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::DtltoLeaderResume(
                DtltoLeaderResumeRequest {
                    job_id: parent_job_id.clone(),
                    desired_extra_slots: 1,
                },
            )),
        })
        .await
        .expect("send DtltoLeaderResume");
    let mut exec2_stream = exec_cli
        .execute(leader_execute_request(target_triple, "oom_park_crate_2"))
        .await
        .expect("Execute #2")
        .into_inner();
    assert!(
        tokio::time::timeout(Duration::from_millis(80), leader_rx.message())
            .await
            .is_err(),
        "resume grant and queued job #2 must wait while DTLTO task holds tenant cap=1"
    );

    // Complete attempt 2 on w-peer-8g.
    let obj = make_minimal_et_rel_elf64(target_triple);
    let obj_digest = blake3::hash(&obj).to_hex().to_string();
    let obj_inline = zstd::bulk::compress(&obj, ZSTD_LEVEL_DEFAULT).expect("zstd compress obj");
    high_tx
        .send(WorkerToCoordinator {
            msg: Some(proto_done_ok(
                &attempt2,
                obj_digest.clone(),
                obj.len() as u64,
                obj_inline,
            )),
        })
        .await
        .expect("send attempt 2 ThinLtoBackendDone");

    // Leader must receive ThinLtoJobResult and DtltoLeaderResumeGrant BEFORE AssignJob #2!
    let mut got_result = false;
    let mut got_resume_grant = false;
    while !(got_result && got_resume_grant) {
        match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult / DtltoLeaderResumeGrant").await {
            coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
                assert_eq!(res.batch_id, batch_id);
                assert!(!res.compile_locally);
                assert_eq!(res.obj_digest, obj_digest);
                got_result = true;
            }
            coordinator_to_worker::Msg::DtltoLeaderResumeGrant(grant) => {
                assert_eq!(grant.job_id, parent_job_id);
                assert_eq!(grant.granted_slots, 1);
                got_resume_grant = true;
            }
            coordinator_to_worker::Msg::AssignJob(aj) => {
                panic!("wait_queue job {} stole slot ahead of resuming leader!", aj.job_id);
            }
            other => panic!("unexpected leader message: {other:?}"),
        }
    }

    assert!(
        tokio::time::timeout(Duration::from_millis(60), leader_rx.message())
            .await
            .is_err(),
        "queued job #2 must not dispatch until resumed leader finishes"
    );

    // Finish leader #1 -> job #2 dispatches and completes cleanly.
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: parent_job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    ..Default::default()
                }),
                duration_ms: 15,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .expect("send JobCompleted #1");
    assert!(matches!(
        recv_terminal_execute_event(&mut exec1_stream, "exec1").await,
        execute_event::Event::Completed(ref c) if c.exit_code == 0
    ));

    let job2_id = match recv_worker_msg(&mut leader_rx, "AssignJob #2").await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj.job_id,
        other => panic!("expected AssignJob #2 after leader finished, got {other:?}"),
    };
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: job2_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    ..Default::default()
                }),
                duration_ms: 5,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .expect("send JobCompleted #2");
    assert!(matches!(
        recv_terminal_execute_event(&mut exec2_stream, "exec2").await,
        execute_event::Event::Completed(ref c) if c.exit_code == 0
    ));

    drop(leader_tx);
    drop(low_tx);
    drop(high_tx);
    coord.shutdown().await;
}

#[tokio::test]
async fn m2a2_transient_cap_and_tenant_isolation_fail_closed() {
    let target_triple = host_triple_str();
    let coord = spawn_test_coordinator(|cfg| {
        cfg.coordinator.cas_max_bytes = 64 * 1024;
        cfg.coordinator.dtlto_transient_cas_max_bytes = 4096;
        cfg.coordinator.dtlto_max_parked_leaders_per_worker = 2;
    })
    .await;

    let (_, tenant_a_secret) = issue_token(
        &coord.state,
        AuthRole::Tenant,
        Some("tenant-a"),
        Some(TenantQuotas::pro()),
        "tenant-a",
    );
    let (_, tenant_b_secret) = issue_token(
        &coord.state,
        AuthRole::Tenant,
        Some("tenant-b"),
        Some(TenantQuotas::pro()),
        "tenant-b",
    );
    let (_, leader_a_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "leader-a");
    let (_, other_worker_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "other-worker");
    let (_, peer_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "peer-worker");

    // 1. Seed a persistent .rlib blob for Tenant A before any DTLTO transient uploads.
    let rlib_bytes = vec![b'R'; 2048];
    let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
    let mut tenant_a_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_a_secret),
    ));
    upload_cas_blob(&mut tenant_a_cas, &rlib_digest, &rlib_bytes).await;
    assert_eq!(coord.state.cas.stats().blob_count, 1);
    assert_eq!(coord.state.cas.stats().total_bytes, rlib_bytes.len() as u64);
    assert_eq!(coord.state.cas_eviction_seq(), 0);

    // 2. Connect Leader A and Peer worker, then assign parent job for Tenant A.
    let (leader_tx, mut leader_rx) = connect_mock_worker(
        coord.channel.clone(),
        &leader_a_secret,
        "w-iso-leader",
        2,
        4 * GIB,
        10.0,
        vec![leader_toolchain(target_triple)],
        Vec::new(),
    )
    .await;
    let (peer_tx, mut peer_rx) = connect_mock_worker(
        coord.channel.clone(),
        &peer_secret,
        "w-iso-peer",
        2,
        4 * GIB,
        10.0,
        vec![peer_only_toolchain(target_triple)],
        vec![DtltoClangBackend {
            llvm_major: 22,
            supported_targets: vec![target_triple.to_string()],
        }],
    )
    .await;

    let mut exec_a = ExecutionServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_a_secret),
    ));
    let mut exec_stream = exec_a
        .execute(leader_execute_request(target_triple, "tenant_a_link"))
        .await
        .expect("Execute Tenant A")
        .into_inner();
    let parent_job_id = match recv_worker_msg(&mut leader_rx, "AssignJob Tenant A").await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj.job_id,
        other => panic!("expected AssignJob, got {other:?}"),
    };

    // 3. Uploading beyond dtlto_transient_cas_max_bytes (4096) returns ResourceExhausted
    //    without evicting persistent .rlib blobs.
    let huge_bc = vec![b'H'; 6000];
    let tiny_idx = vec![b'I'; 128];
    let huge_digest = blake3::hash(&huge_bc).to_hex().to_string();
    let tiny_idx_digest = blake3::hash(&tiny_idx).to_hex().to_string();
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: "batch-over-cap".to_string(),
                    parent_job_id: parent_job_id.clone(),
                    llvm_major: 22,
                    target_triple: target_triple.to_string(),
                    common_backend_args: vec!["-O2".to_string()],
                    jobs: vec![ThinLtoJobSpec {
                        job_index: 0,
                        primary_bc_name: "huge.bc".to_string(),
                        primary_bc_digest: huge_digest.clone(),
                        index_bc_name: "huge.bc.thinlto.bc".to_string(),
                        index_bc_digest: tiny_idx_digest.clone(),
                        imports: Vec::new(),
                        primary_bc_raw_size: 0,
                        cluster_affinity_digest: String::new(),
                        dwo_file_name: String::new(),
                        canonical_index_digest: String::new(),
                    }],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send batch-over-cap");
    match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs over-cap").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(req.missing_digests.len(), 2);
        }
        other => panic!("expected ThinLtoRequestBlobs, got {other:?}"),
    }

    let mut leader_dtlto = DtltoServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&leader_a_secret),
    ));
    let cap_err = leader_dtlto
        .upload_transient_blobs(tokio_stream::iter(make_transient_chunks(
            "batch-over-cap",
            &huge_digest,
            &huge_bc,
        )))
        .await
        .expect_err("upload exceeding transient cap must return ResourceExhausted");
    assert_eq!(cap_err.code(), Code::ResourceExhausted);
    assert_eq!(coord.state.dtlto_transient.live_bytes(), 0);
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchCancel(
                ThinLtoBatchCancel {
                    batch_id: "batch-over-cap".to_string(),
                    parent_job_id: parent_job_id.clone(),
                    reason: "cap test cleanup".to_string(),
                },
            )),
        })
        .await
        .expect("cancel batch-over-cap");

    // Multi-blob cumulative cap breach (2500 + 2500 > 4096) also fails closed with ResourceExhausted.
    let mid_a = vec![b'M'; 2500];
    let mid_b = vec![b'N'; 2500];
    let mid_a_digest = blake3::hash(&mid_a).to_hex().to_string();
    let mid_b_digest = blake3::hash(&mid_b).to_hex().to_string();
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: "batch-cum-cap".to_string(),
                    parent_job_id: parent_job_id.clone(),
                    llvm_major: 22,
                    target_triple: target_triple.to_string(),
                    common_backend_args: vec!["-O2".to_string()],
                    jobs: vec![ThinLtoJobSpec {
                        job_index: 0,
                        primary_bc_name: "mid_a.bc".to_string(),
                        primary_bc_digest: mid_a_digest.clone(),
                        index_bc_name: "mid_b.thinlto.bc".to_string(),
                        index_bc_digest: mid_b_digest.clone(),
                        imports: Vec::new(),
                        primary_bc_raw_size: 0,
                        cluster_affinity_digest: String::new(),
                        dwo_file_name: String::new(),
                        canonical_index_digest: String::new(),
                    }],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send batch-cum-cap");
    let _ = recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs cum-cap").await;
    let mut cum_chunks = make_transient_chunks("batch-cum-cap", &mid_a_digest, &mid_a);
    cum_chunks.extend(make_transient_chunks("batch-cum-cap", &mid_b_digest, &mid_b));
    let cum_err = leader_dtlto
        .upload_transient_blobs(tokio_stream::iter(cum_chunks))
        .await
        .expect_err("cumulative upload exceeding cap must return ResourceExhausted");
    assert_eq!(cum_err.code(), Code::ResourceExhausted);
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchCancel(
                ThinLtoBatchCancel {
                    batch_id: "batch-cum-cap".to_string(),
                    parent_job_id: parent_job_id.clone(),
                    reason: "cum cap cleanup".to_string(),
                },
            )),
        })
        .await
        .expect("cancel batch-cum-cap");
    tokio::time::timeout(Duration::from_secs(3), async {
        while coord.state.dtlto_transient.live_bytes() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("transient blobs from canceled over-cap batch must be cleaned");

    // Persistent .rlib was NOT evicted!
    assert_eq!(coord.state.cas.stats().blob_count, 1);
    assert_eq!(coord.state.cas.stats().total_bytes, rlib_bytes.len() as u64);
    assert_eq!(coord.state.cas_eviction_seq(), 0);
    assert_eq!(download_cas_blob(&mut tenant_a_cas, &rlib_digest).await, rlib_bytes);

    // 4. Tenant isolation & cross-worker isolation: Tenant B and unauthorized workers cannot
    //    download Tenant A's transient .bc digests; disconnect cancels peer task & deletes on disk.
    let iso_bc = vec![b'A'; 1024];
    let iso_idx = vec![b'B'; 512];
    let iso_bc_digest = blake3::hash(&iso_bc).to_hex().to_string();
    let iso_idx_digest = blake3::hash(&iso_idx).to_hex().to_string();
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: "batch-iso".to_string(),
                    parent_job_id: parent_job_id.clone(),
                    llvm_major: 22,
                    target_triple: target_triple.to_string(),
                    common_backend_args: vec!["-O2".to_string()],
                    jobs: vec![ThinLtoJobSpec {
                        job_index: 0,
                        primary_bc_name: "iso.bc".to_string(),
                        primary_bc_digest: iso_bc_digest.clone(),
                        index_bc_name: "iso.bc.thinlto.bc".to_string(),
                        index_bc_digest: iso_idx_digest.clone(),
                        imports: Vec::new(),
                        primary_bc_raw_size: 0,
                        cluster_affinity_digest: String::new(),
                        dwo_file_name: String::new(),
                        canonical_index_digest: String::new(),
                    }],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send batch-iso");
    match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs iso").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(
                req.missing_digests.iter().cloned().collect::<HashSet<_>>(),
                HashSet::from([iso_bc_digest.clone(), iso_idx_digest.clone()])
            );
        }
        other => panic!("expected ThinLtoRequestBlobs iso, got {other:?}"),
    }
    let mut iso_chunks = make_transient_chunks("batch-iso", &iso_bc_digest, &iso_bc);
    iso_chunks.extend(make_transient_chunks("batch-iso", &iso_idx_digest, &iso_idx));
    leader_dtlto
        .upload_transient_blobs(tokio_stream::iter(iso_chunks))
        .await
        .expect("upload batch-iso transient blobs");
    assert_eq!(coord.state.dtlto_transient.live_bytes(), 1536);

    // Tenant B cannot download Tenant A's transient .bc digest via DownloadBlob or BatchDownloadBlobs.
    let mut tenant_b_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_b_secret),
    ));
    let dl_b_err = tenant_b_cas
        .download_blob(DownloadBlobRequest {
            digest: iso_bc_digest.clone(),
            preferred_zstd_level: 0,
        })
        .await
        .expect_err("Tenant B must be denied Tenant A transient digest");
    assert_eq!(dl_b_err.code(), Code::NotFound);

    let mut batch_dl_b = tenant_b_cas
        .batch_download_blobs(BatchDownloadBlobsRequest {
            digests: vec![iso_bc_digest.clone()],
            preferred_zstd_level: 0,
        })
        .await
        .expect("batch_download_blobs stream opens")
        .into_inner();
    let ev_b = tokio::time::timeout(Duration::from_secs(3), batch_dl_b.message())
        .await
        .expect("timeout batch_dl_b")
        .expect("batch_dl_b err")
        .expect("batch_dl_b event");
    assert!(matches!(
        ev_b.event,
        Some(batch_download_blob_event::Event::NotFoundDigest(ref d)) if d == &iso_bc_digest
    ));

    // Unauthorized worker cannot download transient digest either.
    let mut other_worker_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&other_worker_secret),
    ));
    let dl_other_err = other_worker_cas
        .download_blob(DownloadBlobRequest {
            digest: iso_bc_digest.clone(),
            preferred_zstd_level: 0,
        })
        .await
        .expect_err("unauthorized worker must get NotFound");
    assert_eq!(dl_other_err.code(), Code::NotFound);

    // Dispatch batch-iso to peer, then disconnect leader while peer task is in-flight!
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: "batch-iso".to_string(),
                    parent_job_id,
                },
            )),
        })
        .await
        .expect("send ThinLtoBatchInputsReady iso");

    let inflight_task = match recv_worker_msg(&mut peer_rx, "ThinLtoBackendTask iso").await {
        coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
        other => panic!("expected ThinLtoBackendTask iso, got {other:?}"),
    };

    // Disconnect Leader A abruptly.
    drop(leader_tx);
    drop(leader_rx);

    // Peer must receive CancelJob for the in-flight task.
    match recv_worker_msg(&mut peer_rx, "CancelJob on leader disconnect").await {
        coordinator_to_worker::Msg::CancelJob(cj) => {
            assert_eq!(cj.job_id, inflight_task.task_id);
        }
        other => panic!("expected CancelJob after leader disconnect, got {other:?}"),
    }

    // Tenant A's Execute stream terminates with an error/fallback reason when leader disconnects.
    assert!(matches!(
        recv_terminal_execute_event(&mut exec_stream, "leader disconnect").await,
        execute_event::Event::UnavailableReason(_) | execute_event::Event::TryLocalReason(_)
    ));

    // All transient blobs are deleted both from live_bytes() and on disk.
    tokio::time::timeout(Duration::from_secs(3), async {
        while coord.state.dtlto_transient.live_bytes() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("transient blobs must be deleted on leader disconnect");

    let mut transient_cfg = Config {
        data_dir: Some(coord.dir.path().to_path_buf()),
        ..Config::default()
    };
    transient_cfg.coordinator.multi_tenant = true;
    let transient_dir = transient_cfg.coordinator_dtlto_transient_cas_dir();
    let remaining_files: Vec<PathBuf> = WalkDir::new(&transient_dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();
    assert!(
        remaining_files.is_empty(),
        "expected zero transient files remaining on disk, found: {remaining_files:?}"
    );

    drop(peer_tx);
    coord.shutdown().await;
}

fn proto_done_ok(
    task: &shardc::proto::ThinLtoBackendTask,
    obj_digest: String,
    obj_raw_size: u64,
    obj_zstd_inline: Vec<u8>,
) -> worker_to_coordinator::Msg {
    worker_to_coordinator::Msg::ThinLtoBackendDone(ThinLtoBackendDone {
        task_id: task.task_id.clone(),
        batch_id: task.batch_id.clone(),
        parent_job_id: task.parent_job_id.clone(),
        job_index: task.job_index,
        ok: true,
        obj_digest,
        obj_raw_size,
        obj_zstd_inline,
        error: String::new(),
        duration_ms: 5,
        oom_killed: false,
        oom_limit_bytes: 0,
        obj_is_transient_s3: false,
        dwo_digest: String::new(),
        dwo_raw_size: 0,
    })
}
