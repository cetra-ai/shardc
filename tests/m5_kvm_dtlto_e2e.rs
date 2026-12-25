#![cfg(target_os = "linux")]

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use prost::Message as _;
use shardc::cas::{CasKeyMode, CasStore};
use shardc::client::daemon::{ClusterCapabilities, DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, DEFAULT_MAX_JOB_FSIZE_BYTES, SANDBOX_MODE_KVM_MICROVM};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener_with_shutdown};
use shardc::dtlto_validate::DTLTO_CANONICAL_DIR;
use shardc::guest::init::{GuestInitOps, RealGuestInitOps};
use shardc::guest::{GuestWorkerConfig, run_guest_worker_server};
use shardc::guest_proto::{
    BlobKeySpec, DataRequest, DataResponse, DtltoBackendJobDone, DtltoBackendObjectChunk,
    GuestCapabilities, GuestListenAddr, GuestRustDriver, GuestStream, RunDtltoBackendJobRequest,
    RunRustcJobRequest, RustcDtltoBatchSubmitChunk, RustcDtltoBatchSubmitHeader, RustcJobDone,
    RustcOutcomeKind, data_request, data_response, read_frame, write_frame,
};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::dtlto_service_client::DtltoServiceClient;
use shardc::proto::dtlto_service_server::{DtltoService, DtltoServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    CANONICAL_PREFIX, ClusterStatus, ConfirmDtltoOutputUploadRequest,
    ConfirmDtltoOutputUploadResponse, ConfirmPresignedUploadsRequest, ConfirmPresignedUploadsResponse,
    ConfirmRlibSplitUploadRequest, ConfirmRlibSplitUploadResponse,
    CoordinatorToWorker, DownloadBlobRequest, DtltoClangBackend, DtltoJobTelemetry,
    DtltoLeaderParkAck, DtltoLeaderParkRequest, DtltoLeaderResumeGrant, DtltoLeaderResumeRequest,
    DtltoTransientChunk, DtltoTransientUploadResponse, EMPTY_BLAKE3_HEX, ExecuteCRequest,
    ExecuteCResponse, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
    GetActionResultResponse, GetCObjectResultRequest, GetCObjectResultResponse,
    GetClusterStatusRequest, GetPresignedDownloadUrlsRequest, GetPresignedDownloadUrlsResponse,
    GlibcVersion, InputFile, InputKind, JobCompleted, LinkMode, LookupRlibSplitCacheRequest,
    LookupRlibSplitCacheResponse, MAX_GRPC_MESSAGE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, RequestDtltoOutputUploadUrlRequest,
    RequestDtltoOutputUploadUrlResponse, RequestPresignedUploadUrlsRequest,
    RequestPresignedUploadUrlsResponse, RequestRlibSplitUploadPlanRequest,
    RequestRlibSplitUploadPlanResponse, ThinLtoBackendDone, ThinLtoBackendTask,
    ThinLtoBatchInputsReady, ThinLtoBatchSubmit, ThinLtoImportInput,
    ThinLtoJobResult, ThinLtoJobSpec, ThinLtoMode, ThinLtoRequestBlobs, UploadBlobLiveAck,
    UploadBlobResponse, VerifyAndPinJobDwoOutputsRequest, VerifyAndPinJobDwoOutputsResponse,
    VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse, WorkerRegister, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::worker::bwrap::{BwrapDtltoError, WorkerSandboxMode, probe_bwrap_sandbox_with_seccomp};
use shardc::worker::cgroup::CgroupCpuController;
use shardc::worker::clang::{
    DiscoveredDtltoClang, discover_dtlto_clang_backends, is_valid_object_for_target,
};
use shardc::worker::erofs_store::{
    ErofsMountGuard, ErofsPacker, ErofsToolchainStore, compute_toolchain_erofs_hash,
};
use shardc::worker::executor::{
    ConfinedHostFile, ExecutionOutcome, OutputUploadEntry, OutputUploader,
};
use shardc::worker::guest_client::{
    GuestDataClient, HostGuestDtltoBridge, HostGuestSlotBridge, HostResolvedDtltoResult,
    RunRustcGuestHooks,
};
use shardc::worker::guest_verify::{GuestProtocolViolation, HostRustcVerifySpec};
use shardc::worker::run_worker_with_vm_pool;
use shardc::worker::seccomp::SeccompMode;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use shardc::worker::vm_driver::BaseSnapshotInfo;
use shardc::worker::vm_pool::{
    HostMemorySnapshot, MAX_TOOLCHAIN_SLOTS, ManagedVm, MicroVmPool, MicroVmPoolConfig, VmBackend,
};
use shardc::worker::vmm_launcher_proto::VmCgroupStatus;
use shardc::worker::WarmTenantsTracker;
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataMap;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status, Streaming};
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");
const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const JOB_TIMEOUT: Duration = Duration::from_secs(60);
const TEST_TIMEOUT: Duration = Duration::from_secs(30);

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
    "RUSTUP_TOOLCHAIN",
    "SHARDC_DISABLE",
    "SHARDC_NO_CACHE",
    "SHARDC_CONFIG",
    "SHARDC_WRAPPER_MODE",
    "SHARDC_COLOCATED_WORKER",
    "SHARDC_MAX_LOCAL_JOBS",
    "SHARDC_MAX_CARGO_JOBS",
    "SHARDC_HEDGE_DELAY_MS",
    "SHARDC_CGU_SHARDING",
    "SHARDC_WORKER_CGU_SHARDING",
    "SHARDC_COORDINATOR",
    "SHARDC_COORDINATOR_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_THIN_TARGET_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_CGU_SHARD_MIN_DURATION_MS",
    "SHARDC_COORDINATOR_CGU_MAX_SHARDS",
    "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES",
    "SHARDC_CLIENT_CACHE_LINKED_BINARIES",
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_OPTIMISTIC_EXECUTE",
    "SHARDC_CLIENT_LOCAL_AC_ENABLED",
    "SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES",
    "SHARDC_CLIENT_LOCAL_AC_MAX_BYTES",
    "SHARDC_TRANSPARENT_THINLTO",
    "SHARDC_TRACE_FILE",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_JOB_TIMEOUT_SECS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORK_DIR",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_BINARIES",
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES",
    "SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES",
    "SHARDC_THINLTO_SCOPE",
    "SHARDC_THINLTO_CODEGEN_UNITS",
    "SHARDC_DIRECT_FETCH",
    "SHARDC_BUILD_ID",
    "SHARDC_AUTH_TOKEN",
    "SHARDC_AUTH_TOKEN_FILE",
    "SHARDC_CLIENT_AUTH_TOKEN_FILE",
    "SHARDC_WORKER_AUTH_TOKEN_FILE",
    "SHARDC_ALLOW_INSECURE_HTTP_TOKEN",
    "LD_LIBRARY_PATH",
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

fn short_tmp_dir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .expect("failed creating short TempDir under /tmp")
}

fn path_without_shardc_shims() -> std::ffi::OsString {
    let orig = std::env::var_os("PATH").unwrap_or_default();
    let kept: Vec<PathBuf> = std::env::split_paths(&orig)
        .filter(|dir| {
            let cargo = dir.join("cargo");
            if let Ok(target) = fs::read_link(&cargo)
                && target
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "shardc")
            {
                return false;
            }
            !dir.ends_with(".shardc/shims")
        })
        .collect();
    std::env::join_paths(kept).unwrap_or(orig)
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

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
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

async fn run_binary_stdout(bin_path: &Path) -> String {
    let out = Command::new(bin_path)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin_path.display()));
    assert_output_ok(&out, &format!("running {}", bin_path.display()));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn parse_trace_jsonl(path: &Path) -> Vec<TraceRecord> {
    let text = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read trace file {}: {e}", path.display()));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str::<TraceRecord>(l)
                .unwrap_or_else(|e| panic!("invalid TraceRecord JSON {l:?}: {e}"))
        })
        .collect()
}

fn find_crate_trace<'a>(recs: &'a [TraceRecord], crate_name: &str) -> &'a TraceRecord {
    recs.iter()
        .find(|r| r.crate_name.as_deref() == Some(crate_name))
        .unwrap_or_else(|| panic!("missing trace record for crate {crate_name:?} in {recs:?}"))
}

fn assert_is_elf64_executable_0755(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o755,
        "expected 0o755 executable permissions at {}, got {mode:o}",
        path.display()
    );
    let mut f =
        fs::File::open(path).unwrap_or_else(|e| panic!("open {} failed: {e}", path.display()));
    let mut header = [0u8; 5];
    f.read_exact(&mut header)
        .unwrap_or_else(|e| panic!("read ELF header from {} failed: {e}", path.display()));
    assert_eq!(
        &header[0..4],
        b"\x7fELF",
        "expected ELF magic at {}",
        path.display()
    );
    assert_eq!(
        header[4],
        2,
        "expected ELF64 (EI_CLASS=2) at {}",
        path.display()
    );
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

struct DtltoHostPair {
    toolchain: DiscoveredToolchain,
    rustup_name: String,
    llvm_major: u32,
    clang: DiscoveredDtltoClang,
}

fn parse_llvm_major(llvm_version: &str) -> Option<u32> {
    llvm_version.split('.').next()?.parse::<u32>().ok()
}

fn discover_dtlto_host_pair() -> DtltoHostPair {
    let _bwrap = probe_bwrap_sandbox_with_seccomp(None, SeccompMode::Enforce)
        .expect("m5_kvm_dtlto_e2e requires working bwrap + seccomp sandbox on Linux host");
    let clangs = discover_dtlto_clang_backends();
    assert!(
        !clangs.is_empty(),
        "m5_kvm_dtlto_e2e requires clang-22+ DTLTO backend on host"
    );
    let toolchains = discover_toolchains();
    let mut candidates: Vec<(DiscoveredToolchain, String, u32, DiscoveredDtltoClang)> = Vec::new();
    for tc in toolchains {
        if !tc.info.supports_dtlto_leader || !tc.info.supports_bundled_rust_lld {
            continue;
        }
        let Some(ref rustup_name) = tc.rustup_toolchain_name else {
            continue;
        };
        let Some(major) = parse_llvm_major(&tc.info.llvm_version) else {
            continue;
        };
        if major < 22 {
            continue;
        }
        if let Some(clang) = clangs.iter().find(|c| {
            c.info.llvm_major == major
                && c.info
                    .supported_targets
                    .iter()
                    .any(|t| t == &tc.info.host_triple)
        }) {
            candidates.push((tc.clone(), rustup_name.clone(), major, clang.clone()));
        }
    }
    candidates.sort_by(|a, b| b.0.info.rustc_release.cmp(&a.0.info.rustc_release));
    let (toolchain, rustup_name, llvm_major, clang) = candidates.into_iter().next().expect(
        "m5_kvm_dtlto_e2e requires matching (supports_dtlto_leader rustup toolchain, clang-22+) pair",
    );
    eprintln!(
        "m5_kvm_dtlto_e2e: using rustup toolchain {:?} (rustc {}, LLVM {}, clang {} at {})",
        rustup_name,
        toolchain.info.rustc_release,
        toolchain.info.llvm_version,
        clang.info.llvm_major,
        clang.clang_bin.display(),
    );
    DtltoHostPair {
        toolchain,
        rustup_name,
        llvm_major,
        clang,
    }
}

fn find_matching_lld_for_major(major: u32) -> PathBuf {
    let flag_match = [format!("ld.lld-{major}"), "ld.lld".to_string()]
        .into_iter()
        .find_map(|name| {
            let out = std::process::Command::new("which").arg(&name).output().ok()?;
            if !out.status.success() {
                return None;
            }
            let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
            let ver = std::process::Command::new(&p)
                .args(["-flavor", "gnu", "--version"])
                .output()
                .ok()?;
            String::from_utf8_lossy(&ver.stdout)
                .contains(&format!("LLD {major}."))
                .then_some(p)
        });
    flag_match.unwrap_or_else(|| panic!("expected ld.lld-{major} or ld.lld matching LLD {major}.x on host"))
}

fn make_minimal_elf64_le_rel_for_host(target_triple: &str) -> Vec<u8> {
    let e_machine: u16 = match target_triple {
        "x86_64-unknown-linux-gnu" => 62,
        "aarch64-unknown-linux-gnu" => 183,
        other => panic!("unsupported host triple for minimal ELF64 ET_REL: {other}"),
    };
    let shstrtab: &[u8] = b"\0.shstrtab\0.rodata\0";
    let rodata_payload: &[u8] = b"m5-ok\0";
    let ehdr_len = 64usize;
    let rodata_off = ehdr_len;
    let shstrtab_off = rodata_off + rodata_payload.len();
    let shdr_off = (shstrtab_off + shstrtab.len() + 7) & !7;
    let shnum = 3u16;
    let total_len = shdr_off + (shnum as usize) * 64;
    let mut buf = vec![0u8; total_len];

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&shnum.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());

    buf[rodata_off..rodata_off + rodata_payload.len()].copy_from_slice(rodata_payload);
    buf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);

    let s1 = shdr_off + 64;
    buf[s1..s1 + 4].copy_from_slice(&11u32.to_le_bytes());
    buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[s1 + 8..s1 + 16].copy_from_slice(&2u64.to_le_bytes());
    buf[s1 + 24..s1 + 32].copy_from_slice(&(rodata_off as u64).to_le_bytes());
    buf[s1 + 32..s1 + 40].copy_from_slice(&(rodata_payload.len() as u64).to_le_bytes());

    let s2 = shdr_off + 128;
    buf[s2..s2 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
    buf[s2 + 24..s2 + 32].copy_from_slice(&(shstrtab_off as u64).to_le_bytes());
    buf[s2 + 32..s2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

    buf
}

#[derive(Debug, Default, Clone)]
struct VsockTapStats {
    query_present_digests: Vec<String>,
    staged_blob_headers: Vec<(String, u64)>,
    staged_blob_chunk_bytes: u64,
    dtlto_blob_headers: Vec<(String, String, u64)>,
    dtlto_blob_chunk_bytes: u64,
    dtlto_slot_parks: usize,
    dtlto_slot_resumes: usize,
    dtlto_backend_jobs: usize,
}

fn spawn_vsock_wire_tap(
    host_side: UnixStream,
    guest_side: UnixStream,
    stats: Arc<Mutex<VsockTapStats>>,
) -> JoinHandle<()> {
    let (mut host_reader, mut host_writer) = GuestStream::Unix(host_side).into_split();
    let (mut guest_reader, mut guest_writer) = GuestStream::Unix(guest_side).into_split();
    let stats_req = Arc::clone(&stats);
    let stats_resp = stats;

    tokio::spawn(async move {
        let req_task = tokio::spawn(async move {
            loop {
                match read_frame::<_, DataRequest>(&mut host_reader).await {
                    Ok(Some(req)) => {
                        {
                            let mut st = stats_req.lock().unwrap();
                            match &req.payload {
                                Some(data_request::Payload::QueryPresentBlobs(q)) => {
                                    for b in &q.blobs {
                                        st.query_present_digests.push(b.digest.clone());
                                    }
                                }
                                Some(data_request::Payload::StageBlobHeader(h)) => {
                                    if let Some(ref b) = h.blob {
                                        st.staged_blob_headers
                                            .push((b.digest.clone(), h.total_size_bytes));
                                    }
                                }
                                Some(data_request::Payload::StageBlobChunk(c)) => {
                                    st.staged_blob_chunk_bytes += c.data.len() as u64;
                                }
                                Some(data_request::Payload::RunDtltoBackendJob(_)) => {
                                    st.dtlto_backend_jobs += 1;
                                }
                                _ => {}
                            }
                        }
                        if write_frame(&mut guest_writer, &req).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        });

        let resp_task = tokio::spawn(async move {
            loop {
                match read_frame::<_, DataResponse>(&mut guest_reader).await {
                    Ok(Some(resp)) => {
                        {
                            let mut st = stats_resp.lock().unwrap();
                            match &resp.payload {
                                Some(data_response::Payload::RustcDtltoBlobHeader(h)) => {
                                    st.dtlto_blob_headers.push((
                                        h.batch_id.clone(),
                                        h.digest.clone(),
                                        h.total_size_bytes,
                                    ));
                                }
                                Some(data_response::Payload::RustcDtltoBlobChunk(c)) => {
                                    st.dtlto_blob_chunk_bytes += c.data.len() as u64;
                                }
                                Some(data_response::Payload::RustcSlotPark(_)) => {
                                    st.dtlto_slot_parks += 1;
                                }
                                Some(data_response::Payload::RustcSlotResumeRequest(_)) => {
                                    st.dtlto_slot_resumes += 1;
                                }
                                _ => {}
                            }
                        }
                        if write_frame(&mut host_writer, &resp).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        });

        let _ = tokio::join!(req_task, resp_task);
    })
}

struct TestErofsPacker;

impl ErofsPacker for TestErofsPacker {
    fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
        let payload = format!("mock-erofs:{}", source_dir.display());
        fs::write(output_file, payload.as_bytes())?;
        Ok(())
    }
}

struct UdsGuestManagedVm {
    vm_id: String,
    tenant_id: String,
    data_client: GuestDataClient,
    toolchain_mount_base: PathBuf,
    hash_to_sysroot: Arc<HashMap<String, PathBuf>>,
    slots: Mutex<[Option<ErofsMountGuard>; MAX_TOOLCHAIN_SLOTS]>,
    vm_dir: PathBuf,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    server_task: Mutex<Option<JoinHandle<anyhow::Result<()>>>>,
    proxy_task: Mutex<Option<JoinHandle<()>>>,
    tainted: AtomicBool,
    destroyed: AtomicBool,
}

#[async_trait::async_trait]
impl ManagedVm for UdsGuestManagedVm {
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
        anyhow::ensure!(
            usize::from(slot) < MAX_TOOLCHAIN_SLOTS,
            "invalid toolchain slot {slot}"
        );
        let sysroot = self
            .hash_to_sysroot
            .get(guard.hash())
            .with_context(|| format!("missing sysroot mapping for EROFS hash {}", guard.hash()))?
            .clone();
        let mount_path = self.toolchain_mount_base.join(format!("tc{slot}"));
        if fs::symlink_metadata(&mount_path).is_ok() {
            let _ = fs::remove_file(&mount_path).or_else(|_| fs::remove_dir_all(&mount_path));
        }
        symlink(&sysroot, &mount_path).with_context(|| {
            format!(
                "failed symlinking {} -> {}",
                mount_path.display(),
                sysroot.display()
            )
        })?;

        let mut slots = self.slots.lock().unwrap();
        let idx = usize::from(slot);
        anyhow::ensure!(slots[idx].is_none(), "slot {slot} already mounted");
        slots[idx] = Some(guard);
        Ok(mount_path.to_string_lossy().into_owned())
    }

    async fn unmount_toolchain_slot(&self, slot: u8) -> anyhow::Result<()> {
        anyhow::ensure!(
            usize::from(slot) < MAX_TOOLCHAIN_SLOTS,
            "invalid toolchain slot {slot}"
        );
        let guard = {
            let mut slots = self.slots.lock().unwrap();
            let idx = usize::from(slot);
            slots[idx]
                .take()
                .ok_or_else(|| anyhow::anyhow!("slot {slot} is not mounted"))?
        };
        let mount_path = self.toolchain_mount_base.join(format!("tc{slot}"));
        let _ = fs::remove_file(&mount_path);
        drop(guard);
        Ok(())
    }

    async fn update_cpu_max(&self, _cpu_slots: u32) -> anyhow::Result<()> {
        Ok(())
    }

    async fn drop_caches(&self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn query_cgroup_status(&self) -> anyhow::Result<VmCgroupStatus> {
        let destroyed = self.destroyed.load(Ordering::Acquire);
        Ok(VmCgroupStatus {
            oom_killed: false,
            alive: !destroyed,
        })
    }

    async fn destroy(&self) -> anyhow::Result<()> {
        self.destroyed.store(true, Ordering::Release);
        let proxy = self.proxy_task.lock().unwrap().take();
        if let Some(p) = proxy {
            p.abort();
            let _ = p.await;
        }
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let task = self.server_task.lock().unwrap().take();
        if let Some(t) = task {
            t.abort();
            let _ = t.await;
        }
        {
            let mut slots = self.slots.lock().unwrap();
            for s in slots.iter_mut() {
                s.take();
            }
        }
        let _ = fs::remove_dir_all(&self.vm_dir);
        Ok(())
    }
}

struct UdsGuestVmBackend {
    id_prefix: String,
    root_dir: PathBuf,
    sandbox_mode: WorkerSandboxMode,
    base_caps: GuestCapabilities,
    vcpu_count: u32,
    hash_to_sysroot: Arc<HashMap<String, PathBuf>>,
    next_id: AtomicU64,
    vsock_tap: Arc<Mutex<VsockTapStats>>,
}

impl UdsGuestVmBackend {
    fn new_with_caps(
        id_prefix: &str,
        root_dir: PathBuf,
        base_caps: GuestCapabilities,
        vcpu_count: u32,
    ) -> Arc<Self> {
        let bwrap_bin = probe_bwrap_sandbox_with_seccomp(None, SeccompMode::Enforce)
            .expect("bwrap with seccomp required on Linux test host");
        let sandbox_mode = WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes: DEFAULT_MAX_JOB_FSIZE_BYTES,
            helper_exe: Some(PathBuf::from(SHARDC_BIN)),
            cgroup_cpu: CgroupCpuController::Disabled,
            seccomp_mode: SeccompMode::Enforce,
        };

        let mut map = HashMap::new();
        for tc in discover_toolchains() {
            if let Some(sysroot) = tc.sysroot() {
                let hash = compute_toolchain_erofs_hash(&tc);
                map.insert(hash, sysroot.to_path_buf());
            }
        }

        Arc::new(Self {
            id_prefix: id_prefix.to_string(),
            root_dir,
            sandbox_mode,
            base_caps,
            vcpu_count,
            hash_to_sysroot: Arc::new(map),
            next_id: AtomicU64::new(1),
            vsock_tap: Arc::new(Mutex::new(VsockTapStats::default())),
        })
    }

    fn new_updated(id_prefix: &str, root_dir: PathBuf, vcpu_count: u32) -> Arc<Self> {
        let base_caps = RealGuestInitOps { no_sys_setup: true }
            .probe_capabilities()
            .expect("probe_capabilities must succeed on Linux test host");
        Self::new_with_caps(id_prefix, root_dir, base_caps, vcpu_count)
    }

    fn tap_snapshot(&self) -> VsockTapStats {
        self.vsock_tap.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl VmBackend for UdsGuestVmBackend {
    async fn create_base_snapshot(&self) -> anyhow::Result<BaseSnapshotInfo> {
        Ok(BaseSnapshotInfo {
            capabilities: self.base_caps.clone(),
            vcpu_count: self.vcpu_count,
            mem_size_mib: 1024,
            boot_duration_ms: 5,
        })
    }

    async fn restore_tenant_vm(
        &self,
        tenant_id: &str,
        _initial_cpu_slots: u32,
    ) -> anyhow::Result<Arc<dyn ManagedVm>> {
        let idx = self.next_id.fetch_add(1, Ordering::SeqCst);
        let vm_id = format!("{}-vm-{idx}", self.id_prefix);
        let vm_dir = self.root_dir.join(&vm_id);
        let scratch_dir = vm_dir.join("scr");
        let toolchain_mount_base = vm_dir.join("tc");
        let staging_dir = vm_dir.join("stg");
        fs::create_dir_all(&scratch_dir)?;
        fs::create_dir_all(&toolchain_mount_base)?;
        fs::create_dir_all(&staging_dir)?;

        let sock_path = vm_dir.join("d.sock");
        let _ = fs::remove_file(&sock_path);

        let cfg = GuestWorkerConfig {
            listen: GuestListenAddr::Unix {
                path: sock_path.clone(),
            },
            scratch_dir,
            scratch_cas_max_bytes: 512 * 1024 * 1024,
            toolchain_mount_base: toolchain_mount_base.clone(),
            sandbox_mode: self.sandbox_mode.clone(),
            driver_bin: Some(PathBuf::from(SHARDC_BIN)),
            clang_bin: None,
            dsymutil_bin: None,
            llvm_ar_bin: None,
            allow_toolchain_dir_override: false,
            ready_fd: None,
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(run_guest_worker_server(cfg, shutdown_rx));

        let deadline = Instant::now() + Duration::from_secs(2);
        let guest_stream = loop {
            match UnixStream::connect(&sock_path).await {
                Ok(s) => break s,
                Err(err) => {
                    if server_task.is_finished() {
                        let task_res = server_task.await;
                        anyhow::bail!(
                            "guest worker server for {vm_id} exited before UDS connect: {task_res:?}"
                        );
                    }
                    anyhow::ensure!(
                        Instant::now() < deadline,
                        "timed out connecting to UDS guest worker {}: {err}",
                        sock_path.display()
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };

        let (client_stream, proxy_stream) = UnixStream::pair()?;
        let proxy_task = spawn_vsock_wire_tap(proxy_stream, guest_stream, Arc::clone(&self.vsock_tap));

        let data_client =
            GuestDataClient::from_stream(GuestStream::Unix(client_stream), Some(staging_dir));
        let vm = Arc::new(UdsGuestManagedVm {
            vm_id,
            tenant_id: tenant_id.to_string(),
            data_client,
            toolchain_mount_base,
            hash_to_sysroot: Arc::clone(&self.hash_to_sysroot),
            slots: Mutex::new(Default::default()),
            vm_dir,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            server_task: Mutex::new(Some(server_task)),
            proxy_task: Mutex::new(Some(proxy_task)),
            tainted: AtomicBool::new(false),
            destroyed: AtomicBool::new(false),
        });
        Ok(vm)
    }

    fn read_host_memory(&self) -> Option<HostMemorySnapshot> {
        Some(HostMemorySnapshot {
            mem_total_bytes: 32 * 1024 * 1024 * 1024,
            mem_available_bytes: 24 * 1024 * 1024 * 1024,
        })
    }
}

struct MultiTenantTestCoordinator {
    _owned_dir: TempDir,
    state: Arc<CoordinatorState>,
    channel: Channel,
    shutdown_tx: Option<oneshot::Sender<()>>,
    coord_task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for MultiTenantTestCoordinator {
    fn drop(&mut self) {
        self.state.shutdown_all_workers();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl MultiTenantTestCoordinator {
    async fn start_with_config(configure: impl FnOnce(&mut Config)) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_microvm_workers = true;
        cfg.coordinator.enable_bitcode_sharding = false;
        cfg.coordinator.crates_io_fetch = false;
        cfg.coordinator.lease_ttl_secs = 20;
        cfg.coordinator.heartbeat_interval_secs = 3;
        cfg.coordinator.queue_wait_ms = 5_000;
        cfg.coordinator.thin_target_queue_wait_ms = 5_000;
        cfg.coordinator.dtlto_transient_cas_max_bytes = 64 * 1024 * 1024;
        cfg.coordinator.dtlto_max_parked_leaders_per_worker = 2;
        configure(&mut cfg);

        let state = CoordinatorState::open(&cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            serve_coordinator_on_listener_with_shutdown(listener, server_state, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let channel = Endpoint::from_shared(coord_url)
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();

        Self {
            _owned_dir: owned_dir,
            state,
            channel,
            shutdown_tx: Some(shutdown_tx),
            coord_task: Some(coord_task),
        }
    }

    fn create_token(
        &self,
        role: AuthRole,
        tenant_id: Option<&str>,
        worker_id_prefix: Option<&str>,
        quotas: Option<TenantQuotas>,
        label: &str,
    ) -> AuthTokenSecret {
        self.state
            .auth_store
            .as_ref()
            .unwrap()
            .create_token(CreateTokenParams {
                role,
                tenant_id: tenant_id.map(str::to_string),
                allowed_pools: if role == AuthRole::Admin {
                    Vec::new()
                } else {
                    vec!["default".to_string()]
                },
                worker_id_prefix: worker_id_prefix.map(str::to_string),
                quotas,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    async fn wait_for_dtlto_transient_empty(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.state.dtlto_transient.live_bytes() != 0 {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for dtlto_transient.live_bytes() == 0 (still {})",
                self.state.dtlto_transient.live_bytes()
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    async fn shutdown(mut self) {
        self.state.shutdown_all_workers();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.coord_task.take() {
            let res = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("coordinator shutdown timed out")
                .expect("coordinator task panicked");
            assert!(res.is_ok(), "coordinator exited with error: {res:?}");
        }
    }
}

struct KvmWorkerGuard {
    _data_dir: WritableTempDir,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for KvmWorkerGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl KvmWorkerGuard {
    fn spawn_with_pool(
        coord_url: &str,
        worker_secret: AuthTokenSecret,
        worker_id: &str,
        max_concurrent_jobs: u32,
        pool: Arc<MicroVmPool>,
    ) -> Self {
        let data_dir = WritableTempDir::new();
        let mut cfg = Config {
            data_dir: Some(data_dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.worker.coordinator_url = coord_url.to_string();
        cfg.worker.worker_id = Some(worker_id.to_string());
        cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        cfg.worker.vm_max_vcpus = 4;
        cfg.worker.allow_root = unsafe { libc::geteuid() == 0 };
        cfg.worker.enable_cgu_sharding = false;
        cfg.worker.auto_install_toolchains = false;
        cfg.worker.sandbox_mode = SANDBOX_MODE_KVM_MICROVM.to_string();
        cfg.worker.auth_token_env = Some(worker_secret);
        cfg.worker.allow_insecure_http_token = true;
        cfg.worker.tenant_pool = "default".to_string();
        cfg.worker.drain_timeout_secs = 15;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_vm_pool(&cfg, shutdown_rx, None, None, None, pool).await
        });

        Self {
            _data_dir: data_dir,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            tokio::time::timeout(Duration::from_secs(10), handle)
                .await
                .expect("KVM worker shutdown timed out")
                .expect("KVM worker task panicked")
                .expect("KVM worker exited with error");
        }
    }
}

async fn wait_for_worker_ready(
    exec: &mut ExecutionServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    worker_id: &str,
) -> shardc::proto::WorkerSummary {
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        if let Some(w) = status.workers.into_iter().find(|w| w.worker_id == worker_id)
            && !w.toolchains.is_empty()
        {
            return w;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {TEST_TIMEOUT:?} waiting for worker {worker_id} registration"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[derive(Debug, Default, Clone)]
struct RecordedDtltoWire {
    registers: Vec<WorkerRegister>,
    batch_submits: Vec<(String, ThinLtoBatchSubmit)>,
    request_blobs: Vec<(String, ThinLtoRequestBlobs)>,
    inputs_ready: Vec<(String, ThinLtoBatchInputsReady)>,
    park_requests: Vec<(String, DtltoLeaderParkRequest)>,
    park_acks: Vec<(String, DtltoLeaderParkAck)>,
    resume_requests: Vec<(String, DtltoLeaderResumeRequest)>,
    resume_grants: Vec<(String, DtltoLeaderResumeGrant)>,
    backend_tasks: Vec<(String, ThinLtoBackendTask)>,
    backend_dones: Vec<(String, ThinLtoBackendDone)>,
    job_results: Vec<(String, ThinLtoJobResult)>,
    job_completed: Vec<(String, JobCompleted)>,
}

fn forward_auth<T>(src_meta: &MetadataMap, payload: T) -> Request<T> {
    let mut out = Request::new(payload);
    if let Some(val) = src_meta.get("authorization") {
        out.metadata_mut().insert("authorization", val.clone());
    }
    out
}

struct WorkerDtltoProxy {
    proxy_url: String,
    wire: Arc<AsyncMutex<RecordedDtltoWire>>,
    task: JoinHandle<()>,
}

impl Drop for WorkerDtltoProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerDtltoProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let wire = Arc::new(AsyncMutex::new(RecordedDtltoWire::default()));

        let worker_svc = WorkerServiceServer::new(ProxyWorkerService {
            upstream: upstream_channel.clone(),
            wire: Arc::clone(&wire),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let dtlto_svc = DtltoServiceServer::new(ProxyDtltoService {
            upstream: upstream_channel,
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(worker_svc)
                .add_service(cas_svc)
                .add_service(dtlto_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        Self {
            proxy_url,
            wire,
            task,
        }
    }

    async fn snapshot(&self) -> RecordedDtltoWire {
        self.wire.lock().await.clone()
    }
}

struct ProxyWorkerService {
    upstream: Channel,
    wire: Arc<AsyncMutex<RecordedDtltoWire>>,
}

#[tonic::async_trait]
impl WorkerService for ProxyWorkerService {
    type WorkerSessionStream = ReceiverStream<Result<CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut worker_in = request.into_inner();
        let (to_coord_tx, to_coord_rx) = mpsc::channel::<WorkerToCoordinator>(64);

        let worker_id_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let worker_id_in = Arc::clone(&worker_id_slot);
        let wire_in = Arc::clone(&self.wire);

        tokio::spawn(async move {
            while let Ok(Some(msg)) = worker_in.message().await {
                let wid = worker_id_in
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "<unregistered>".to_string());
                match msg.msg {
                    Some(worker_to_coordinator::Msg::Register(ref reg)) => {
                        *worker_id_in.lock().unwrap() = Some(reg.worker_id.clone());
                        wire_in.lock().await.registers.push(reg.clone());
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(ref s)) => {
                        wire_in.lock().await.batch_submits.push((wid, s.clone()));
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(ref r)) => {
                        wire_in.lock().await.inputs_ready.push((wid, r.clone()));
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBackendDone(ref d)) => {
                        wire_in.lock().await.backend_dones.push((wid, d.clone()));
                    }
                    Some(worker_to_coordinator::Msg::DtltoLeaderPark(ref p)) => {
                        wire_in.lock().await.park_requests.push((wid, p.clone()));
                    }
                    Some(worker_to_coordinator::Msg::DtltoLeaderResume(ref r)) => {
                        wire_in.lock().await.resume_requests.push((wid, r.clone()));
                    }
                    Some(worker_to_coordinator::Msg::JobCompleted(ref jc)) => {
                        wire_in.lock().await.job_completed.push((wid, jc.clone()));
                    }
                    _ => {}
                }
                if to_coord_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        let mut worker_client = WorkerServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let mut out_req = Request::new(ReceiverStream::new(to_coord_rx));
        if let Some(val) = auth {
            out_req.metadata_mut().insert("authorization", val);
        }
        let mut coord_out = worker_client.worker_session(out_req).await?.into_inner();

        let (to_worker_tx, to_worker_rx) = mpsc::channel::<Result<CoordinatorToWorker, Status>>(64);
        let wire_out = Arc::clone(&self.wire);
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        let wid = worker_id_slot
                            .lock()
                            .unwrap()
                            .clone()
                            .unwrap_or_else(|| "<unregistered>".to_string());
                        match msg.msg {
                            Some(coordinator_to_worker::Msg::ThinLtoRequestBlobs(ref r)) => {
                                wire_out.lock().await.request_blobs.push((wid, r.clone()));
                            }
                            Some(coordinator_to_worker::Msg::ThinLtoJobResult(ref r)) => {
                                wire_out.lock().await.job_results.push((wid, r.clone()));
                            }
                            Some(coordinator_to_worker::Msg::ThinLtoBackendTask(ref t)) => {
                                wire_out.lock().await.backend_tasks.push((wid, t.clone()));
                            }
                            Some(coordinator_to_worker::Msg::DtltoLeaderParkAck(ref a)) => {
                                wire_out.lock().await.park_acks.push((wid, a.clone()));
                            }
                            Some(coordinator_to_worker::Msg::DtltoLeaderResumeGrant(ref g)) => {
                                wire_out.lock().await.resume_grants.push((wid, g.clone()));
                            }
                            _ => {}
                        }
                        if to_worker_tx.send(Ok(msg)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = to_worker_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(to_worker_rx)))
    }
    async fn request_binary_delta_upload_url(
        &self,
        _request: tonic::Request<shardc::proto::RequestBinaryDeltaUploadUrlRequest>,
    ) -> Result<tonic::Response<shardc::proto::RequestBinaryDeltaUploadUrlResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "binary delta upload url not yet wired",
        ))
    }
}

struct ProxyCasService {
    upstream: Channel,
}

impl ProxyCasService {
    fn client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

#[tonic::async_trait]
impl CasService for ProxyCasService {
    async fn find_missing_blobs(
        &self,
        request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .find_missing_blobs(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(rx));
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        self.client().upload_blob(out).await
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut inbound = request.into_inner();
        let (up_tx, up_rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if up_tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(up_rx));
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut down_stream = self.client().upload_blob_live(out).await?.into_inner();
        let (down_tx, down_rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match down_stream.message().await {
                    Ok(Some(ack)) => {
                        if down_tx.send(Ok(ack)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = down_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(down_rx)))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

    async fn download_blob(
        &self,
        request: Request<DownloadBlobRequest>,
    ) -> Result<Response<Self::DownloadBlobStream>, Status> {
        let meta = request.metadata().clone();
        let mut upstream = self
            .client()
            .download_blob(forward_auth(&meta, request.into_inner()))
            .await?
            .into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(chunk)) => {
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn batch_upload_blobs(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(rx));
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        self.client().batch_upload_blobs(out).await
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        let meta = request.metadata().clone();
        let mut upstream = self
            .client()
            .batch_download_blobs(forward_auth(&meta, request.into_inner()))
            .await?
            .into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn renew_session_lease(
        &self,
        request: Request<RenewSessionLeaseRequest>,
    ) -> Result<Response<RenewSessionLeaseResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .renew_session_lease(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .release_session_lease(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn get_presigned_download_urls(
        &self,
        _request: Request<GetPresignedDownloadUrlsRequest>,
    ) -> Result<Response<GetPresignedDownloadUrlsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }

    async fn request_presigned_upload_urls(
        &self,
        _request: Request<RequestPresignedUploadUrlsRequest>,
    ) -> Result<Response<RequestPresignedUploadUrlsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }

    async fn confirm_presigned_uploads(
        &self,
        _request: Request<ConfirmPresignedUploadsRequest>,
    ) -> Result<Response<ConfirmPresignedUploadsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }
}

struct ProxyDtltoService {
    upstream: Channel,
}

#[tonic::async_trait]
impl DtltoService for ProxyDtltoService {
    async fn upload_transient_blobs(
        &self,
        request: Request<Streaming<DtltoTransientChunk>>,
    ) -> Result<Response<DtltoTransientUploadResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(rx));
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.upload_transient_blobs(out).await
    }

    async fn request_dtlto_output_upload_url(
        &self,
        request: Request<RequestDtltoOutputUploadUrlRequest>,
    ) -> Result<Response<RequestDtltoOutputUploadUrlResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.request_dtlto_output_upload_url(out).await
    }

    async fn confirm_dtlto_output_upload(
        &self,
        request: Request<ConfirmDtltoOutputUploadRequest>,
    ) -> Result<Response<ConfirmDtltoOutputUploadResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.confirm_dtlto_output_upload(out).await
    }

    async fn verify_and_pin_job_dwo_outputs(
        &self,
        request: Request<VerifyAndPinJobDwoOutputsRequest>,
    ) -> Result<Response<VerifyAndPinJobDwoOutputsResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.verify_and_pin_job_dwo_outputs(out).await
    }

    async fn request_rlib_split_upload_plan(
        &self,
        request: Request<RequestRlibSplitUploadPlanRequest>,
    ) -> Result<Response<RequestRlibSplitUploadPlanResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.request_rlib_split_upload_plan(out).await
    }

    async fn confirm_rlib_split_upload(
        &self,
        request: Request<ConfirmRlibSplitUploadRequest>,
    ) -> Result<Response<ConfirmRlibSplitUploadResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.confirm_rlib_split_upload(out).await
    }

    async fn lookup_rlib_split_cache(
        &self,
        request: Request<LookupRlibSplitCacheRequest>,
    ) -> Result<Response<LookupRlibSplitCacheResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.lookup_rlib_split_cache(out).await
    }
}

#[derive(Clone)]
struct RecordedExecution {
    crate_name: Option<String>,
    request: ExecuteRequest,
    events: Arc<Mutex<Vec<ExecuteEvent>>>,
}

impl RecordedExecution {
    fn completed_event(&self) -> Option<ExecuteEvent> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .find(|ev| matches!(ev.event, Some(execute_event::Event::Completed(_))))
            .cloned()
    }
}

struct ClientProxy {
    proxy_url: String,
    executions: Arc<AsyncMutex<Vec<RecordedExecution>>>,
    task: JoinHandle<()>,
}

impl Drop for ClientProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClientProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let executions = Arc::new(AsyncMutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            executions: Arc::clone(&executions),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(cas_svc)
                .add_service(exec_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        Self {
            proxy_url,
            executions,
            task,
        }
    }

    async fn executions(&self) -> Vec<RecordedExecution> {
        self.executions.lock().await.clone()
    }
}

struct ProxyExecutionService {
    upstream: Channel,
    executions: Arc<AsyncMutex<Vec<RecordedExecution>>>,
}

impl ProxyExecutionService {
    fn client(&self) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

fn request_crate_name(req: &ExecuteRequest) -> Option<String> {
    let args = &req.normalized_args;
    for (i, arg) in args.iter().enumerate() {
        if let Some(val) = arg.strip_prefix("--crate-name=") {
            return Some(val.to_string());
        }
        if arg == "--crate-name" {
            return args.get(i + 1).cloned();
        }
    }
    None
}

#[tonic::async_trait]
impl ExecutionService for ProxyExecutionService {
    async fn get_cluster_status(
        &self,
        request: Request<GetClusterStatusRequest>,
    ) -> Result<Response<ClusterStatus>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .get_cluster_status(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .get_action_result(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .prepare_action(forward_auth(&meta, request.into_inner()))
            .await
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, Status>>;

    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        let meta = request.metadata().clone();
        let req = request.into_inner();
        let crate_name = request_crate_name(&req);
        let events = Arc::new(Mutex::new(Vec::new()));
        self.executions.lock().await.push(RecordedExecution {
            crate_name,
            request: req.clone(),
            events: Arc::clone(&events),
        });
        let mut upstream = self
            .client()
            .execute(forward_auth(&meta, req))
            .await?
            .into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        events.lock().unwrap().push(ev.clone());
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, Status>>;

    async fn execute_shards(
        &self,
        request: Request<ExecuteShardsRequest>,
    ) -> Result<Response<Self::ExecuteShardsStream>, Status> {
        let meta = request.metadata().clone();
        let mut upstream = self
            .client()
            .execute_shards(forward_auth(&meta, request.into_inner()))
            .await?
            .into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn get_c_object_result(
        &self,
        request: Request<GetCObjectResultRequest>,
    ) -> Result<Response<GetCObjectResultResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .get_c_object_result(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn put_c_object_result(
        &self,
        request: Request<PutCObjectResultRequest>,
    ) -> Result<Response<PutCObjectResultResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .put_c_object_result(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn execute_c(
        &self,
        _request: Request<ExecuteCRequest>,
    ) -> Result<Response<ExecuteCResponse>, Status> {
        Err(Status::unimplemented("ExecuteC not implemented"))
    }

    async fn verify_and_pin_outputs(
        &self,
        request: Request<VerifyAndPinOutputsRequest>,
    ) -> Result<Response<VerifyAndPinOutputsResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .verify_and_pin_outputs(forward_auth(&meta, request.into_inner()))
            .await
    }
}

struct ClientTestEnv {
    _client_dir: TempDir,
    client_data_dir: PathBuf,
    daemon_socket: PathBuf,
    xdg_config_home: PathBuf,
    cargo_home: PathBuf,
    toolchain_name: String,
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    fn new(toolchain_name: String) -> Self {
        let client_dir = TempDir::new().unwrap();
        let client_data_dir = client_dir.path().join("data");
        let daemon_socket = client_dir.path().join("daemon.sock");
        let xdg_config_home = client_dir.path().join("xdg_config");
        let cargo_home = client_dir.path().join("cargo_home");
        fs::create_dir_all(&client_data_dir).unwrap();
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        Self {
            _client_dir: client_dir,
            client_data_dir,
            daemon_socket,
            xdg_config_home,
            cargo_home,
            toolchain_name,
        }
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("PATH", path_without_shardc_shims())
            .env("SHARDC_THIN_TARGET", "1")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home)
            .env("RUSTUP_TOOLCHAIN", &self.toolchain_name);
        cmd
    }

    async fn generate_lockfile(&self, ws: &Path) {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(ws)
            .arg("generate-lockfile")
            .env("PATH", path_without_shardc_shims())
            .env("CARGO_HOME", &self.cargo_home)
            .env("RUSTUP_TOOLCHAIN", &self.toolchain_name);
        let out = cmd.output().await.unwrap();
        assert_output_ok(&out, "cargo generate-lockfile");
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

fn write_unmodified_rlib_workspace(root: &Path, tag: &str) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"bin_app\"]\n",
    );
    write_file(
        &root.join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("lib_dep/src/lib.rs"),
        "pub mod math {\n    #[inline(never)]\n    pub fn compute_val(x: i32) -> i32 {\n        x * 3 + 7\n    }\n}\n\npub mod fmt_util {\n    #[inline(never)]\n    pub fn format_tag(tag: &str, val: i32) -> String {\n        format!(\"{tag}:{val}\")\n    }\n}\n",
    );
    write_file(
        &root.join("bin_app/Cargo.toml"),
        "[package]\nname = \"bin_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_bin_app_main(root, tag);
}

fn write_transparent_thinlto_workspace(root: &Path, tag: &str) {
    write_unmodified_rlib_workspace(root, tag);
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"bin_app\"]\n\n[profile.release]\nlto = \"thin\"\n",
    );
}

fn write_bin_app_main(root: &Path, tag: &str) {
    write_file(
        &root.join("bin_app/src/main.rs"),
        &format!(
            "fn main() {{\n    let v = lib_dep::math::compute_val(11);\n    println!(\"{{}}\", lib_dep::fmt_util::format_tag(\"{tag}\", v));\n}}\n"
        ),
    );
}

fn write_client_config(dir: &Path, coord_url: &str, tenant_secret: &AuthTokenSecret) -> PathBuf {
    let token_path = dir.join("tenant.token");
    write_file(&token_path, tenant_secret.as_str());
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

    let cfg_path = dir.join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{coord_url}\"\nauth_token_file = \"{}\"\nallow_insecure_http_token = true\nthin_target = true\nthin_binaries = \"off\"\nthinlto_scope = \"full\"\nlocal_ac_enabled = false\n",
            token_path.display()
        ),
    );
    cfg_path
}

fn make_single_input_manifest(digest: &str) -> InputFile {
    InputFile {
        canonical_path: String::new(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: digest.to_string(),
        symlink_target: String::new(),
    }
}

fn parse_imports_file(imports_path: &Path, name_to_digest: &HashMap<String, String>) -> Vec<ThinLtoImportInput> {
    let text = fs::read_to_string(imports_path)
        .unwrap_or_else(|e| panic!("failed reading imports file {}: {e}", imports_path.display()));
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let name = Path::new(line)
            .file_name()
            .and_then(|s| s.to_str())
            .expect("import path must have filename")
            .to_string();
        let digest = name_to_digest
            .get(&name)
            .unwrap_or_else(|| panic!("missing digest for imported file {name:?}"))
            .clone();
        out.push(ThinLtoImportInput { name, digest });
    }
    out
}

#[derive(Default)]
struct NoopUploader;

#[async_trait::async_trait]
impl OutputUploader for NoopUploader {
    async fn upload_blob(&self, _digest: &str, _data: Vec<u8>) -> anyhow::Result<()> {
        Ok(())
    }

    async fn upload_blob_entries(&self, _entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct RecordingMockDtltoBridge {
    submit_calls: AtomicUsize,
}

#[async_trait::async_trait]
impl HostGuestDtltoBridge for RecordingMockDtltoBridge {
    async fn submit_batch(&self, _submit: ThinLtoBatchSubmit) -> Result<ThinLtoRequestBlobs, String> {
        self.submit_calls.fetch_add(1, Ordering::SeqCst);
        Err("unexpected submit_batch in trust-boundary test".to_string())
    }

    async fn upload_missing_blobs(
        &self,
        _batch_id: &str,
        _parent_job_id: &str,
        _missing_files: HashMap<String, ConfinedHostFile>,
    ) -> Result<(), String> {
        Ok(())
    }

    async fn run_batch_and_stream_results(
        &self,
        _batch_id: &str,
        _parent_job_id: &str,
        _job_count: usize,
        _result_tx: mpsc::Sender<HostResolvedDtltoResult>,
    ) -> Result<(), String> {
        Ok(())
    }

    async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
}

#[derive(Default)]
struct MockSlotBridge;

#[async_trait::async_trait]
impl HostGuestSlotBridge for MockSlotBridge {
    async fn on_slots_released(&self, _job_id: &str, _released_slots: u32) {}
    async fn request_link_boost(&self, _job_id: &str, _desired_extra_slots: u32) -> u32 {
        0
    }
}

fn dummy_dtlto_rustc_req(job_id: &str, llvm_major: u32, target_triple: &str) -> RunRustcJobRequest {
    RunRustcJobRequest {
        job_id: job_id.to_string(),
        toolchain_slot: 0,
        toolchain_dir_override: String::new(),
        driver: GuestRustDriver::Rustc as i32,
        normalized_args: Vec::new(),
        normalized_env: Vec::new(),
        input_manifest: Vec::new(),
        timeout_ms: 10_000,
        link_mode: LinkMode::None as i32,
        target_triple: target_triple.to_string(),
        host_triple: target_triple.to_string(),
        rustc_release: "1.98.1".to_string(),
        parallel_frontend_threads: 1,
        cpu_slots: 1,
        enable_pipelining: false,
        enable_slot_control: true,
        bitcode_shard_spec: None,
        min_memory_bytes: 0,
        real_ws_manifest_root: String::new(),
        thinlto_mode: ThinLtoMode::TransparentDtlto as i32,
        dtlto_enabled: true,
        dtlto_llvm_major: llvm_major,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m5_kvm_peer_deduplicates_imports_via_guest_scratch_cas_and_reports_oom_without_tainting() {
    let pair = discover_dtlto_host_pair();
    let major = pair.llvm_major;
    let host_triple = pair.toolchain.info.host_triple.as_str();
    let lld_bin = find_matching_lld_for_major(major);

    // 1. Real GuestDataClient <-> real run_guest_worker_server over UDS proving QueryPresentBlobs
    //    deduplicates shared .bc blobs so task #2 sends 0 duplicate StageBlob frames + valid ELF .o.
    let tmp = short_tmp_dir("m5-peer-");
    let bc_dir = tmp.path().join("bc");
    fs::create_dir_all(&bc_dir).unwrap();

    write_file(
        &bc_dir.join("shared.c"),
        "int shared_fn(int x) { return x * 5 + 1; }\n",
    );
    write_file(
        &bc_dir.join("a.c"),
        "extern int shared_fn(int x);\nint entry_a(int x) { return shared_fn(x) + 2; }\n",
    );
    write_file(
        &bc_dir.join("b.c"),
        "extern int shared_fn(int x);\nint entry_b(int x) { return shared_fn(x) + 9; }\n",
    );

    for stem in ["shared", "a", "b"] {
        let out = std::process::Command::new(&pair.clang.clang_bin)
            .args([
                "-flto=thin",
                "-c",
                "-O2",
                "-fpic",
                &format!("--target={host_triple}"),
            ])
            .arg(bc_dir.join(format!("{stem}.c")))
            .arg("-o")
            .arg(bc_dir.join(format!("{stem}.bc")))
            .output()
            .unwrap();
        assert_output_ok(&out, &format!("clang -flto=thin {stem}.c"));
    }

    let bwrap_bin = probe_bwrap_sandbox_with_seccomp(None, SeccompMode::Enforce).unwrap();
    let canon_bc_dir = fs::canonicalize(&bc_dir).unwrap();
    let mut lld_args: Vec<OsString> = vec![
        OsString::from("--unshare-all"),
        OsString::from("--cap-drop"),
        OsString::from("ALL"),
        OsString::from("--hostname"),
        OsString::from("shardc"),
        OsString::from("--die-with-parent"),
        OsString::from("--new-session"),
        OsString::from("--clearenv"),
    ];
    for ro in [
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
    ] {
        if Path::new(ro).exists() {
            lld_args.push(OsString::from("--ro-bind"));
            lld_args.push(OsString::from(ro));
            lld_args.push(OsString::from(ro));
        }
    }
    lld_args.extend([
        OsString::from("--tmpfs"),
        OsString::from("/tmp"),
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--dev"),
        OsString::from("/dev"),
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
        OsString::from("--thinlto-emit-imports-files"),
        OsString::from("--thinlto-index-only"),
        OsString::from(format!("{DTLTO_CANONICAL_DIR}/a.bc")),
        OsString::from(format!("{DTLTO_CANONICAL_DIR}/b.bc")),
        OsString::from(format!("{DTLTO_CANONICAL_DIR}/shared.bc")),
    ]);
    let thin_out = std::process::Command::new(&bwrap_bin)
        .args(&lld_args)
        .env_clear()
        .output()
        .unwrap();
    assert_output_ok(&thin_out, "bwrap ld.lld --thinlto-index-only");

    let host_cas = Arc::new(
        CasStore::open(
            tmp.path().join("host-cas"),
            CasKeyMode::DigestAndExec,
            128 * 1024 * 1024,
        )
        .unwrap(),
    );

    let mut name_to_digest = HashMap::new();
    for file_name in ["shared.bc", "a.bc", "a.bc.thinlto.bc", "b.bc", "b.bc.thinlto.bc"] {
        let bytes = fs::read(bc_dir.join(file_name)).unwrap();
        let digest = host_cas
            .put_bytes(None, false, &bytes, Duration::from_secs(60))
            .unwrap();
        name_to_digest.insert(file_name.to_string(), digest);
    }

    let a_imports = parse_imports_file(&bc_dir.join("a.bc.imports"), &name_to_digest);
    let b_imports = parse_imports_file(&bc_dir.join("b.bc.imports"), &name_to_digest);
    assert!(
        a_imports.iter().any(|i| i.name == "shared.bc"),
        "expected a.bc to import shared.bc: {a_imports:?}"
    );
    assert!(
        b_imports.iter().any(|i| i.name == "shared.bc"),
        "expected b.bc to import shared.bc: {b_imports:?}"
    );

    let guest_sock = tmp.path().join("guest.sock");
    let scratch_dir = tmp.path().join("guest-scratch");
    let tc_base = tmp.path().join("guest-tc");
    fs::create_dir_all(&scratch_dir).unwrap();
    fs::create_dir_all(&tc_base).unwrap();

    let cfg = GuestWorkerConfig {
        listen: GuestListenAddr::Unix {
            path: guest_sock.clone(),
        },
        scratch_dir,
        scratch_cas_max_bytes: 256 * 1024 * 1024,
        toolchain_mount_base: tc_base,
        sandbox_mode: WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes: DEFAULT_MAX_JOB_FSIZE_BYTES,
            helper_exe: Some(PathBuf::from(SHARDC_BIN)),
            cgroup_cpu: CgroupCpuController::Disabled,
            seccomp_mode: SeccompMode::Enforce,
        },
        driver_bin: Some(PathBuf::from(SHARDC_BIN)),
        clang_bin: None,
        dsymutil_bin: None,
        llvm_ar_bin: None,
        allow_toolchain_dir_override: false,
        ready_fd: None,
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_task = tokio::spawn(run_guest_worker_server(cfg, shutdown_rx));

    let deadline = Instant::now() + Duration::from_secs(5);
    let guest_stream = loop {
        match UnixStream::connect(&guest_sock).await {
            Ok(s) => break s,
            Err(_) => {
                assert!(Instant::now() < deadline, "timed out connecting to guest worker UDS");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    };

    let wire_stats = Arc::new(Mutex::new(VsockTapStats::default()));
    let (client_stream, proxy_stream) = UnixStream::pair().unwrap();
    let tap_task = spawn_vsock_wire_tap(proxy_stream, guest_stream, Arc::clone(&wire_stats));
    let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_stream), None);

    let shared_digest = name_to_digest["shared.bc"].clone();
    let a_digest = name_to_digest["a.bc"].clone();
    let a_idx_digest = name_to_digest["a.bc.thinlto.bc"].clone();
    let b_digest = name_to_digest["b.bc"].clone();
    let b_idx_digest = name_to_digest["b.bc.thinlto.bc"].clone();

    let manifest_1 = vec![
        make_single_input_manifest(&a_digest),
        make_single_input_manifest(&a_idx_digest),
        make_single_input_manifest(&shared_digest),
    ];
    let stats_1 = data_client
        .stage_missing_inputs(&manifest_1, &host_cas, RPC_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(stats_1.queried, 3);
    assert_eq!(stats_1.staged, 3);
    assert_eq!(stats_1.reused, 0);
    assert!(stats_1.staged_bytes > 0);

    let (_cancel_tx1, cancel_rx1) = oneshot::channel();
    let out_1 = data_client
        .run_dtlto_backend_job(
            RunDtltoBackendJobRequest {
                task_id: "m5-peer-task-1".to_string(),
                batch_id: "m5-peer-batch-1".to_string(),
                parent_job_id: "m5-peer-parent".to_string(),
                llvm_major: major,
                target_triple: host_triple.to_string(),
                common_backend_args: vec![
                    format!("--target={host_triple}"),
                    "-O2".to_string(),
                    "-fpic".to_string(),
                ],
                primary_bc_name: "a.bc".to_string(),
                primary_bc_digest: a_digest.clone(),
                index_bc_name: "a.bc.thinlto.bc".to_string(),
                index_bc_digest: a_idx_digest.clone(),
                imports: a_imports,
                min_memory_bytes: 0,
                timeout_secs: 30,
            },
            JOB_TIMEOUT,
            cancel_rx1,
        )
        .await
        .unwrap()
        .expect("task 1 DTLTO backend compile must succeed");
    assert!(
        is_valid_object_for_target(&out_1.obj_bytes, host_triple),
        "task 1 must return valid ELF .o for {host_triple}"
    );

    // Clear wire tap stats before task #2 so we strictly observe task #2 frames.
    {
        let mut st = wire_stats.lock().unwrap();
        *st = VsockTapStats::default();
    }

    let manifest_2 = vec![
        make_single_input_manifest(&b_digest),
        make_single_input_manifest(&b_idx_digest),
        make_single_input_manifest(&shared_digest),
    ];
    let stats_2 = data_client
        .stage_missing_inputs(&manifest_2, &host_cas, RPC_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(stats_2.queried, 3);
    assert_eq!(stats_2.reused, 1, "shared.bc must be reused via guest scratch CAS");
    assert_eq!(stats_2.staged, 2, "only b.bc and b.bc.thinlto.bc must be staged");

    let snap_2 = wire_stats.lock().unwrap().clone();
    assert!(
        snap_2.query_present_digests.contains(&shared_digest),
        "task #2 must query QueryPresentBlobs for shared.bc"
    );
    let staged_digests_2: HashSet<&str> = snap_2
        .staged_blob_headers
        .iter()
        .map(|(d, _)| d.as_str())
        .collect();
    assert!(
        !staged_digests_2.contains(shared_digest.as_str()),
        "task #2 must send 0 duplicate StageBlob frames for shared.bc: {staged_digests_2:?}"
    );
    assert_eq!(
        staged_digests_2,
        HashSet::from([b_digest.as_str(), b_idx_digest.as_str()]),
        "task #2 must only send StageBlobHeader for b.bc and b.bc.thinlto.bc"
    );

    let (_cancel_tx2, cancel_rx2) = oneshot::channel();
    let out_2 = data_client
        .run_dtlto_backend_job(
            RunDtltoBackendJobRequest {
                task_id: "m5-peer-task-2".to_string(),
                batch_id: "m5-peer-batch-1".to_string(),
                parent_job_id: "m5-peer-parent".to_string(),
                llvm_major: major,
                target_triple: host_triple.to_string(),
                common_backend_args: vec![
                    format!("--target={host_triple}"),
                    "-O2".to_string(),
                    "-fpic".to_string(),
                ],
                primary_bc_name: "b.bc".to_string(),
                primary_bc_digest: b_digest,
                index_bc_name: "b.bc.thinlto.bc".to_string(),
                index_bc_digest: b_idx_digest,
                imports: b_imports,
                min_memory_bytes: 0,
                timeout_secs: 30,
            },
            JOB_TIMEOUT,
            cancel_rx2,
        )
        .await
        .unwrap()
        .expect("task 2 DTLTO backend compile must succeed");
    assert!(
        is_valid_object_for_target(&out_2.obj_bytes, host_triple),
        "task 2 must return valid ELF .o for {host_triple}"
    );
    assert!(!data_client.is_tainted());

    drop(data_client);
    let _ = shutdown_tx.send(());
    tap_task.abort();
    let _ = tap_task.await;
    server_task.await.unwrap().unwrap();

    // 2. UDS mock peer returning DtltoBackendJobDone { ok: false, oom_killed: true, .. }
    //    proves Err(BwrapDtltoError::OomKilled), !client.is_tainted(), and subsequent RPCs
    //    succeed on the exact same connection.
    let valid_elf = make_minimal_elf64_le_rel_for_host(host_triple);
    let valid_elf_digest = blake3::hash(&valid_elf).to_hex().to_string();
    let valid_elf_len = valid_elf.len() as u64;

    let (host_end, server_end) = UnixStream::pair().unwrap();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let mock_peer_task = tokio::spawn(async move {
        let mut s = GuestStream::Unix(server_end);

        // RPC #1: RunDtltoBackendJob -> OOM killed (non-tainting).
        let req1: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
        assert!(matches!(
            req1.payload,
            Some(data_request::Payload::RunDtltoBackendJob(_))
        ));
        write_frame(
            &mut s,
            &DataResponse {
                stream_id: req1.stream_id,
                payload: Some(data_response::Payload::DtltoBackendJobDone(
                    DtltoBackendJobDone {
                        ok: false,
                        obj_digest: String::new(),
                        obj_raw_size: 0,
                        error: "in-guest cgroup memory.max OOM killed clang".to_string(),
                        duration_ms: 17,
                        oom_killed: true,
                        oom_limit_bytes: 128 * 1024 * 1024,
                    },
                )),
            },
        )
        .await
        .unwrap();

        // RPC #2 on exact same connection: QueryPresentBlobs -> [true].
        let req2: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
        assert!(matches!(
            req2.payload,
            Some(data_request::Payload::QueryPresentBlobs(_))
        ));
        write_frame(
            &mut s,
            &DataResponse {
                stream_id: req2.stream_id,
                payload: Some(data_response::Payload::QueryPresentBlobsResp(
                    shardc::guest_proto::QueryPresentBlobsResponse {
                        present: vec![true],
                    },
                )),
            },
        )
        .await
        .unwrap();

        // RPC #3 on exact same connection: RunDtltoBackendJob -> ok=true valid ELF .o.
        let req3: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
        assert!(matches!(
            req3.payload,
            Some(data_request::Payload::RunDtltoBackendJob(_))
        ));
        write_frame(
            &mut s,
            &DataResponse {
                stream_id: req3.stream_id,
                payload: Some(data_response::Payload::DtltoBackendObjectChunk(
                    DtltoBackendObjectChunk {
                        data: valid_elf,
                        is_last: true,
                    },
                )),
            },
        )
        .await
        .unwrap();
        write_frame(
            &mut s,
            &DataResponse {
                stream_id: req3.stream_id,
                payload: Some(data_response::Payload::DtltoBackendJobDone(
                    DtltoBackendJobDone {
                        ok: true,
                        obj_digest: valid_elf_digest,
                        obj_raw_size: valid_elf_len,
                        error: String::new(),
                        duration_ms: 9,
                        oom_killed: false,
                        oom_limit_bytes: 0,
                    },
                )),
            },
        )
        .await
        .unwrap();
        let _ = done_rx.await;
    });

    let oom_client = GuestDataClient::from_stream(GuestStream::Unix(host_end), None);
    let make_oom_req = |task_id: &str| RunDtltoBackendJobRequest {
        task_id: task_id.to_string(),
        batch_id: "b-oom".to_string(),
        parent_job_id: "j-oom".to_string(),
        llvm_major: major,
        target_triple: host_triple.to_string(),
        common_backend_args: vec![format!("--target={host_triple}")],
        primary_bc_name: "a.bc".to_string(),
        primary_bc_digest: EMPTY_BLAKE3_HEX.to_string(),
        index_bc_name: "a.bc.thinlto.bc".to_string(),
        index_bc_digest: EMPTY_BLAKE3_HEX.to_string(),
        imports: Vec::new(),
        min_memory_bytes: 128 * 1024 * 1024,
        timeout_secs: 30,
    };

    let (_c1_tx, c1_rx) = oneshot::channel();
    let oom_res = oom_client
        .run_dtlto_backend_job(make_oom_req("t-oom-1"), RPC_TIMEOUT, c1_rx)
        .await
        .expect("OOM must NOT cause GuestProtocolViolation");
    match oom_res {
        Err(BwrapDtltoError::OomKilled {
            limit_bytes,
            stderr,
        }) => {
            assert_eq!(limit_bytes, 128 * 1024 * 1024);
            assert!(stderr.contains("cgroup memory.max OOM killed"));
        }
        other => panic!("expected Err(BwrapDtltoError::OomKilled), got {other:?}"),
    }
    assert!(
        !oom_client.is_tainted(),
        "in-guest cgroup OOM must NOT taint the warm microVM connection"
    );

    let q_res = oom_client
        .query_present_blobs(
            vec![BlobKeySpec {
                digest: EMPTY_BLAKE3_HEX.to_string(),
                is_executable: false,
                is_tree_bundle: false,
            }],
            RPC_TIMEOUT,
        )
        .await
        .expect("subsequent QueryPresentBlobs on same connection must succeed after OOM");
    assert_eq!(q_res, vec![true]);

    let (_c2_tx, c2_rx) = oneshot::channel();
    let ok_after_oom = oom_client
        .run_dtlto_backend_job(make_oom_req("t-oom-2"), RPC_TIMEOUT, c2_rx)
        .await
        .expect("subsequent RunDtltoBackendJob on same connection must succeed after OOM")
        .expect("subsequent DTLTO job must return Ok(output)");
    assert!(is_valid_object_for_target(&ok_after_oom.obj_bytes, host_triple));
    assert!(!oom_client.is_tainted());

    let _ = done_tx.send(());
    mock_peer_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m5_kvm_link_leader_vsock_bridge_enforces_trust_boundary_parks_zero_slots_and_skips_hit_uploads() {
    let pair = discover_dtlto_host_pair();
    let major = pair.llvm_major;
    let host_triple = pair.toolchain.info.host_triple.as_str();

    // Part A1: Host trust boundary rejects tampered parent_job_id as GuestProtocolViolation (taints VM).
    {
        let (host_end, guest_end) = UnixStream::pair().unwrap();
        let tampered_submit = ThinLtoBatchSubmit {
            batch_id: "batch-tamper".to_string(),
            parent_job_id: "tampered-other-tenant-job".to_string(),
            llvm_major: major,
            target_triple: host_triple.to_string(),
            common_backend_args: vec![format!("--target={host_triple}"), "-O2".to_string()],
            jobs: vec![ThinLtoJobSpec {
                job_index: 0,
                primary_bc_name: "m0.bc".to_string(),
                primary_bc_digest: EMPTY_BLAKE3_HEX.to_string(),
                index_bc_name: "m0.bc.thinlto.bc".to_string(),
                index_bc_digest: EMPTY_BLAKE3_HEX.to_string(),
                imports: Vec::new(),
                primary_bc_raw_size: 0,
                cluster_affinity_digest: String::new(),
                dwo_file_name: String::new(),
                canonical_index_digest: String::new(),
            }],
            input_sizes: Vec::new(),
        };
        let encoded = tampered_submit.encode_to_vec();

        let mock_guest = tokio::spawn(async move {
            let mut s = GuestStream::Unix(guest_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = req.stream_id;
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcDtltoBatchSubmitHeader(
                        RustcDtltoBatchSubmitHeader {
                            total_size_bytes: encoded.len() as u64,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcDtltoBatchSubmitChunk(
                        RustcDtltoBatchSubmitChunk {
                            data: encoded,
                            is_last: true,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let client = GuestDataClient::from_stream(GuestStream::Unix(host_end), None);
        let mock_bridge = Arc::new(RecordingMockDtltoBridge::default());
        let verify_spec = HostRustcVerifySpec {
            link_mode: LinkMode::None,
            target_triple: host_triple.to_string(),
            guest_glibc: Some(GlibcVersion {
                major: 2,
                minor: 39,
            }),
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let err = client
            .run_rustc_job_with_hooks(
                dummy_dtlto_rustc_req("job-legit", major, host_triple),
                &verify_spec,
                Arc::new(NoopUploader),
                RunRustcGuestHooks {
                    slot_bridge: Some(Arc::new(MockSlotBridge)),
                    dtlto_bridge: Some(Arc::clone(&mock_bridge) as Arc<dyn HostGuestDtltoBridge>),
                    ..Default::default()
                },
                cancel_rx,
                RPC_TIMEOUT,
            )
            .await
            .expect_err("tampered parent_job_id must return GuestProtocolViolation");
        assert!(
            matches!(err, GuestProtocolViolation::Policy(ref msg) if msg.contains("parent_job_id")),
            "expected Policy violation mentioning parent_job_id, got {err:?}"
        );
        assert!(client.is_tainted(), "tampered parent_job_id must taint VM");
        assert_eq!(mock_bridge.submit_calls.load(Ordering::SeqCst), 0);
        mock_guest.await.unwrap();
    }

    // Part A2: Host trust boundary rejects invalid flags cleanly via RustcDtltoRequestBlobs { rejected_reason }
    //          WITHOUT tainting, AND scrubs dtlto_telemetry / propagates dtlto_fallback.
    {
        let (host_end, guest_end) = UnixStream::pair().unwrap();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let bad_flags_submit = ThinLtoBatchSubmit {
            batch_id: "batch-bad-flags".to_string(),
            parent_job_id: "job-bad-flags".to_string(),
            llvm_major: major,
            target_triple: host_triple.to_string(),
            common_backend_args: vec![
                format!("--target={host_triple}"),
                "-Xlinker".to_string(),
            ],
            jobs: vec![ThinLtoJobSpec {
                job_index: 0,
                primary_bc_name: "m0.bc".to_string(),
                primary_bc_digest: EMPTY_BLAKE3_HEX.to_string(),
                index_bc_name: "m0.bc.thinlto.bc".to_string(),
                index_bc_digest: EMPTY_BLAKE3_HEX.to_string(),
                imports: Vec::new(),
                primary_bc_raw_size: 0,
                cluster_affinity_digest: String::new(),
                dwo_file_name: String::new(),
                canonical_index_digest: String::new(),
            }],
            input_sizes: Vec::new(),
        };
        let encoded = bad_flags_submit.encode_to_vec();

        let mock_guest = tokio::spawn(async move {
            let mut s = GuestStream::Unix(guest_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = req.stream_id;

            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcDtltoBatchSubmitHeader(
                        RustcDtltoBatchSubmitHeader {
                            total_size_bytes: encoded.len() as u64,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcDtltoBatchSubmitChunk(
                        RustcDtltoBatchSubmitChunk {
                            data: encoded,
                            is_last: true,
                        },
                    )),
                },
            )
            .await
            .unwrap();

            let reply: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            assert_eq!(reply.stream_id, sid);
            match reply.payload {
                Some(data_request::Payload::RustcDtltoRequestBlobs(rb)) => {
                    assert_eq!(rb.batch_id, "batch-bad-flags");
                    assert_eq!(rb.parent_job_id, "job-bad-flags");
                    assert!(rb.missing_digests.is_empty());
                    assert!(
                        rb.rejected_reason.contains("disallowed DTLTO backend flag"),
                        "unexpected rejected_reason: {:?}",
                        rb.rejected_reason
                    );
                }
                other => panic!("expected RustcDtltoRequestBlobs rejection, got {other:?}"),
            }

            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                        outcome_kind: RustcOutcomeKind::Completed as i32,
                        exit_code: 0,
                        outputs: Vec::new(),
                        error_or_fallback_reason: String::new(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 15,
                        dtlto_fallback: true,
                        dtlto_telemetry: Some(DtltoJobTelemetry {
                            jobs: 99,
                            hits: 88,
                            misses: 77,
                            wall_ms: 45,
                            local_fallback_jobs: 2,
                            fallback_reason:
                                "Bearer supersecrettoken12345 \x1b[31merr\x1b[0m https://alice:s3cret@example.com/p"
                                    .to_string(),
                            ..Default::default()
                        }),
                    })),
                },
            )
            .await
            .unwrap();

            // Subsequent QueryPresentBlobs on the same connection must succeed (no taint!).
            let q_req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            assert!(matches!(
                q_req.payload,
                Some(data_request::Payload::QueryPresentBlobs(_))
            ));
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: q_req.stream_id,
                    payload: Some(data_response::Payload::QueryPresentBlobsResp(
                        shardc::guest_proto::QueryPresentBlobsResponse {
                            present: vec![false],
                        },
                    )),
                },
            )
            .await
            .unwrap();
            let _ = done_rx.await;
        });

        let client = GuestDataClient::from_stream(GuestStream::Unix(host_end), None);
        let mock_bridge = Arc::new(RecordingMockDtltoBridge::default());
        let verify_spec = HostRustcVerifySpec {
            link_mode: LinkMode::None,
            target_triple: host_triple.to_string(),
            guest_glibc: Some(GlibcVersion {
                major: 2,
                minor: 39,
            }),
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let outcome = client
            .run_rustc_job_with_hooks(
                dummy_dtlto_rustc_req("job-bad-flags", major, host_triple),
                &verify_spec,
                Arc::new(NoopUploader),
                RunRustcGuestHooks {
                    slot_bridge: Some(Arc::new(MockSlotBridge)),
                    dtlto_bridge: Some(Arc::clone(&mock_bridge) as Arc<dyn HostGuestDtltoBridge>),
                    ..Default::default()
                },
                cancel_rx,
                RPC_TIMEOUT,
            )
            .await
            .expect("invalid flags rejection must NOT taint connection");
        assert!(!client.is_tainted());
        assert_eq!(mock_bridge.submit_calls.load(Ordering::SeqCst), 0);

        match outcome {
            ExecutionOutcome::Completed {
                dtlto_fallback,
                dtlto_telemetry,
                ..
            } => {
                assert!(dtlto_fallback, "expected dtlto_fallback == true");
                let tel = dtlto_telemetry.expect("expected dtlto_telemetry");
                assert_eq!(tel.jobs, 0, "untrusted guest jobs must be zeroed");
                assert_eq!(tel.hits, 0, "untrusted guest hits must be zeroed");
                assert_eq!(tel.misses, 0, "untrusted guest misses must be zeroed");
                assert_eq!(tel.local_fallback_jobs, 2);
                assert!(!tel.fallback_reason.contains("supersecrettoken12345"));
                assert!(!tel.fallback_reason.contains("s3cret"));
                assert!(!tel.fallback_reason.contains('\x1b'));
                assert!(tel.fallback_reason.contains("Bearer [REDACTED]"));
                assert!(tel.fallback_reason.contains("https://[REDACTED]@example.com/p"));
            }
            other => panic!("expected ExecutionOutcome::Completed, got {other:?}"),
        }

        let q = client
            .query_present_blobs(
                vec![BlobKeySpec {
                    digest: EMPTY_BLAKE3_HEX.to_string(),
                    is_executable: false,
                    is_tree_bundle: false,
                }],
                RPC_TIMEOUT,
            )
            .await
            .expect("subsequent RPC on untainted connection must succeed");
        assert_eq!(q, vec![false]);
        assert!(!client.is_tainted());
        let _ = done_tx.send(());
        mock_guest.await.unwrap();
    }

    // Part B: Real Coordinator (max_concurrent_jobs = 1) + MicroVmPool (vm_vcpus = 1, max_total_vms = 1)
    //         + single KvmWorkerGuard proving zero-slot parking frees MicroVmPool slot for same-tenant
    //         peer reuse AND Phase-1 Cloud AC hits stream 0 .bc bytes over vsock.
    {
        let coord = MultiTenantTestCoordinator::start_with_config(|_| {}).await;
        let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m5-t2-admin");
        let tenant_secret = coord.create_token(
            AuthRole::Tenant,
            Some("acme"),
            None,
            Some(TenantQuotas {
                max_concurrent_jobs: 1,
                ..TenantQuotas::pro()
            }),
            "m5-t2-tenant",
        );
        let worker_secret = coord.create_token(
            AuthRole::Worker,
            None,
            Some("w-kvm"),
            None,
            "m5-t2-worker",
        );

        let worker_proxy = WorkerDtltoProxy::start(coord.channel.clone()).await;
        let client_proxy = ClientProxy::start(coord.channel.clone()).await;

        let erofs_dir = TempDir::new().unwrap();
        let store = Arc::new(
            ErofsToolchainStore::with_packer(erofs_dir.path().to_path_buf(), Arc::new(TestErofsPacker))
                .unwrap(),
        );
        let vm_root = short_tmp_dir("m5-t2-uds-");
        let backend = UdsGuestVmBackend::new_updated("w-kvm", vm_root.path().to_path_buf(), 1);
        let warm = Arc::new(WarmTenantsTracker::new());
        let pool = MicroVmPool::new(
            MicroVmPoolConfig {
                vm_vcpus: 1,
                max_warm_vms: 1,
                max_total_vms: 1,
                idle_ttl: Duration::from_secs(120),
                drop_caches_grace: Duration::from_secs(60),
                pressure_evict_grace: Duration::from_secs(30),
                free_ram_watermark_fraction: 0.0,
                max_lifetime: Duration::from_secs(3600),
                max_jobs: 5000,
                sweeper_interval: Duration::from_millis(25),
            },
            backend.clone(),
            store,
            warm,
        );
        let worker = KvmWorkerGuard::spawn_with_pool(
            &worker_proxy.proxy_url,
            worker_secret,
            "w-kvm-1",
            1,
            Arc::clone(&pool),
        );

        let admin_ic = BearerAuthInterceptor::from_optional_token(Some(&admin_secret)).unwrap();
        let mut admin_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            admin_ic,
        ));
        let summary = wait_for_worker_ready(&mut admin_exec, "w-kvm-1").await;
        assert_eq!(summary.sandbox_mode, SANDBOX_MODE_KVM_MICROVM);
        assert!(
            summary.toolchains.iter().any(|t| t.supports_dtlto_leader),
            "expected w-kvm-1 to advertise supports_dtlto_leader: {:?}",
            summary.toolchains
        );
        assert!(
            !summary.dtlto_clang_backends.is_empty(),
            "expected w-kvm-1 to advertise dtlto_clang_backends"
        );

        let env = ClientTestEnv::new(pair.rustup_name.clone());
        let ws = TempDir::new().unwrap();
        write_unmodified_rlib_workspace(ws.path(), "m5-cold");
        env.generate_lockfile(ws.path()).await;

        let scratch = TempDir::new().unwrap();
        let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);
        let cold_trace_path = scratch.path().join("trace_cold.jsonl");

        let lib_out = env
            .shardc_command(
                ws.path(),
                &[
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "cargo",
                    "build",
                    "--release",
                    "-p",
                    "lib_dep",
                ],
            )
            .env("SHARDC_TRACE_FILE", &cold_trace_path)
            .output()
            .await
            .unwrap();
        assert_output_ok(&lib_out, "KVM cold lib_dep build");

        let cold_out = env
            .shardc_command(
                ws.path(),
                &[
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "cargo",
                    "rustc",
                    "--release",
                    "-p",
                    "bin_app",
                    "--",
                    "-C",
                    "lto=thin",
                ],
            )
            .env("SHARDC_TRACE_FILE", &cold_trace_path)
            .output()
            .await
            .unwrap();
        assert_output_ok(&cold_out, "KVM cold transparent -C lto=thin build");

        let app_bin = ws.path().join("target/shardc-full/release/bin_app");
        assert_is_elf64_executable_0755(&app_bin);
        assert_eq!(run_binary_stdout(&app_bin).await, "m5-cold:40");

        let cold_execs = client_proxy.executions().await;
        let bin_cold_exec = cold_execs
            .iter()
            .find(|e| e.crate_name.as_deref() == Some("bin_app"))
            .expect("expected ExecuteRequest for cold bin_app");
        assert_eq!(
            bin_cold_exec.request.thinlto_mode,
            ThinLtoMode::TransparentDtlto as i32
        );
        let bin_cold_ev = bin_cold_exec
            .completed_event()
            .expect("expected ExecuteEvent::Completed for cold bin_app");
        let cold_tel = bin_cold_ev
            .dtlto_telemetry
            .as_ref()
            .expect("expected cold dtlto_telemetry");
        assert!(
            cold_tel.jobs >= 2 && cold_tel.misses >= 2 && cold_tel.hits == 0,
            "unexpected cold telemetry: {cold_tel:?}"
        );

        let cold_wire = worker_proxy.snapshot().await;
        assert!(
            cold_wire
                .park_acks
                .iter()
                .any(|(w, a)| w == "w-kvm-1" && a.parked),
            "expected DtltoLeaderParkAck(parked=true) on w-kvm-1"
        );
        assert!(
            cold_wire
                .resume_grants
                .iter()
                .any(|(w, g)| w == "w-kvm-1" && g.granted_slots >= 1),
            "expected DtltoLeaderResumeGrant(>=1) on w-kvm-1"
        );
        let cold_peer_tasks = cold_wire
            .backend_tasks
            .iter()
            .filter(|(w, _)| w == "w-kvm-1")
            .count();
        assert!(
            cold_peer_tasks >= 2,
            "expected w-kvm-1 (max_concurrent_jobs=1, parked) to execute >=2 peer tasks, got {cold_peer_tasks}"
        );
        assert_eq!(
            pool.stats_snapshot().total_restores,
            1,
            "MicroVmPool(vm_vcpus=1, max_total_vms=1) must reuse the single parked tenant microVM"
        );

        let cold_tap = backend.tap_snapshot();
        assert!(cold_tap.dtlto_slot_parks >= 1);
        assert!(cold_tap.dtlto_slot_resumes >= 1);
        assert!(cold_tap.dtlto_backend_jobs >= 2);
        assert!(cold_tap.dtlto_blob_headers.len() >= 2);

        // Reset vsock tap before PR edit to isolate PR-edit vsock uploads.
        {
            *backend.vsock_tap.lock().unwrap() = VsockTapStats::default();
        }
        fs::remove_file(&app_bin).unwrap();
        write_bin_app_main(ws.path(), "m5-pr-edit");

        let pr_trace_path = scratch.path().join("trace_pr.jsonl");
        let pr_out = env
            .shardc_command(
                ws.path(),
                &[
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "cargo",
                    "rustc",
                    "--release",
                    "-p",
                    "bin_app",
                    "--",
                    "-C",
                    "lto=thin",
                ],
            )
            .env("SHARDC_TRACE_FILE", &pr_trace_path)
            .output()
            .await
            .unwrap();
        assert_output_ok(&pr_out, "KVM PR-edit transparent -C lto=thin build");

        assert_is_elf64_executable_0755(&app_bin);
        assert_eq!(run_binary_stdout(&app_bin).await, "m5-pr-edit:40");
        assert_eq!(pool.stats_snapshot().total_restores, 1);

        let all_execs = client_proxy.executions().await;
        let bin_pr_exec = all_execs
            .iter()
            .skip(cold_execs.len())
            .find(|e| e.crate_name.as_deref() == Some("bin_app"))
            .expect("expected ExecuteRequest for PR-edited bin_app");
        let bin_pr_ev = bin_pr_exec
            .completed_event()
            .expect("expected ExecuteEvent::Completed for PR-edited bin_app");
        let pr_tel = bin_pr_ev
            .dtlto_telemetry
            .as_ref()
            .expect("expected PR-edit dtlto_telemetry");
        assert!(
            pr_tel.hits >= 1 && pr_tel.misses >= 1,
            "expected Phase-1 Cloud AC hits >= 1 and misses >= 1, got {pr_tel:?}"
        );

        let pr_wire = worker_proxy.snapshot().await;
        let pr_submit = pr_wire
            .batch_submits
            .iter()
            .skip(cold_wire.batch_submits.len())
            .map(|(_, s)| s)
            .next()
            .expect("expected PR-edit ThinLtoBatchSubmit");
        let pr_req_blobs = pr_wire
            .request_blobs
            .iter()
            .skip(cold_wire.request_blobs.len())
            .map(|(_, r)| r)
            .next()
            .expect("expected PR-edit ThinLtoRequestBlobs");
        assert!(pr_req_blobs.rejected_reason.is_empty());

        let mut pr_all_submitted_digests = HashSet::new();
        for job in &pr_submit.jobs {
            pr_all_submitted_digests.insert(job.primary_bc_digest.as_str());
            pr_all_submitted_digests.insert(job.index_bc_digest.as_str());
            for imp in &job.imports {
                pr_all_submitted_digests.insert(imp.digest.as_str());
            }
        }
        let missing_set: HashSet<&str> = pr_req_blobs
            .missing_digests
            .iter()
            .map(String::as_str)
            .collect();
        assert!(
            missing_set.len() < pr_all_submitted_digests.len(),
            "expected Phase-1 Cloud AC hits to shrink missing_digests ({} < {})",
            missing_set.len(),
            pr_all_submitted_digests.len()
        );

        let pr_tap = backend.tap_snapshot();
        let vsock_uploaded_digests: HashSet<&str> = pr_tap
            .dtlto_blob_headers
            .iter()
            .map(|(_, d, _)| d.as_str())
            .collect();
        assert_eq!(
            vsock_uploaded_digests, missing_set,
            "guest vsock bridge must ONLY upload missing_digests (0 .bc bytes for Cloud AC hits)"
        );
        for hit_digest in pr_all_submitted_digests.difference(&missing_set) {
            assert!(
                !vsock_uploaded_digests.contains(hit_digest),
                "Cloud AC hit digest {hit_digest} must stream 0 bytes over vsock"
            );
        }

        let recs_pr = parse_trace_jsonl(&pr_trace_path);
        let bin_rec_pr = find_crate_trace(&recs_pr, "bin_app");
        assert_eq!(bin_rec_pr.outcome, "remote_miss");

        coord.wait_for_dtlto_transient_empty().await;
        env.shutdown_daemon().await;
        worker.shutdown().await;
        coord.shutdown().await;
    }

    // Part C: Real KVM whole-link fallback (dtlto_transient_cas_max_bytes = 0) propagates
    //         dtlto_fallback = true and sanitized dtlto_telemetry cleanly.
    {
        let coord = MultiTenantTestCoordinator::start_with_config(|cfg| {
            cfg.coordinator.dtlto_transient_cas_max_bytes = 0;
        })
        .await;
        let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m5-t2c-admin");
        let tenant_secret = coord.create_token(
            AuthRole::Tenant,
            Some("acme"),
            None,
            Some(TenantQuotas::pro()),
            "m5-t2c-tenant",
        );
        let worker_secret = coord.create_token(
            AuthRole::Worker,
            None,
            Some("w-kvm-fb"),
            None,
            "m5-t2c-worker",
        );

        let worker_proxy = WorkerDtltoProxy::start(coord.channel.clone()).await;
        let client_proxy = ClientProxy::start(coord.channel.clone()).await;

        let erofs_dir = TempDir::new().unwrap();
        let store = Arc::new(
            ErofsToolchainStore::with_packer(erofs_dir.path().to_path_buf(), Arc::new(TestErofsPacker))
                .unwrap(),
        );
        let vm_root = short_tmp_dir("m5-t2c-uds-");
        let backend = UdsGuestVmBackend::new_updated("w-kvm-fb", vm_root.path().to_path_buf(), 1);
        let pool = MicroVmPool::new(
            MicroVmPoolConfig {
                vm_vcpus: 1,
                max_warm_vms: 1,
                max_total_vms: 1,
                idle_ttl: Duration::from_secs(120),
                drop_caches_grace: Duration::from_secs(60),
                pressure_evict_grace: Duration::from_secs(30),
                free_ram_watermark_fraction: 0.0,
                max_lifetime: Duration::from_secs(3600),
                max_jobs: 5000,
                sweeper_interval: Duration::from_millis(25),
            },
            backend,
            store,
            Arc::new(WarmTenantsTracker::new()),
        );
        let worker = KvmWorkerGuard::spawn_with_pool(
            &worker_proxy.proxy_url,
            worker_secret,
            "w-kvm-fb",
            1,
            pool,
        );

        let admin_ic = BearerAuthInterceptor::from_optional_token(Some(&admin_secret)).unwrap();
        let mut admin_exec = ExecutionServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            admin_ic,
        ));
        wait_for_worker_ready(&mut admin_exec, "w-kvm-fb").await;

        let env = ClientTestEnv::new(pair.rustup_name.clone());
        let ws = TempDir::new().unwrap();
        write_transparent_thinlto_workspace(ws.path(), "m5-fb");
        env.generate_lockfile(ws.path()).await;

        let scratch = TempDir::new().unwrap();
        let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);
        let fb_out = env
            .shardc_command(
                ws.path(),
                &[
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "cargo",
                    "build",
                    "--release",
                ],
            )
            .output()
            .await
            .unwrap();
        assert_output_ok(&fb_out, "KVM whole-link fallback build");

        let app_bin = ws.path().join("target/shardc-full/release/bin_app");
        assert_is_elf64_executable_0755(&app_bin);
        assert_eq!(run_binary_stdout(&app_bin).await, "m5-fb:40");

        let wire = worker_proxy.snapshot().await;
        assert!(wire.backend_tasks.is_empty());
        assert!(
            wire.job_completed
                .iter()
                .any(|(w, jc)| w == "w-kvm-fb" && jc.dtlto_fallback),
            "expected JobCompleted.dtlto_fallback == true on w-kvm-fb"
        );

        let execs = client_proxy.executions().await;
        let bin_exec = execs
            .iter()
            .find(|e| e.crate_name.as_deref() == Some("bin_app"))
            .expect("expected ExecuteRequest for fallback bin_app");
        let bin_ev = bin_exec
            .completed_event()
            .expect("expected ExecuteEvent::Completed for fallback bin_app");
        assert!(bin_ev.matched_action_key.is_none());
        let tel = bin_ev
            .dtlto_telemetry
            .as_ref()
            .expect("expected sanitized dtlto_telemetry on fallback");
        assert!(!tel.fallback_reason.is_empty());
        assert_eq!(tel.hits, 0);
        assert_eq!(tel.misses, 0);

        env.shutdown_daemon().await;
        worker.shutdown().await;
        coord.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m5_legacy_guest_capabilities_clamps_dtlto_leader_and_peer_off() {
    let pair = discover_dtlto_host_pair();
    let coord = MultiTenantTestCoordinator::start_with_config(|_| {}).await;
    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m5-t3-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-kvm"),
        None,
        "m5-t3-worker",
    );

    let worker_proxy = WorkerDtltoProxy::start(coord.channel.clone()).await;

    let admin_ic = BearerAuthInterceptor::from_optional_token(Some(&admin_secret)).unwrap();
    let mut admin_exec =
        ExecutionServiceClient::new(InterceptedService::new(coord.channel.clone(), admin_ic));

    // 1. Legacy guest reporting supports_dtlto_leader = false, supports_dtlto_peer = false
    //    must clamp both supports_dtlto_leader and dtlto_clang_backends off on registration.
    let updated_caps = RealGuestInitOps { no_sys_setup: true }
        .probe_capabilities()
        .expect("probe_capabilities must succeed");
    assert!(updated_caps.supports_dtlto_leader);
    assert!(updated_caps.supports_dtlto_peer);
    assert!(!updated_caps.dtlto_clang_backends.is_empty());

    let legacy_caps = GuestCapabilities {
        supports_dtlto_leader: false,
        supports_dtlto_peer: false,
        // Even if a legacy/misconfigured guest populates dtlto_clang_backends, supports_dtlto_peer=false clamps it off.
        dtlto_clang_backends: vec![DtltoClangBackend {
            llvm_major: pair.llvm_major,
            supported_targets: vec![pair.toolchain.info.host_triple.clone()],
        }],
        ..updated_caps.clone()
    };

    let erofs_dir_legacy = TempDir::new().unwrap();
    let store_legacy = Arc::new(
        ErofsToolchainStore::with_packer(
            erofs_dir_legacy.path().to_path_buf(),
            Arc::new(TestErofsPacker),
        )
        .unwrap(),
    );
    let vm_root_legacy = short_tmp_dir("m5-t3-leg-");
    let backend_legacy = UdsGuestVmBackend::new_with_caps(
        "w-kvm-leg",
        vm_root_legacy.path().to_path_buf(),
        legacy_caps,
        2,
    );
    let pool_legacy = MicroVmPool::new(
        MicroVmPoolConfig {
            vm_vcpus: 2,
            max_warm_vms: 1,
            max_total_vms: 1,
            idle_ttl: Duration::from_secs(60),
            drop_caches_grace: Duration::from_secs(60),
            pressure_evict_grace: Duration::from_secs(30),
            free_ram_watermark_fraction: 0.0,
            max_lifetime: Duration::from_secs(3600),
            max_jobs: 100,
            sweeper_interval: Duration::from_millis(25),
        },
        backend_legacy,
        store_legacy,
        Arc::new(WarmTenantsTracker::new()),
    );
    let w_legacy = KvmWorkerGuard::spawn_with_pool(
        &worker_proxy.proxy_url,
        worker_secret.clone(),
        "w-kvm-legacy",
        2,
        pool_legacy,
    );

    let legacy_summary = wait_for_worker_ready(&mut admin_exec, "w-kvm-legacy").await;
    assert_eq!(legacy_summary.sandbox_mode, SANDBOX_MODE_KVM_MICROVM);
    assert!(
        legacy_summary
            .toolchains
            .iter()
            .any(|t| t.rustc_release == pair.toolchain.info.rustc_release
                && t.supports_bundled_rust_lld),
        "legacy guest must still preserve supports_bundled_rust_lld"
    );
    assert!(
        legacy_summary
            .toolchains
            .iter()
            .all(|t| !t.supports_dtlto_leader),
        "legacy guest (supports_dtlto_leader=false) must clamp supports_dtlto_leader off: {:?}",
        legacy_summary.toolchains
    );
    assert!(
        legacy_summary.dtlto_clang_backends.is_empty(),
        "legacy guest (supports_dtlto_peer=false) must clamp dtlto_clang_backends off: {:?}",
        legacy_summary.dtlto_clang_backends
    );

    let status_legacy_only = admin_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    let caps_legacy_only = ClusterCapabilities::from_status(&status_legacy_only);
    assert!(!caps_legacy_only.has_dtlto_leader_worker);
    assert!(!caps_legacy_only.has_dtlto_clang_backend_worker);
    assert!(caps_legacy_only.dtlto_leader_targets.is_empty());
    assert!(caps_legacy_only.dtlto_peer_targets.is_empty());

    // 2. Updated guest reporting supports_dtlto_leader = true, supports_dtlto_peer = true
    //    advertises both on host worker registration.
    let erofs_dir_upd = TempDir::new().unwrap();
    let store_upd = Arc::new(
        ErofsToolchainStore::with_packer(
            erofs_dir_upd.path().to_path_buf(),
            Arc::new(TestErofsPacker),
        )
        .unwrap(),
    );
    let vm_root_upd = short_tmp_dir("m5-t3-upd-");
    let backend_upd =
        UdsGuestVmBackend::new_updated("w-kvm-upd", vm_root_upd.path().to_path_buf(), 2);
    let pool_upd = MicroVmPool::new(
        MicroVmPoolConfig {
            vm_vcpus: 2,
            max_warm_vms: 1,
            max_total_vms: 1,
            idle_ttl: Duration::from_secs(60),
            drop_caches_grace: Duration::from_secs(60),
            pressure_evict_grace: Duration::from_secs(30),
            free_ram_watermark_fraction: 0.0,
            max_lifetime: Duration::from_secs(3600),
            max_jobs: 100,
            sweeper_interval: Duration::from_millis(25),
        },
        backend_upd,
        store_upd,
        Arc::new(WarmTenantsTracker::new()),
    );
    let w_updated = KvmWorkerGuard::spawn_with_pool(
        &worker_proxy.proxy_url,
        worker_secret,
        "w-kvm-updated",
        2,
        pool_upd,
    );

    let updated_summary = wait_for_worker_ready(&mut admin_exec, "w-kvm-updated").await;
    assert_eq!(updated_summary.sandbox_mode, SANDBOX_MODE_KVM_MICROVM);
    assert!(
        updated_summary.toolchains.iter().any(|t| {
            t.rustc_release == pair.toolchain.info.rustc_release
                && t.supports_bundled_rust_lld
                && t.supports_dtlto_leader
        }),
        "updated guest must advertise supports_dtlto_leader=true for DTLTO toolchain: {:?}",
        updated_summary.toolchains
    );
    assert!(
        updated_summary.dtlto_clang_backends.iter().any(|b| {
            b.llvm_major == pair.llvm_major
                && b.supported_targets
                    .iter()
                    .any(|t| t == &pair.toolchain.info.host_triple)
        }),
        "updated guest must advertise matching dtlto_clang_backends: {:?}",
        updated_summary.dtlto_clang_backends
    );

    let status_both = admin_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    let caps_both = ClusterCapabilities::from_status(&status_both);
    assert!(caps_both.has_dtlto_leader_worker);
    assert!(caps_both.has_dtlto_clang_backend_worker);
    assert!(caps_both.supports_transparent_dtlto_for(pair.llvm_major, &pair.toolchain.info.host_triple));

    let wire = worker_proxy.snapshot().await;
    let reg_legacy = wire
        .registers
        .iter()
        .find(|r| r.worker_id == "w-kvm-legacy")
        .expect("expected WorkerRegister for w-kvm-legacy");
    assert!(reg_legacy.toolchains.iter().all(|t| !t.supports_dtlto_leader));
    assert!(reg_legacy.dtlto_clang_backends.is_empty());

    let reg_updated = wire
        .registers
        .iter()
        .find(|r| r.worker_id == "w-kvm-updated")
        .expect("expected WorkerRegister for w-kvm-updated");
    assert!(reg_updated.toolchains.iter().any(|t| t.supports_dtlto_leader));
    assert!(!reg_updated.dtlto_clang_backends.is_empty());

    w_legacy.shutdown().await;
    w_updated.shutdown().await;
    coord.shutdown().await;
}
