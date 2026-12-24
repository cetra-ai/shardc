use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;

use crate::cli::{
    INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND, LOCAL_DTLTO_CC_BIN_NAME, LOCAL_DTLTO_LD_BIN_NAME,
};
use crate::client::classify::lexical_normalize;
use crate::client::trace::DtltoTelemetry;
use crate::config::Config;
use crate::dtlto_validate::{
    DTLTO_CANONICAL_DIR, MAX_DTLTO_IMPORTS_PER_JOB, MAX_DTLTO_JOBS_PER_LINK,
    MAX_DTLTO_SINGLE_INPUT_BYTES, MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH,
    compute_dtlto_object_cache_key, is_valid_blake3_hex, validate_dtlto_batch_submit,
    validate_dtlto_common_backend_args,
};
use crate::platform::{exit_code_from_status, is_executable_file};
use crate::proto::client_dtlto_service_client::ClientDtltoServiceClient;
use crate::proto::{
    ClientDtltoCancel, ClientDtltoInputsReady, ClientDtltoJobResult,
    ClientDtltoPlannedUploadItem, ClientDtltoRequestUploadUrls, ClientDtltoSubmit,
    ClientDtltoToCoordinator, ClientDtltoUploadSize, ClientDtltoUploadUrls,
    CoordinatorToClientDtlto, DtltoInputSize, MAX_GRPC_MESSAGE_BYTES, ThinLtoBatchSubmit,
    ThinLtoImportInput, ThinLtoJobSpec, client_dtlto_to_coordinator, coordinator_to_client_dtlto,
};
use crate::toolchain::verify_gnu_lld_supports_dtlto_within_5s;
use crate::transport::CoordinatorClientTransport;
use crate::worker::bitcode::{BITCODE_ZSTD_LEVEL, MAX_BITCODE_OBJECT_BYTES};
use crate::worker::clang::{DEFAULT_CLANG_DIRS, is_valid_object_for_target, parse_clang_version};
use crate::worker::executor::parse_single_dtlto_job_args;
use crate::worker::lld_driver::{
    DTLTO_REMOTE_COMPILER_MARKER, ENV_LLD_DTLTO_FALLBACK_SENTINEL, ENV_LLD_DTLTO_IPC_SOCKET,
    LldDtltoIpcRequest, LldDtltoIpcResponse, MAX_DTLTO_IPC_RESPONSE_BYTES,
    expand_gnu_response_files, format_gnu_response_file,
};
use crate::worker::rlib_unpack::{
    DEFAULT_MAX_DTLTO_STAGED_BYTES, RlibUnpackCache, stage_local_dtlto_inputs_with_cache,
};
use crate::worker::safe_fs;

pub const ENV_LOCAL_DTLTO_REAL_CC: &str = "SHARDC_LOCAL_DTLTO_REAL_CC";
pub const ENV_LOCAL_DTLTO_SHIM_DIR: &str = "SHARDC_LOCAL_DTLTO_SHIM_DIR";
pub const ENV_LOCAL_DTLTO_RUST_LLD: &str = "SHARDC_LOCAL_DTLTO_RUST_LLD";
pub const ENV_LOCAL_DTLTO_BWRAP_BIN: &str = "SHARDC_LOCAL_DTLTO_BWRAP_BIN";
pub const ENV_LOCAL_DTLTO_STAGE_DIR: &str = "SHARDC_LOCAL_DTLTO_STAGE_DIR";
pub const ENV_LOCAL_DTLTO_HELPER: &str = "SHARDC_LOCAL_DTLTO_HELPER";

pub const DEFAULT_CLIENT_RLIB_UNPACK_CACHE_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB
pub const ENV_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES: &str = "SHARDC_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES";

const DEFAULT_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB
const LOCAL_DTLTO_OBJ_CACHE_EVICT_TARGET_PCT: u64 = 85;
const LOCAL_DTLTO_OBJ_CACHE_MTIME_TOUCH_INTERVAL: Duration = Duration::from_secs(60);
const LOCAL_DTLTO_OBJ_CACHE_STALE_TMP_AGE: Duration = Duration::from_secs(3600);

static LOCAL_OBJ_CACHE_COPY_SEQ: AtomicU64 = AtomicU64::new(0);

const DRIVER_RSP_THRESHOLD_BYTES: usize = 64 * 1024;
const MAX_DTLTO_IPC_REQUEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_DIST_FILE_JSON_BYTES: usize = 64 * 1024 * 1024;
const DTLTO_IPC_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DTLTO_IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const UPLOAD_IN_MEMORY_CAP_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB
const STANDALONE_IN_MEMORY_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
const S3_UPLOAD_CONCURRENCY: usize = 16;
const S3_MATERIALIZE_CONCURRENCY: usize = 16;
const S3_PUT_MAX_ATTEMPTS: usize = 3;
const S3_GET_MAX_ATTEMPTS: usize = 3;
const DTLTO_S3_ZSTD_WINDOW_LOG_MAX: u32 = 27;
const BWRAP_SKIP_ROOT_DIRS: &[&str] = &[
    "proc",
    "dev",
    "sys",
    "lost+found",
    "boot",
    "afs",
    "__shardc__",
];

#[derive(Debug, Clone)]
pub struct LocalDtltoPrereqs {
    pub rust_lld_bin: PathBuf,
    pub bwrap_bin: PathBuf,
    pub local_clang_bin: Option<PathBuf>,
}

type PrereqProbeCache = Mutex<HashMap<(PathBuf, String, u32, Option<OsString>), Result<LocalDtltoPrereqs, &'static str>>>;

fn prereq_probe_cache() -> &'static PrereqProbeCache {
    static CACHE: OnceLock<PrereqProbeCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Probes (and caches per process) local bundled `rust-lld` (`--thinlto-distributor` support),
/// unprivileged `bwrap --tmpfs /` availability, and optional matching-LLVM-major local `clang`
/// (for `compile_locally` fallback).
pub fn probe_local_dtlto_prereqs(
    rustc_sysroot: &Path,
    host_triple: &str,
    llvm_major: u32,
) -> Result<LocalDtltoPrereqs, &'static str> {
    if !cfg!(target_os = "linux") {
        return Err("non_linux_host");
    }

    let path_env = std::env::var_os("PATH");
    let key = (
        rustc_sysroot.to_path_buf(),
        host_triple.to_string(),
        llvm_major,
        path_env.clone(),
    );
    if let Some(cached) = prereq_probe_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        return cached;
    }

    let res = probe_local_dtlto_prereqs_uncached(rustc_sysroot, host_triple, llvm_major, path_env.as_deref());
    prereq_probe_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, res.clone());
    res
}

fn find_executable_in_path_or_dirs(
    names: &[&str],
    path_env: Option<&OsStr>,
    extra_dirs: &[&str],
) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let path_dirs: Vec<PathBuf> = path_env
        .map(|p| std::env::split_paths(p).collect())
        .unwrap_or_default();

    for &name in names {
        for dir in path_dirs
            .iter()
            .map(PathBuf::as_path)
            .chain(extra_dirs.iter().map(Path::new))
        {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                let canon = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
                if seen.insert(canon) {
                    found.push(candidate);
                }
            }
        }
    }
    found
}

fn probe_local_dtlto_prereqs_uncached(
    rustc_sysroot: &Path,
    host_triple: &str,
    llvm_major: u32,
    path_env: Option<&OsStr>,
) -> Result<LocalDtltoPrereqs, &'static str> {
    let rust_lld_bin = rustc_sysroot
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("bin")
        .join("rust-lld");
    if !is_executable_file(&rust_lld_bin) || !verify_gnu_lld_supports_dtlto_within_5s(&rust_lld_bin)
    {
        return Err("missing_dtlto_rust_lld");
    }

    let bwrap_candidates =
        find_executable_in_path_or_dirs(&["bwrap"], path_env, &["/usr/bin", "/bin"]);
    let Some(bwrap_raw) = bwrap_candidates.into_iter().next() else {
        return Err("bwrap_unavailable");
    };
    let bwrap_bin = fs::canonicalize(&bwrap_raw).unwrap_or(bwrap_raw);
    if !probe_bwrap_canonical_mount(&bwrap_bin, path_env) {
        return Err("bwrap_unavailable");
    }

    let local_clang_bin = probe_matching_local_clang(llvm_major, host_triple, path_env);

    Ok(LocalDtltoPrereqs {
        rust_lld_bin,
        bwrap_bin,
        local_clang_bin,
    })
}

fn probe_bwrap_canonical_mount(bwrap_bin: &Path, path_env: Option<&OsStr>) -> bool {
    let Ok(stage_probe) = tempfile::Builder::new().prefix("shardc-bwrap-probe-").tempdir() else {
        return false;
    };
    let true_bin = find_executable_in_path_or_dirs(&["true"], path_env, &["/usr/bin", "/bin"])
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from("/usr/bin/true"));
    let Ok(root_entries) = read_host_root_entries() else {
        return false;
    };
    let args = build_bwrap_invocation_args(
        stage_probe.path(),
        stage_probe.path(),
        &root_entries,
        &true_bin,
        &[],
    );
    Command::new(bwrap_bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn probe_matching_local_clang(
    llvm_major: u32,
    host_triple: &str,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    let versioned = format!("clang-{llvm_major}");
    let candidates = find_executable_in_path_or_dirs(
        &[versioned.as_str(), "clang"],
        path_env,
        DEFAULT_CLANG_DIRS,
    );
    let probe_tmp = tempfile::Builder::new()
        .prefix("shardc-clang-probe-")
        .tempdir()
        .ok()?;
    let probe_c = probe_tmp.path().join("probe.c");
    let probe_bc = probe_tmp.path().join("probe.bc");
    fs::write(&probe_c, b"int shardc_probe(void) { return 0; }\n").ok()?;

    for candidate in candidates {
        let Ok(ver_out) = Command::new(&candidate)
            .arg("--version")
            .stdin(Stdio::null())
            .output()
        else {
            continue;
        };
        if !ver_out.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&ver_out.stdout);
        let Some((major, _, _)) = parse_clang_version(&stdout) else {
            continue;
        };
        if major != llvm_major {
            continue;
        }
        let ok = Command::new(&candidate)
            .args([
                "-flto=thin",
                "-c",
                "-O2",
                &format!("--target={host_triple}"),
            ])
            .arg(&probe_c)
            .arg("-o")
            .arg(&probe_bc)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(fs::canonicalize(&candidate).unwrap_or(candidate));
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RootEntryKind {
    Dir,
    Symlink(PathBuf),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostRootEntry {
    name: OsString,
    kind: RootEntryKind,
}

fn read_host_root_entries() -> Result<Vec<HostRootEntry>, String> {
    let entries = fs::read_dir("/").map_err(|e| format!("failed reading host '/': {e}"))?;
    let mut out = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("failed iterating host '/': {e}"))?;
        let name = entry.file_name();
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let ft = meta.file_type();
        let kind = if ft.is_symlink() {
            match fs::read_link(&path) {
                Ok(target) => RootEntryKind::Symlink(target),
                Err(_) => continue,
            }
        } else if ft.is_dir() {
            RootEntryKind::Dir
        } else {
            RootEntryKind::Other
        };
        out.push(HostRootEntry { name, kind });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn append_bwrap_host_root_mounts(args: &mut Vec<OsString>, root_entries: &[HostRootEntry]) {
    for entry in root_entries {
        let name_lossy = entry.name.to_string_lossy();
        if BWRAP_SKIP_ROOT_DIRS.contains(&name_lossy.as_ref()) {
            continue;
        }
        let mut mount_path = OsString::from("/");
        mount_path.push(&entry.name);
        match &entry.kind {
            RootEntryKind::Symlink(target) => {
                args.push(OsString::from("--symlink"));
                args.push(target.as_os_str().to_os_string());
                args.push(mount_path);
            }
            RootEntryKind::Dir => {
                args.push(OsString::from("--bind-try"));
                args.push(mount_path.clone());
                args.push(mount_path);
            }
            RootEntryKind::Other => {
                // Skip regular files / sockets / FIFOs on `/` (e.g. `/.dockerenv`, `/swapfile`).
            }
        }
    }
}

fn build_bwrap_invocation_args(
    stage_dir: &Path,
    cwd: &Path,
    root_entries: &[HostRootEntry],
    inner_bin: &Path,
    inner_args: &[String],
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("--die-with-parent"),
        OsString::from("--tmpfs"),
        OsString::from("/"),
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--dev"),
        OsString::from("/dev"),
    ];
    append_bwrap_host_root_mounts(&mut args, root_entries);
    args.extend([
        OsString::from("--dir"),
        OsString::from("/__shardc__"),
        OsString::from("--ro-bind"),
        stage_dir.as_os_str().to_os_string(),
        OsString::from(DTLTO_CANONICAL_DIR),
        OsString::from("--chdir"),
        cwd.as_os_str().to_os_string(),
        OsString::from("--"),
        inner_bin.as_os_str().to_os_string(),
    ]);
    for a in inner_args {
        args.push(OsString::from(a));
    }
    args
}

fn build_bwrap_rust_lld_args(
    stage_dir: &Path,
    cwd: &Path,
    root_entries: &[HostRootEntry],
    rust_lld_bin: &Path,
    lld_args: &[String],
) -> Vec<OsString> {
    let mut inner_args = Vec::with_capacity(lld_args.len() + 2);
    if lld_args.first().map(String::as_str) != Some("-flavor") {
        inner_args.push("-flavor".to_string());
        inner_args.push("gnu".to_string());
    }
    inner_args.extend(lld_args.iter().cloned());
    build_bwrap_invocation_args(stage_dir, cwd, root_entries, rust_lld_bin, &inner_args)
}

fn build_cc_shim_args(shim_dir: &Path, orig_args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(orig_args.len() + 2);
    out.push(format!("-B{}", shim_dir.display()));
    out.extend(orig_args.iter().cloned());
    out.push("-fuse-ld=lld".to_string());
    out
}

/// Synchronous `shardc-local-dtlto-cc` shim entrypoint:
/// Execs `SHARDC_LOCAL_DTLTO_REAL_CC` with `-B<SHARDC_LOCAL_DTLTO_SHIM_DIR>` prepended
/// before all original args and `-fuse-ld=lld` appended at the end.
pub fn run_local_dtlto_cc_from_env(args: &[String]) -> i32 {
    let Some(real_cc) = std::env::var_os(ENV_LOCAL_DTLTO_REAL_CC).filter(|v| !v.is_empty()) else {
        eprintln!("{LOCAL_DTLTO_CC_BIN_NAME}: missing {ENV_LOCAL_DTLTO_REAL_CC}");
        return 1;
    };
    let Some(shim_dir) = std::env::var_os(ENV_LOCAL_DTLTO_SHIM_DIR).filter(|v| !v.is_empty())
    else {
        eprintln!("{LOCAL_DTLTO_CC_BIN_NAME}: missing {ENV_LOCAL_DTLTO_SHIM_DIR}");
        return 1;
    };
    let shim_args = build_cc_shim_args(Path::new(&shim_dir), args);
    let err = Command::new(&real_cc).args(&shim_args).exec();
    eprintln!(
        "{LOCAL_DTLTO_CC_BIN_NAME}: failed exec {:?}: {err}",
        real_cc
    );
    127
}

fn send_ipc_request_sync(
    sock_path: &Path,
    req: &LldDtltoIpcRequest,
) -> Result<LldDtltoIpcResponse, String> {
    let mut stream = StdUnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed connecting to local DTLTO IPC socket {}: {e}",
            sock_path.display()
        )
    })?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| format!("failed setting DTLTO IPC write timeout: {e}"))?;
    stream
        .set_read_timeout(None)
        .map_err(|e| format!("failed clearing DTLTO IPC read timeout: {e}"))?;

    let mut payload = serde_json::to_string(req)
        .map_err(|e| format!("failed serializing DTLTO IPC request: {e}"))?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed sending DTLTO IPC request: {e}"))?;

    let mut reader = BufReader::new(stream.take(MAX_DTLTO_IPC_RESPONSE_BYTES as u64 + 1));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed reading DTLTO IPC response: {e}"))?;
    if n == 0 {
        return Err("local DTLTO IPC socket closed before response".to_string());
    }
    if line.len() > MAX_DTLTO_IPC_RESPONSE_BYTES {
        return Err(format!(
            "local DTLTO IPC response exceeded {MAX_DTLTO_IPC_RESPONSE_BYTES} byte limit"
        ));
    }
    serde_json::from_str::<LldDtltoIpcResponse>(line.trim_end_matches(['\r', '\n']))
        .map_err(|e| format!("invalid local DTLTO IPC response JSON: {e}"))
}

fn send_cleanup_for_fallback_sync(sock_path: &Path, reason: &str) {
    let _ = send_ipc_request_sync(
        sock_path,
        &LldDtltoIpcRequest::CleanupForFallback {
            reason: reason.to_string(),
        },
    );
}

fn run_direct_host_rust_lld(rust_lld_bin: &Path, args: &[String]) -> i32 {
    let mut cmd = Command::new(rust_lld_bin);
    if args.first().map(String::as_str) != Some("-flavor") {
        cmd.arg("-flavor").arg("gnu");
    }
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    match cmd.status() {
        Ok(status) => exit_code_from_status(&status),
        Err(e) => {
            eprintln!(
                "{LOCAL_DTLTO_LD_BIN_NAME}: failed spawning {}: {e}",
                rust_lld_bin.display()
            );
            1
        }
    }
}

/// Synchronous `ld.lld` shim entrypoint for local-leader DTLTO.
pub fn run_local_dtlto_ld_from_env(args: &[String]) -> i32 {
    let Some(rust_lld_bin) = std::env::var_os(ENV_LOCAL_DTLTO_RUST_LLD)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    else {
        eprintln!("{LOCAL_DTLTO_LD_BIN_NAME}: missing {ENV_LOCAL_DTLTO_RUST_LLD}");
        return 1;
    };

    let bwrap_bin = std::env::var_os(ENV_LOCAL_DTLTO_BWRAP_BIN)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let stage_dir = std::env::var_os(ENV_LOCAL_DTLTO_STAGE_DIR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let helper = std::env::var_os(ENV_LOCAL_DTLTO_HELPER)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let ipc_sock = std::env::var_os(ENV_LLD_DTLTO_IPC_SOCKET)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let fallback_sentinel = std::env::var_os(ENV_LLD_DTLTO_FALLBACK_SENTINEL)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let (Some(bwrap_bin), Some(stage_dir), Some(helper), Some(ipc_sock)) =
        (bwrap_bin, stage_dir, helper, ipc_sock)
    else {
        return run_direct_host_rust_lld(&rust_lld_bin, args);
    };

    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            send_cleanup_for_fallback_sync(&ipc_sock, &format!("failed reading current_dir: {e}"));
            return run_direct_host_rust_lld(&rust_lld_bin, args);
        }
    };

    let expanded_args = match expand_gnu_response_files(args, &cwd) {
        Ok(a) => a,
        Err(e) => {
            send_cleanup_for_fallback_sync(&ipc_sock, &format!("@rsp expansion failed: {e}"));
            return run_direct_host_rust_lld(&rust_lld_bin, args);
        }
    };

    let stage_req = LldDtltoIpcRequest::StageInputs {
        lld_args: expanded_args,
        cwd: cwd.to_string_lossy().into_owned(),
        extract_embedded_llvmbc: false,
        mold_handoff_capable: false,
    };
    let stage_resp = match send_ipc_request_sync(&ipc_sock, &stage_req) {
        Ok(resp) if resp.ok => resp,
        Ok(resp) => {
            let reason = if resp.error.is_empty() {
                "DTLTO StageInputs failed".to_string()
            } else {
                resp.error
            };
            send_cleanup_for_fallback_sync(&ipc_sock, &reason);
            return run_direct_host_rust_lld(&rust_lld_bin, args);
        }
        Err(err) => {
            send_cleanup_for_fallback_sync(&ipc_sock, &err);
            return run_direct_host_rust_lld(&rust_lld_bin, args);
        }
    };

    // Clean host fallback when there are no ThinLTO bitcode inputs (do NOT write error sentinel).
    if stage_resp.staged_bitcode_count == 0 {
        return run_direct_host_rust_lld(&rust_lld_bin, args);
    }

    let mut dtlto_args = stage_resp.rewritten_args;
    let has_explicit_flavor = dtlto_args.first().map(String::as_str) == Some("-flavor");
    dtlto_args.push(format!("--thinlto-distributor={}", helper.display()));
    dtlto_args.push(format!(
        "--thinlto-distributor-arg={INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND}"
    ));
    dtlto_args.push(format!(
        "--thinlto-remote-compiler={DTLTO_REMOTE_COMPILER_MARKER}"
    ));

    let Ok(root_entries) = read_host_root_entries() else {
        send_cleanup_for_fallback_sync(&ipc_sock, "failed reading host root entries for bwrap");
        return run_direct_host_rust_lld(&rust_lld_bin, args);
    };

    if let Some(ref sentinel) = fallback_sentinel {
        let _ = fs::remove_file(sentinel);
    }

    let mut _rsp_guard: Option<tempfile::NamedTempFile> = None;
    let total_arg_bytes: usize = dtlto_args.iter().map(String::len).sum();
    let final_lld_args: Vec<String> = if total_arg_bytes > DRIVER_RSP_THRESHOLD_BYTES {
        let rsp_dir = if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let mut rsp = match tempfile::NamedTempFile::new_in(&rsp_dir) {
            Ok(f) => f,
            Err(e) => {
                send_cleanup_for_fallback_sync(
                    &ipc_sock,
                    &format!("failed creating DTLTO lld @rsp file: {e}"),
                );
                return run_direct_host_rust_lld(&rust_lld_bin, args);
            }
        };
        // Strip leading `-flavor gnu` from @rsp body if present so it stays on argv before @rsp.
        let (prefix_flavor, body_slice): (Vec<String>, &[String]) =
            if has_explicit_flavor && dtlto_args.len() >= 2 {
                (dtlto_args[..2].to_vec(), &dtlto_args[2..])
            } else {
                (
                    vec!["-flavor".to_string(), "gnu".to_string()],
                    dtlto_args.as_slice(),
                )
            };
        let body = format_gnu_response_file(body_slice);
        if let Err(e) = rsp.write_all(body.as_bytes()).and_then(|()| rsp.flush()) {
            send_cleanup_for_fallback_sync(
                &ipc_sock,
                &format!("failed writing DTLTO lld @rsp file: {e}"),
            );
            return run_direct_host_rust_lld(&rust_lld_bin, args);
        }
        let mut out = prefix_flavor;
        out.push(format!("@{}", rsp.path().display()));
        _rsp_guard = Some(rsp);
        out
    } else {
        dtlto_args
    };

    let bwrap_args = build_bwrap_rust_lld_args(
        &stage_dir,
        &cwd,
        &root_entries,
        &rust_lld_bin,
        &final_lld_args,
    );

    let status = match Command::new(&bwrap_bin)
        .args(&bwrap_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
    {
        Ok(s) => s,
        Err(e) => {
            send_cleanup_for_fallback_sync(&ipc_sock, &format!("failed spawning bwrap: {e}"));
            return run_direct_host_rust_lld(&rust_lld_bin, args);
        }
    };

    if status.success() {
        return 0;
    }

    if let Some(ref sentinel) = fallback_sentinel
        && sentinel.exists()
    {
        let reason = fs::read_to_string(sentinel)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                format!(
                    "local DTLTO distributor requested whole-link fallback (exit {})",
                    exit_code_from_status(&status)
                )
            });
        let _ = fs::remove_file(sentinel);
        send_cleanup_for_fallback_sync(&ipc_sock, &reason);
        return run_direct_host_rust_lld(&rust_lld_bin, args);
    }

    exit_code_from_status(&status)
}

#[derive(Debug, Clone)]
pub struct LocalDtltoSessionConfig {
    pub config: Config,
    pub prereqs: LocalDtltoPrereqs,
    pub target_triple: String,
    pub llvm_major: u32,
    pub precomputed_rlib_digests: HashMap<PathBuf, String>,
    /// Base client cache directory (e.g. `<cache_dir>/shardc/client`).
    /// `RlibUnpackCache::open(&rlib_cache_dir, ...)` creates `<rlib_cache_dir>/rlib_unpack`
    /// and `stage_dir` is created under `<rlib_cache_dir>/stage_tmp` (same filesystem -> O(1) hardlinks,
    /// zero `EXDEV` copies to `/tmp` tmpfs!).
    pub rlib_cache_dir: PathBuf,
}

type StagedBcDigestMap = HashMap<String, (String, u64)>;
type ParallelSlot<T> = Mutex<Option<Result<T, String>>>;

#[derive(Debug)]
struct SharedBridgeState {
    host_cwd: Mutex<Option<PathBuf>>,
    emit_dir_canon: Arc<Mutex<Option<PathBuf>>>,
    tracked_emit_intermediates: Arc<Mutex<HashSet<PathBuf>>>,
    staged_bc_digests: Arc<Mutex<StagedBcDigestMap>>,
    telemetry: Mutex<Option<DtltoTelemetry>>,
    stage_handled: Mutex<bool>,
    distribute_handled: Mutex<bool>,
}

impl SharedBridgeState {
    fn new() -> Self {
        Self {
            host_cwd: Mutex::new(None),
            emit_dir_canon: Arc::new(Mutex::new(None)),
            tracked_emit_intermediates: Arc::new(Mutex::new(HashSet::new())),
            staged_bc_digests: Arc::new(Mutex::new(HashMap::new())),
            telemetry: Mutex::new(None),
            stage_handled: Mutex::new(false),
            distribute_handled: Mutex::new(false),
        }
    }
}

pub struct ActiveLocalDtltoBridge {
    _sock_dir: tempfile::TempDir,
    shim_dir: PathBuf,
    sock_path: PathBuf,
    fallback_sentinel: PathBuf,
    _stage_tmp_dir: tempfile::TempDir,
    stage_dir: PathBuf,
    self_exe: PathBuf,
    prereqs: LocalDtltoPrereqs,
    shared: Arc<SharedBridgeState>,
    shutdown_tx: Option<watch::Sender<bool>>,
    server_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ActiveLocalDtltoBridge {
    /// Creates the short `/tmp` shim/sock dir and same-FS `stage_tmp` dir, symlinks
    /// `shim/shardc-local-dtlto-cc` & `shim/ld.lld` -> absolutized `self_exe`, binds `dtlto.sock`,
    /// and spawns the async UDS IPC server task.
    pub async fn start(cfg: LocalDtltoSessionConfig) -> anyhow::Result<Self> {
        let sock_dir = tempfile::Builder::new()
            .prefix("s-dtlto-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .or_else(|_| tempfile::Builder::new().prefix("s-dtlto-").tempdir())
            .context("failed creating short local-dtlto socket/shim tempdir")?;
        let shim_dir = sock_dir.path().join("shim");
        fs::create_dir_all(&shim_dir)
            .with_context(|| format!("failed creating shim dir {}", shim_dir.display()))?;
        fs::set_permissions(&shim_dir, fs::Permissions::from_mode(0o700))?;

        let raw_self_exe = std::env::current_exe().context("failed resolving current_exe")?;
        let self_exe = fs::canonicalize(&raw_self_exe).unwrap_or(raw_self_exe);

        symlink(&self_exe, shim_dir.join(LOCAL_DTLTO_CC_BIN_NAME)).with_context(|| {
            format!(
                "failed creating {} shim symlink",
                LOCAL_DTLTO_CC_BIN_NAME
            )
        })?;
        symlink(&self_exe, shim_dir.join(LOCAL_DTLTO_LD_BIN_NAME)).with_context(|| {
            format!(
                "failed creating {} shim symlink",
                LOCAL_DTLTO_LD_BIN_NAME
            )
        })?;

        let sock_path = sock_dir.path().join("dtlto.sock");
        let fallback_sentinel = sock_dir.path().join("fallback.sentinel");

        let stage_tmp_root = cfg.rlib_cache_dir.join("stage_tmp");
        fs::create_dir_all(&stage_tmp_root).with_context(|| {
            format!(
                "failed creating local-dtlto stage_tmp root {}",
                stage_tmp_root.display()
            )
        })?;
        let stage_tmp_dir = tempfile::Builder::new()
            .prefix("stage-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&stage_tmp_root)
            .with_context(|| {
                format!(
                    "failed creating local-dtlto stage dir in {}",
                    stage_tmp_root.display()
                )
            })?;
        let stage_dir = stage_tmp_dir.path().join("dtlto");
        fs::create_dir_all(&stage_dir)
            .with_context(|| format!("failed creating stage dir {}", stage_dir.display()))?;

        let listener = UnixListener::bind(&sock_path).with_context(|| {
            format!(
                "failed binding local DTLTO UDS socket {}",
                sock_path.display()
            )
        })?;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));

        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .timeout(Duration::from_secs(300))
            .build()
            .context("failed building HTTP client for local DTLTO S3 transfers")?;

        let shared = Arc::new(SharedBridgeState::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let prereqs = cfg.prereqs.clone();
        let stage_dir_c = stage_dir.clone();
        let stage_tmp_c = stage_tmp_dir.path().to_path_buf();
        let shared_c = Arc::clone(&shared);
        let cfg_arc = Arc::new(cfg);

        let server_handle = tokio::spawn(run_bridge_ipc_server(
            listener,
            cfg_arc,
            stage_dir_c,
            stage_tmp_c,
            http_client,
            shared_c,
            shutdown_rx,
        ));

        Ok(Self {
            _sock_dir: sock_dir,
            shim_dir,
            sock_path,
            fallback_sentinel,
            _stage_tmp_dir: stage_tmp_dir,
            stage_dir,
            self_exe,
            prereqs,
            shared,
            shutdown_tx: Some(shutdown_tx),
            server_handle: Some(server_handle),
        })
    }

    /// Rewrites `rustc` args for local-leader DTLTO interception:
    /// - Expands `@rsp` files via `crate::client::classify::expand_response_files`.
    /// - Stops scanning codegen flags at `--`.
    /// - Handles all 4 `-C linker` forms (`-C linker=`, `-Clinker=`, `--codegen linker=`, `--codegen=linker=`)
    ///   and `linker-flavor` / `linker_flavor` (matching strictly `== "gnu-lld"` for direct LLD mode).
    /// - Returns `(rewritten_args, extra_env_vars)` with ZERO auth tokens in `extra_env_vars`.
    pub fn prepare_rustc_invocation(
        &self,
        base_args: &[String],
        cwd: &Path,
    ) -> (Vec<String>, Vec<(String, String)>) {
        let expanded = crate::client::classify::expand_response_files(base_args, cwd)
            .unwrap_or_else(|_| base_args.to_vec());
        let dash_dash_idx = expanded
            .iter()
            .position(|a| a == "--")
            .unwrap_or(expanded.len());

        let mut real_cc: Option<String> = None;
        let mut linker_flavor: Option<String> = None;
        let mut filtered_prefix = Vec::with_capacity(dash_dash_idx + 2);

        let mut i = 0;
        while i < dash_dash_idx {
            let arg = &expanded[i];
            if arg == "-C" || arg == "--codegen" {
                if i + 1 < dash_dash_idx {
                    let val = &expanded[i + 1];
                    if let Some(linker_val) = val.strip_prefix("linker=") {
                        if !linker_val.is_empty() {
                            real_cc = Some(linker_val.to_string());
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(flavor_val) = val
                        .strip_prefix("linker-flavor=")
                        .or_else(|| val.strip_prefix("linker_flavor="))
                    {
                        linker_flavor = Some(flavor_val.to_string());
                    }
                    filtered_prefix.push(arg.clone());
                    filtered_prefix.push(val.clone());
                    i += 2;
                    continue;
                }
                filtered_prefix.push(arg.clone());
                i += 1;
                continue;
            }
            if let Some(rest) = arg
                .strip_prefix("-C")
                .or_else(|| arg.strip_prefix("--codegen="))
            {
                if let Some(linker_val) = rest.strip_prefix("linker=") {
                    if !linker_val.is_empty() {
                        real_cc = Some(linker_val.to_string());
                    }
                    i += 1;
                    continue;
                }
                if let Some(flavor_val) = rest
                    .strip_prefix("linker-flavor=")
                    .or_else(|| rest.strip_prefix("linker_flavor="))
                {
                    linker_flavor = Some(flavor_val.to_string());
                }
            }
            filtered_prefix.push(arg.clone());
            i += 1;
        }

        let is_direct_gnu_lld = linker_flavor.as_deref() == Some("gnu-lld");
        let shim_bin = if is_direct_gnu_lld {
            self.shim_dir.join(LOCAL_DTLTO_LD_BIN_NAME)
        } else {
            self.shim_dir.join(LOCAL_DTLTO_CC_BIN_NAME)
        };

        filtered_prefix.push("-C".to_string());
        filtered_prefix.push(format!("linker={}", shim_bin.display()));
        filtered_prefix.extend_from_slice(&expanded[dash_dash_idx..]);

        let extra_env = vec![
            (
                ENV_LOCAL_DTLTO_REAL_CC.to_string(),
                real_cc.unwrap_or_else(|| "cc".to_string()),
            ),
            (
                ENV_LOCAL_DTLTO_SHIM_DIR.to_string(),
                self.shim_dir.display().to_string(),
            ),
            (
                ENV_LOCAL_DTLTO_RUST_LLD.to_string(),
                self.prereqs.rust_lld_bin.display().to_string(),
            ),
            (
                ENV_LOCAL_DTLTO_BWRAP_BIN.to_string(),
                self.prereqs.bwrap_bin.display().to_string(),
            ),
            (
                ENV_LOCAL_DTLTO_STAGE_DIR.to_string(),
                self.stage_dir.display().to_string(),
            ),
            (
                ENV_LOCAL_DTLTO_HELPER.to_string(),
                self.self_exe.display().to_string(),
            ),
            (
                ENV_LLD_DTLTO_IPC_SOCKET.to_string(),
                self.sock_path.display().to_string(),
            ),
            (
                ENV_LLD_DTLTO_FALLBACK_SENTINEL.to_string(),
                self.fallback_sentinel.display().to_string(),
            ),
        ];

        (filtered_prefix, extra_env)
    }

    /// Stops the UDS listener, cancels any in-flight remote batch if rustc exited early,
    /// releases temp dirs, and returns recorded `Option<DtltoTelemetry>`.
    pub async fn shutdown(mut self) -> Option<DtltoTelemetry> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.server_handle.take() {
            let _ = handle.await;
        }
        self.shared
            .telemetry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }
}

async fn run_bridge_ipc_server(
    listener: UnixListener,
    cfg: Arc<LocalDtltoSessionConfig>,
    stage_dir: PathBuf,
    stage_tmp_dir: PathBuf,
    http_client: reqwest::Client,
    shared: Arc<SharedBridgeState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let mut conns: JoinSet<()> = JoinSet::new();
    let mut shutdown_listen = shutdown_rx.clone();
    loop {
        tokio::select! {
            biased;
            _ = shutdown_listen.wait_for(|v| *v) => {
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let cfg_c = Arc::clone(&cfg);
                        let stage_dir_c = stage_dir.clone();
                        let stage_tmp_c = stage_tmp_dir.clone();
                        let http_c = http_client.clone();
                        let shared_c = Arc::clone(&shared);
                        let mut shutdown_c = shutdown_rx.clone();
                        conns.spawn(async move {
                            tokio::select! {
                                biased;
                                _ = shutdown_c.wait_for(|v| *v) => {}
                                _ = handle_bridge_ipc_connection(
                                    stream,
                                    cfg_c,
                                    stage_dir_c,
                                    stage_tmp_c,
                                    http_c,
                                    shared_c,
                                ) => {}
                            }
                        });
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "local DTLTO IPC accept error");
                        break;
                    }
                }
            }
        }
    }
    conns.abort_all();
    while conns.join_next().await.is_some() {}
}

async fn send_async_ipc_response(stream: &mut UnixStream, resp: &LldDtltoIpcResponse) {
    if let Ok(mut payload) = serde_json::to_string(resp) {
        payload.push('\n');
        let _ = tokio::time::timeout(DTLTO_IPC_WRITE_TIMEOUT, async {
            stream.write_all(payload.as_bytes()).await?;
            stream.flush().await?;
            let _ = stream.shutdown().await;
            Ok::<(), std::io::Error>(())
        })
        .await;
    }
}

struct FlockGuard(File);

impl FlockGuard {
    fn lock_exclusive(lock_path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| format!("failed opening rlib unpack lock {}: {e}", lock_path.display()))?;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                return Ok(Self(file));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!(
                "failed acquiring flock on {}: {err}",
                lock_path.display()
            ));
        }
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn record_fallback_reason(shared: &SharedBridgeState, reason: &str) {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut guard = shared.telemetry.lock().unwrap_or_else(|e| e.into_inner());
    let entry = guard.get_or_insert_with(DtltoTelemetry::default);
    if entry.fallback_reason.is_empty() {
        entry.fallback_reason = trimmed.to_string();
    }
}

fn cleanup_tracked_emit_intermediates(shared: &SharedBridgeState) {
    let emit_dir = shared
        .emit_dir_canon
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let tracked: Vec<PathBuf> = shared
        .tracked_emit_intermediates
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain()
        .collect();
    if let Some(emit_dir_canon) = emit_dir {
        for rel in tracked {
            let _ = safe_fs::unlink_confined_file(&emit_dir_canon, &rel);
        }
    }
}

fn try_claim_stage_inputs(shared: &SharedBridgeState) -> Result<(), String> {
    let mut stage_done = shared.stage_handled.lock().unwrap_or_else(|e| e.into_inner());
    let dist_done = *shared
        .distribute_handled
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if *stage_done || dist_done {
        return Err(if *stage_done {
            "duplicate local DTLTO StageInputs request".to_string()
        } else {
            "local DTLTO StageInputs after Distribute".to_string()
        });
    }
    *stage_done = true;
    Ok(())
}

fn try_claim_distribute(shared: &SharedBridgeState) -> Result<(), String> {
    let mut dist_done = shared
        .distribute_handled
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if *dist_done {
        return Err("duplicate local DTLTO Distribute request".to_string());
    }
    *dist_done = true;
    Ok(())
}

async fn handle_bridge_ipc_connection(
    mut stream: UnixStream,
    cfg: Arc<LocalDtltoSessionConfig>,
    stage_dir: PathBuf,
    stage_tmp_dir: PathBuf,
    http_client: reqwest::Client,
    shared: Arc<SharedBridgeState>,
) {
    let mut req_line = String::new();
    let read_res = {
        let mut reader =
            TokioBufReader::new((&mut stream).take(MAX_DTLTO_IPC_REQUEST_BYTES as u64 + 1));
        tokio::time::timeout(DTLTO_IPC_READ_TIMEOUT, reader.read_line(&mut req_line)).await
    };
    let parsed_req: Result<LldDtltoIpcRequest, String> = match read_res {
        Ok(Ok(0)) => Err("local DTLTO IPC socket closed before request".to_string()),
        Ok(Ok(_)) if req_line.len() > MAX_DTLTO_IPC_REQUEST_BYTES => Err(format!(
            "local DTLTO IPC request exceeded {MAX_DTLTO_IPC_REQUEST_BYTES} byte limit"
        )),
        Ok(Ok(_)) => serde_json::from_str(req_line.trim_end_matches(['\r', '\n']))
            .map_err(|e| format!("invalid local DTLTO IPC request JSON: {e}")),
        Ok(Err(e)) => Err(format!("local DTLTO IPC read failed: {e}")),
        Err(_) => Err(format!(
            "local DTLTO IPC read timed out after {DTLTO_IPC_READ_TIMEOUT:?}"
        )),
    };

    let req = match parsed_req {
        Ok(r) => r,
        Err(err) => {
            record_fallback_reason(&shared, &err);
            send_async_ipc_response(&mut stream, &LldDtltoIpcResponse::err(true, err)).await;
            return;
        }
    };

    match req {
        LldDtltoIpcRequest::CleanupForFallback { reason } => {
            record_fallback_reason(&shared, &reason);
            shared
                .staged_bc_digests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            let shared_c = Arc::clone(&shared);
            let _ = tokio::task::spawn_blocking(move || {
                cleanup_tracked_emit_intermediates(&shared_c);
            })
            .await;
            send_async_ipc_response(&mut stream, &LldDtltoIpcResponse::ok_empty()).await;
        }
        LldDtltoIpcRequest::StageInputs {
            lld_args,
            cwd,
            extract_embedded_llvmbc: _,
            mold_handoff_capable: _,
        } => {
            if let Err(msg) = try_claim_stage_inputs(&shared) {
                record_fallback_reason(&shared, &msg);
                send_async_ipc_response(&mut stream, &LldDtltoIpcResponse::err(true, msg)).await;
                return;
            }

            let host_cwd = PathBuf::from(&cwd);
            *shared.host_cwd.lock().unwrap_or_else(|e| e.into_inner()) = Some(host_cwd.clone());
            shared
                .staged_bc_digests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();

            let cfg_c = Arc::clone(&cfg);
            let stage_dir_c = stage_dir.clone();
            let cancel = AtomicBool::new(false);
            let stage_res = tokio::task::spawn_blocking(
                move || -> Result<(LldDtltoIpcResponse, StagedBcDigestMap), String> {
                    fs::create_dir_all(&cfg_c.rlib_cache_dir).map_err(|e| {
                        format!(
                            "failed creating client rlib_cache_dir {}: {e}",
                            cfg_c.rlib_cache_dir.display()
                        )
                    })?;
                    let lock_path = cfg_c.rlib_cache_dir.join(".rlib_unpack.lock");
                    let _flock = FlockGuard::lock_exclusive(&lock_path)?;
                    let cache = RlibUnpackCache::open(
                        &cfg_c.rlib_cache_dir,
                        DEFAULT_CLIENT_RLIB_UNPACK_CACHE_MAX_BYTES,
                    )
                    .map_err(|e| format!("failed opening client RlibUnpackCache: {e:#}"))?;
                    let split_tools = crate::worker::clang::discover_llvm_split_tools(
                        cfg_c.llvm_major,
                        cfg_c.prereqs.local_clang_bin.as_deref(),
                    );
                    let staged = stage_local_dtlto_inputs_with_cache(
                        &lld_args,
                        &host_cwd,
                        &stage_dir_c,
                        DTLTO_CANONICAL_DIR,
                        DEFAULT_MAX_DTLTO_STAGED_BYTES,
                        &cfg_c.precomputed_rlib_digests,
                        &cache,
                        &cancel,
                        split_tools.as_ref(),
                    )
                    .map_err(|e| e.to_string())?;
                    // Drop pins and cache before releasing flock; hardlinks in stage_dir keep inodes alive.
                    let outcome = staged.outcome;
                    let staged_bc_digests = staged.staged_bc_digests;
                    drop(staged.pins);
                    drop(cache);
                    Ok((
                        LldDtltoIpcResponse {
                            ok: true,
                            fallback_whole_link: false,
                            error: String::new(),
                            rewritten_args: outcome.rewritten_args,
                            staged_bitcode_count: outcome.staged_bitcode_count,
                            staged_native_count: outcome.staged_native_count,
                            staged_total_bytes: outcome.staged_total_bytes,
                            prelink_cache_hit: false,
                            handoff_to_mold: false,
                            resumed_threads: 0,
                            dist_file_path: String::new(),
                        },
                        staged_bc_digests,
                    ))
                },
            )
            .await;

            let resp = match stage_res {
                Ok(Ok((resp, bc_digests))) => {
                    if resp.staged_bitcode_count == 0 {
                        *shared.stage_handled.lock().unwrap_or_else(|e| e.into_inner()) = false;
                    } else {
                        *shared
                            .staged_bc_digests
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = bc_digests;
                    }
                    resp
                }
                Ok(Err(err)) => {
                    record_fallback_reason(&shared, &err);
                    LldDtltoIpcResponse::err(true, err)
                }
                Err(e) => {
                    let msg = format!("local DTLTO StageInputs task panicked: {e}");
                    record_fallback_reason(&shared, &msg);
                    LldDtltoIpcResponse::err(true, msg)
                }
            };
            send_async_ipc_response(&mut stream, &resp).await;
        }
        LldDtltoIpcRequest::ThinLink { .. } => {
            send_async_ipc_response(
                &mut stream,
                &LldDtltoIpcResponse::err(false, "thin-link requires host_stage"),
            )
            .await;
        }
        LldDtltoIpcRequest::ResetForLldDtltoFallback { .. } => {
            send_async_ipc_response(
                &mut stream,
                &LldDtltoIpcResponse::err(
                    false,
                    "ResetForLldDtltoFallback is not supported in local DTLTO mode",
                ),
            )
            .await;
        }
        LldDtltoIpcRequest::Distribute { dist_file_path } => {
            if let Err(msg) = try_claim_distribute(&shared) {
                record_fallback_reason(&shared, &msg);
                send_async_ipc_response(&mut stream, &LldDtltoIpcResponse::err(true, msg)).await;
                return;
            }

            let resp = handle_local_dtlto_distribute(
                &dist_file_path,
                &cfg,
                &stage_dir,
                &stage_tmp_dir,
                &http_client,
                &shared,
            )
            .await;
            send_async_ipc_response(&mut stream, &resp).await;
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct DistFileJson {
    common: DistFileCommon,
    jobs: Vec<DistFileJob>,
}

#[derive(Debug, serde::Deserialize)]
struct DistFileCommon {
    args: Vec<String>,
    #[serde(default)]
    inputs: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
struct DistFileJob {
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    inputs: Vec<String>,
    #[serde(default)]
    outputs: Vec<String>,
}

#[derive(Debug, Clone)]
struct LocalConfinedFile {
    root_dir: PathBuf,
    rel_path: PathBuf,
    size_bytes: u64,
}

#[derive(Debug)]
struct ParsedLocalDistFile {
    submit: ClientDtltoSubmit,
    validated_common_args: Vec<String>,
    emit_dir_canon: PathBuf,
    digest_to_host_file: HashMap<String, LocalConfinedFile>,
    job_out_rels: Vec<PathBuf>,
    job_index_host_paths: Vec<PathBuf>,
}

fn has_parent_dir_or_nul(p: &Path) -> bool {
    let bytes = p.as_os_str().as_encoded_bytes();
    if bytes.contains(&0) {
        return true;
    }
    p.components().any(|c| matches!(c, Component::ParentDir))
}

fn resolve_against(host_cwd: &Path, raw: &Path) -> Result<PathBuf, String> {
    if raw.as_os_str().is_empty() || has_parent_dir_or_nul(raw) {
        return Err(format!("disallowed or empty path {:?}", raw.display()));
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        host_cwd.join(raw)
    };
    Ok(lexical_normalize(&joined))
}

fn confine_path_under_emit_dir(
    raw: &str,
    host_cwd: &Path,
    emit_dir_raw_norm: &Path,
    emit_dir_canon: &Path,
) -> Result<PathBuf, String> {
    let abs = resolve_against(host_cwd, Path::new(raw))?;
    if let Ok(rel) = abs.strip_prefix(emit_dir_raw_norm)
        && !rel.as_os_str().is_empty()
        && !has_parent_dir_or_nul(rel)
    {
        return Ok(rel.to_path_buf());
    }
    if let Ok(rel) = abs.strip_prefix(emit_dir_canon)
        && !rel.as_os_str().is_empty()
        && !has_parent_dir_or_nul(rel)
    {
        return Ok(rel.to_path_buf());
    }
    if let (Some(parent), Some(file_name)) = (abs.parent(), abs.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && let Ok(parent_rel) = canon_parent.strip_prefix(emit_dir_canon)
    {
        let rel = parent_rel.join(file_name);
        if !rel.as_os_str().is_empty() && !has_parent_dir_or_nul(&rel) {
            return Ok(rel);
        }
    }
    Err(format!(
        "DTLTO path {raw:?} (resolved against {}) escapes emit_dir {}",
        host_cwd.display(),
        emit_dir_canon.display()
    ))
}

fn hash_confined_input_bounded(root_dir: &Path, rel_path: &Path) -> Result<(String, u64), String> {
    let mut file = safe_fs::open_confined_regular_file(root_dir, rel_path).map_err(|e| {
        format!(
            "failed opening confined DTLTO input {}: {e}",
            rel_path.display()
        )
    })?;
    let meta_len = file
        .metadata()
        .map_err(|e| {
            format!(
                "failed stat on confined DTLTO input {}: {e}",
                rel_path.display()
            )
        })?
        .len();
    if meta_len > MAX_DTLTO_SINGLE_INPUT_BYTES {
        return Err(format!(
            "DTLTO input {} size ({meta_len}) exceeds cap ({MAX_DTLTO_SINGLE_INPUT_BYTES})",
            rel_path.display()
        ));
    }

    let limit = MAX_DTLTO_SINGLE_INPUT_BYTES.saturating_add(1);
    let mut limited = Read::by_ref(&mut file).take(limit);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total_bytes: u64 = 0;
    loop {
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n as u64);
                if total_bytes > MAX_DTLTO_SINGLE_INPUT_BYTES {
                    return Err(format!(
                        "DTLTO input {} streamed bytes exceed cap ({MAX_DTLTO_SINGLE_INPUT_BYTES})",
                        rel_path.display()
                    ));
                }
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!(
                    "failed reading confined DTLTO input {}: {e}",
                    rel_path.display()
                ));
            }
        }
    }
    Ok((hasher.finalize().to_hex().to_string(), total_bytes))
}

struct ParsedJobPaths {
    primary_rel: PathBuf,
    primary_bc_name: String,
    idx_root: PathBuf,
    idx_rel: PathBuf,
    imp_rels: Vec<(PathBuf, String)>,
}

fn resolve_or_hash_confined_input(
    root_dir: &Path,
    rel_path: &Path,
    stage_dir: &Path,
    staged_bc_digests: &HashMap<String, (String, u64)>,
) -> Result<(String, u64), String> {
    if root_dir == stage_dir
        && rel_path.components().count() == 1
        && let Some(file_name) = rel_path.to_str()
        && let Some((digest, expected_size)) = staged_bc_digests.get(file_name)
        && *expected_size <= MAX_DTLTO_SINGLE_INPUT_BYTES
    {
        let file = safe_fs::open_confined_regular_file(stage_dir, rel_path).map_err(|e| {
            format!(
                "failed opening confined DTLTO input {}: {e}",
                rel_path.display()
            )
        })?;
        let meta_len = file
            .metadata()
            .map_err(|e| {
                format!(
                    "failed stat on confined DTLTO input {}: {e}",
                    rel_path.display()
                )
            })?
            .len();
        if meta_len == *expected_size {
            return Ok((digest.clone(), *expected_size));
        }
    }
    hash_confined_input_bounded(root_dir, rel_path)
}

#[allow(clippy::too_many_arguments)]
fn parse_local_dist_file(
    dist_file_path: &str,
    host_cwd: &Path,
    stage_dir: &Path,
    target_triple: &str,
    llvm_major: u32,
    staged_bc_digests: &HashMap<String, (String, u64)>,
    emit_dir_canon_slot: &Mutex<Option<PathBuf>>,
    tracked_emit_intermediates: &Mutex<HashSet<PathBuf>>,
) -> Result<ParsedLocalDistFile, String> {
    let dist_file_abs = resolve_against(host_cwd, Path::new(dist_file_path))?;
    let emit_dir_raw = dist_file_abs
        .parent()
        .ok_or_else(|| format!("dist-file.json {dist_file_path:?} has no parent directory"))?;
    let emit_dir_raw_norm = lexical_normalize(emit_dir_raw);
    let emit_dir_canon = fs::canonicalize(&emit_dir_raw_norm).map_err(|e| {
        format!(
            "failed canonicalizing emit_dir {}: {e}",
            emit_dir_raw_norm.display()
        )
    })?;
    *emit_dir_canon_slot
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(emit_dir_canon.clone());
    let dist_rel = confine_path_under_emit_dir(
        dist_file_path,
        host_cwd,
        &emit_dir_raw_norm,
        &emit_dir_canon,
    )?;
    tracked_emit_intermediates
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(dist_rel.clone());

    let mut dist_file =
        safe_fs::open_confined_regular_file(&emit_dir_canon, &dist_rel).map_err(|e| {
            format!(
                "failed opening confined dist-file.json {dist_file_path:?}: {e}"
            )
        })?;
    let bytes =
        safe_fs::read_opened_file_bounded(&mut dist_file, MAX_DIST_FILE_JSON_BYTES).map_err(|e| {
            format!("failed reading bounded dist-file.json {dist_file_path:?}: {e}")
        })?;
    let dist: DistFileJson = serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed parsing dist-file.json {dist_file_path:?}: {e}"))?;

    if !dist.common.inputs.is_empty() {
        return Err("dist-file.json common.inputs must be empty".to_string());
    }
    if dist.jobs.is_empty() {
        return Err("dist-file.json jobs must not be empty".to_string());
    }
    if dist.jobs.len() > MAX_DTLTO_JOBS_PER_LINK {
        return Err(format!(
            "dist-file.json jobs count ({}) exceeds max ({MAX_DTLTO_JOBS_PER_LINK})",
            dist.jobs.len()
        ));
    }
    if dist.common.args.len() < 2
        || dist.common.args[0] != DTLTO_REMOTE_COMPILER_MARKER
        || dist.common.args[1] != "-c"
    {
        return Err(
            "dist-file.json common.args must start with [\"/__shardc__/dtlto-clang\", \"-c\", ...]"
                .to_string(),
        );
    }
    let validated_common_args =
        validate_dtlto_common_backend_args(&dist.common.args[2..], target_triple)?;

    let mut parsed_jobs = Vec::with_capacity(dist.jobs.len());
    let mut job_out_rels = Vec::with_capacity(dist.jobs.len());
    let mut job_index_host_paths = Vec::with_capacity(dist.jobs.len());
    let mut unique_inputs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut seen_inputs: HashSet<(PathBuf, PathBuf)> = HashSet::new();
    let mut seen_indexes: HashSet<(PathBuf, PathBuf)> = HashSet::new();

    for (idx, job) in dist.jobs.iter().enumerate() {
        let (primary, idx_path, out_path) = parse_single_dtlto_job_args(&job.args)?;
        if job.outputs.len() != 1 || job.outputs[0] != out_path {
            return Err(format!(
                "DTLTO job {idx} outputs {:?} do not match -o {out_path:?}",
                job.outputs
            ));
        }
        let out_rel = confine_path_under_emit_dir(
            out_path,
            host_cwd,
            &emit_dir_raw_norm,
            &emit_dir_canon,
        )?;
        tracked_emit_intermediates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(out_rel.clone());
        job_out_rels.push(out_rel);

        if job.inputs.len() < 2 || job.inputs[0] != primary || job.inputs[1] != idx_path {
            return Err(format!(
                "DTLTO job {idx} inputs must start with [primary, index]"
            ));
        }
        if job.inputs.len() - 2 > MAX_DTLTO_IMPORTS_PER_JOB {
            return Err(format!(
                "DTLTO job {idx} imports count ({}) exceeds max ({MAX_DTLTO_IMPORTS_PER_JOB})",
                job.inputs.len() - 2
            ));
        }

        let primary_rel =
            safe_fs::resolve_rel_under_root(stage_dir, DTLTO_CANONICAL_DIR, Path::new(primary))
                .ok_or_else(|| {
                    format!("DTLTO job {idx} primary {primary:?} must reside under {DTLTO_CANONICAL_DIR}")
                })?;
        if primary_rel.components().count() != 1 {
            return Err(format!(
                "DTLTO job {idx} primary {primary:?} must be a single-component filename under {DTLTO_CANONICAL_DIR}"
            ));
        }
        let primary_bc_name = primary_rel
            .to_str()
            .ok_or_else(|| format!("DTLTO job {idx} primary filename is not UTF-8"))?
            .to_string();
        let primary_key = (stage_dir.to_path_buf(), primary_rel.clone());
        if seen_inputs.insert(primary_key.clone()) {
            unique_inputs.push(primary_key);
        }

        let (idx_root, idx_rel, idx_bwrap_path) = if let Some(rel) =
            safe_fs::resolve_rel_under_root(stage_dir, DTLTO_CANONICAL_DIR, Path::new(idx_path))
        {
            (
                stage_dir.to_path_buf(),
                rel.clone(),
                PathBuf::from(DTLTO_CANONICAL_DIR).join(&rel),
            )
        } else {
            let rel = confine_path_under_emit_dir(
                idx_path,
                host_cwd,
                &emit_dir_raw_norm,
                &emit_dir_canon,
            )?;
            {
                let mut guard = tracked_emit_intermediates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.insert(rel.clone());
                if let Some(rel_str) = rel.to_str() {
                    guard.insert(PathBuf::from(format!("{rel_str}.imports")));
                }
            }
            let bwrap_path = emit_dir_canon.join(&rel);
            (emit_dir_canon.clone(), rel, bwrap_path)
        };
        job_index_host_paths.push(idx_bwrap_path);
        let idx_key = (idx_root.clone(), idx_rel.clone());
        seen_indexes.insert(idx_key.clone());
        if seen_inputs.insert(idx_key.clone()) {
            unique_inputs.push(idx_key);
        }

        let mut imp_rels = Vec::with_capacity(job.inputs.len() - 2);
        for imp_path in &job.inputs[2..] {
            let imp_rel =
                safe_fs::resolve_rel_under_root(stage_dir, DTLTO_CANONICAL_DIR, Path::new(imp_path))
                    .ok_or_else(|| {
                        format!(
                            "DTLTO job {idx} import {imp_path:?} must reside under {DTLTO_CANONICAL_DIR}"
                        )
                    })?;
            if imp_rel.components().count() != 1 {
                return Err(format!(
                    "DTLTO job {idx} import {imp_path:?} must be a single-component filename under {DTLTO_CANONICAL_DIR}"
                ));
            }
            let imp_name = imp_rel
                .to_str()
                .ok_or_else(|| format!("DTLTO job {idx} import filename is not UTF-8"))?
                .to_string();
            let imp_key = (stage_dir.to_path_buf(), imp_rel.clone());
            if seen_inputs.insert(imp_key.clone()) {
                unique_inputs.push(imp_key);
            }
            imp_rels.push((imp_rel, imp_name));
        }

        parsed_jobs.push(ParsedJobPaths {
            primary_rel,
            primary_bc_name,
            idx_root,
            idx_rel,
            imp_rels,
        });
    }

    let mut hashed_cache: HashMap<(PathBuf, PathBuf), (String, u64, String)> =
        HashMap::with_capacity(unique_inputs.len());
    let resolve_hash_and_canon =
        |root_dir: &Path, rel_path: &Path| -> Result<(String, u64, String), String> {
            let (digest, size_bytes) =
                resolve_or_hash_confined_input(root_dir, rel_path, stage_dir, staged_bc_digests)?;
            let canonical_index_digest =
                if seen_indexes.contains(&(root_dir.to_path_buf(), rel_path.to_path_buf())) {
                    crate::worker::executor::compute_confined_canonical_thinlto_index_digest(
                        root_dir, rel_path,
                    )
                } else {
                    String::new()
                };
            Ok((digest, size_bytes, canonical_index_digest))
        };
    if unique_inputs.len() <= 1 {
        for (root_dir, rel_path) in &unique_inputs {
            let resolved = resolve_hash_and_canon(root_dir, rel_path)?;
            hashed_cache.insert((root_dir.clone(), rel_path.clone()), resolved);
        }
    } else {
        let num_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(unique_inputs.len());
        let next_idx = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let slots: Vec<ParallelSlot<(String, u64, String)>> =
            (0..unique_inputs.len()).map(|_| Mutex::new(None)).collect();

        std::thread::scope(|s| {
            for _ in 0..num_workers {
                s.spawn(|| {
                    loop {
                        if abort.load(Ordering::Acquire) {
                            break;
                        }
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= unique_inputs.len() {
                            break;
                        }
                        let (root_dir, rel_path) = &unique_inputs[idx];
                        let res = resolve_hash_and_canon(root_dir, rel_path);
                        if res.is_err() {
                            abort.store(true, Ordering::Release);
                        }
                        *slots[idx].lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
                    }
                });
            }
        });

        for (idx, key) in unique_inputs.iter().enumerate() {
            let slot_res = slots[idx].lock().unwrap_or_else(|e| e.into_inner()).take();
            match slot_res {
                Some(Ok(resolved)) => {
                    hashed_cache.insert(key.clone(), resolved);
                }
                Some(Err(err)) => return Err(err),
                None => return Err("parallel DTLTO input hashing aborted".to_string()),
            }
        }
    }

    let mut digest_to_host_file: HashMap<String, LocalConfinedFile> =
        HashMap::with_capacity(unique_inputs.len());
    for (root_dir, rel_path) in &unique_inputs {
        let (digest, size_bytes, _) = &hashed_cache[&(root_dir.clone(), rel_path.clone())];
        if !digest_to_host_file.contains_key(digest) {
            if digest_to_host_file.len() >= MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH {
                return Err(format!(
                    "DTLTO unique inputs exceed max ({MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH})"
                ));
            }
            digest_to_host_file.insert(
                digest.clone(),
                LocalConfinedFile {
                    root_dir: root_dir.clone(),
                    rel_path: rel_path.clone(),
                    size_bytes: *size_bytes,
                },
            );
        }
    }

    let mut job_specs = Vec::with_capacity(parsed_jobs.len());
    for (idx, job) in parsed_jobs.into_iter().enumerate() {
        let (primary_bc_digest, primary_bc_raw_size, _) =
            hashed_cache[&(stage_dir.to_path_buf(), job.primary_rel)].clone();
        let (index_bc_digest, _index_bc_raw_size, canonical_index_digest) =
            hashed_cache[&(job.idx_root, job.idx_rel)].clone();
        let index_bc_name = format!("{index_bc_digest}.thinlto.bc");

        let mut imports = Vec::with_capacity(job.imp_rels.len());
        let mut heaviest_import: Option<(u64, String)> = None;
        for (imp_rel, imp_name) in job.imp_rels {
            let (imp_digest, imp_size, _) =
                hashed_cache[&(stage_dir.to_path_buf(), imp_rel)].clone();
            let replace_heaviest = match &heaviest_import {
                None => true,
                Some((best_size, best_digest)) => {
                    imp_size > *best_size || (imp_size == *best_size && imp_digest < *best_digest)
                }
            };
            if replace_heaviest {
                heaviest_import = Some((imp_size, imp_digest.clone()));
            }
            imports.push(ThinLtoImportInput {
                name: imp_name,
                digest: imp_digest,
            });
        }
        let cluster_affinity_digest = heaviest_import.map(|(_, d)| d).unwrap_or_default();

        job_specs.push(ThinLtoJobSpec {
            job_index: idx as u32,
            primary_bc_name: job.primary_bc_name,
            primary_bc_digest,
            index_bc_name,
            index_bc_digest,
            imports,
            primary_bc_raw_size,
            cluster_affinity_digest,
            dwo_file_name: String::new(),
            canonical_index_digest,
        });
    }

    let mut input_sizes: Vec<DtltoInputSize> = digest_to_host_file
        .iter()
        .map(|(digest, host_file)| DtltoInputSize {
            digest: digest.clone(),
            raw_size: host_file.size_bytes,
        })
        .collect();
    input_sizes.sort_by(|a, b| a.digest.cmp(&b.digest));

    let synthetic_check = ThinLtoBatchSubmit {
        batch_id: "cdtlto-local-check".to_string(),
        parent_job_id: "csess-local-check".to_string(),
        llvm_major,
        target_triple: target_triple.to_string(),
        common_backend_args: validated_common_args.clone(),
        jobs: job_specs.clone(),
        input_sizes: input_sizes.clone(),
    };
    validate_dtlto_batch_submit(&synthetic_check)?;

    Ok(ParsedLocalDistFile {
        submit: ClientDtltoSubmit {
            llvm_major,
            target_triple: target_triple.to_string(),
            common_backend_args: validated_common_args.clone(),
            jobs: job_specs,
            input_sizes,
        },
        validated_common_args,
        emit_dir_canon,
        digest_to_host_file,
        job_out_rels,
        job_index_host_paths,
    })
}

fn validate_presigned_url(raw: &str) -> anyhow::Result<reqwest::Url> {
    let url =
        reqwest::Url::parse(raw).map_err(|e| anyhow::anyhow!("invalid pre-signed URL: {e}"))?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "pre-signed URL must use http or https scheme"
    );
    anyhow::ensure!(url.has_host(), "pre-signed URL missing host");
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "pre-signed URL must not contain userinfo"
    );
    anyhow::ensure!(
        url.fragment().is_none(),
        "pre-signed URL must not contain fragment"
    );
    Ok(url)
}

enum EncodedUploadPayload {
    Bytes(tonic::codegen::Bytes),
    TempFile {
        path: tempfile::TempPath,
        size_bytes: u64,
    },
}

impl EncodedUploadPayload {
    fn size_bytes(&self) -> u64 {
        match self {
            Self::Bytes(b) => b.len() as u64,
            Self::TempFile { size_bytes, .. } => *size_bytes,
        }
    }
}

struct CountingWriter<W> {
    inner: W,
    bytes_written: u64,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes_written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn encode_standalone_to_spill(
    digest: &str,
    host_file: &LocalConfinedFile,
    stage_tmp_dir: &Path,
) -> anyhow::Result<(tempfile::TempPath, u64)> {
    let mut file =
        safe_fs::open_confined_regular_file(&host_file.root_dir, &host_file.rel_path)
            .with_context(|| format!("failed opening confined DTLTO blob {digest}"))?;
    let meta_len = file
        .metadata()
        .with_context(|| format!("failed stat on confined DTLTO blob {digest}"))?
        .len();
    anyhow::ensure!(
        meta_len == host_file.size_bytes,
        "DTLTO blob {digest} size changed: expected {}, got {meta_len}",
        host_file.size_bytes
    );

    let tmp = tempfile::NamedTempFile::new_in(stage_tmp_dir).with_context(|| {
        format!(
            "failed creating local DTLTO spill file in {}",
            stage_tmp_dir.display()
        )
    })?;
    let counting = CountingWriter {
        inner: std::io::BufWriter::new(tmp),
        bytes_written: 0,
    };
    let mut encoder = zstd::stream::write::Encoder::new(counting, BITCODE_ZSTD_LEVEL)
        .with_context(|| format!("failed initializing zstd encoder for DTLTO blob {digest}"))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = host_file.size_bytes;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = match file.read(&mut buf[..want]) {
            Ok(0) => {
                anyhow::bail!(
                    "DTLTO blob {digest} truncated before expected {} bytes",
                    host_file.size_bytes
                );
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(anyhow::Error::from(e)
                    .context(format!("failed reading confined DTLTO blob {digest}")));
            }
        };
        hasher.update(&buf[..n]);
        encoder.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    let mut extra = [0u8; 1];
    loop {
        match file.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => anyhow::bail!("DTLTO blob {digest} grew past {}", host_file.size_bytes),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(anyhow::Error::from(e)
                    .context(format!("failed verifying DTLTO blob {digest} EOF")));
            }
        }
    }
    let actual_digest = hasher.finalize().to_hex().to_string();
    anyhow::ensure!(
        actual_digest == digest,
        "DTLTO blob {digest} BLAKE3 mismatch: got {actual_digest}"
    );
    let mut counting = encoder.finish()?;
    counting.flush()?;
    let zst_size = counting.bytes_written;
    let tmp = counting
        .inner
        .into_inner()
        .map_err(|e| anyhow::anyhow!("failed flushing DTLTO spill file: {}", e.error()))?;
    Ok((tmp.into_temp_path(), zst_size))
}

fn try_reserve_in_memory_with_cap(
    in_memory_bytes: &AtomicU64,
    add_bytes: u64,
    cap_bytes: u64,
) -> bool {
    let mut cur = in_memory_bytes.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(add_bytes) else {
            return false;
        };
        if next > cap_bytes {
            return false;
        }
        match in_memory_bytes.compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

fn encode_single_planned_upload_item(
    item: &ClientDtltoPlannedUploadItem,
    digest_to_host_file: &HashMap<String, LocalConfinedFile>,
    stage_tmp_dir: &Path,
    in_memory_bytes: &AtomicU64,
    in_memory_cap_bytes: u64,
) -> Result<(String, EncodedUploadPayload), String> {
    if item.is_pack {
        let zstd_pack = crate::dtlto_pack::encode_dtlto_pack_zstd_from_readers(
            &item.member_digests,
            |digest| {
                let hf = digest_to_host_file.get(digest).ok_or_else(|| {
                    anyhow::anyhow!("missing LocalConfinedFile for pack member {digest}")
                })?;
                let file = safe_fs::open_confined_regular_file(&hf.root_dir, &hf.rel_path)?;
                let meta_len = file.metadata()?.len();
                anyhow::ensure!(
                    meta_len == hf.size_bytes,
                    "DTLTO pack member {digest} size changed: expected {}, got {meta_len}",
                    hf.size_bytes
                );
                Ok((Box::new(BufReader::new(file)) as Box<dyn Read>, hf.size_bytes))
            },
        )
        .map_err(|e| format!("failed encoding DTLTO pack {}: {e:#}", item.item_id))?;

        let len = zstd_pack.len() as u64;
        if len == 0 {
            return Err(format!("encoded DTLTO pack {} is empty", item.item_id));
        }
        if try_reserve_in_memory_with_cap(in_memory_bytes, len, in_memory_cap_bytes) {
            Ok((
                item.item_id.clone(),
                EncodedUploadPayload::Bytes(zstd_pack.into()),
            ))
        } else {
            let mut tmp = tempfile::NamedTempFile::new_in(stage_tmp_dir).map_err(|e| {
                format!(
                    "failed creating pack spill file in {}: {e}",
                    stage_tmp_dir.display()
                )
            })?;
            tmp.write_all(&zstd_pack)
                .and_then(|()| tmp.flush())
                .map_err(|e| format!("failed writing pack spill file: {e}"))?;
            Ok((
                item.item_id.clone(),
                EncodedUploadPayload::TempFile {
                    path: tmp.into_temp_path(),
                    size_bytes: len,
                },
            ))
        }
    } else {
        if item.member_digests.len() != 1 {
            return Err(format!(
                "standalone upload item {} must have 1 member_digest, got {}",
                item.item_id,
                item.member_digests.len()
            ));
        }
        let digest = &item.member_digests[0];
        let hf = digest_to_host_file
            .get(digest)
            .ok_or_else(|| format!("missing LocalConfinedFile for standalone item {digest}"))?;
        if hf.size_bytes <= STANDALONE_IN_MEMORY_THRESHOLD_BYTES
            && in_memory_bytes
                .load(Ordering::Acquire)
                .saturating_add(hf.size_bytes)
                <= in_memory_cap_bytes
        {
            let mut file = safe_fs::open_confined_regular_file(&hf.root_dir, &hf.rel_path)
                .map_err(|e| format!("failed opening DTLTO blob {digest}: {e}"))?;
            let raw = safe_fs::read_opened_file_bounded(
                &mut file,
                STANDALONE_IN_MEMORY_THRESHOLD_BYTES as usize,
            )
            .map_err(|e| format!("failed reading DTLTO blob {digest}: {e}"))?;
            if raw.len() as u64 != hf.size_bytes {
                return Err(format!(
                    "DTLTO blob {digest} size mismatch: expected {}, got {}",
                    hf.size_bytes,
                    raw.len()
                ));
            }
            let actual = blake3::hash(&raw).to_hex().to_string();
            if actual != *digest {
                return Err(format!(
                    "DTLTO blob {digest} BLAKE3 mismatch: got {actual}"
                ));
            }
            let compressed = zstd::bulk::compress(&raw, BITCODE_ZSTD_LEVEL)
                .map_err(|e| format!("failed compressing DTLTO blob {digest}: {e}"))?;
            let len = compressed.len() as u64;
            if len == 0 {
                return Err(format!("encoded DTLTO blob {digest} is empty"));
            }
            if try_reserve_in_memory_with_cap(in_memory_bytes, len, in_memory_cap_bytes) {
                Ok((
                    item.item_id.clone(),
                    EncodedUploadPayload::Bytes(compressed.into()),
                ))
            } else {
                let mut tmp = tempfile::NamedTempFile::new_in(stage_tmp_dir)
                    .map_err(|e| format!("failed creating blob spill file: {e}"))?;
                tmp.write_all(&compressed)
                    .and_then(|()| tmp.flush())
                    .map_err(|e| format!("failed writing blob spill file: {e}"))?;
                Ok((
                    item.item_id.clone(),
                    EncodedUploadPayload::TempFile {
                        path: tmp.into_temp_path(),
                        size_bytes: len,
                    },
                ))
            }
        } else {
            let (temp_path, zst_size) = encode_standalone_to_spill(digest, hf, stage_tmp_dir)
                .map_err(|e| format!("failed spill-encoding DTLTO blob {digest}: {e:#}"))?;
            if zst_size == 0 {
                return Err(format!("spill-encoded DTLTO blob {digest} is empty"));
            }
            Ok((
                item.item_id.clone(),
                EncodedUploadPayload::TempFile {
                    path: temp_path,
                    size_bytes: zst_size,
                },
            ))
        }
    }
}

fn encode_planned_upload_items(
    upload_items: &[ClientDtltoPlannedUploadItem],
    digest_to_host_file: &HashMap<String, LocalConfinedFile>,
    stage_tmp_dir: &Path,
) -> Result<Vec<(String, EncodedUploadPayload)>, String> {
    encode_planned_upload_items_with_cap(
        upload_items,
        digest_to_host_file,
        stage_tmp_dir,
        UPLOAD_IN_MEMORY_CAP_BYTES,
    )
}

fn encode_planned_upload_items_with_cap(
    upload_items: &[ClientDtltoPlannedUploadItem],
    digest_to_host_file: &HashMap<String, LocalConfinedFile>,
    stage_tmp_dir: &Path,
    in_memory_cap_bytes: u64,
) -> Result<Vec<(String, EncodedUploadPayload)>, String> {
    let in_memory_bytes = AtomicU64::new(0);
    if upload_items.len() <= 1 {
        let mut encoded = Vec::with_capacity(upload_items.len());
        for item in upload_items {
            encoded.push(encode_single_planned_upload_item(
                item,
                digest_to_host_file,
                stage_tmp_dir,
                &in_memory_bytes,
                in_memory_cap_bytes,
            )?);
        }
        return Ok(encoded);
    }

    let num_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(upload_items.len());
    let next_idx = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let slots: Vec<ParallelSlot<(String, EncodedUploadPayload)>> =
        (0..upload_items.len()).map(|_| Mutex::new(None)).collect();

    std::thread::scope(|s| {
        for _ in 0..num_workers {
            s.spawn(|| {
                loop {
                    if abort.load(Ordering::Acquire) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= upload_items.len() {
                        break;
                    }
                    let res = encode_single_planned_upload_item(
                        &upload_items[idx],
                        digest_to_host_file,
                        stage_tmp_dir,
                        &in_memory_bytes,
                        in_memory_cap_bytes,
                    );
                    if res.is_err() {
                        abort.store(true, Ordering::Release);
                    }
                    *slots[idx].lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
                }
            });
        }
    });

    let mut encoded = Vec::with_capacity(upload_items.len());
    for slot in slots {
        let item_res = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        match item_res {
            Some(Ok(entry)) => encoded.push(entry),
            Some(Err(err)) => return Err(err),
            None => return Err("parallel DTLTO upload encoding aborted".to_string()),
        }
    }
    Ok(encoded)
}

fn is_transient_http_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
}

async fn put_presigned_upload_with_retry(
    http: &reqwest::Client,
    url: &reqwest::Url,
    payload: &EncodedUploadPayload,
    label: &str,
) -> Result<(), String> {
    let mut last_err = String::new();
    for attempt in 0..S3_PUT_MAX_ATTEMPTS {
        let (content_len, body) = match payload {
            EncodedUploadPayload::Bytes(b) => (b.len() as u64, reqwest::Body::from(b.clone())),
            EncodedUploadPayload::TempFile { path, size_bytes } => {
                let file = tokio::fs::File::open(path)
                    .await
                    .map_err(|e| format!("{label} failed opening spill file for PUT: {e}"))?;
                (*size_bytes, reqwest::Body::from(file))
            }
        };
        match http
            .put(url.clone())
            .header(reqwest::header::CONTENT_LENGTH, content_len)
            .body(body)
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    return Ok(());
                }
                last_err = format!("{label} S3 PUT returned HTTP {status}");
                if !is_transient_http_status(status) {
                    return Err(last_err);
                }
            }
            Err(err) => {
                last_err = format!("{label} S3 PUT request failed: {}", err.without_url());
            }
        }
        if attempt + 1 < S3_PUT_MAX_ATTEMPTS {
            tokio::time::sleep(Duration::from_millis(50u64 << attempt)).await;
        }
    }
    Err(last_err)
}

/// Adapts an async `mpsc::Receiver<Option<Vec<u8>>>` into a blocking `std::io::Read` for
/// streaming S3 GET bodies directly into Zstd decoders inside `spawn_blocking`.
struct ChannelReader {
    rx: mpsc::Receiver<Option<Vec<u8>>>,
    cur: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Option<Vec<u8>>>) -> Self {
        Self {
            rx,
            cur: Vec::new(),
            pos: 0,
            eof: false,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.eof {
            return Ok(0);
        }
        while self.pos >= self.cur.len() {
            match self.rx.blocking_recv() {
                Some(Some(chunk)) => {
                    if !chunk.is_empty() {
                        self.cur = chunk;
                        self.pos = 0;
                    }
                }
                Some(None) => {
                    self.eof = true;
                    return Ok(0);
                }
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "S3 HTTP stream aborted before EOF",
                    ));
                }
            }
        }
        let avail = &self.cur[self.pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        if self.pos >= self.cur.len() {
            self.cur.clear();
            self.pos = 0;
        }
        Ok(n)
    }
}

fn validate_dtlto_elf_header(hdr: &[u8], target_triple: &str) -> Result<(), String> {
    if is_valid_object_for_target(hdr, target_triple) {
        Ok(())
    } else {
        Err(format!(
            "DTLTO output object header ({} bytes) is not a valid object for {target_triple}",
            hdr.len()
        ))
    }
}

fn resolve_local_dtlto_obj_cache_max_bytes_from_str(raw: Option<&str>) -> u64 {
    match raw {
        Some(raw) => match raw.trim().parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                tracing::warn!(
                    env = ENV_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES,
                    value = %raw,
                    "ignoring invalid SHARDC_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES; using default"
                );
                DEFAULT_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES
            }
        },
        None => DEFAULT_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES,
    }
}

fn resolve_local_dtlto_obj_cache_max_bytes() -> u64 {
    let raw = std::env::var(ENV_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES).ok();
    resolve_local_dtlto_obj_cache_max_bytes_from_str(raw.as_deref())
}

struct ConfinedTmpUnlinkGuard {
    dir_raw: RawFd,
    tmp_c: Option<CString>,
}

impl Drop for ConfinedTmpUnlinkGuard {
    fn drop(&mut self) {
        if let Some(tmp_c) = self.tmp_c.take() {
            unsafe {
                libc::unlinkat(self.dir_raw, tmp_c.as_ptr(), 0);
            }
        }
    }
}

fn copy_fd_to_confined_readonly_atomic(
    src_file: &mut File,
    expected_len: u64,
    dst_root: &Path,
    dst_rel: &Path,
) -> std::io::Result<()> {
    if expected_len == 0 || expected_len > MAX_BITCODE_OBJECT_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("object size {expected_len} out of bounds"),
        ));
    }
    let mut parts: Vec<&OsStr> = Vec::new();
    for comp in dst_rel.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg),
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "confined path contains non-normal component: {}",
                        dst_rel.display()
                    ),
                ));
            }
        }
    }
    let Some((leaf, parent_parts)) = parts.split_last() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "confined path must not be empty",
        ));
    };
    let mut parents_rel = PathBuf::new();
    for seg in parent_parts {
        parents_rel.push(seg);
    }

    let dir_fd = safe_fs::open_confined_dir_nofollow(dst_root, &parents_rel)?;
    let dir_raw = dir_fd.as_raw_fd();
    let leaf_c = CString::new(leaf.as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path component contains NUL",
        )
    })?;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            libc::fstatat(
                dir_raw,
                leaf_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "target is not a regular file",
                ));
            }
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.raw_os_error() == Some(libc::ENOENT) {
            break;
        }
        return Err(err);
    }

    let seq = LOCAL_OBJ_CACHE_COPY_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tmp.obj.{}.{}", std::process::id(), seq);
    let tmp_c = CString::new(tmp_name).expect("ascii tmp name has no NUL");
    let tmp_owned_fd = loop {
        let fd = unsafe {
            libc::openat(
                dir_raw,
                tmp_c.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o444 as libc::c_uint,
            )
        };
        if fd >= 0 {
            break unsafe { OwnedFd::from_raw_fd(fd) };
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    };
    let mut unlink_guard = ConfinedTmpUnlinkGuard {
        dir_raw,
        tmp_c: Some(tmp_c),
    };
    let mut tmp_file = File::from(tmp_owned_fd);

    src_file.seek(SeekFrom::Start(0))?;
    let max_copy = MAX_BITCODE_OBJECT_BYTES as u64;
    let copied = std::io::copy(
        &mut Read::by_ref(src_file).take(max_copy + 1),
        &mut tmp_file,
    )?;
    if copied != expected_len || copied > max_copy {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("object copy length mismatch: expected {expected_len}, copied {copied}"),
        ));
    }
    tmp_file.flush()?;
    loop {
        let rc = unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o444 as libc::mode_t) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
    drop(tmp_file);

    let tmp_c_ref = unlink_guard.tmp_c.as_ref().expect("tmp_c present");
    if unsafe { libc::renameat(dir_raw, tmp_c_ref.as_ptr(), dir_raw, leaf_c.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    unlink_guard.tmp_c = None;
    drop(unlink_guard);
    drop(dir_fd);
    Ok(())
}

struct LocalDtltoObjCache {
    objects_dir: PathBuf,
    evict_lock_path: PathBuf,
    max_bytes: u64,
}

impl LocalDtltoObjCache {
    fn open(rlib_cache_dir: &Path, max_bytes: u64) -> Self {
        let root_dir = rlib_cache_dir.join("dtlto-obj-cache");
        let objects_dir = root_dir.join("objects");
        let evict_lock_path = root_dir.join("evict.lock");
        let effective_max_bytes = if max_bytes > 0 {
            if fs::create_dir_all(&objects_dir).is_err() {
                0
            } else {
                max_bytes
            }
        } else {
            0
        };
        Self {
            objects_dir,
            evict_lock_path,
            max_bytes: effective_max_bytes,
        }
    }

    fn is_enabled(&self) -> bool {
        self.max_bytes > 0
    }

    fn obj_rel_path(key: &str) -> Option<PathBuf> {
        if !is_valid_blake3_hex(key) {
            return None;
        }
        Some(PathBuf::from(&key[0..2]).join(format!("{key}.o")))
    }

    fn try_materialize_hit(
        &self,
        key: &str,
        emit_dir_canon: &Path,
        out_rel: &Path,
        target_triple: &str,
    ) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let Some(obj_rel) = Self::obj_rel_path(key) else {
            return false;
        };
        let Ok(mut file) = safe_fs::open_confined_regular_file(&self.objects_dir, &obj_rel) else {
            return false;
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        let len = meta.len();
        if len == 0 || len > MAX_BITCODE_OBJECT_BYTES as u64 {
            let _ = safe_fs::unlink_confined_file(&self.objects_dir, &obj_rel);
            return false;
        }

        let mut hdr = [0u8; 64];
        let mut hdr_len = 0usize;
        while hdr_len < hdr.len() {
            match file.read(&mut hdr[hdr_len..]) {
                Ok(0) => break,
                Ok(n) => hdr_len += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if validate_dtlto_elf_header(&hdr[..hdr_len], target_triple).is_err() {
            let _ = safe_fs::unlink_confined_file(&self.objects_dir, &obj_rel);
            return false;
        }

        let materialized = if safe_fs::hardlink_confined_regular_file(
            &self.objects_dir,
            &obj_rel,
            emit_dir_canon,
            out_rel,
            true,
            true,
        )
        .is_ok()
        {
            true
        } else {
            copy_fd_to_confined_readonly_atomic(&mut file, len, emit_dir_canon, out_rel).is_ok()
        };

        if materialized {
            if let Ok(mtime) = meta.modified()
                && mtime.elapsed().unwrap_or(Duration::ZERO)
                    > LOCAL_DTLTO_OBJ_CACHE_MTIME_TOUCH_INTERVAL
            {
                unsafe {
                    libc::futimens(file.as_raw_fd(), std::ptr::null());
                }
            }
            true
        } else {
            false
        }
    }

    fn lookup_and_materialize_batch(
        &self,
        cache_keys: &[String],
        emit_dir_canon: &Path,
        job_out_rels: &[PathBuf],
        target_triple: &str,
    ) -> (usize, Vec<usize>) {
        if !self.is_enabled() || cache_keys.is_empty() {
            return (0, (0..cache_keys.len()).collect());
        }

        let hits: Vec<AtomicBool> = (0..cache_keys.len())
            .map(|_| AtomicBool::new(false))
            .collect();
        if cache_keys.len() == 1 {
            let hit = self.try_materialize_hit(
                &cache_keys[0],
                emit_dir_canon,
                &job_out_rels[0],
                target_triple,
            );
            hits[0].store(hit, Ordering::Relaxed);
        } else {
            let num_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(1, 8)
                .min(cache_keys.len());
            let next_idx = AtomicUsize::new(0);
            std::thread::scope(|s| {
                for _ in 0..num_workers {
                    s.spawn(|| {
                        loop {
                            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            if idx >= cache_keys.len() {
                                break;
                            }
                            let hit = self.try_materialize_hit(
                                &cache_keys[idx],
                                emit_dir_canon,
                                &job_out_rels[idx],
                                target_triple,
                            );
                            hits[idx].store(hit, Ordering::Relaxed);
                        }
                    });
                }
            });
        }

        let mut hit_count: usize = 0;
        let mut missed = Vec::new();
        for (idx, h) in hits.iter().enumerate() {
            if h.load(Ordering::Relaxed) {
                hit_count += 1;
            } else {
                missed.push(idx);
            }
        }
        (hit_count, missed)
    }

    fn put_from_confined_output(&self, emit_dir_canon: &Path, out_rel: &Path, key: &str) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let Some(obj_rel) = Self::obj_rel_path(key) else {
            return false;
        };
        let bucket_name = &key[0..2];
        let bucket_dir = self.objects_dir.join(bucket_name);
        if fs::create_dir_all(&bucket_dir).is_err() {
            return false;
        }
        if safe_fs::hardlink_confined_regular_file(
            emit_dir_canon,
            out_rel,
            &self.objects_dir,
            &obj_rel,
            true,
            true,
        )
        .is_ok()
        {
            return true;
        }

        let Ok(mut src_file) = safe_fs::open_confined_regular_file(emit_dir_canon, out_rel) else {
            return false;
        };
        let Ok(meta) = src_file.metadata() else {
            return false;
        };
        copy_fd_to_confined_readonly_atomic(&mut src_file, meta.len(), &self.objects_dir, &obj_rel)
            .is_ok()
    }

    fn evict_if_needed(&self) {
        if !self.is_enabled() {
            return;
        }
        let Ok(lock_file) = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.evict_lock_path)
        else {
            return;
        };
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return;
        }
        let _lock_guard = FlockGuard(lock_file);

        let Ok(buckets) = fs::read_dir(&self.objects_dir) else {
            return;
        };
        let mut entries: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
        let mut total_bytes: u64 = 0;
        for bucket_res in buckets.flatten() {
            let Ok(ft) = bucket_res.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let bucket_name = bucket_res.file_name();
            let Some(bucket_str) = bucket_name.to_str() else {
                continue;
            };
            let Ok(files) = fs::read_dir(bucket_res.path()) else {
                continue;
            };
            for file_res in files.flatten() {
                let Ok(ft) = file_res.file_type() else {
                    continue;
                };
                if !ft.is_file() || ft.is_symlink() {
                    continue;
                }
                let name = file_res.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                let rel_path = Path::new(bucket_str).join(name_str);
                let Ok(meta) = file_res.metadata() else {
                    continue;
                };
                if name_str.starts_with(".tmp.") {
                    if let Ok(mtime) = meta.modified()
                        && mtime.elapsed().unwrap_or(Duration::ZERO)
                            > LOCAL_DTLTO_OBJ_CACHE_STALE_TMP_AGE
                    {
                        let _ = safe_fs::unlink_confined_file(&self.objects_dir, &rel_path);
                    }
                    continue;
                }
                if name_str.starts_with('.') || !name_str.ends_with(".o") {
                    continue;
                }
                let size = meta.len();
                let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                total_bytes = total_bytes.saturating_add(size);
                entries.push((mtime, size, rel_path));
            }
        }

        if total_bytes <= self.max_bytes {
            return;
        }
        let target_bytes =
            ((self.max_bytes as u128 * LOCAL_DTLTO_OBJ_CACHE_EVICT_TARGET_PCT as u128) / 100) as u64;
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
        for (_mtime, size, rel_path) in entries {
            if total_bytes <= target_bytes {
                break;
            }
            if safe_fs::unlink_confined_file(&self.objects_dir, &rel_path).is_ok() {
                total_bytes = total_bytes.saturating_sub(size);
            }
        }
    }
}

fn materialize_zstd_reader_to_confined_file<R: Read>(
    reader: R,
    expected_raw_size: u64,
    expected_digest_hex: &str,
    target_triple: &str,
    emit_dir_canon: &Path,
    out_rel: &Path,
) -> Result<(), String> {
    let mut decoder = zstd::stream::read::Decoder::new(reader)
        .map_err(|e| format!("failed initializing DTLTO .o zstd decoder: {e}"))?;
    decoder
        .window_log_max(DTLTO_S3_ZSTD_WINDOW_LOG_MAX)
        .map_err(|e| format!("failed setting DTLTO .o zstd window_log_max: {e}"))?;
    safe_fs::write_confined_regular_file_atomic_from_reader(
        emit_dir_canon,
        out_rel,
        &mut decoder,
        expected_raw_size,
        expected_digest_hex,
        0o644,
        |hdr| validate_dtlto_elf_header(hdr, target_triple),
    )
    .map_err(|e| format!("failed materializing DTLTO .o {}: {e}", out_rel.display()))
}

async fn stream_presigned_get_and_materialize(
    http: &reqwest::Client,
    url: &str,
    expected_raw_size: u64,
    expected_digest_hex: &str,
    target_triple: &str,
    emit_dir_canon: &Path,
    out_rel: &Path,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let parsed_url = validate_presigned_url(url).map_err(|e| e.to_string())?;
    if cancel.load(Ordering::Acquire) {
        return Err("DTLTO materialization cancelled".to_string());
    }

    let mut resp_opt = None;
    let mut last_err = String::new();
    for attempt in 0..S3_GET_MAX_ATTEMPTS {
        if cancel.load(Ordering::Acquire) {
            return Err("DTLTO materialization cancelled".to_string());
        }
        match http.get(parsed_url.clone()).send().await {
            Ok(resp) => {
                let status = resp.status();
                if status == reqwest::StatusCode::OK {
                    resp_opt = Some(resp);
                    break;
                }
                last_err = format!("S3 pre-signed GET returned unexpected status {status}");
                if !is_transient_http_status(status) {
                    return Err(last_err);
                }
            }
            Err(err) => {
                last_err = format!("S3 pre-signed GET request failed: {}", err.without_url());
            }
        }
        if attempt + 1 < S3_GET_MAX_ATTEMPTS {
            tokio::time::sleep(Duration::from_millis(50u64 << attempt)).await;
        }
    }
    let mut resp = resp_opt.ok_or(last_err)?;

    let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>(8);
    let target_c = target_triple.to_string();
    let digest_c = expected_digest_hex.to_string();
    let emit_dir_c = emit_dir_canon.to_path_buf();
    let out_rel_c = out_rel.to_path_buf();
    let blocking_handle = tokio::task::spawn_blocking(move || {
        materialize_zstd_reader_to_confined_file(
            ChannelReader::new(rx),
            expected_raw_size,
            &digest_c,
            &target_c,
            &emit_dir_c,
            &out_rel_c,
        )
    });

    loop {
        if cancel.load(Ordering::Acquire) {
            drop(tx);
            let _ = blocking_handle.await;
            return Err("DTLTO materialization cancelled".to_string());
        }
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if chunk.is_empty() {
                    continue;
                }
                if tx.send(Some(chunk.to_vec())).await.is_err() {
                    break;
                }
            }
            Ok(None) => {
                let _ = tx.send(None).await;
                break;
            }
            Err(err) => {
                drop(tx);
                let _ = blocking_handle.await;
                return Err(format!("S3 pre-signed GET stream error: {}", err.without_url()));
            }
        }
    }
    drop(tx);
    blocking_handle
        .await
        .map_err(|e| format!("DTLTO .o materialization task panicked: {e}"))?
}

async fn compile_dtlto_job_locally_in_bwrap(
    bwrap_bin: &Path,
    clang_bin: &Path,
    stage_dir: &Path,
    stage_tmp_dir: &Path,
    host_cwd: &Path,
    root_entries: &[HostRootEntry],
    validated_common_args: &[String],
    target_triple: &str,
    primary_bc_name: &str,
    index_host_path: &Path,
    emit_dir_canon: &Path,
    out_rel: &Path,
) -> Result<(), String> {
    let tmp_out_dir = tempfile::Builder::new()
        .prefix("local-cc-")
        .tempdir_in(stage_tmp_dir)
        .map_err(|e| format!("failed creating local clang temp dir: {e}"))?;
    let tmp_out_o = tmp_out_dir.path().join("output.o");

    let mut clang_args = Vec::with_capacity(validated_common_args.len() + 8);
    clang_args.extend(validated_common_args.iter().cloned());
    if !validated_common_args
        .iter()
        .any(|a| a.starts_with("--target="))
    {
        clang_args.push(format!("--target={target_triple}"));
    }
    clang_args.push("-c".to_string());
    clang_args.push("-x".to_string());
    clang_args.push("ir".to_string());
    clang_args.push(format!("{DTLTO_CANONICAL_DIR}/{primary_bc_name}"));
    clang_args.push(format!("-fthinlto-index={}", index_host_path.display()));
    clang_args.push("-o".to_string());
    clang_args.push(tmp_out_o.to_string_lossy().into_owned());

    let bwrap_args =
        build_bwrap_invocation_args(stage_dir, host_cwd, root_entries, clang_bin, &clang_args);
    let output = tokio::process::Command::new(bwrap_bin)
        .args(&bwrap_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| format!("failed spawning local bwrap clang fallback: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "local bwrap clang fallback failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let target_c = target_triple.to_string();
    let emit_dir_c = emit_dir_canon.to_path_buf();
    let out_rel_c = out_rel.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _keep_tmp = tmp_out_dir;
        let mut f = File::open(&tmp_out_o).map_err(|e| {
            format!(
                "local bwrap clang did not produce {}: {e}",
                tmp_out_o.display()
            )
        })?;
        let meta = f
            .metadata()
            .map_err(|e| format!("failed statting {}: {e}", tmp_out_o.display()))?;
        let expected_size = meta.len();
        if expected_size == 0 || expected_size > MAX_BITCODE_OBJECT_BYTES as u64 {
            return Err(format!(
                "local bwrap clang output size {expected_size} out of bounds"
            ));
        }
        let mut hasher = blake3::Hasher::new();
        std::io::copy(&mut f, &mut hasher)
            .map_err(|e| format!("failed hashing local clang output: {e}"))?;
        let expected_digest = hasher.finalize().to_hex().to_string();
        use std::io::Seek;
        f.seek(std::io::SeekFrom::Start(0))
            .map_err(|e| format!("failed seeking local clang output: {e}"))?;
        safe_fs::write_confined_regular_file_atomic_from_reader(
            &emit_dir_c,
            &out_rel_c,
            &mut f,
            expected_size,
            &expected_digest,
            0o644,
            |hdr| validate_dtlto_elf_header(hdr, &target_c),
        )
        .map_err(|e| format!("failed atomic write of local clang output: {e}"))
    })
    .await
    .map_err(|e| format!("local clang output write task panicked: {e}"))?
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    async fn abort_and_await(mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

fn build_filtered_dtlto_submit(
    submit: &ClientDtltoSubmit,
    missed_orig_indices: &[usize],
) -> ClientDtltoSubmit {
    let mut referenced_digests: HashSet<&str> = HashSet::new();
    let mut filtered_jobs: Vec<ThinLtoJobSpec> = Vec::with_capacity(missed_orig_indices.len());
    for (new_idx, &orig_idx) in missed_orig_indices.iter().enumerate() {
        let mut job = submit.jobs[orig_idx].clone();
        job.job_index = new_idx as u32;
        referenced_digests.insert(submit.jobs[orig_idx].primary_bc_digest.as_str());
        referenced_digests.insert(submit.jobs[orig_idx].index_bc_digest.as_str());
        for imp in &submit.jobs[orig_idx].imports {
            referenced_digests.insert(imp.digest.as_str());
        }
        filtered_jobs.push(job);
    }
    let mut filtered_input_sizes: Vec<DtltoInputSize> = submit
        .input_sizes
        .iter()
        .filter(|entry| referenced_digests.contains(entry.digest.as_str()))
        .cloned()
        .collect();
    filtered_input_sizes.sort_by(|a, b| a.digest.cmp(&b.digest));
    ClientDtltoSubmit {
        llvm_major: submit.llvm_major,
        target_triple: submit.target_triple.clone(),
        common_backend_args: submit.common_backend_args.clone(),
        jobs: filtered_jobs,
        input_sizes: filtered_input_sizes,
    }
}

async fn run_local_dtlto_distribute_inner(
    dist_file_path: &str,
    cfg: &LocalDtltoSessionConfig,
    stage_dir: &Path,
    stage_tmp_dir: &Path,
    http_client: &reqwest::Client,
    shared: &SharedBridgeState,
) -> Result<(), String> {
    run_local_dtlto_distribute_inner_with_cache_max_bytes(
        dist_file_path,
        cfg,
        stage_dir,
        stage_tmp_dir,
        http_client,
        shared,
        resolve_local_dtlto_obj_cache_max_bytes(),
    )
    .await
}

async fn run_local_dtlto_distribute_inner_with_cache_max_bytes(
    dist_file_path: &str,
    cfg: &LocalDtltoSessionConfig,
    stage_dir: &Path,
    stage_tmp_dir: &Path,
    http_client: &reqwest::Client,
    shared: &SharedBridgeState,
    obj_cache_max_bytes: u64,
) -> Result<(), String> {
    let start = Instant::now();
    let host_cwd = shared
        .host_cwd
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| "Distribute called before StageInputs persisted host_cwd".to_string())?;

    let dist_file_c = dist_file_path.to_string();
    let host_cwd_c = host_cwd.clone();
    let stage_dir_c = stage_dir.to_path_buf();
    let target_c = cfg.target_triple.clone();
    let llvm_major = cfg.llvm_major;
    let staged_bc_digests = shared
        .staged_bc_digests
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let emit_dir_slot_c = Arc::clone(&shared.emit_dir_canon);
    let tracked_c = Arc::clone(&shared.tracked_emit_intermediates);
    let parsed = tokio::task::spawn_blocking(move || {
        parse_local_dist_file(
            &dist_file_c,
            &host_cwd_c,
            &stage_dir_c,
            &target_c,
            llvm_major,
            &staged_bc_digests,
            &emit_dir_slot_c,
            &tracked_c,
        )
    })
    .await
    .map_err(|e| format!("local dist-file.json parse task panicked: {e}"))??;

    let total_jobs = parsed.submit.jobs.len();
    let mut cache_keys = Vec::with_capacity(total_jobs);
    for job in &parsed.submit.jobs {
        let key = compute_dtlto_object_cache_key(
            "local",
            cfg.llvm_major,
            &cfg.target_triple,
            &parsed.validated_common_args,
            job,
        )?;
        cache_keys.push(key);
    }

    let obj_cache = Arc::new(LocalDtltoObjCache::open(
        &cfg.rlib_cache_dir,
        obj_cache_max_bytes,
    ));
    let (local_hit_count, missed_orig_indices) = if obj_cache.is_enabled() {
        let obj_cache_c = Arc::clone(&obj_cache);
        let keys_c = cache_keys.clone();
        let out_rels_c = parsed.job_out_rels.clone();
        let emit_dir_c = parsed.emit_dir_canon.clone();
        let target_c = cfg.target_triple.clone();
        tokio::task::spawn_blocking(move || {
            obj_cache_c.lookup_and_materialize_batch(&keys_c, &emit_dir_c, &out_rels_c, &target_c)
        })
        .await
        .map_err(|e| format!("local DTLTO object cache lookup task panicked: {e}"))?
    } else {
        (0usize, (0..total_jobs).collect())
    };

    if missed_orig_indices.is_empty() {
        let wall_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        *shared.telemetry.lock().unwrap_or_else(|e| e.into_inner()) = Some(DtltoTelemetry {
            jobs: total_jobs as u64,
            hits: total_jobs as u64,
            misses: 0,
            wall_ms,
            local_fallback_jobs: 0,
            fallback_reason: String::new(),
            ..Default::default()
        });
        return Ok(());
    }

    let filtered_submit = build_filtered_dtlto_submit(&parsed.submit, &missed_orig_indices);

    let transport = CoordinatorClientTransport::from_client_config(&cfg.config.client)
        .map_err(|e| format!("failed building coordinator transport: {e:#}"))?;
    let channel = transport
        .connect_channel(
            &cfg.config.client.coordinator_url,
            Duration::from_secs(10),
            Some((4 * 1024 * 1024, 16 * 1024 * 1024)),
        )
        .await
        .map_err(|e| format!("failed connecting to coordinator for ClientDtltoService: {e:#}"))?;

    let mut client = ClientDtltoServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let (out_tx, out_rx) = mpsc::channel::<ClientDtltoToCoordinator>(32);
    out_tx
        .send(ClientDtltoToCoordinator {
            msg: Some(client_dtlto_to_coordinator::Msg::Submit(filtered_submit)),
        })
        .await
        .map_err(|_| "failed queueing ClientDtltoSubmit".to_string())?;

    let mut inbound = client
        .run_client_dtlto_batch(ReceiverStream::new(out_rx))
        .await
        .map_err(|s| format!("ClientDtltoService RPC failed: {s}"))?
        .into_inner();

    let first_msg = inbound
        .message()
        .await
        .map_err(|s| format!("failed receiving ClientDtltoBatchPlan: {s}"))?
        .ok_or_else(|| "coordinator closed ClientDtltoService stream before BatchPlan".to_string())?;

    let plan = match first_msg.msg {
        Some(coordinator_to_client_dtlto::Msg::BatchPlan(p)) => p,
        other => {
            let tag = match other {
                Some(coordinator_to_client_dtlto::Msg::UploadUrls(_)) => "UploadUrls",
                Some(coordinator_to_client_dtlto::Msg::JobResult(_)) => "JobResult",
                Some(coordinator_to_client_dtlto::Msg::BatchPlan(_)) => "BatchPlan",
                None => "None",
            };
            return Err(format!(
                "expected ClientDtltoBatchPlan as first stream message, got {tag}"
            ));
        }
    };
    if !plan.rejected_reason.is_empty() {
        return Err(plan.rejected_reason);
    }
    if plan.batch_id.is_empty() {
        return Err("coordinator returned empty ClientDtltoBatchPlan batch_id".to_string());
    }

    let batch_id = plan.batch_id.clone();
    let job_count = missed_orig_indices.len();
    let inserted_any = Arc::new(AtomicBool::new(false));

    let (upload_urls_tx, upload_urls_rx) = oneshot::channel::<ClientDtltoUploadUrls>();
    let (job_result_tx, mut job_result_rx) =
        mpsc::channel::<Result<ClientDtltoJobResult, String>>(64);

    // Single inbound gRPC demuxer task: routes UploadUrls via oneshot and JobResults via mpsc.
    let demux_handle = AbortOnDrop(Some(tokio::spawn(async move {
        let mut urls_tx = Some(upload_urls_tx);
        loop {
            match inbound.message().await {
                Ok(Some(CoordinatorToClientDtlto { msg: Some(msg) })) => match msg {
                    coordinator_to_client_dtlto::Msg::UploadUrls(u) => {
                        if let Some(tx) = urls_tx.take() {
                            let _ = tx.send(u);
                        }
                    }
                    coordinator_to_client_dtlto::Msg::JobResult(r) => {
                        if job_result_tx.send(Ok(r)).await.is_err() {
                            break;
                        }
                    }
                    coordinator_to_client_dtlto::Msg::BatchPlan(_) => {
                        let _ = job_result_tx
                            .send(Err("unexpected duplicate BatchPlan message".to_string()))
                            .await;
                        break;
                    }
                },
                Ok(Some(CoordinatorToClientDtlto { msg: None })) => {}
                Ok(None) => break,
                Err(status) => {
                    let _ = job_result_tx
                        .send(Err(format!("ClientDtltoService stream error: {status}")))
                        .await;
                    break;
                }
            }
        }
    })));

    let upload_items = plan.upload_items;
    let upload_fut = {
        let batch_id_u = batch_id.clone();
        let digest_map = parsed.digest_to_host_file.clone();
        let stage_tmp_u = stage_tmp_dir.to_path_buf();
        let out_tx_u = out_tx.clone();
        let http_u = http_client.clone();
        async move {
            if upload_items.is_empty() {
                drop(upload_urls_rx);
                return Ok::<(), String>(());
            }
            let encoded_items = tokio::task::spawn_blocking(move || {
                encode_planned_upload_items(&upload_items, &digest_map, &stage_tmp_u)
            })
            .await
            .map_err(|e| format!("DTLTO upload encode task panicked: {e}"))??;

            let size_reqs: Vec<ClientDtltoUploadSize> = encoded_items
                .iter()
                .map(|(item_id, payload)| ClientDtltoUploadSize {
                    item_id: item_id.clone(),
                    compressed_bytes: payload.size_bytes(),
                })
                .collect();

            out_tx_u
                .send(ClientDtltoToCoordinator {
                    msg: Some(client_dtlto_to_coordinator::Msg::RequestUploadUrls(
                        ClientDtltoRequestUploadUrls {
                            batch_id: batch_id_u.clone(),
                            items: size_reqs,
                        },
                    )),
                })
                .await
                .map_err(|_| "failed sending ClientDtltoRequestUploadUrls".to_string())?;

            let urls_resp = upload_urls_rx.await.map_err(|_| {
                "coordinator closed stream before sending ClientDtltoUploadUrls".to_string()
            })?;
            if !urls_resp.rejected_reason.is_empty() {
                return Err(urls_resp.rejected_reason);
            }
            if urls_resp.batch_id != batch_id_u {
                return Err(format!(
                    "UploadUrls batch_id mismatch: got {:?}, expected {batch_id_u:?}",
                    urls_resp.batch_id
                ));
            }
            if urls_resp.urls.len() != encoded_items.len() {
                return Err(format!(
                    "UploadUrls count mismatch: got {}, expected {}",
                    urls_resp.urls.len(),
                    encoded_items.len()
                ));
            }

            let mut url_map: HashMap<String, (reqwest::Url, u64)> =
                HashMap::with_capacity(urls_resp.urls.len());
            for entry in urls_resp.urls {
                let parsed_url = validate_presigned_url(&entry.presigned_put_url)
                    .map_err(|e| format!("invalid presigned PUT URL for {}: {e}", entry.item_id))?;
                if url_map
                    .insert(entry.item_id.clone(), (parsed_url, entry.compressed_bytes))
                    .is_some()
                {
                    return Err(format!("duplicate UploadUrls item_id {:?}", entry.item_id));
                }
            }

            let sem = Arc::new(Semaphore::new(S3_UPLOAD_CONCURRENCY));
            let mut put_tasks: JoinSet<Result<(), String>> = JoinSet::new();
            for (item_id, payload) in encoded_items {
                let Some((parsed_url, signed_len)) = url_map.remove(&item_id) else {
                    put_tasks.abort_all();
                    while put_tasks.join_next().await.is_some() {}
                    return Err(format!("UploadUrls missing item_id {item_id:?}"));
                };
                if signed_len != payload.size_bytes() {
                    put_tasks.abort_all();
                    while put_tasks.join_next().await.is_some() {}
                    return Err(format!(
                        "UploadUrls signed length mismatch for {item_id}: signed {signed_len}, encoded {}",
                        payload.size_bytes()
                    ));
                }
                let http_c = http_u.clone();
                let sem_c = Arc::clone(&sem);
                put_tasks.spawn(async move {
                    let _permit = sem_c
                        .acquire_owned()
                        .await
                        .map_err(|_| "S3 PUT semaphore closed".to_string())?;
                    put_presigned_upload_with_retry(
                        &http_c,
                        &parsed_url,
                        &payload,
                        &format!("client DTLTO {item_id}"),
                    )
                    .await
                });
            }

            while let Some(joined) = put_tasks.join_next().await {
                match joined {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        put_tasks.abort_all();
                        while put_tasks.join_next().await.is_some() {}
                        return Err(e);
                    }
                    Err(e) => {
                        put_tasks.abort_all();
                        while put_tasks.join_next().await.is_some() {}
                        return Err(format!("DTLTO S3 PUT task panicked: {e}"));
                    }
                }
            }

            out_tx_u
                .send(ClientDtltoToCoordinator {
                    msg: Some(client_dtlto_to_coordinator::Msg::InputsReady(
                        ClientDtltoInputsReady {
                            batch_id: batch_id_u,
                        },
                    )),
                })
                .await
                .map_err(|_| "failed sending ClientDtltoInputsReady".to_string())?;
            Ok(())
        }
    };
    tokio::pin!(upload_fut);

    let mut seen = vec![false; job_count];
    let mut received_count: usize = 0;
    let mut local_jobs: Vec<usize> = Vec::new();
    let mut materialize_tasks: JoinSet<Result<(), String>> = JoinSet::new();
    let mat_cancel = Arc::new(AtomicBool::new(false));
    let mut rx_closed = false;
    let mut upload_done = false;
    let mut first_err: Option<String> = None;

    while first_err.is_none()
        && (!upload_done
            || (received_count < job_count && !rx_closed)
            || !materialize_tasks.is_empty())
    {
        tokio::select! {
            biased;
            Some(joined) = materialize_tasks.join_next(), if !materialize_tasks.is_empty() => {
                match joined {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        first_err = Some(e);
                    }
                    Err(e) => {
                        first_err = Some(format!("DTLTO .o materialize task panicked: {e}"));
                    }
                }
            }
            res = &mut upload_fut, if !upload_done => {
                upload_done = true;
                if let Err(e) = res {
                    first_err = Some(e);
                }
            }
            maybe_res = job_result_rx.recv(), if !rx_closed && received_count < job_count && materialize_tasks.len() < S3_MATERIALIZE_CONCURRENCY => {
                match maybe_res {
                    None => {
                        rx_closed = true;
                    }
                    Some(Err(e)) => {
                        first_err = Some(e);
                    }
                    Some(Ok(res)) => {
                        if res.batch_id != batch_id {
                            first_err = Some(format!(
                                "DTLTO result batch_id mismatch: got {:?}, expected {batch_id:?}",
                                res.batch_id
                            ));
                            continue;
                        }
                        let idx = res.job_index as usize;
                        if idx >= job_count {
                            first_err = Some(format!(
                                "DTLTO result job_index {idx} out of range (job_count={job_count})"
                            ));
                            continue;
                        }
                        if seen[idx] {
                            first_err = Some(format!("duplicate DTLTO result for job_index {idx}"));
                            continue;
                        }
                        seen[idx] = true;
                        received_count += 1;
                        let orig_idx = missed_orig_indices[idx];

                        if res.compile_locally {
                            local_jobs.push(orig_idx);
                            continue;
                        }
                        if !res.error.is_empty() {
                            first_err = Some(format!("DTLTO job {orig_idx} failed: {}", res.error));
                            continue;
                        }
                        if res.obj_raw_size == 0
                            || res.obj_raw_size > MAX_BITCODE_OBJECT_BYTES as u64
                        {
                            first_err = Some(format!(
                                "DTLTO job {orig_idx} returned invalid obj_raw_size {}",
                                res.obj_raw_size
                            ));
                            continue;
                        }
                        if !is_valid_blake3_hex(&res.obj_digest) {
                            first_err = Some(format!(
                                "DTLTO job {orig_idx} returned invalid obj_digest {:?}",
                                res.obj_digest
                            ));
                            continue;
                        }
                        if res.obj_zstd_inline.is_empty() && res.obj_presigned_get_url.is_empty() {
                            first_err = Some(format!(
                                "DTLTO job {orig_idx} returned neither inline nor presigned .o payload"
                            ));
                            continue;
                        }

                        let http_c = http_client.clone();
                        let target_c = cfg.target_triple.clone();
                        let emit_dir_c = parsed.emit_dir_canon.clone();
                        let out_rel_c = parsed.job_out_rels[orig_idx].clone();
                        let cache_key_c = cache_keys[orig_idx].clone();
                        let obj_cache_c = Arc::clone(&obj_cache);
                        let inserted_c = Arc::clone(&inserted_any);
                        let cancel_c = Arc::clone(&mat_cancel);
                        materialize_tasks.spawn(async move {
                            if !res.obj_zstd_inline.is_empty() {
                                if cancel_c.load(Ordering::Acquire) {
                                    return Err("DTLTO materialization cancelled".to_string());
                                }
                                let inline_bytes = res.obj_zstd_inline;
                                let expected_size = res.obj_raw_size;
                                let expected_digest = res.obj_digest;
                                tokio::task::spawn_blocking(move || {
                                    if cancel_c.load(Ordering::Acquire) {
                                        return Err("DTLTO materialization cancelled".to_string());
                                    }
                                    materialize_zstd_reader_to_confined_file(
                                        std::io::Cursor::new(inline_bytes),
                                        expected_size,
                                        &expected_digest,
                                        &target_c,
                                        &emit_dir_c,
                                        &out_rel_c,
                                    )?;
                                    if obj_cache_c.put_from_confined_output(
                                        &emit_dir_c,
                                        &out_rel_c,
                                        &cache_key_c,
                                    ) {
                                        inserted_c.store(true, Ordering::Release);
                                    }
                                    Ok(())
                                })
                                .await
                                .map_err(|e| format!("DTLTO inline .o task panicked: {e}"))?
                            } else {
                                stream_presigned_get_and_materialize(
                                    &http_c,
                                    &res.obj_presigned_get_url,
                                    res.obj_raw_size,
                                    &res.obj_digest,
                                    &target_c,
                                    &emit_dir_c,
                                    &out_rel_c,
                                    &cancel_c,
                                )
                                .await?;
                                if obj_cache_c.is_enabled() {
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if obj_cache_c.put_from_confined_output(
                                            &emit_dir_c,
                                            &out_rel_c,
                                            &cache_key_c,
                                        ) {
                                            inserted_c.store(true, Ordering::Release);
                                        }
                                    })
                                    .await;
                                }
                                Ok(())
                            }
                        });
                    }
                }
            }
        }
    }

    if first_err.is_some() {
        mat_cancel.store(true, Ordering::Release);
        while materialize_tasks.join_next().await.is_some() {}
    } else if received_count != job_count {
        first_err = Some(format!(
            "DTLTO batch {batch_id} returned {received_count} results, expected {job_count}"
        ));
    }

    // Close outbound gRPC stream ONLY after every materializer task has finished (so coordinator
    // keeps `ClientDtltoSessionGuard` / transient S3 `.o` keys alive throughout all downloads!).
    if let Some(ref err) = first_err {
        let _ = out_tx
            .send(ClientDtltoToCoordinator {
                msg: Some(client_dtlto_to_coordinator::Msg::Cancel(ClientDtltoCancel {
                    batch_id: batch_id.clone(),
                    reason: err.clone(),
                })),
            })
            .await;
    }
    drop(out_tx);
    drop(job_result_rx);
    demux_handle.abort_and_await().await;

    if let Some(err) = first_err {
        return Err(err);
    }

    if !local_jobs.is_empty() {
        let Some(clang_bin) = cfg.prereqs.local_clang_bin.as_ref() else {
            return Err(
                "local DTLTO compile_locally fallback requested, but no matching-LLVM-major local clang binary was found"
                    .to_string(),
            );
        };
        let root_entries = read_host_root_entries()?;
        let max_conc = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8);
        let sem = Arc::new(Semaphore::new(max_conc));
        let mut local_tasks: JoinSet<Result<(), String>> = JoinSet::new();

        for &orig_idx in &local_jobs {
            let sem_c = Arc::clone(&sem);
            let bwrap_c = cfg.prereqs.bwrap_bin.clone();
            let clang_c = clang_bin.clone();
            let stage_dir_c = stage_dir.to_path_buf();
            let stage_tmp_c = stage_tmp_dir.to_path_buf();
            let host_cwd_c = host_cwd.clone();
            let root_entries_c = root_entries.clone();
            let common_args_c = parsed.validated_common_args.clone();
            let target_c = cfg.target_triple.clone();
            let primary_bc_name = parsed.submit.jobs[orig_idx].primary_bc_name.clone();
            let index_host_path = parsed.job_index_host_paths[orig_idx].clone();
            let emit_dir_c = parsed.emit_dir_canon.clone();
            let out_rel_c = parsed.job_out_rels[orig_idx].clone();
            let cache_key_c = cache_keys[orig_idx].clone();
            let obj_cache_c = Arc::clone(&obj_cache);
            let inserted_c = Arc::clone(&inserted_any);
            local_tasks.spawn(async move {
                let _permit = sem_c
                    .acquire_owned()
                    .await
                    .map_err(|_| "local DTLTO clang semaphore closed".to_string())?;
                compile_dtlto_job_locally_in_bwrap(
                    &bwrap_c,
                    &clang_c,
                    &stage_dir_c,
                    &stage_tmp_c,
                    &host_cwd_c,
                    &root_entries_c,
                    &common_args_c,
                    &target_c,
                    &primary_bc_name,
                    &index_host_path,
                    &emit_dir_c,
                    &out_rel_c,
                )
                .await?;
                if obj_cache_c.is_enabled() {
                    let _ = tokio::task::spawn_blocking(move || {
                        if obj_cache_c.put_from_confined_output(
                            &emit_dir_c,
                            &out_rel_c,
                            &cache_key_c,
                        ) {
                            inserted_c.store(true, Ordering::Release);
                        }
                    })
                    .await;
                }
                Ok(())
            });
        }

        while let Some(joined) = local_tasks.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    local_tasks.abort_all();
                    while local_tasks.join_next().await.is_some() {}
                    return Err(e);
                }
                Err(e) => {
                    local_tasks.abort_all();
                    while local_tasks.join_next().await.is_some() {}
                    return Err(format!("local DTLTO clang task panicked: {e}"));
                }
            }
        }
    }

    if inserted_any.load(Ordering::Acquire) && obj_cache.is_enabled() {
        let obj_cache_c = Arc::clone(&obj_cache);
        let _ = tokio::task::spawn_blocking(move || {
            obj_cache_c.evict_if_needed();
        })
        .await;
    }

    let wall_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    *shared.telemetry.lock().unwrap_or_else(|e| e.into_inner()) = Some(DtltoTelemetry {
        jobs: total_jobs as u64,
        hits: (local_hit_count + plan.cache_hit_count as usize) as u64,
        misses: plan.miss_job_count as u64,
        wall_ms,
        local_fallback_jobs: local_jobs.len() as u64,
        fallback_reason: String::new(),
        ..Default::default()
    });
    Ok(())
}

async fn handle_local_dtlto_distribute(
    dist_file_path: &str,
    cfg: &LocalDtltoSessionConfig,
    stage_dir: &Path,
    stage_tmp_dir: &Path,
    http_client: &reqwest::Client,
    shared: &Arc<SharedBridgeState>,
) -> LldDtltoIpcResponse {
    match run_local_dtlto_distribute_inner(
        dist_file_path,
        cfg,
        stage_dir,
        stage_tmp_dir,
        http_client,
        shared,
    )
    .await
    {
        Ok(()) => LldDtltoIpcResponse::ok_empty(),
        Err(err) => {
            record_fallback_reason(shared, &err);
            let shared_c = Arc::clone(shared);
            let _ = tokio::task::spawn_blocking(move || {
                cleanup_tracked_emit_intermediates(&shared_c);
            })
            .await;
            LldDtltoIpcResponse::err(true, err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ThinLtoLeaderMode;

    fn make_test_bridge(sock_dir: &Path, stage_dir: &Path) -> ActiveLocalDtltoBridge {
        let sock_temp = tempfile::Builder::new().tempdir_in(sock_dir).unwrap();
        let stage_temp = tempfile::Builder::new().tempdir_in(stage_dir).unwrap();
        let shim_dir = sock_temp.path().join("shim");
        fs::create_dir_all(&shim_dir).unwrap();
        let sock_path = sock_temp.path().join("dtlto.sock");
        let fallback_sentinel = sock_temp.path().join("fallback.sentinel");
        ActiveLocalDtltoBridge {
            _sock_dir: sock_temp,
            shim_dir,
            sock_path,
            fallback_sentinel,
            _stage_tmp_dir: stage_temp,
            stage_dir: stage_dir.to_path_buf(),
            self_exe: PathBuf::from("/usr/local/bin/shardc"),
            prereqs: LocalDtltoPrereqs {
                rust_lld_bin: PathBuf::from("/toolchain/bin/rust-lld"),
                bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
                local_clang_bin: None,
            },
            shared: Arc::new(SharedBridgeState::new()),
            shutdown_tx: None,
            server_handle: None,
        }
    }

    fn make_minimal_elf64_le_rel(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2; // ELFCLASS64
        out[5] = 1; // ELFDATA2LSB
        out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn prepare_rustc_invocation_rewrites_cc_clang_and_direct_lld() {
        let tmp = tempfile::tempdir().unwrap();
        let bridge = make_test_bridge(tmp.path(), tmp.path());
        let cwd = tmp.path().join("ws");
        fs::create_dir_all(&cwd).unwrap();

        let expected_cc_shim = bridge.shim_dir.join(LOCAL_DTLTO_CC_BIN_NAME);
        let expected_ld_shim = bridge.shim_dir.join(LOCAL_DTLTO_LD_BIN_NAME);

        // 1. Default cc (no explicit -C linker), plus `--` terminator hiding `-C linker=ignored`.
        let (args1, env1) = bridge.prepare_rustc_invocation(
            &[
                "src/main.rs".into(),
                "-C".into(),
                "linker-plugin-lto".into(),
                "--".into(),
                "-C".into(),
                "linker=ignored_after_dash_dash".into(),
            ],
            &cwd,
        );
        assert_eq!(
            args1,
            vec![
                "src/main.rs",
                "-C",
                "linker-plugin-lto",
                "-C",
                &format!("linker={}", expected_cc_shim.display()),
                "--",
                "-C",
                "linker=ignored_after_dash_dash",
            ]
        );
        assert!(
            env1.iter()
                .any(|(k, v)| k == ENV_LOCAL_DTLTO_REAL_CC && v == "cc")
        );
        assert!(
            !env1
                .iter()
                .any(|(k, _)| k.contains("AUTH") || k.contains("TOKEN"))
        );

        // 2. All 4 `-C linker` forms (`-C linker=`, `-Clinker=`, `--codegen linker=`, `--codegen=linker=`).
        for form in [
            vec!["-C".into(), "linker=clang-22".into()],
            vec!["-Clinker=clang-22".into()],
            vec!["--codegen".into(), "linker=clang-22".into()],
            vec!["--codegen=linker=clang-22".into()],
        ] {
            let mut input = vec!["src/main.rs".into()];
            input.extend(form);
            let (rewritten, env) = bridge.prepare_rustc_invocation(&input, &cwd);
            assert_eq!(
                rewritten,
                vec![
                    "src/main.rs",
                    "-C",
                    &format!("linker={}", expected_cc_shim.display()),
                ]
            );
            assert!(
                env.iter()
                    .any(|(k, v)| k == ENV_LOCAL_DTLTO_REAL_CC && v == "clang-22")
            );
        }

        // 3. Strict `linker-flavor=gnu-lld` vs `gnu-lld-cc`.
        let (args_lld, _) = bridge.prepare_rustc_invocation(
            &[
                "src/main.rs".into(),
                "-Clinker-flavor=gnu-lld".into(),
                "-C".into(),
                "linker=rust-lld".into(),
            ],
            &cwd,
        );
        assert!(
            args_lld.contains(&format!("linker={}", expected_ld_shim.display())),
            "strict gnu-lld must select ld.lld shim: {args_lld:?}"
        );

        let (args_lld_cc, env_lld_cc) = bridge.prepare_rustc_invocation(
            &[
                "src/main.rs".into(),
                "--codegen=linker_flavor=gnu-lld-cc".into(),
                "--codegen".into(),
                "linker=gcc".into(),
            ],
            &cwd,
        );
        assert!(
            args_lld_cc.contains(&format!("linker={}", expected_cc_shim.display())),
            "gnu-lld-cc must route through shardc-local-dtlto-cc: {args_lld_cc:?}"
        );
        assert!(
            env_lld_cc
                .iter()
                .any(|(k, v)| k == ENV_LOCAL_DTLTO_REAL_CC && v == "gcc")
        );

        // 4. `@rsp` file containing `-C linker=clang` is expanded and rewritten cleanly.
        let rsp_path = cwd.join("rustc.rsp");
        fs::write(&rsp_path, "src/main.rs\n-C\nlinker=clang\n").unwrap();
        let (args_rsp, env_rsp) =
            bridge.prepare_rustc_invocation(&[format!("@{}", rsp_path.display())], &cwd);
        assert_eq!(
            args_rsp,
            vec![
                "src/main.rs",
                "-C",
                &format!("linker={}", expected_cc_shim.display()),
            ]
        );
        assert!(
            env_rsp
                .iter()
                .any(|(k, v)| k == ENV_LOCAL_DTLTO_REAL_CC && v == "clang")
        );
        assert!(
            !env_rsp
                .iter()
                .any(|(k, _)| k.contains("AUTH") || k.contains("TOKEN"))
        );

        // 5. Verify cc shim prepends `-B<shim_dir>` and appends `-fuse-ld=lld`.
        let cc_args = build_cc_shim_args(&bridge.shim_dir, &["-m64".into(), "a.o".into()]);
        assert_eq!(
            cc_args,
            vec![
                format!("-B{}", bridge.shim_dir.display()),
                "-m64".to_string(),
                "a.o".to_string(),
                "-fuse-ld=lld".to_string(),
            ]
        );
        let _ = ThinLtoLeaderMode::Local;
    }

    #[test]
    fn bwrap_args_mount_canonical_dtlto_and_skip_virtual_and_file_roots() {
        let stage_dir = Path::new("/home/dev/.cache/shardc/client/stage_tmp/stage-1/dtlto");
        let cwd = Path::new("/home/dev/project");
        let rust_lld = Path::new("/toolchain/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld");

        let root_entries = vec![
            HostRootEntry {
                name: OsString::from(".dockerenv"),
                kind: RootEntryKind::Other,
            },
            HostRootEntry {
                name: OsString::from("__shardc__"),
                kind: RootEntryKind::Dir,
            },
            HostRootEntry {
                name: OsString::from("afs"),
                kind: RootEntryKind::Dir,
            },
            HostRootEntry {
                name: OsString::from("bin"),
                kind: RootEntryKind::Symlink(PathBuf::from("usr/bin")),
            },
            HostRootEntry {
                name: OsString::from("boot"),
                kind: RootEntryKind::Dir,
            },
            HostRootEntry {
                name: OsString::from("dev"),
                kind: RootEntryKind::Dir,
            },
            HostRootEntry {
                name: OsString::from("home"),
                kind: RootEntryKind::Dir,
            },
            HostRootEntry {
                name: OsString::from("lost+found"),
                kind: RootEntryKind::Dir,
            },
            HostRootEntry {
                name: OsString::from("proc"),
                kind: RootEntryKind::Dir,
            },
            HostRootEntry {
                name: OsString::from("swapfile"),
                kind: RootEntryKind::Other,
            },
            HostRootEntry {
                name: OsString::from("sys"),
                kind: RootEntryKind::Dir,
            },
            HostRootEntry {
                name: OsString::from("usr"),
                kind: RootEntryKind::Dir,
            },
        ];

        // 1. Without `-flavor gnu` prefix: prepends `-flavor gnu`.
        let args_no_flavor = build_bwrap_rust_lld_args(
            stage_dir,
            cwd,
            &root_entries,
            rust_lld,
            &["/__shardc__/dtlto/abcd.bc".into(), "-o".into(), "out".into()],
        );
        let strs: Vec<String> = args_no_flavor
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();

        assert!(!strs.contains(&"/.dockerenv".to_string()));
        assert!(!strs.contains(&"/swapfile".to_string()));
        assert!(!strs.contains(&"/sys".to_string()));
        assert!(!strs.contains(&"/lost+found".to_string()));
        assert!(!strs.contains(&"/boot".to_string()));
        assert!(!strs.contains(&"/afs".to_string()));
        // Virtual /proc and /dev appear only as --proc /proc and --dev /dev (never --bind-try).
        assert!(!strs.windows(2).any(|w| w == ["--bind-try", "/proc"]));
        assert!(!strs.windows(2).any(|w| w == ["--bind-try", "/dev"]));
        assert!(!strs.windows(2).any(|w| w == ["--bind-try", "/__shardc__"]));
        assert!(strs.windows(3).any(|w| w == ["--symlink", "usr/bin", "/bin"]));
        assert!(strs.windows(3).any(|w| w == ["--bind-try", "/home", "/home"]));
        assert!(strs.windows(3).any(|w| w == ["--bind-try", "/usr", "/usr"]));
        assert!(strs.windows(3).any(|w| {
            w == [
                "--ro-bind",
                &stage_dir.display().to_string(),
                "/__shardc__/dtlto",
            ]
        }));
        let sep_idx = strs.iter().position(|s| s == "--").unwrap();
        assert_eq!(
            &strs[sep_idx + 1..],
            &[
                rust_lld.display().to_string(),
                "-flavor".to_string(),
                "gnu".to_string(),
                "/__shardc__/dtlto/abcd.bc".to_string(),
                "-o".to_string(),
                "out".to_string(),
            ]
        );

        // 2. With `-flavor gnu` already present: does NOT duplicate `-flavor gnu`.
        let args_with_flavor = build_bwrap_rust_lld_args(
            stage_dir,
            cwd,
            &root_entries,
            rust_lld,
            &[
                "-flavor".into(),
                "gnu".into(),
                "/__shardc__/dtlto/abcd.bc".into(),
            ],
        );
        let strs2: Vec<String> = args_with_flavor
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        let sep_idx2 = strs2.iter().position(|s| s == "--").unwrap();
        assert_eq!(
            &strs2[sep_idx2 + 1..],
            &[
                rust_lld.display().to_string(),
                "-flavor".to_string(),
                "gnu".to_string(),
                "/__shardc__/dtlto/abcd.bc".to_string(),
            ]
        );
    }

    #[test]
    fn parse_local_dist_file_handles_relative_and_absolute_paths_with_confinement() {
        let tmp = tempfile::tempdir().unwrap();
        let host_cwd = tmp.path().join("workspace");
        let emit_dir = host_cwd.join("target/release/deps");
        let stage_dir = tmp.path().join("stage_dtlto");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();

        let primary_bytes = b"BC\xc0\xdeprimary-bitcode";
        let import_small = b"BC\xc0\xdeimp-small";
        let import_heavy = b"BC\xc0\xdeimp-heavy-payload-larger";
        let primary_digest = blake3::hash(primary_bytes).to_hex().to_string();
        let small_digest = blake3::hash(import_small).to_hex().to_string();
        let heavy_digest = blake3::hash(import_heavy).to_hex().to_string();

        fs::write(stage_dir.join(format!("{primary_digest}.bc")), primary_bytes).unwrap();
        fs::write(stage_dir.join(format!("{small_digest}.bc")), import_small).unwrap();
        fs::write(stage_dir.join(format!("{heavy_digest}.bc")), import_heavy).unwrap();

        let idx_rel_to_cwd = "target/release/deps/app.0.rcgu.o.thinlto.bc";
        let idx_bytes = b"BC\xc0\xdeindex-bc";
        let idx_digest = blake3::hash(idx_bytes).to_hex().to_string();
        fs::write(host_cwd.join(idx_rel_to_cwd), idx_bytes).unwrap();

        let dist_rel_to_cwd = "target/release/deps/app.dist-file.json";
        let out_rel_to_cwd = "target/release/deps/app.0.rcgu.o";
        let valid_json = serde_json::json!({
            "common": {
                "args": ["/__shardc__/dtlto-clang", "-c", "-O2", "--target=x86_64-unknown-linux-gnu"],
                "inputs": []
            },
            "jobs": [{
                "args": [
                    format!("/__shardc__/dtlto/{primary_digest}.bc"),
                    format!("-fthinlto-index={idx_rel_to_cwd}"),
                    "-o",
                    out_rel_to_cwd
                ],
                "inputs": [
                    format!("/__shardc__/dtlto/{primary_digest}.bc"),
                    idx_rel_to_cwd,
                    format!("/__shardc__/dtlto/{small_digest}.bc"),
                    format!("/__shardc__/dtlto/{heavy_digest}.bc"),
                ],
                "outputs": [out_rel_to_cwd]
            }]
        });
        fs::write(
            host_cwd.join(dist_rel_to_cwd),
            serde_json::to_vec(&valid_json).unwrap(),
        )
        .unwrap();

        let empty_staged = HashMap::new();
        let emit_dir_slot = Mutex::new(None);
        let tracked = Mutex::new(HashSet::new());
        let parsed = parse_local_dist_file(
            dist_rel_to_cwd,
            &host_cwd,
            &stage_dir,
            "x86_64-unknown-linux-gnu",
            22,
            &empty_staged,
            &emit_dir_slot,
            &tracked,
        )
        .expect("relative paths against host_cwd must resolve into emit_dir");

        assert_eq!(
            emit_dir_slot.lock().unwrap().as_ref(),
            Some(&parsed.emit_dir_canon)
        );

        assert_eq!(parsed.job_out_rels, vec![PathBuf::from("app.0.rcgu.o")]);
        assert_eq!(parsed.submit.jobs.len(), 1);
        assert_eq!(
            parsed.submit.jobs[0].primary_bc_raw_size,
            primary_bytes.len() as u64
        );
        assert_eq!(parsed.submit.jobs[0].index_bc_digest, idx_digest);
        assert_eq!(parsed.submit.jobs[0].cluster_affinity_digest, heavy_digest);
        let tracked_guard = tracked.lock().unwrap();
        assert!(tracked_guard.contains(Path::new("app.dist-file.json")));
        assert!(tracked_guard.contains(Path::new("app.0.rcgu.o")));
        assert!(tracked_guard.contains(Path::new("app.0.rcgu.o.thinlto.bc")));
        assert!(tracked_guard.contains(Path::new("app.0.rcgu.o.thinlto.bc.imports")));
        drop(tracked_guard);

        // Reject `..` escape in `-o` even when it would land back inside emit_dir.
        let escape_json = serde_json::json!({
            "common": {
                "args": ["/__shardc__/dtlto-clang", "-c", "-O2"],
                "inputs": []
            },
            "jobs": [{
                "args": [
                    format!("/__shardc__/dtlto/{primary_digest}.bc"),
                    format!("-fthinlto-index={idx_rel_to_cwd}"),
                    "-o",
                    "target/release/deps/../outside.o"
                ],
                "inputs": [
                    format!("/__shardc__/dtlto/{primary_digest}.bc"),
                    idx_rel_to_cwd
                ],
                "outputs": ["target/release/deps/../outside.o"]
            }]
        });
        fs::write(
            host_cwd.join(dist_rel_to_cwd),
            serde_json::to_vec(&escape_json).unwrap(),
        )
        .unwrap();
        let err_emit_dir_slot = Mutex::new(None);
        let err_tracked = Mutex::new(HashSet::new());
        let err = parse_local_dist_file(
            dist_rel_to_cwd,
            &host_cwd,
            &stage_dir,
            "x86_64-unknown-linux-gnu",
            22,
            &empty_staged,
            &err_emit_dir_slot,
            &err_tracked,
        )
        .unwrap_err();
        assert!(err.contains("disallowed") || err.contains("escapes"), "{err}");
        assert!(
            err_emit_dir_slot.lock().unwrap().is_some(),
            "emit_dir_canon_slot must be populated before later validation errors"
        );
        assert!(
            err_tracked.lock().unwrap().contains(Path::new("app.dist-file.json")),
            "dist_rel must be tracked so cleanup can unlink it on early parse error"
        );

        // Reject primary outside `/__shardc__/dtlto`.
        let bad_primary_json = serde_json::json!({
            "common": {
                "args": ["/__shardc__/dtlto-clang", "-c", "-O2"],
                "inputs": []
            },
            "jobs": [{
                "args": [
                    "/etc/passwd",
                    format!("-fthinlto-index={idx_rel_to_cwd}"),
                    "-o",
                    out_rel_to_cwd
                ],
                "inputs": [
                    "/etc/passwd",
                    idx_rel_to_cwd
                ],
                "outputs": [out_rel_to_cwd]
            }]
        });
        fs::write(
            host_cwd.join(dist_rel_to_cwd),
            serde_json::to_vec(&bad_primary_json).unwrap(),
        )
        .unwrap();
        let err_prim = parse_local_dist_file(
            dist_rel_to_cwd,
            &host_cwd,
            &stage_dir,
            "x86_64-unknown-linux-gnu",
            22,
            &empty_staged,
            &Mutex::new(None),
            &Mutex::new(HashSet::new()),
        )
        .unwrap_err();
        assert!(err_prim.contains("/__shardc__/dtlto"), "{err_prim}");
    }

    #[tokio::test]
    async fn streaming_o_materializer_verifies_blake3_size_and_elf_header() {
        let tmp = tempfile::tempdir().unwrap();
        let emit_dir = fs::canonicalize(tmp.path()).unwrap();

        // 1. Valid ELF64 ET_REL object > 512 KiB (proves no 512 KiB inline cap).
        let big_elf = make_minimal_elf64_le_rel(&vec![0xABu8; 700 * 1024]);
        let big_digest = blake3::hash(&big_elf).to_hex().to_string();
        let big_zstd = zstd::bulk::compress(&big_elf, 1).unwrap();

        let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>(8);
        tokio::spawn(async move {
            for chunk in big_zstd.chunks(32 * 1024) {
                tx.send(Some(chunk.to_vec())).await.unwrap();
            }
            tx.send(None).await.unwrap();
        });

        let out_rel = PathBuf::from("big.rcgu.o");
        let emit_c = emit_dir.clone();
        let out_rel_c = out_rel.clone();
        let big_digest_c = big_digest.clone();
        let big_len = big_elf.len() as u64;
        tokio::task::spawn_blocking(move || {
            materialize_zstd_reader_to_confined_file(
                ChannelReader::new(rx),
                big_len,
                &big_digest_c,
                "x86_64-unknown-linux-gnu",
                &emit_c,
                &out_rel_c,
            )
        })
        .await
        .unwrap()
        .expect("streaming >512 KiB valid ET_REL must succeed");
        assert_eq!(fs::read(emit_dir.join(&out_rel)).unwrap(), big_elf);

        // 2. BLAKE3 mismatch rejection.
        let zstd_again = zstd::bulk::compress(&big_elf, 1).unwrap();
        let wrong_digest = "0".repeat(64);
        let err_digest = materialize_zstd_reader_to_confined_file(
            std::io::Cursor::new(zstd_again),
            big_len,
            &wrong_digest,
            "x86_64-unknown-linux-gnu",
            &emit_dir,
            Path::new("bad_digest.o"),
        )
        .unwrap_err();
        assert!(err_digest.contains("digest mismatch"), "{err_digest}");
        assert!(!emit_dir.join("bad_digest.o").exists());

        // 3. Size mismatch rejection.
        let zstd_size = zstd::bulk::compress(&big_elf, 1).unwrap();
        let err_size = materialize_zstd_reader_to_confined_file(
            std::io::Cursor::new(zstd_size),
            big_len + 1,
            &big_digest,
            "x86_64-unknown-linux-gnu",
            &emit_dir,
            Path::new("bad_size.o"),
        )
        .unwrap_err();
        assert!(err_size.contains("size mismatch"), "{err_size}");
        assert!(!emit_dir.join("bad_size.o").exists());

        // 4. Non-ET_REL ELF rejection (e.g. ET_EXEC = 2).
        let mut non_rel = make_minimal_elf64_le_rel(b"not-relocatable");
        non_rel[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        let non_rel_digest = blake3::hash(&non_rel).to_hex().to_string();
        let non_rel_zstd = zstd::bulk::compress(&non_rel, 1).unwrap();
        let err_hdr = materialize_zstd_reader_to_confined_file(
            std::io::Cursor::new(non_rel_zstd),
            non_rel.len() as u64,
            &non_rel_digest,
            "x86_64-unknown-linux-gnu",
            &emit_dir,
            Path::new("non_rel.o"),
        )
        .unwrap_err();
        assert!(err_hdr.contains("not a valid object"), "{err_hdr}");
        assert!(!emit_dir.join("non_rel.o").exists());
    }

    #[test]
    fn local_dtlto_obj_cache_miss_put_hit_disabled_and_lru_eviction() {
        let tmp = tempfile::tempdir().unwrap();
        let rlib_cache_dir = tmp.path().join("client_cache");
        let emit_dir = fs::canonicalize(tmp.path().join("emit")).unwrap_or_else(|_| {
            fs::create_dir_all(tmp.path().join("emit")).unwrap();
            fs::canonicalize(tmp.path().join("emit")).unwrap()
        });

        let obj1 = make_minimal_elf64_le_rel(&vec![0x11u8; 4096]);
        let obj2 = make_minimal_elf64_le_rel(&vec![0x22u8; 4096]);
        let obj3 = make_minimal_elf64_le_rel(&vec![0x33u8; 4096]);
        let k1 = blake3::hash(b"key-1").to_hex().to_string();
        let k2 = blake3::hash(b"key-2").to_hex().to_string();
        let k3 = blake3::hash(b"key-3").to_hex().to_string();

        // Cap enough for 2 objects (~8320 bytes), less than 3 objects (~12480 bytes).
        let obj_len = obj1.len() as u64;
        let max_bytes = obj_len * 2 + 128;
        let cache = LocalDtltoObjCache::open(&rlib_cache_dir, max_bytes);
        assert!(cache.is_enabled());

        // 1. Cold miss.
        let out1_rel = Path::new("j1.o");
        assert!(!cache.try_materialize_hit(&k1, &emit_dir, out1_rel, "x86_64-unknown-linux-gnu"));
        assert!(!emit_dir.join(out1_rel).exists());

        // 2. Put obj1, then remove emit output and hit -> byte-identical materialized .o (hardlinked).
        fs::write(emit_dir.join(out1_rel), &obj1).unwrap();
        assert!(cache.put_from_confined_output(&emit_dir, out1_rel, &k1));
        fs::remove_file(emit_dir.join(out1_rel)).unwrap();

        assert!(cache.try_materialize_hit(&k1, &emit_dir, out1_rel, "x86_64-unknown-linux-gnu"));
        assert_eq!(fs::read(emit_dir.join(out1_rel)).unwrap(), obj1);

        // 3. Disabled cache (max_bytes == 0) always misses and does not store.
        let disabled = LocalDtltoObjCache::open(&rlib_cache_dir, 0);
        assert!(!disabled.is_enabled());
        assert!(!disabled.put_from_confined_output(&emit_dir, out1_rel, &k2));
        fs::remove_file(emit_dir.join(out1_rel)).unwrap();
        assert!(!disabled.try_materialize_hit(&k1, &emit_dir, out1_rel, "x86_64-unknown-linux-gnu"));

        // 4. Insert obj2 and obj3, make k1 oldest and k2 middle and k3 newest, then evict -> k1 & k2 evicted down to <= 85%.
        let out2_rel = Path::new("j2.o");
        let out3_rel = Path::new("j3.o");
        fs::write(emit_dir.join(out2_rel), &obj2).unwrap();
        fs::write(emit_dir.join(out3_rel), &obj3).unwrap();
        assert!(cache.put_from_confined_output(&emit_dir, out2_rel, &k2));
        assert!(cache.put_from_confined_output(&emit_dir, out3_rel, &k3));

        // Set explicit decreasing ages via utimensat so mtime order is strictly k1 < k2 < k3.
        let set_age = |path: &Path, secs_ago: libc::time_t| {
            let f = OpenOptions::new().read(true).open(path).unwrap();
            let mut tv: [libc::timespec; 2] = unsafe { std::mem::zeroed() };
            let now = unsafe { libc::time(std::ptr::null_mut()) };
            tv[0].tv_sec = now - secs_ago;
            tv[1].tv_sec = now - secs_ago;
            let rc = unsafe { libc::futimens(f.as_raw_fd(), tv.as_ptr()) };
            assert_eq!(rc, 0, "futimens failed: {}", std::io::Error::last_os_error());
        };
        let p1 = cache.objects_dir.join(&k1[0..2]).join(format!("{k1}.o"));
        let p2 = cache.objects_dir.join(&k2[0..2]).join(format!("{k2}.o"));
        let p3 = cache.objects_dir.join(&k3[0..2]).join(format!("{k3}.o"));
        set_age(&p1, 300);
        set_age(&p2, 200);
        set_age(&p3, 10);

        // Aged .tmp.* (>1h) must be swept during eviction while fresh .tmp.* is preserved.
        let stale_tmp = cache.objects_dir.join(&k3[0..2]).join(".tmp.obj.stale");
        let fresh_tmp = cache.objects_dir.join(&k3[0..2]).join(".tmp.obj.fresh");
        fs::write(&stale_tmp, b"stale").unwrap();
        fs::write(&fresh_tmp, b"fresh").unwrap();
        set_age(&stale_tmp, 7200);
        set_age(&fresh_tmp, 10);

        cache.evict_if_needed();

        assert!(!p1.exists(), "oldest entry k1 must be evicted");
        assert!(!p2.exists(), "second oldest entry k2 must be evicted to reach 85% target");
        assert!(p3.exists(), "newest entry k3 must remain");
        assert!(!stale_tmp.exists(), "aged .tmp.* entry must be swept");
        assert!(fresh_tmp.exists(), "fresh .tmp.* entry must be preserved");
    }

    #[test]
    fn resolve_local_dtlto_obj_cache_max_bytes_from_str_parses_default_zero_custom_and_invalid() {
        assert_eq!(
            resolve_local_dtlto_obj_cache_max_bytes_from_str(None),
            DEFAULT_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES
        );
        assert_eq!(
            resolve_local_dtlto_obj_cache_max_bytes_from_str(Some("0")),
            0
        );
        assert_eq!(
            resolve_local_dtlto_obj_cache_max_bytes_from_str(Some(" 1048576 ")),
            1048576
        );
        assert_eq!(
            resolve_local_dtlto_obj_cache_max_bytes_from_str(Some("not-a-number")),
            DEFAULT_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES
        );
        assert_eq!(
            resolve_local_dtlto_obj_cache_max_bytes_from_str(Some("-5")),
            DEFAULT_LOCAL_DTLTO_OBJ_CACHE_MAX_BYTES
        );
    }

    #[test]
    fn local_dtlto_obj_cache_batch_hardening_stale_readonly_corrupt_self_heal_and_mtime_touch() {
        let tmp = tempfile::tempdir().unwrap();
        let rlib_cache_dir = tmp.path().join("client_cache");
        let emit_dir_raw = tmp.path().join("emit");
        fs::create_dir_all(&emit_dir_raw).unwrap();
        let emit_dir = fs::canonicalize(&emit_dir_raw).unwrap();

        let cache = LocalDtltoObjCache::open(&rlib_cache_dir, 64 * 1024 * 1024);

        let obj0 = make_minimal_elf64_le_rel(b"obj-0-payload");
        let obj1 = make_minimal_elf64_le_rel(b"obj-1-payload");
        let k0 = blake3::hash(b"batch-k0").to_hex().to_string();
        let k1 = blake3::hash(b"batch-k1").to_hex().to_string();
        let k2 = blake3::hash(b"batch-k2").to_hex().to_string();

        // Seed k0 and k1 into cache.
        fs::write(emit_dir.join("seed0.o"), &obj0).unwrap();
        fs::write(emit_dir.join("seed1.o"), &obj1).unwrap();
        assert!(cache.put_from_confined_output(&emit_dir, Path::new("seed0.o"), &k0));
        assert!(cache.put_from_confined_output(&emit_dir, Path::new("seed1.o"), &k1));

        // 1. All-hit, including overwriting a stale 0o444 file at out_rel[0].
        let out_rels = vec![
            PathBuf::from("out0.o"),
            PathBuf::from("out1.o"),
        ];
        fs::write(emit_dir.join("out0.o"), b"stale-readonly-bytes").unwrap();
        fs::set_permissions(emit_dir.join("out0.o"), fs::Permissions::from_mode(0o444)).unwrap();

        // Age k0 > 60s so hit refreshes its mtime via futimens; keep k1 fresh.
        let p0 = cache.objects_dir.join(&k0[0..2]).join(format!("{k0}.o"));
        let f0 = OpenOptions::new().read(true).open(&p0).unwrap();
        let mut tv: [libc::timespec; 2] = unsafe { std::mem::zeroed() };
        let now = unsafe { libc::time(std::ptr::null_mut()) };
        tv[0].tv_sec = now - 120;
        tv[1].tv_sec = now - 120;
        assert_eq!(unsafe { libc::futimens(f0.as_raw_fd(), tv.as_ptr()) }, 0);
        drop(f0);

        let (hits, missed) = cache.lookup_and_materialize_batch(
            &[k0.clone(), k1.clone()],
            &emit_dir,
            &out_rels,
            "x86_64-unknown-linux-gnu",
        );
        assert_eq!(hits, 2);
        assert!(missed.is_empty());
        assert_eq!(fs::read(emit_dir.join("out0.o")).unwrap(), obj0);
        assert_eq!(fs::read(emit_dir.join("out1.o")).unwrap(), obj1);
        let refreshed_mtime = fs::metadata(&p0).unwrap().modified().unwrap();
        assert!(
            refreshed_mtime.elapsed().unwrap_or(Duration::ZERO) < Duration::from_secs(10),
            "hit on >60s old cached .o must refresh mtime"
        );

        // 2. Corrupt/non-ELF cached entry at k1 is rejected, self-healed (unlinked), and treated as miss.
        let p1 = cache.objects_dir.join(&k1[0..2]).join(format!("{k1}.o"));
        fs::set_permissions(&p1, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&p1, b"not-an-elf-object").unwrap();
        fs::remove_file(emit_dir.join("out1.o")).unwrap();

        let out_rels_3 = vec![
            PathBuf::from("out0.o"),
            PathBuf::from("out1.o"),
            PathBuf::from("out2.o"),
        ];
        let (hits_partial, missed_partial) = cache.lookup_and_materialize_batch(
            &[k0.clone(), k1.clone(), k2.clone()],
            &emit_dir,
            &out_rels_3,
            "x86_64-unknown-linux-gnu",
        );
        assert_eq!(hits_partial, 1);
        assert_eq!(missed_partial, vec![1, 2]);
        assert!(!p1.exists(), "corrupt cached .o must be unlinked (self-healed)");
        assert!(!emit_dir.join("out1.o").exists());

        // 3. All-miss batch.
        let (hits_none, missed_all) = cache.lookup_and_materialize_batch(
            &[k1, k2],
            &emit_dir,
            &[PathBuf::from("m1.o"), PathBuf::from("m2.o")],
            "x86_64-unknown-linux-gnu",
        );
        assert_eq!(hits_none, 0);
        assert_eq!(missed_all, vec![0, 1]);
    }

    #[test]
    fn build_filtered_dtlto_submit_excludes_hit_jobs_and_unreferenced_inputs() {
        let d = |c: char| std::iter::repeat_n(c, 64).collect::<String>();
        let d_shared = d('a');
        let d_hit_only_prim = d('b');
        let d_hit_only_idx = d('c');
        let d_hit_only_imp = d('d');
        let d_m0_prim = d('e');
        let d_m0_idx = d('f');
        let d_m2_prim = d('1');
        let d_m2_idx = d('2');
        let d_m2_imp = d('3');

        let make_job = |job_index: u32, p: &str, idx: &str, imps: Vec<&str>| ThinLtoJobSpec {
            job_index,
            primary_bc_name: format!("p{job_index}.bc"),
            primary_bc_digest: p.to_string(),
            index_bc_name: format!("{idx}.thinlto.bc"),
            index_bc_digest: idx.to_string(),
            imports: imps
                .into_iter()
                .enumerate()
                .map(|(i, dg)| ThinLtoImportInput {
                    name: format!("imp{i}.bc"),
                    digest: dg.to_string(),
                })
                .collect(),
            primary_bc_raw_size: 128,
            cluster_affinity_digest: String::new(),
            dwo_file_name: String::new(),
            canonical_index_digest: String::new(),
        };

        let mut input_sizes = vec![
            DtltoInputSize { digest: d_shared.clone(), raw_size: 10 },
            DtltoInputSize { digest: d_hit_only_prim.clone(), raw_size: 20 },
            DtltoInputSize { digest: d_hit_only_idx.clone(), raw_size: 30 },
            DtltoInputSize { digest: d_hit_only_imp.clone(), raw_size: 40 },
            DtltoInputSize { digest: d_m0_prim.clone(), raw_size: 50 },
            DtltoInputSize { digest: d_m0_idx.clone(), raw_size: 60 },
            DtltoInputSize { digest: d_m2_prim.clone(), raw_size: 70 },
            DtltoInputSize { digest: d_m2_idx.clone(), raw_size: 80 },
            DtltoInputSize { digest: d_m2_imp.clone(), raw_size: 90 },
        ];
        input_sizes.sort_by(|a, b| a.digest.cmp(&b.digest));

        let full = ClientDtltoSubmit {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            common_backend_args: vec!["-O2".to_string()],
            jobs: vec![
                make_job(0, &d_m0_prim, &d_m0_idx, vec![&d_shared]),
                make_job(1, &d_hit_only_prim, &d_hit_only_idx, vec![&d_hit_only_imp, &d_shared]),
                make_job(2, &d_m2_prim, &d_m2_idx, vec![&d_m2_imp]),
            ],
            input_sizes,
        };

        // Job 1 hit locally; jobs 0 and 2 missed.
        let filtered = build_filtered_dtlto_submit(&full, &[0, 2]);
        assert_eq!(filtered.jobs.len(), 2);
        assert_eq!(filtered.jobs[0].job_index, 0);
        assert_eq!(filtered.jobs[0].primary_bc_digest, d_m0_prim);
        assert_eq!(filtered.jobs[1].job_index, 1);
        assert_eq!(filtered.jobs[1].primary_bc_digest, d_m2_prim);

        let mut expected_digests = vec![
            d_shared, d_m0_prim, d_m0_idx, d_m2_prim, d_m2_idx, d_m2_imp,
        ];
        expected_digests.sort();
        let actual_digests: Vec<String> = filtered
            .input_sizes
            .iter()
            .map(|e| e.digest.clone())
            .collect();
        assert_eq!(actual_digests, expected_digests);
    }

    #[tokio::test]
    async fn distribute_partial_hit_remaps_orig_indices_local_fallback_and_telemetry() {
        use std::pin::Pin;
        use tonic::transport::Server;
        use crate::proto::client_dtlto_service_server::{
            ClientDtltoService, ClientDtltoServiceServer,
        };
        use crate::proto::ClientDtltoBatchPlan;

        struct MockRemoteCoord {
            recorded_submit: Arc<Mutex<Option<ClientDtltoSubmit>>>,
            remote_obj_bytes: Vec<u8>,
        }

        #[tonic::async_trait]
        impl ClientDtltoService for MockRemoteCoord {
            type RunClientDtltoBatchStream = Pin<
                Box<
                    dyn tokio_stream::Stream<Item = Result<CoordinatorToClientDtlto, tonic::Status>>
                        + Send,
                >,
            >;

            async fn run_client_dtlto_batch(
                &self,
                request: tonic::Request<tonic::Streaming<ClientDtltoToCoordinator>>,
            ) -> Result<tonic::Response<Self::RunClientDtltoBatchStream>, tonic::Status> {
                let mut inbound = request.into_inner();
                let first = inbound.message().await?.ok_or_else(|| {
                    tonic::Status::invalid_argument("missing ClientDtltoSubmit")
                })?;
                let submit = match first.msg {
                    Some(client_dtlto_to_coordinator::Msg::Submit(s)) => s,
                    _ => return Err(tonic::Status::invalid_argument("expected Submit")),
                };
                *self.recorded_submit.lock().unwrap() = Some(submit);

                let obj_digest = blake3::hash(&self.remote_obj_bytes).to_hex().to_string();
                let obj_zstd = zstd::bulk::compress(&self.remote_obj_bytes, 1).unwrap();
                let batch_id = "cdtlto-mock-1".to_string();
                let msgs = vec![
                    Ok(CoordinatorToClientDtlto {
                        msg: Some(coordinator_to_client_dtlto::Msg::BatchPlan(
                            ClientDtltoBatchPlan {
                                batch_id: batch_id.clone(),
                                rejected_reason: String::new(),
                                upload_items: Vec::new(),
                                cache_hit_count: 1,
                                miss_job_count: 1,
                            },
                        )),
                    }),
                    // Filtered job 0 -> orig job 0 (remote inline .o).
                    Ok(CoordinatorToClientDtlto {
                        msg: Some(coordinator_to_client_dtlto::Msg::JobResult(
                            ClientDtltoJobResult {
                                batch_id: batch_id.clone(),
                                job_index: 0,
                                compile_locally: false,
                                obj_digest,
                                obj_raw_size: self.remote_obj_bytes.len() as u64,
                                obj_zstd_inline: obj_zstd,
                                obj_presigned_get_url: String::new(),
                                error: String::new(),
                                from_cache: true,
                            },
                        )),
                    }),
                    // Filtered job 1 -> orig job 2 (compile_locally fallback).
                    Ok(CoordinatorToClientDtlto {
                        msg: Some(coordinator_to_client_dtlto::Msg::JobResult(
                            ClientDtltoJobResult {
                                batch_id,
                                job_index: 1,
                                compile_locally: true,
                                obj_digest: String::new(),
                                obj_raw_size: 0,
                                obj_zstd_inline: Vec::new(),
                                obj_presigned_get_url: String::new(),
                                error: String::new(),
                                from_cache: false,
                            },
                        )),
                    }),
                ];
                Ok(tonic::Response::new(Box::pin(tokio_stream::iter(msgs))))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let host_cwd = tmp.path().join("ws");
        let emit_dir = host_cwd.join("target/release/deps");
        let stage_dir = tmp.path().join("stage");
        let stage_tmp_dir = tmp.path().join("stage_tmp");
        let rlib_cache_dir = tmp.path().join("cache");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        fs::create_dir_all(&stage_tmp_dir).unwrap();

        let obj_local_hit = make_minimal_elf64_le_rel(b"local-cache-hit-j1");
        let obj_remote_hit = make_minimal_elf64_le_rel(b"remote-inline-hit-j0");
        let obj_local_cc = make_minimal_elf64_le_rel(b"local-bwrap-fallback-j2");

        // Create fake bwrap script that writes `obj_local_cc` to `-o <path>` and exits 0.
        let fake_cc_out_src = tmp.path().join("fake_cc.o");
        fs::write(&fake_cc_out_src, &obj_local_cc).unwrap();
        let fake_bwrap = tmp.path().join("fake-bwrap.sh");
        fs::write(
            &fake_bwrap,
            format!(
                "#!/bin/sh\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n  prev=\"$a\"\ndone\ncp \"{}\" \"$out\"\n",
                fake_cc_out_src.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_bwrap, fs::Permissions::from_mode(0o755)).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded_submit = Arc::new(Mutex::new(None));
        let svc = MockRemoteCoord {
            recorded_submit: Arc::clone(&recorded_submit),
            remote_obj_bytes: obj_remote_hit.clone(),
        };
        let srv_handle = tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let _ = Server::builder()
                .add_service(ClientDtltoServiceServer::new(svc))
                .serve_with_incoming(incoming)
                .await;
        });

        let mut staged_bc_digests = HashMap::new();
        let mut jobs_json = Vec::new();
        let mut job_specs_for_key = Vec::new();
        for idx in 0..3usize {
            let mut bc = b"BC\xc0\xdeprimary-".to_vec();
            bc.extend_from_slice(idx.to_string().as_bytes());
            let d_bc = blake3::hash(&bc).to_hex().to_string();
            let bc_name = format!("{d_bc}.bc");
            fs::write(stage_dir.join(&bc_name), &bc).unwrap();
            staged_bc_digests.insert(bc_name.clone(), (d_bc.clone(), bc.len() as u64));

            let mut idx_bytes = b"BC\xc0\xdeindex-".to_vec();
            idx_bytes.extend_from_slice(idx.to_string().as_bytes());
            let d_idx = blake3::hash(&idx_bytes).to_hex().to_string();
            let idx_rel = format!("target/release/deps/j{idx}.thinlto.bc");
            fs::write(host_cwd.join(&idx_rel), &idx_bytes).unwrap();

            let out_rel = format!("target/release/deps/j{idx}.o");
            jobs_json.push(serde_json::json!({
                "args": [
                    format!("/__shardc__/dtlto/{bc_name}"),
                    format!("-fthinlto-index={idx_rel}"),
                    "-o",
                    out_rel,
                ],
                "inputs": [
                    format!("/__shardc__/dtlto/{bc_name}"),
                    idx_rel,
                ],
                "outputs": [out_rel],
            }));
            job_specs_for_key.push(ThinLtoJobSpec {
                job_index: idx as u32,
                primary_bc_name: bc_name,
                primary_bc_digest: d_bc,
                index_bc_name: format!("{d_idx}.thinlto.bc"),
                index_bc_digest: d_idx,
                imports: Vec::new(),
                primary_bc_raw_size: bc.len() as u64,
                cluster_affinity_digest: String::new(),
                dwo_file_name: String::new(),
                canonical_index_digest: String::new(),
            });
        }
        let dist_rel = "target/release/deps/app.dist-file.json";
        let dist_json = serde_json::json!({
            "common": {
                "args": ["/__shardc__/dtlto-clang", "-c", "-O2", "--target=x86_64-unknown-linux-gnu"],
                "inputs": []
            },
            "jobs": jobs_json,
        });
        fs::write(host_cwd.join(dist_rel), serde_json::to_vec(&dist_json).unwrap()).unwrap();

        let validated_common_args = vec![
            "-O2".to_string(),
            "--target=x86_64-unknown-linux-gnu".to_string(),
        ];
        // Pre-seed job 1 into LocalDtltoObjCache.
        let obj_cache = LocalDtltoObjCache::open(&rlib_cache_dir, 64 * 1024 * 1024);
        let k1 = compute_dtlto_object_cache_key(
            "local",
            22,
            "x86_64-unknown-linux-gnu",
            &validated_common_args,
            &job_specs_for_key[1],
        )
        .unwrap();
        let emit_canon = fs::canonicalize(&emit_dir).unwrap();
        fs::write(emit_canon.join("seed1.o"), &obj_local_hit).unwrap();
        assert!(obj_cache.put_from_confined_output(&emit_canon, Path::new("seed1.o"), &k1));
        fs::remove_file(emit_canon.join("seed1.o")).unwrap();

        let mut config = Config::default();
        config.client.coordinator_url = format!("http://{addr}");
        let session_cfg = LocalDtltoSessionConfig {
            config,
            prereqs: LocalDtltoPrereqs {
                rust_lld_bin: PathBuf::from("/unused/rust-lld"),
                bwrap_bin: fake_bwrap.clone(),
                local_clang_bin: Some(PathBuf::from("/unused/clang")),
            },
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_major: 22,
            precomputed_rlib_digests: HashMap::new(),
            rlib_cache_dir: rlib_cache_dir.clone(),
        };

        let shared = SharedBridgeState::new();
        *shared.host_cwd.lock().unwrap() = Some(host_cwd);
        *shared.staged_bc_digests.lock().unwrap() = staged_bc_digests;
        let http_client = reqwest::Client::new();

        run_local_dtlto_distribute_inner_with_cache_max_bytes(
            dist_rel,
            &session_cfg,
            &stage_dir,
            &stage_tmp_dir,
            &http_client,
            &shared,
            64 * 1024 * 1024,
        )
        .await
        .expect("partial-hit distribute must succeed");
        srv_handle.abort();

        // 1. Mock coordinator saw only jobs 0 and 2 renumbered 0, 1.
        let sent = recorded_submit.lock().unwrap().clone().unwrap();
        assert_eq!(sent.jobs.len(), 2);
        assert_eq!(sent.jobs[0].job_index, 0);
        assert_eq!(
            sent.jobs[0].primary_bc_digest,
            job_specs_for_key[0].primary_bc_digest
        );
        assert_eq!(sent.jobs[1].job_index, 1);
        assert_eq!(
            sent.jobs[1].primary_bc_digest,
            job_specs_for_key[2].primary_bc_digest
        );

        // 2. All 3 outputs materialized in emit_dir at their original paths.
        assert_eq!(fs::read(emit_dir.join("j0.o")).unwrap(), obj_remote_hit);
        assert_eq!(fs::read(emit_dir.join("j1.o")).unwrap(), obj_local_hit);
        assert_eq!(fs::read(emit_dir.join("j2.o")).unwrap(), obj_local_cc);

        // 3. Missed jobs 0 and 2 were stored in LocalDtltoObjCache.
        let k0 = compute_dtlto_object_cache_key(
            "local",
            22,
            "x86_64-unknown-linux-gnu",
            &validated_common_args,
            &job_specs_for_key[0],
        )
        .unwrap();
        let k2 = compute_dtlto_object_cache_key(
            "local",
            22,
            "x86_64-unknown-linux-gnu",
            &validated_common_args,
            &job_specs_for_key[2],
        )
        .unwrap();
        assert!(obj_cache.objects_dir.join(&k0[0..2]).join(format!("{k0}.o")).exists());
        assert!(obj_cache.objects_dir.join(&k2[0..2]).join(format!("{k2}.o")).exists());

        // 4. Telemetry accurately sums local hits + remote hits.
        let telem = shared.telemetry.lock().unwrap().clone().unwrap();
        assert_eq!(telem.jobs, 3);
        assert_eq!(telem.hits, 2); // 1 local hit + 1 remote cache_hit_count
        assert_eq!(telem.misses, 1);
        assert_eq!(telem.local_fallback_jobs, 1);
        assert!(telem.fallback_reason.is_empty());
    }

    #[test]
    fn parse_local_dist_file_reuses_staged_bc_digests_and_hashes_indexes_in_parallel() {
        let tmp = tempfile::tempdir().unwrap();
        let host_cwd = tmp.path().join("workspace");
        let emit_dir = host_cwd.join("target/release/deps");
        let stage_dir = tmp.path().join("stage_dtlto");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();

        let p0_bytes = b"BC\xc0\xdeprimary-0";
        let p1_bytes = b"BC\xc0\xdeprimary-1-longer";
        let imp_bytes = b"BC\xc0\xdeimport-shared";
        let d_p0 = blake3::hash(p0_bytes).to_hex().to_string();
        let d_p1 = blake3::hash(p1_bytes).to_hex().to_string();
        let d_imp = blake3::hash(imp_bytes).to_hex().to_string();

        // Corrupt the on-disk bytes of p0 WITHOUT changing its size to prove zero-rehash reuse
        // trusts staged_bc_digests when file size matches.
        let mut fake_p0 = vec![b'X'; p0_bytes.len()];
        fake_p0[0..4].copy_from_slice(b"BC\xc0\xde");
        fs::write(stage_dir.join(format!("{d_p0}.bc")), &fake_p0).unwrap();
        // Make p1's on-disk length DIFFER from staged_bc_digests to verify fallback rehash!
        let actual_p1_bytes = b"BC\xc0\xdeprimary-1-actual-diff-len";
        let actual_d_p1 = blake3::hash(actual_p1_bytes).to_hex().to_string();
        fs::write(stage_dir.join(format!("{d_p1}.bc")), actual_p1_bytes).unwrap();
        fs::write(stage_dir.join(format!("{d_imp}.bc")), imp_bytes).unwrap();

        let mut staged_bc_digests = HashMap::new();
        staged_bc_digests.insert(
            format!("{d_p0}.bc"),
            (d_p0.clone(), p0_bytes.len() as u64),
        );
        staged_bc_digests.insert(
            format!("{d_p1}.bc"),
            (d_p1.clone(), p1_bytes.len() as u64),
        );
        staged_bc_digests.insert(
            format!("{d_imp}.bc"),
            (d_imp.clone(), imp_bytes.len() as u64),
        );

        let idx0_bytes = b"BC\xc0\xdeidx-0";
        let idx1_bytes = b"BC\xc0\xdeidx-1-extra";
        let idx2_bytes = b"BC\xc0\xdeidx-2-more";
        let d_idx0 = blake3::hash(idx0_bytes).to_hex().to_string();
        let d_idx1 = blake3::hash(idx1_bytes).to_hex().to_string();
        let d_idx2 = blake3::hash(idx2_bytes).to_hex().to_string();
        fs::write(emit_dir.join("j0.thinlto.bc"), idx0_bytes).unwrap();
        fs::write(emit_dir.join("j1.thinlto.bc"), idx1_bytes).unwrap();
        fs::write(emit_dir.join("j2.thinlto.bc"), idx2_bytes).unwrap();

        let dist_json = serde_json::json!({
            "common": {
                "args": ["/__shardc__/dtlto-clang", "-c", "-O2", "--target=x86_64-unknown-linux-gnu"],
                "inputs": []
            },
            "jobs": [
                {
                    "args": [
                        format!("/__shardc__/dtlto/{d_p0}.bc"),
                        "-fthinlto-index=target/release/deps/j0.thinlto.bc",
                        "-o",
                        "target/release/deps/j0.o"
                    ],
                    "inputs": [
                        format!("/__shardc__/dtlto/{d_p0}.bc"),
                        "target/release/deps/j0.thinlto.bc",
                        format!("/__shardc__/dtlto/{d_imp}.bc"),
                    ],
                    "outputs": ["target/release/deps/j0.o"]
                },
                {
                    "args": [
                        format!("/__shardc__/dtlto/{d_p1}.bc"),
                        "-fthinlto-index=target/release/deps/j1.thinlto.bc",
                        "-o",
                        "target/release/deps/j1.o"
                    ],
                    "inputs": [
                        format!("/__shardc__/dtlto/{d_p1}.bc"),
                        "target/release/deps/j1.thinlto.bc",
                    ],
                    "outputs": ["target/release/deps/j1.o"]
                },
                {
                    "args": [
                        format!("/__shardc__/dtlto/{d_p0}.bc"),
                        "-fthinlto-index=target/release/deps/j2.thinlto.bc",
                        "-o",
                        "target/release/deps/j2.o"
                    ],
                    "inputs": [
                        format!("/__shardc__/dtlto/{d_p0}.bc"),
                        "target/release/deps/j2.thinlto.bc",
                        format!("/__shardc__/dtlto/{d_imp}.bc"),
                    ],
                    "outputs": ["target/release/deps/j2.o"]
                }
            ]
        });
        let dist_rel = "target/release/deps/app.dist-file.json";
        fs::write(host_cwd.join(dist_rel), serde_json::to_vec(&dist_json).unwrap()).unwrap();

        let parsed = parse_local_dist_file(
            dist_rel,
            &host_cwd,
            &stage_dir,
            "x86_64-unknown-linux-gnu",
            22,
            &staged_bc_digests,
            &Mutex::new(None),
            &Mutex::new(HashSet::new()),
        )
        .expect("parse_local_dist_file must succeed");

        assert_eq!(parsed.submit.jobs.len(), 3);
        // Job 0 reused d_p0 without rehashing fake_p0 bytes.
        assert_eq!(parsed.submit.jobs[0].primary_bc_digest, d_p0);
        assert_eq!(parsed.submit.jobs[0].primary_bc_raw_size, p0_bytes.len() as u64);
        assert_eq!(parsed.submit.jobs[0].index_bc_digest, d_idx0);
        // Job 1 fell back to rehashing because on-disk length differed.
        assert_eq!(parsed.submit.jobs[1].primary_bc_digest, actual_d_p1);
        assert_eq!(
            parsed.submit.jobs[1].primary_bc_raw_size,
            actual_p1_bytes.len() as u64
        );
        assert_eq!(parsed.submit.jobs[1].index_bc_digest, d_idx1);
        assert_eq!(parsed.submit.jobs[2].index_bc_digest, d_idx2);

        // input_sizes must be strictly sorted by digest.
        let mut expected_digests = vec![d_p0, actual_d_p1, d_imp, d_idx0, d_idx1, d_idx2];
        expected_digests.sort();
        let actual_digests: Vec<String> = parsed
            .submit
            .input_sizes
            .iter()
            .map(|e| e.digest.clone())
            .collect();
        assert_eq!(actual_digests, expected_digests);
    }

    #[test]
    fn encode_planned_upload_items_parallel_order_validity_and_memory_cap_spill() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("inputs");
        let spill_dir = tmp.path().join("spill");
        fs::create_dir_all(&root_dir).unwrap();
        fs::create_dir_all(&spill_dir).unwrap();

        let make_blob = |name: &str, byte: u8, len: usize| -> (String, LocalConfinedFile, Vec<u8>) {
            let mut data = Vec::with_capacity(len);
            for i in 0..len {
                data.push(byte.wrapping_add((i % 251) as u8));
            }
            let digest = blake3::hash(&data).to_hex().to_string();
            fs::write(root_dir.join(name), &data).unwrap();
            (
                digest,
                LocalConfinedFile {
                    root_dir: root_dir.clone(),
                    rel_path: PathBuf::from(name),
                    size_bytes: data.len() as u64,
                },
                data,
            )
        };

        let (d0, hf0, raw0) = make_blob("b0.bc", 0x10, 4096);
        let (d1, hf1, raw1) = make_blob("b1.bc", 0x20, 4096);
        let (d2, hf2, raw2) = make_blob("b2.bc", 0x30, 8192);
        let (d3, hf3, raw3) = make_blob("b3.bc", 0x40, 8192);

        let mut digest_map = HashMap::new();
        digest_map.insert(d0.clone(), hf0);
        digest_map.insert(d1.clone(), hf1);
        digest_map.insert(d2.clone(), hf2);
        digest_map.insert(d3.clone(), hf3);

        let pack_raw_len = (raw0.len() + raw1.len()) as u64;
        let items = vec![
            ClientDtltoPlannedUploadItem {
                item_id: "p0".to_string(),
                is_pack: true,
                member_digests: vec![d0.clone(), d1.clone()],
                total_raw_bytes: pack_raw_len,
            },
            ClientDtltoPlannedUploadItem {
                item_id: d2.clone(),
                is_pack: false,
                member_digests: vec![d2.clone()],
                total_raw_bytes: raw2.len() as u64,
            },
            ClientDtltoPlannedUploadItem {
                item_id: "p1".to_string(),
                is_pack: true,
                member_digests: vec![d3.clone()],
                total_raw_bytes: raw3.len() as u64,
            },
        ];

        // Normal cap keeps all items in memory in deterministic order.
        let encoded = encode_planned_upload_items(&items, &digest_map, &spill_dir)
            .expect("parallel encode_planned_upload_items must succeed");
        let ids: Vec<&str> = encoded.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["p0", d2.as_str(), "p1"]);

        // Verify valid pack + standalone zstd payloads.
        let cas = crate::cas::CasStore::open(
            tmp.path().join("cas"),
            crate::cas::CasKeyMode::DigestOnly,
            64 * 1024 * 1024,
        )
        .unwrap();
        let mut expected_raw_map = HashMap::new();
        expected_raw_map.insert(d0.clone(), raw0);
        expected_raw_map.insert(d1.clone(), raw1);
        expected_raw_map.insert(d3.clone(), raw3);
        for (id, payload) in &encoded {
            let bytes = match payload {
                EncodedUploadPayload::Bytes(b) => b.to_vec(),
                EncodedUploadPayload::TempFile { path, .. } => fs::read(path).unwrap(),
            };
            if id == "p0" || id == "p1" {
                let target_members = if id == "p0" {
                    vec![d0.clone(), d1.clone()]
                } else {
                    vec![d3.clone()]
                };
                let manifest =
                    crate::dtlto_pack::compute_pack_manifest_digest(&target_members).unwrap();
                let decoded = crate::dtlto_pack::decode_dtlto_pack_zstd_into_cas(
                    std::io::Cursor::new(&bytes),
                    &manifest,
                    &cas,
                    Duration::from_secs(30),
                )
                .unwrap();
                assert_eq!(decoded.len(), target_members.len());
                for m in target_members {
                    let got = cas
                        .read_bytes(&crate::cas::CasBlobKey::new(m.clone(), false))
                        .unwrap();
                    assert_eq!(&got, expected_raw_map.get(&m).unwrap());
                }
            } else {
                let decompressed = zstd::bulk::decompress(&bytes, 1024 * 1024).unwrap();
                assert_eq!(decompressed, raw2);
            }
        }

        // Tiny in-memory cap (100 bytes) forces spill to TempFile under parallel encoding.
        let spilled = encode_planned_upload_items_with_cap(&items, &digest_map, &spill_dir, 100)
            .expect("parallel spill encode must succeed");
        let spilled_ids: Vec<&str> = spilled.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(spilled_ids, vec!["p0", d2.as_str(), "p1"]);
        let mut total_in_memory: u64 = 0;
        let mut spill_count = 0usize;
        for (_, payload) in &spilled {
            match payload {
                EncodedUploadPayload::Bytes(b) => total_in_memory += b.len() as u64,
                EncodedUploadPayload::TempFile { path, size_bytes } => {
                    spill_count += 1;
                    assert!(*size_bytes > 0);
                    assert_eq!(fs::metadata(path).unwrap().len(), *size_bytes);
                }
            }
        }
        assert!(total_in_memory <= 100);
        assert_eq!(spill_count, items.len());
        drop(spilled);

        // Error propagation + spill file cleanup on sibling failure.
        let err_spill_dir = tmp.path().join("err_spill");
        fs::create_dir_all(&err_spill_dir).unwrap();
        let bad_digest = blake3::hash(b"missing-from-map").to_hex().to_string();
        let failing_items = vec![
            ClientDtltoPlannedUploadItem {
                item_id: "p0".to_string(),
                is_pack: true,
                member_digests: vec![d0, d1],
                total_raw_bytes: pack_raw_len,
            },
            ClientDtltoPlannedUploadItem {
                item_id: bad_digest.clone(),
                is_pack: false,
                member_digests: vec![bad_digest.clone()],
                total_raw_bytes: 128,
            },
        ];
        let err = encode_planned_upload_items_with_cap(&failing_items, &digest_map, &err_spill_dir, 1)
            .err()
            .expect("missing standalone digest must return Err");
        assert!(err.contains(&bad_digest), "{err}");
        assert_eq!(
            fs::read_dir(&err_spill_dir).unwrap().count(),
            0,
            "spill files created by successful siblings must be cleaned up on error"
        );
    }

    #[test]
    fn parse_local_dist_file_populates_canonical_index_digest_cross_leader_parity() {
        struct MiniBitWriter {
            bytes: Vec<u8>,
            cur_byte: u8,
            cur_bits: u32,
        }
        impl MiniBitWriter {
            fn new() -> Self {
                Self {
                    bytes: b"BC\xc0\xde".to_vec(),
                    cur_byte: 0,
                    cur_bits: 0,
                }
            }
            fn write_bits(&mut self, val: u64, n: u32) {
                for i in 0..n {
                    let bit = ((val >> i) & 1) as u8;
                    self.cur_byte |= bit << self.cur_bits;
                    self.cur_bits += 1;
                    if self.cur_bits == 8 {
                        self.bytes.push(self.cur_byte);
                        self.cur_byte = 0;
                        self.cur_bits = 0;
                    }
                }
            }
            fn write_vbr(&mut self, mut val: u64, width: u32) {
                let cont = 1u64 << (width - 1);
                let mask = cont - 1;
                loop {
                    let chunk = val & mask;
                    val >>= width - 1;
                    if val == 0 {
                        self.write_bits(chunk, width);
                        break;
                    }
                    self.write_bits(chunk | cont, width);
                }
            }
            fn align32(&mut self) {
                let bit_pos = self.bytes.len() * 8 + self.cur_bits as usize;
                let rem = bit_pos % 32;
                if rem != 0 {
                    self.write_bits(0, (32 - rem) as u32);
                }
            }
            fn enter_subblock(&mut self, cur_w: u32, id: u64, child_w: u32) -> usize {
                self.write_bits(1, cur_w);
                self.write_vbr(id, 8);
                self.write_vbr(u64::from(child_w), 4);
                self.align32();
                let pos = self.bytes.len();
                self.write_bits(0, 32);
                pos
            }
            fn end_block(&mut self, cur_w: u32, word_pos: usize) {
                self.write_bits(0, cur_w);
                self.align32();
                let words = ((self.bytes.len() - (word_pos + 4)) / 4) as u32;
                self.bytes[word_pos..word_pos + 4].copy_from_slice(&words.to_le_bytes());
            }
            fn write_unabbrev(&mut self, cur_w: u32, code: u64, ops: &[u64]) {
                self.write_bits(3, cur_w);
                self.write_vbr(code, 6);
                self.write_vbr(ops.len() as u64, 6);
                for &op in ops {
                    self.write_vbr(op, 6);
                }
            }
        }
        let make_index = |swap_value_ids: bool| -> Vec<u8> {
            let (vid_a, vid_b) = if swap_value_ids { (2u64, 1u64) } else { (1u64, 2u64) };
            let guid_a = 0x1111_2222_3333_4444u64;
            let guid_b = 0xaaaa_bbbb_cccc_ddddu64;
            let mut w = MiniBitWriter::new();
            let mb = w.enter_subblock(2, 8, 4);
            w.write_unabbrev(4, 1, &[2]);
            let mst = w.enter_subblock(4, 19, 4);
            w.write_unabbrev(4, 1, &[0, b'a' as u64, b'.' as u64, b'b' as u64, b'c' as u64]);
            w.write_unabbrev(4, 2, &[1, 2, 3, 4, 5]);
            w.end_block(4, mst);
            let gs = w.enter_subblock(4, 20, 5);
            w.write_unabbrev(5, 10, &[13]);
            w.write_unabbrev(5, 20, &[0]);
            w.write_unabbrev(5, 24, &[12]);
            w.write_unabbrev(5, 16, &[vid_a, guid_a >> 32, guid_a & 0xffff_ffff]);
            w.write_unabbrev(5, 16, &[vid_b, guid_b >> 32, guid_b & 0xffff_ffff]);
            w.write_unabbrev(5, 4, &[vid_a, 0, 0x42, 15, 0x10, 0, 1, 0, 0, vid_b, vid_b]);
            w.end_block(5, gs);
            w.end_block(4, mb);
            w.align32();
            w.bytes
        };

        let tmp = tempfile::tempdir().unwrap();
        let host_cwd = tmp.path().join("workspace");
        let emit_dir = host_cwd.join("target/release/deps");
        let stage_dir = tmp.path().join("stage_dtlto");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();

        let primary_bytes = b"BC\xc0\xdeprimary-local";
        let primary_digest = blake3::hash(primary_bytes).to_hex().to_string();
        fs::write(stage_dir.join(format!("{primary_digest}.bc")), primary_bytes).unwrap();
        let mut staged_bc_digests = HashMap::new();
        staged_bc_digests.insert(
            format!("{primary_digest}.bc"),
            (primary_digest.clone(), primary_bytes.len() as u64),
        );

        let idx_orig = make_index(false);
        let idx_perm = make_index(true);
        let idx_dummy = b"BC\xc0\xdedummy-index";
        assert_ne!(idx_orig, idx_perm);
        fs::write(emit_dir.join("j0.thinlto.bc"), &idx_orig).unwrap();
        fs::write(emit_dir.join("j1.thinlto.bc"), &idx_perm).unwrap();
        fs::write(emit_dir.join("j2.thinlto.bc"), idx_dummy).unwrap();

        let dist_rel = "target/release/deps/app.dist-file.json";
        let dist_json = serde_json::json!({
            "common": {
                "args": ["/__shardc__/dtlto-clang", "-c", "--target=x86_64-unknown-linux-gnu", "-O2"],
                "inputs": []
            },
            "jobs": [
                {
                    "args": [format!("/__shardc__/dtlto/{primary_digest}.bc"), "-fthinlto-index=target/release/deps/j0.thinlto.bc", "-o", "target/release/deps/j0.o"],
                    "inputs": [format!("/__shardc__/dtlto/{primary_digest}.bc"), "target/release/deps/j0.thinlto.bc"],
                    "outputs": ["target/release/deps/j0.o"]
                },
                {
                    "args": [format!("/__shardc__/dtlto/{primary_digest}.bc"), "-fthinlto-index=target/release/deps/j1.thinlto.bc", "-o", "target/release/deps/j1.o"],
                    "inputs": [format!("/__shardc__/dtlto/{primary_digest}.bc"), "target/release/deps/j1.thinlto.bc"],
                    "outputs": ["target/release/deps/j1.o"]
                },
                {
                    "args": [format!("/__shardc__/dtlto/{primary_digest}.bc"), "-fthinlto-index=target/release/deps/j2.thinlto.bc", "-o", "target/release/deps/j2.o"],
                    "inputs": [format!("/__shardc__/dtlto/{primary_digest}.bc"), "target/release/deps/j2.thinlto.bc"],
                    "outputs": ["target/release/deps/j2.o"]
                }
            ]
        });
        fs::write(host_cwd.join(dist_rel), serde_json::to_vec(&dist_json).unwrap()).unwrap();

        let parsed = parse_local_dist_file(
            dist_rel,
            &host_cwd,
            &stage_dir,
            "x86_64-unknown-linux-gnu",
            22,
            &staged_bc_digests,
            &Mutex::new(None),
            &Mutex::new(HashSet::new()),
        )
        .expect("parse_local_dist_file must succeed");

        let j0 = &parsed.submit.jobs[0];
        let j1 = &parsed.submit.jobs[1];
        let j2 = &parsed.submit.jobs[2];
        assert_ne!(j0.index_bc_digest, j1.index_bc_digest);
        assert!(!j0.canonical_index_digest.is_empty());
        assert_eq!(j0.canonical_index_digest, j1.canonical_index_digest);
        // Cross-leader parity: matches remote worker helper on the same confined index file.
        assert_eq!(
            j0.canonical_index_digest,
            crate::worker::executor::compute_confined_canonical_thinlto_index_digest(
                &parsed.emit_dir_canon,
                Path::new("j0.thinlto.bc"),
            )
        );
        assert!(j2.canonical_index_digest.is_empty(), "dummy index must fail open to empty");

        let args = vec!["--target=x86_64-unknown-linux-gnu".to_string(), "-O2".to_string()];
        let k0 = compute_dtlto_object_cache_key("local", 22, "x86_64-unknown-linux-gnu", &args, j0)
            .unwrap();
        let k1 = compute_dtlto_object_cache_key("local", 22, "x86_64-unknown-linux-gnu", &args, j1)
            .unwrap();
        assert_eq!(k0, k1, "ValueID-permuted index must yield identical DTLTO cache key");

        let mut j0_raw = j0.clone();
        j0_raw.canonical_index_digest.clear();
        let k_raw = compute_dtlto_object_cache_key(
            "local", 22, "x86_64-unknown-linux-gnu", &args, &j0_raw,
        )
        .unwrap();
        assert_ne!(k0, k_raw, "canonical cache key must be domain-separated from raw key");

        // build_filtered_dtlto_submit preserves canonical_index_digest without requiring it in input_sizes.
        let filtered = build_filtered_dtlto_submit(&parsed.submit, &[1]);
        assert_eq!(filtered.jobs.len(), 1);
        assert_eq!(filtered.jobs[0].job_index, 0);
        assert_eq!(filtered.jobs[0].canonical_index_digest, j1.canonical_index_digest);
        assert!(
            !filtered
                .input_sizes
                .iter()
                .any(|entry| entry.digest == j1.canonical_index_digest),
            "canonical_index_digest must not be added to filtered input_sizes"
        );
    }
}
