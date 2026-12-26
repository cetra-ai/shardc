#![cfg(unix)]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::cas::{decompress_chunk, encode_blob_chunks};
use shardc::client::classify::{Classification, classify_rustc_args_for_host};
use shardc::client::sysroot::darwin::{
    build_augmented_sysroot_darwin_with_stubifier, build_darwin_base_sysroot_from_sdk_dir,
};
use shardc::client::sysroot::{
    AugmentedSysrootRequest, BaseSysrootCacheData, ElfStubCache, ExternalLibKind,
    ExternalLibRequest, SysrootFlavor,
};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    ActionResult, DownloadBlobRequest, EnvVar, ExecuteEvent, ExecuteRequest,
    FindMissingBlobsRequest, GetClusterStatusRequest, InputFile, InputKind, LinkFallbackEvent,
    LinkMode, MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION, ToolchainInfo, execute_event,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::executor::validate_macho_arm64_executable_header;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::Code;
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

/// Standard C/POSIX/pthread/dyld/unwind/mach symbols referenced by `aarch64-apple-darwin`
/// `libstd` / `libpanic_unwind` / `libunwind` when linking a Rust `bin` target.
const LIBSYSTEM_TBD_V4: &str = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '/usr/lib/libSystem.B.dylib'
exports:
  - targets:         [ arm64-macos ]
    symbols:
      - ___assert_rtn
      - ___bzero
      - ___darwin_check_fd_set_overflow
      - ___error
      - ___maskrune
      - ___stack_chk_fail
      - ___stack_chk_guard
      - ___stderrp
      - ___stdinp
      - ___stdoutp
      - ___tolower
      - __dyld_get_image_header
      - __dyld_get_image_name
      - __dyld_get_image_vmaddr_slide
      - __dyld_image_count
      - __NSGetArgc
      - __NSGetArgv
      - __NSGetEnviron
      - __NSGetExecutablePath
      - __Unwind_Backtrace
      - __Unwind_DeleteException
      - __Unwind_FindEnclosingFunction
      - __Unwind_GetDataRelBase
      - __Unwind_GetIP
      - __Unwind_GetIPInfo
      - __Unwind_GetLanguageSpecificData
      - __Unwind_GetRegionStart
      - __Unwind_GetTextRelBase
      - __Unwind_RaiseException
      - __Unwind_Resume
      - __Unwind_SetGR
      - __Unwind_SetIP
      - __tlv_atexit
      - __tlv_bootstrap
      - _abort
      - _accept
      - _access
      - _arc4random_buf
      - _atoi
      - _backtrace
      - _backtrace_symbols
      - _bind
      - _bzero
      - _calloc
      - _CCRandomGenerateBytes
      - _chdir
      - _chmod
      - _chown
      - _clock_gettime
      - _clonefile
      - _close
      - _closedir
      - _connect
      - _copyfile
      - _dirfd
      - _dispatch_release
      - _dispatch_semaphore_create
      - _dispatch_semaphore_signal
      - _dispatch_semaphore_wait
      - _dladdr
      - _dlclose
      - _dlerror
      - _dlopen
      - _dlsym
      - _dup
      - _dup2
      - _execve
      - _execvp
      - _exit
      - _fchmod
      - _fchown
      - _fcntl
      - _fcopyfile
      - _fflush
      - _flock
      - _fork
      - _fpathconf
      - _fprintf
      - _free
      - _freeaddrinfo
      - _fstat
      - _fsync
      - _ftruncate
      - _futimens
      - _gai_strerror
      - _getattrlist
      - _getattrlistbulk
      - _getauxval
      - _getcwd
      - _getentropy
      - _getenv
      - _geteuid
      - _getgid
      - _getgrgid_r
      - _getifaddrs
      - _getpagesize
      - _getpeername
      - _getpid
      - _getpwuid_r
      - _getrlimit
      - _getsockname
      - _getsockopt
      - _gettimeofday
      - _getuid
      - _ioctl
      - _isatty
      - _kdebug_trace
      - _kevent
      - _kevent64
      - _kill
      - _kqueue
      - _lchown
      - _link
      - _listen
      - _lseek
      - _lstat
      - _mach_absolute_time
      - _mach_host_self
      - _mach_task_self_
      - _mach_thread_self
      - _mach_timebase_info
      - _madvise
      - _malloc
      - _memchr
      - _memcmp
      - _memcpy
      - _memmove
      - _memrchr
      - _memset
      - _mkdir
      - _mkfifo
      - _mkstemp
      - _mmap
      - _mprotect
      - _munmap
      - _nanosleep
      - _open
      - _opendir
      - _os_unfair_lock_lock
      - _os_unfair_lock_trylock
      - _os_unfair_lock_unlock
      - _pathconf
      - _pause
      - _pipe
      - _poll
      - _posix_memalign
      - _posix_spawn
      - _posix_spawn_file_actions_addchdir_np
      - _posix_spawn_file_actions_addclose
      - _posix_spawn_file_actions_adddup2
      - _posix_spawn_file_actions_destroy
      - _posix_spawn_file_actions_init
      - _posix_spawnattr_destroy
      - _posix_spawnattr_init
      - _posix_spawnattr_setflags
      - _posix_spawnattr_setsigdefault
      - _posix_spawnattr_setsigmask
      - _pread
      - _pthread_attr_destroy
      - _pthread_attr_getstacksize
      - _pthread_attr_init
      - _pthread_attr_setstacksize
      - _pthread_cond_broadcast
      - _pthread_cond_destroy
      - _pthread_cond_init
      - _pthread_cond_signal
      - _pthread_cond_timedwait
      - _pthread_cond_wait
      - _pthread_create
      - _pthread_detach
      - _pthread_exit
      - _pthread_get_stackaddr_np
      - _pthread_get_stacksize_np
      - _pthread_getname_np
      - _pthread_getspecific
      - _pthread_join
      - _pthread_key_create
      - _pthread_key_delete
      - _pthread_mach_thread_np
      - _pthread_mutex_destroy
      - _pthread_mutex_init
      - _pthread_mutex_lock
      - _pthread_mutex_trylock
      - _pthread_mutex_unlock
      - _pthread_mutexattr_destroy
      - _pthread_mutexattr_init
      - _pthread_mutexattr_settype
      - _pthread_rwlock_destroy
      - _pthread_rwlock_init
      - _pthread_rwlock_rdlock
      - _pthread_rwlock_tryrdlock
      - _pthread_rwlock_trywrlock
      - _pthread_rwlock_unlock
      - _pthread_rwlock_wrlock
      - _pthread_self
      - _pthread_setname_np
      - _pthread_setspecific
      - _pthread_sigmask
      - _pthread_threadid_np
      - _pwrite
      - _raise
      - _read
      - _readdir
      - _readdir_r
      - _readlink
      - _realloc
      - _realpath$DARWIN_EXTSN
      - _recv
      - _recvfrom
      - _recvmsg
      - _rename
      - _rmdir
      - _sched_yield
      - _select
      - _send
      - _sendfile
      - _sendmsg
      - _sendto
      - _setattrlist
      - _setenv
      - _setgroups
      - _setrlimit
      - _setsid
      - _setsockopt
      - _shutdown
      - _sigaction
      - _sigaddset
      - _sigaltstack
      - _sigemptyset
      - _signal
      - _sleep
      - _snprintf
      - _socket
      - _socketpair
      - _stat
      - _statfs
      - _strcmp
      - _strerror_r
      - _strlen
      - _strncmp
      - _strnlen
      - _strtol
      - _symlink
      - _sysconf
      - _sysctl
      - _sysctlbyname
      - _task_info
      - _tcgetattr
      - _tcsetattr
      - _thread_get_state
      - _umask
      - _unlink
      - _unsetenv
      - _usleep
      - _utimensat
      - _vm_allocate
      - _vm_deallocate
      - _vm_page_size
      - _waitpid
      - _write
      - _writev
      - dyld_stub_binder
...
"#;

const COREFOUNDATION_TBD_V4: &str = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation'
exports:
  - targets:         [ arm64-macos ]
    symbols:         [ _CFRelease, _CFRetain ]
...
"#;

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
            "/CN=shardc-m13b2-test-ca",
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

struct MultiTenantCoord {
    _owned_dir: TempDir,
    coord_url: String,
    ca_pem: PathBuf,
    state: Arc<CoordinatorState>,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for MultiTenantCoord {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl MultiTenantCoord {
    async fn start(ca_pem: PathBuf, server_pem: PathBuf, server_key: PathBuf) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.queue_wait_ms = 500;
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            _owned_dir: owned_dir,
            coord_url,
            ca_pem,
            state,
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
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: worker_id_prefix.map(str::to_string),
                quotas,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    async fn connect(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(Some(&self.ca_pem), None, Some(secret), false).unwrap();
        transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap()
    }

    fn exec_client(ch: CoordinatorChannel) -> ExecutionServiceClient<CoordinatorChannel> {
        ExecutionServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn cas_client(ch: CoordinatorChannel) -> CasServiceClient<CoordinatorChannel> {
        CasServiceClient::new(ch)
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
    fn spawn(
        coord_url: &str,
        worker_id: &str,
        tls_ca_cert: Option<PathBuf>,
        auth_token: Option<AuthTokenSecret>,
    ) -> Self {
        let owned = WritableTempDir::new();
        let sandbox_mode = match probe_bwrap_sandbox(None) {
            Ok(_) => SANDBOX_MODE_LINUX_NS,
            Err(_) => SANDBOX_MODE_NONE,
        };
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 2;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.sandbox_mode = sandbox_mode.to_string();
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_env = auth_token;
        worker_cfg.worker.tenant_pool = "default".to_string();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_shutdown_with_driver_exe(
                &worker_cfg,
                shutdown_rx,
                Some(PathBuf::from(SHARDC_BIN)),
            )
            .await
        });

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

fn find_darwin_lld_toolchain() -> Option<DiscoveredToolchain> {
    discover_toolchains().into_iter().find(|tc| {
        tc.info.supports_darwin_lld_linking
            && tc
                .info
                .target_triples
                .iter()
                .any(|t| t == "aarch64-apple-darwin")
    })
}

async fn wait_for_darwin_worker(
    exec: &mut ExecutionServiceClient<CoordinatorChannel>,
) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let st = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        if st.workers.iter().any(|w| {
            w.toolchains.iter().any(|tc| {
                tc.supports_darwin_lld_linking
                    && tc.target_triples.iter().any(|t| t == "aarch64-apple-darwin")
            })
        }) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker advertising supports_darwin_lld_linking=true and aarch64-apple-darwin"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn build_synthetic_macos_14_5_sdk(root: &Path) -> BaseSysrootCacheData {
    let sdk_dir = root.join("MacOSX14.5.sdk");
    fs::create_dir_all(sdk_dir.join("usr/lib")).unwrap();
    fs::write(sdk_dir.join("usr/lib/libSystem.tbd"), LIBSYSTEM_TBD_V4).unwrap();
    symlink("libSystem.tbd", sdk_dir.join("usr/lib/libc.tbd")).unwrap();
    symlink("libSystem.tbd", sdk_dir.join("usr/lib/libm.tbd")).unwrap();
    symlink("libSystem.tbd", sdk_dir.join("usr/lib/libiconv.tbd")).unwrap();

    let cf_dir = sdk_dir.join("System/Library/Frameworks/CoreFoundation.framework");
    fs::create_dir_all(cf_dir.join("Versions/A")).unwrap();
    fs::write(cf_dir.join("Versions/A/CoreFoundation.tbd"), COREFOUNDATION_TBD_V4).unwrap();
    symlink("A", cf_dir.join("Versions/Current")).unwrap();
    symlink(
        "Versions/Current/CoreFoundation.tbd",
        cf_dir.join("CoreFoundation.tbd"),
    )
    .unwrap();

    let data = build_darwin_base_sysroot_from_sdk_dir(
        &sdk_dir,
        "14.5",
        "13.0",
        "aarch64-apple-darwin",
    )
    .expect("build_darwin_base_sysroot_from_sdk_dir must succeed on synthetic 14.5 SDK");
    assert_eq!(data.bundle.metadata.flavor, SysrootFlavor::Darwin);
    assert_eq!(data.bundle.metadata.sdk_version.as_deref(), Some("14.5"));
    assert_eq!(
        data.bundle.metadata.min_macos_version.as_deref(),
        Some("13.0")
    );
    assert_eq!(data.bundle.metadata.arch.as_deref(), Some("arm64"));
    data
}

async fn upload_cas_blob(cas: &mut CasServiceClient<CoordinatorChannel>, bytes: &[u8]) -> String {
    let digest = blake3::hash(bytes).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, bytes).unwrap();
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
    digest
}

async fn download_cas_bytes(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    digest: &str,
) -> Result<Vec<u8>, tonic::Status> {
    let mut stream = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await?
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = stream.message().await? {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
            .map_err(|e| tonic::Status::internal(format!("decompress chunk failed: {e}")))?;
        out.extend_from_slice(&raw);
    }
    Ok(out)
}

fn regular_manifest_entry(canonical_path: &str, digest: &str) -> InputFile {
    InputFile {
        canonical_path: canonical_path.to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: digest.to_string(),
        symlink_target: String::new(),
    }
}

fn tree_manifest_entry(canonical_path: &str, digest: &str) -> InputFile {
    InputFile {
        canonical_path: canonical_path.to_string(),
        kind: InputKind::TreeBundle as i32,
        is_executable: false,
        digest: digest.to_string(),
        symlink_target: String::new(),
    }
}

fn darwin_execute_request(
    tc: &ToolchainInfo,
    manifest: Vec<InputFile>,
    normalized_args: Vec<String>,
    normalized_env: Vec<EnvVar>,
) -> ExecuteRequest {
    let mut sorted_manifest = manifest;
    sorted_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.rustc_release.clone(),
        rustc_commit_hash: tc.commit_hash.clone(),
        rustc_commit_date: tc.commit_date.clone(),
        host_triple: tc.host_triple.clone(),
        target_triple: "aarch64-apple-darwin".to_string(),
        llvm_version: tc.llvm_version.clone(),
        normalized_args,
        normalized_env,
        input_manifest: sorted_manifest,
        no_cache: true,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: false,
        link_mode: LinkMode::ClientVirtualSysroot as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    }
}

enum ExecuteOutcomeEvent {
    Completed(ActionResult),
    LinkFallback(LinkFallbackEvent),
}

async fn recv_execute_outcome(
    stream: &mut tonic::Streaming<ExecuteEvent>,
) -> ExecuteOutcomeEvent {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(60), stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended before terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_)) => continue,
            Some(execute_event::Event::Completed(res)) => {
                return ExecuteOutcomeEvent::Completed(res);
            }
            Some(execute_event::Event::LinkFallback(fb)) => {
                return ExecuteOutcomeEvent::LinkFallback(fb);
            }
            Some(other) => panic!("unexpected ExecuteEvent: {other:?}"),
            None => panic!("ExecuteEvent with None"),
        }
    }
}

fn assert_valid_arm64_macho_exe(bytes: &[u8], context: &str) {
    assert!(
        bytes.len() >= 32,
        "{context}: Mach-O executable too small ({} bytes)",
        bytes.len()
    );
    assert_eq!(
        &bytes[0..4],
        &[0xcf, 0xfa, 0xed, 0xfe],
        "{context}: expected MH_MAGIC_64 LE"
    );
    assert_eq!(
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        0x0100_000c,
        "{context}: expected CPU_TYPE_ARM64"
    );
    assert_eq!(
        u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        2,
        "{context}: expected MH_EXECUTE (2)"
    );
    validate_macho_arm64_executable_header(bytes, bytes.len() as u64)
        .unwrap_or_else(|e| panic!("{context}: validate_macho_arm64_executable_header failed: {e}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn darwin_remote_macho_link_real_rustc_and_rust_lld_produces_arm64_macho_exe() {
    let Some(tc) = find_darwin_lld_toolchain() else {
        eprintln!(
            "skipping darwin_remote_macho_link_real_rustc_and_rust_lld_produces_arm64_macho_exe: no local toolchain with supports_darwin_lld_linking + aarch64-apple-darwin"
        );
        return;
    };

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord = MultiTenantCoord::start(ca_pem.clone(), server_pem, server_key).await;

    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-darwin-t1"),
        None,
        "m13b2-t1-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-t1"),
        None,
        Some(TenantQuotas::pro()),
        "m13b2-t1-tenant",
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-darwin-t1",
        Some(ca_pem),
        Some(worker_secret),
    );
    let mut exec = MultiTenantCoord::exec_client(coord.connect(&tenant_secret).await);
    let mut cas = MultiTenantCoord::cas_client(coord.connect(&tenant_secret).await);
    wait_for_darwin_worker(&mut exec).await;

    let base_sdk = build_synthetic_macos_14_5_sdk(tmp.path());
    let sdk_digest = upload_cas_blob(&mut cas, &base_sdk.bundle.bytes).await;
    assert_eq!(sdk_digest, base_sdk.bundle.digest);
    let meta_bytes = base_sdk.bundle.metadata_bytes.as_ref().unwrap();
    let meta_digest = upload_cas_blob(&mut cas, meta_bytes).await;
    assert_eq!(
        Some(&meta_digest),
        base_sdk.bundle.metadata_digest.as_ref()
    );
    let src_digest =
        upload_cas_blob(&mut cas, b"fn main() { println!(\"hello darwin\"); }\n").await;

    let req = darwin_execute_request(
        &tc.info,
        vec![
            regular_manifest_entry("src/main.rs", &src_digest),
            tree_manifest_entry("sysroot/sdk", &sdk_digest),
            regular_manifest_entry("sysroot/metadata.json", &meta_digest),
        ],
        vec![
            "--crate-name".to_string(),
            "darwin_hello".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "-C".to_string(),
            "debuginfo=0".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ],
        Vec::new(),
    );

    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let res = match recv_execute_outcome(&mut stream).await {
        ExecuteOutcomeEvent::Completed(res) => res,
        ExecuteOutcomeEvent::LinkFallback(fb) => {
            panic!(
                "expected remote Darwin Mach-O link to succeed, got LinkFallback: reason={:?}, missing_native_libs={:?}",
                fb.reason, fb.missing_native_libs
            );
        }
    };

    let stderr_str = String::from_utf8_lossy(&res.stderr);
    assert_eq!(
        res.exit_code, 0,
        "Darwin rustc + rust-lld failed (exit {}):\nstdout:\n{}\nstderr:\n{}",
        res.exit_code,
        String::from_utf8_lossy(&res.stdout),
        stderr_str
    );
    assert_eq!(res.linked_glibc, None);
    assert!(
        !stderr_str.contains("xcrun"),
        "expected zero xcrun warning on stderr when SDKROOT is injected, got:\n{stderr_str}"
    );

    let exe_out = res
        .outputs
        .iter()
        .find(|o| o.rel_path == "darwin_hello" && o.is_executable)
        .unwrap_or_else(|| {
            panic!(
                "expected executable output darwin_hello in {:?}",
                res.outputs
            )
        });
    assert!(exe_out.size_bytes > 0);
    let exe_bytes = download_cas_bytes(&mut cas, &exe_out.digest)
        .await
        .expect("cas.download_blob for darwin_hello must succeed");
    assert_valid_arm64_macho_exe(&exe_bytes, "darwin_hello");

    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn darwin_reactive_missing_lib_and_framework_retry_with_sysroot_ext() {
    let Some(tc) = find_darwin_lld_toolchain() else {
        eprintln!(
            "skipping darwin_reactive_missing_lib_and_framework_retry_with_sysroot_ext: no local toolchain with supports_darwin_lld_linking + aarch64-apple-darwin"
        );
        return;
    };

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord = MultiTenantCoord::start(ca_pem.clone(), server_pem, server_key).await;

    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-darwin-t2"),
        None,
        "m13b2-t2-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-t2"),
        None,
        Some(TenantQuotas::pro()),
        "m13b2-t2-tenant",
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-darwin-t2",
        Some(ca_pem),
        Some(worker_secret),
    );
    let mut exec = MultiTenantCoord::exec_client(coord.connect(&tenant_secret).await);
    let mut cas = MultiTenantCoord::cas_client(coord.connect(&tenant_secret).await);
    wait_for_darwin_worker(&mut exec).await;

    let base_sdk = build_synthetic_macos_14_5_sdk(tmp.path());
    let sdk_digest = upload_cas_blob(&mut cas, &base_sdk.bundle.bytes).await;
    let base_meta_digest =
        upload_cas_blob(&mut cas, base_sdk.bundle.metadata_bytes.as_ref().unwrap()).await;

    // 1. Missing-lib case alone: verifies "customext" is reported in missing_native_libs.
    let lib_only_src = upload_cas_blob(
        &mut cas,
        b"unsafe extern \"C\" { fn custom_ext_sym(); }\nfn main() { unsafe { custom_ext_sym(); } }\n",
    )
    .await;
    let mut stream = exec
        .execute(darwin_execute_request(
            &tc.info,
            vec![
                regular_manifest_entry("src/main.rs", &lib_only_src),
                tree_manifest_entry("sysroot/sdk", &sdk_digest),
                regular_manifest_entry("sysroot/metadata.json", &base_meta_digest),
            ],
            vec![
                "--crate-name".to_string(),
                "missing_lib_app".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "-C".to_string(),
                "debuginfo=0".to_string(),
                "-l".to_string(),
                "customext".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
                "/__shardc__/src/main.rs".to_string(),
            ],
            Vec::new(),
        ))
        .await
        .unwrap()
        .into_inner();
    match recv_execute_outcome(&mut stream).await {
        ExecuteOutcomeEvent::LinkFallback(fb) => {
            assert!(
                fb.missing_native_libs.iter().any(|l| l == "customext"),
                "expected missing_native_libs to contain \"customext\", got {:?}",
                fb.missing_native_libs
            );
        }
        ExecuteOutcomeEvent::Completed(res) => {
            panic!("expected LinkFallback for missing -l customext, got Completed({res:?})");
        }
    }

    // 2. Missing-framework case alone: verifies "framework:CustomFw" (and NEVER "framework:for") is emitted.
    let fw_only_src = upload_cas_blob(
        &mut cas,
        b"unsafe extern \"C\" { fn custom_fw_sym(); }\nfn main() { unsafe { custom_fw_sym(); } }\n",
    )
    .await;
    let mut stream = exec
        .execute(darwin_execute_request(
            &tc.info,
            vec![
                regular_manifest_entry("src/main.rs", &fw_only_src),
                tree_manifest_entry("sysroot/sdk", &sdk_digest),
                regular_manifest_entry("sysroot/metadata.json", &base_meta_digest),
            ],
            vec![
                "--crate-name".to_string(),
                "missing_fw_app".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "-C".to_string(),
                "debuginfo=0".to_string(),
                "-l".to_string(),
                "framework=CustomFw".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
                "/__shardc__/src/main.rs".to_string(),
            ],
            Vec::new(),
        ))
        .await
        .unwrap()
        .into_inner();
    match recv_execute_outcome(&mut stream).await {
        ExecuteOutcomeEvent::LinkFallback(fb) => {
            assert!(
                fb.missing_native_libs
                    .iter()
                    .any(|l| l == "framework:CustomFw"),
                "expected missing_native_libs to contain \"framework:CustomFw\", got {:?}",
                fb.missing_native_libs
            );
            assert!(
                !fb.missing_native_libs.iter().any(|l| l == "framework:for"),
                "framework:for must never be emitted, got {:?}",
                fb.missing_native_libs
            );
        }
        ExecuteOutcomeEvent::Completed(res) => {
            panic!("expected LinkFallback for missing framework CustomFw, got Completed({res:?})");
        }
    }

    // 3. Combined reactive retry: both custom_ext_sym + custom_fw_sym.
    let combined_src = upload_cas_blob(
        &mut cas,
        b"unsafe extern \"C\" { fn custom_ext_sym(); fn custom_fw_sym(); }\nfn main() { unsafe { custom_ext_sym(); custom_fw_sym(); } }\n",
    )
    .await;
    let combined_args = vec![
        "--crate-name".to_string(),
        "combined_ext_app".to_string(),
        "--crate-type".to_string(),
        "bin".to_string(),
        "-C".to_string(),
        "debuginfo=0".to_string(),
        "-l".to_string(),
        "customext".to_string(),
        "-l".to_string(),
        "framework=CustomFw".to_string(),
        "--out-dir".to_string(),
        "/__shardc__/emit".to_string(),
        "/__shardc__/src/main.rs".to_string(),
    ];

    // Attempt 1 (base sysroot/sdk only).
    let mut attempt1_stream = exec
        .execute(darwin_execute_request(
            &tc.info,
            vec![
                regular_manifest_entry("src/main.rs", &combined_src),
                tree_manifest_entry("sysroot/sdk", &sdk_digest),
                regular_manifest_entry("sysroot/metadata.json", &base_meta_digest),
            ],
            combined_args.clone(),
            Vec::new(),
        ))
        .await
        .unwrap()
        .into_inner();
    match recv_execute_outcome(&mut attempt1_stream).await {
        ExecuteOutcomeEvent::LinkFallback(fb) => {
            assert!(
                fb.missing_native_libs
                    .iter()
                    .any(|l| l == "customext" || l == "framework:CustomFw"),
                "expected Attempt 1 missing_native_libs to include customext and/or framework:CustomFw, got {:?}",
                fb.missing_native_libs
            );
            assert!(
                !fb.missing_native_libs.iter().any(|l| l == "framework:for"),
                "framework:for must never be emitted, got {:?}",
                fb.missing_native_libs
            );
        }
        ExecuteOutcomeEvent::Completed(res) => {
            panic!("expected Attempt 1 LinkFallback, got Completed({res:?})");
        }
    }

    // Attempt 2: build sysroot/ext via build_augmented_sysroot_darwin_with_stubifier.
    let ext_dir = tmp.path().join("ext_libs");
    let fw_dir = tmp.path().join("ext_frameworks");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::create_dir_all(fw_dir.join("CustomFw.framework")).unwrap();
    fs::write(ext_dir.join("libcustomext.dylib"), b"\xcf\xfa\xed\xfe").unwrap();
    fs::write(
        fw_dir.join("CustomFw.framework/CustomFw.tbd"),
        r#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '@rpath/CustomFw.framework/CustomFw'
exports:
  - targets:         [ arm64-macos ]
    symbols:         [ _custom_fw_sym ]
...
"#,
    )
    .unwrap();

    let mut stub_cache = ElfStubCache::new();
    let stubify = |_dylib: &Path| -> Result<Vec<u8>, String> {
        Ok(br#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '@rpath/libcustomext.dylib'
exports:
  - targets:         [ arm64-macos ]
    symbols:         [ _custom_ext_sym ]
...
"#
        .to_vec())
    };
    let aug_bundle = build_augmented_sysroot_darwin_with_stubifier(
        &base_sdk,
        &AugmentedSysrootRequest {
            external_search_dirs: std::slice::from_ref(&ext_dir),
            external_framework_search_dirs: std::slice::from_ref(&fw_dir),
            in_target_native_dirs: &[],
            libs: &[
                ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "customext".to_string(),
                    verbatim: false,
                },
                ExternalLibRequest {
                    kind: ExternalLibKind::Framework,
                    name: "CustomFw".to_string(),
                    verbatim: false,
                },
            ],
            allow_external_dylibs: true,
            max_external_static_bytes: 16 * 1024 * 1024,
            min_macos_version: None,
        },
        &mut stub_cache,
        &stubify,
    )
    .expect("build_augmented_sysroot_darwin_with_stubifier must succeed");

    assert_eq!(aug_bundle.digest, sdk_digest, "sdk_digest must remain unchanged");
    assert_eq!(aug_bundle.metadata.ext_dirs, vec!["ext/0"]);
    assert_eq!(
        aug_bundle.metadata.framework_dirs,
        vec!["ext/frameworks/0"]
    );

    // Upload ONLY sysroot/ext and updated sysroot/metadata.json (do NOT re-upload sysroot/sdk).
    let ext_digest = upload_cas_blob(&mut cas, aug_bundle.ext_bytes.as_ref().unwrap()).await;
    assert_eq!(Some(&ext_digest), aug_bundle.ext_digest.as_ref());
    let aug_meta_digest =
        upload_cas_blob(&mut cas, aug_bundle.metadata_bytes.as_ref().unwrap()).await;
    assert_ne!(aug_meta_digest, base_meta_digest);

    let mut attempt2_stream = exec
        .execute(darwin_execute_request(
            &tc.info,
            vec![
                regular_manifest_entry("src/main.rs", &combined_src),
                tree_manifest_entry("sysroot/sdk", &sdk_digest),
                regular_manifest_entry("sysroot/metadata.json", &aug_meta_digest),
                tree_manifest_entry("sysroot/ext", &ext_digest),
            ],
            combined_args,
            Vec::new(),
        ))
        .await
        .unwrap()
        .into_inner();
    let res2 = match recv_execute_outcome(&mut attempt2_stream).await {
        ExecuteOutcomeEvent::Completed(res) => res,
        ExecuteOutcomeEvent::LinkFallback(fb) => {
            panic!(
                "expected Attempt 2 with sysroot/ext to succeed, got LinkFallback: reason={:?}, missing={:?}",
                fb.reason, fb.missing_native_libs
            );
        }
    };
    assert_eq!(
        res2.exit_code, 0,
        "Attempt 2 failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&res2.stdout),
        String::from_utf8_lossy(&res2.stderr)
    );
    assert_eq!(res2.linked_glibc, None);
    let exe_out = res2
        .outputs
        .iter()
        .find(|o| o.rel_path == "combined_ext_app" && o.is_executable)
        .expect("expected combined_ext_app executable output");
    let exe_bytes = download_cas_bytes(&mut cas, &exe_out.digest)
        .await
        .expect("download combined_ext_app");
    assert_valid_arm64_macho_exe(&exe_bytes, "combined_ext_app");

    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn darwin_path_leak_and_debuginfo_option_b_and_tenant_cas_isolation() {
    let Some(tc) = find_darwin_lld_toolchain() else {
        eprintln!(
            "skipping darwin_path_leak_and_debuginfo_option_b_and_tenant_cas_isolation: no local toolchain with supports_darwin_lld_linking + aarch64-apple-darwin"
        );
        return;
    };

    // 1. Option B debuginfo classification check.
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();

    let dbg2_args = vec![
        "--target".to_string(),
        "aarch64-apple-darwin".to_string(),
        "--crate-name".to_string(),
        "dbg_app".to_string(),
        "--crate-type".to_string(),
        "bin".to_string(),
        "-C".to_string(),
        "debuginfo=2".to_string(),
        "src/main.rs".to_string(),
    ];
    match classify_rustc_args_for_host(
        &dbg2_args,
        &ws,
        Some(&ws),
        None,
        None,
        &[],
        Some("aarch64-apple-darwin"),
    ) {
        Classification::RemoteEligible(r) | Classification::RemoteLinkable { remote: r, .. } => {
            assert!(
                r.debuginfo_enabled,
                "expected debuginfo=2 to set debuginfo_enabled=true"
            );
        }
        other => {
            panic!("expected RemoteEligible or RemoteLinkable for debuginfo=2 check, got {other:?}")
        }
    }

    let dbg0_args = vec![
        "--target".to_string(),
        "aarch64-apple-darwin".to_string(),
        "--crate-name".to_string(),
        "dbg_app".to_string(),
        "--crate-type".to_string(),
        "bin".to_string(),
        "-C".to_string(),
        "debuginfo=0".to_string(),
        "src/main.rs".to_string(),
    ];
    match classify_rustc_args_for_host(
        &dbg0_args,
        &ws,
        Some(&ws),
        None,
        None,
        &[],
        Some("aarch64-apple-darwin"),
    ) {
        Classification::RemoteEligible(r) | Classification::RemoteLinkable { remote: r, .. } => {
            assert!(
                !r.debuginfo_enabled,
                "expected debuginfo=0 to set debuginfo_enabled=false"
            );
        }
        other => {
            panic!("expected RemoteEligible or RemoteLinkable for debuginfo=0 check, got {other:?}")
        }
    }

    // 2. Real Coordinator (multi-tenant) + real Linux worker.
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord = MultiTenantCoord::start(ca_pem.clone(), server_pem, server_key).await;

    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-darwin-t3"),
        None,
        "m13b2-t3-worker",
    );
    let tenant_a_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-a"),
        None,
        Some(TenantQuotas::pro()),
        "m13b2-t3-tenant-a",
    );
    let tenant_b_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-b"),
        None,
        Some(TenantQuotas::pro()),
        "m13b2-t3-tenant-b",
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-darwin-t3",
        Some(ca_pem),
        Some(worker_secret),
    );
    let mut exec_a = MultiTenantCoord::exec_client(coord.connect(&tenant_a_secret).await);
    let mut cas_a = MultiTenantCoord::cas_client(coord.connect(&tenant_a_secret).await);
    let mut cas_b = MultiTenantCoord::cas_client(coord.connect(&tenant_b_secret).await);
    wait_for_darwin_worker(&mut exec_a).await;

    // Tenant A uploads private sysroot/sdk.
    let base_sdk = build_synthetic_macos_14_5_sdk(tmp.path());
    let sdk_digest = upload_cas_blob(&mut cas_a, &base_sdk.bundle.bytes).await;
    let meta_digest =
        upload_cas_blob(&mut cas_a, base_sdk.bundle.metadata_bytes.as_ref().unwrap()).await;

    // Multi-tenant CAS PoP isolation check: Tenant B must NOT see or download Tenant A's SDK.
    let missing = cas_b
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![sdk_digest.clone()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        missing.missing_digests,
        vec![sdk_digest.clone()],
        "Tenant B must see Tenant A's private sysroot/sdk digest as missing"
    );

    let err = download_cas_bytes(&mut cas_b, &sdk_digest)
        .await
        .expect_err("Tenant B must NOT be able to download Tenant A's private sysroot/sdk");
    assert!(
        matches!(err.code(), Code::PermissionDenied | Code::NotFound),
        "expected PERMISSION_DENIED or NOT_FOUND for cross-tenant SDK download, got {:?}",
        err.code()
    );

    // 3. Mach-O path_leak check: compile bin embedding env!("CARGO_MANIFEST_DIR").
    let leak_src = upload_cas_blob(
        &mut cas_a,
        b"fn main() { println!(\"{}\", env!(\"CARGO_MANIFEST_DIR\")); }\n",
    )
    .await;
    let req = darwin_execute_request(
        &tc.info,
        vec![
            regular_manifest_entry("src/main.rs", &leak_src),
            tree_manifest_entry("sysroot/sdk", &sdk_digest),
            regular_manifest_entry("sysroot/metadata.json", &meta_digest),
        ],
        vec![
            "--crate-name".to_string(),
            "darwin_leak_app".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "-C".to_string(),
            "debuginfo=0".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ],
        vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        }],
    );

    let mut stream = exec_a.execute(req).await.unwrap().into_inner();
    let res = match recv_execute_outcome(&mut stream).await {
        ExecuteOutcomeEvent::Completed(res) => res,
        ExecuteOutcomeEvent::LinkFallback(fb) => {
            panic!(
                "expected Darwin path_leak bin link to succeed, got LinkFallback: {:?}",
                fb.reason
            );
        }
    };
    assert_eq!(
        res.exit_code, 0,
        "Darwin path_leak bin failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&res.stdout),
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(
        res.embeds_canonical_src_path,
        "expected linked ARM64 Mach-O executable to set embeds_canonical_src_path=true"
    );

    let exe_out = res
        .outputs
        .iter()
        .find(|o| o.rel_path == "darwin_leak_app" && o.is_executable)
        .expect("expected darwin_leak_app output");
    let exe_bytes = download_cas_bytes(&mut cas_a, &exe_out.digest)
        .await
        .expect("download darwin_leak_app");
    assert_valid_arm64_macho_exe(&exe_bytes, "darwin_leak_app");

    worker.shutdown().await;
}
