#![cfg(all(unix, target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::cas::{decode_inline_blob, decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::sysroot::darwin::build_darwin_base_sysroot_from_sdk_dir;
use shardc::client::sysroot::{BaseSysrootCacheData, SysrootFlavor};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::doctest::{DOCTEST_MANIFEST_FILENAME, DoctestManifest, validate_doctest_manifest};
use shardc::proto::build_telemetry_service_client::BuildTelemetryServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, CrateKindProto, DownloadBlobRequest, DriverKind, ExecuteEvent, ExecuteRequest,
    GetBuildRequest, GetClusterStatusRequest, GlibcVersion, InlineBlob, InputFile, InputKind,
    LinkMode, ListBuildsRequest, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES, OutputFile,
    PROTOCOL_VERSION, RustdocMergeMode, ToolchainInfo, WorkerRegister, WorkerSummary,
    WorkerToCoordinator, coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::executor::validate_macho_arm64_executable_header;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{
    DiscoveredToolchain, detect_glibc_version, discover_toolchains, probe_rustc_binary,
};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

const SANITIZED_ENV_VARS: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTDOC",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_INCREMENTAL",
    "CARGO_BUILD_INCREMENTAL",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_JOBS",
    "RUSTUP_TOOLCHAIN",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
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
    "SHARDC_COORDINATOR_MULTI_TENANT",
    "SHARDC_COORDINATOR_AUTH_DB",
    "SHARDC_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT",
    "SHARDC_COORDINATOR_REQUIRE_SANDBOXED_WORKERS",
    "SHARDC_CLIENT_CACHE_LINKED_BINARIES",
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_DIRECT_FETCH",
    "SHARDC_CLIENT_AUTO_ENV_DISCOVERY",
    "SHARDC_REMOTE_CLIPPY",
    "SHARDC_REMOTE_RUSTDOC_TESTS",
    "SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP",
    "SHARDC_TRACE_FILE",
    "SHARDC_TELEMETRY",
    "SHARDC_BUILD_ID",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORKER_TENANT_POOL",
    "SHARDC_WORKER_CAS_LISTEN",
    "SHARDC_WORKER_CAS_ADVERTISE",
    "SHARDC_WORKER_SANDBOX_MODE",
    "SHARDC_WORKER_BWRAP_PATH",
    "SHARDC_WORKER_MAX_JOB_FSIZE_BYTES",
    "SHARDC_WORK_DIR",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES",
    "SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES",
    "SHARDC_DIRECT_FETCH",
    "SHARDC_COORDINATOR_TLS_CERT",
    "SHARDC_COORDINATOR_TLS_KEY",
    "SHARDC_COORDINATOR_AUTH_TOKEN_FILE",
    "SHARDC_TLS_CA_CERT",
    "SHARDC_CLIENT_TLS_CA_CERT",
    "SHARDC_WORKER_TLS_CA_CERT",
    "SHARDC_AUTH_TOKEN_FILE",
    "SHARDC_CLIENT_AUTH_TOKEN_FILE",
    "SHARDC_WORKER_AUTH_TOKEN_FILE",
    "SHARDC_AUTH_TOKEN",
    "SHARDC_ALLOW_INSECURE_HTTP_TOKEN",
    "LD_LIBRARY_PATH",
    "RUSTDOC",
    "SHARDC_REAL_RUSTDOC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "RUSTC_BOOTSTRAP",
    "MAKEFLAGS",
    "CARGO_MAKEFLAGS",
    "MFLAGS",
    "CARGO_MANIFEST_DIR",
    "OUT_DIR",
    "CLIPPY_ARGS",
    "CLIPPY_CONF_DIR",
    "CLIPPY_DISABLE_DOCS_LINKS",
    "__CARGO_FIX_PLZ",
];

/// Standard C/POSIX/pthread/dyld/unwind/mach symbols referenced by `aarch64-apple-darwin`
/// `libstd` / `libpanic_unwind` / `libunwind` when linking a Rust standalone doctest binary.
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
            "/CN=shardc-m14c-test-ca",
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

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_auth_token_file(path: &Path, token: &str) -> PathBuf {
    write_file(path, &format!("{token}\n"));
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_path_buf()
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

fn sanitize_cmd_env(cmd: &mut Command) {
    for key in SANITIZED_ENV_VARS {
        cmd.env_remove(key);
    }
    for (key, _) in std::env::vars_os() {
        if let Some(k) = key.to_str()
            && ((k.starts_with("CARGO_TARGET_") && k.ends_with("_RUNNER"))
                || k.starts_with("SHARDC_REMOTE_RUSTDOC_"))
        {
            cmd.env_remove(&key);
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
    async fn start_with_config(
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        configure: impl FnOnce(&mut Config, &Path),
    ) -> Self {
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
        configure(&mut coord_cfg, owned_dir.path());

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

    fn worker_client(ch: CoordinatorChannel) -> WorkerServiceClient<CoordinatorChannel> {
        WorkerServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn telemetry_client(ch: CoordinatorChannel) -> BuildTelemetryServiceClient<CoordinatorChannel> {
        BuildTelemetryServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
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
        worker_cfg.worker.auto_install_toolchains = false;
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

async fn wait_for_workers(
    exec: &mut ExecutionServiceClient<CoordinatorChannel>,
    expected_count: usize,
    predicate: impl Fn(&WorkerSummary) -> bool,
    desc: &str,
) -> Vec<WorkerSummary> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let st = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        let matching: Vec<WorkerSummary> =
            st.workers.iter().filter(|w| predicate(w)).cloned().collect();
        if matching.len() >= expected_count {
            return matching;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected_count} worker(s) matching ({desc}); last status: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_for_zero_workers(exec: &mut ExecutionServiceClient<CoordinatorChannel>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        if st.workers.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for 0 workers; last status: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn upload_cas_bytes(cas: &mut CasServiceClient<CoordinatorChannel>, data: &[u8]) -> String {
    let digest = blake3::hash(data).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, data).unwrap();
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
) -> Vec<u8> {
    let mut stream = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await
        .expect("cas.download_blob failed")
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = stream.message().await.unwrap() {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
            .expect("decompress chunk failed");
        out.extend_from_slice(&raw);
    }
    assert_eq!(blake3::hash(&out).to_hex().as_str(), digest);
    out
}

async fn fetch_output_bytes(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    inline_blobs: &[InlineBlob],
    output: &OutputFile,
) -> Vec<u8> {
    if let Some(blob) = inline_blobs.iter().find(|b| b.digest == output.digest) {
        let (digest, raw) = decode_inline_blob(blob.clone(), MAX_INLINE_OUTPUT_FILE_BYTES)
            .expect("decoding inline output blob failed");
        assert_eq!(digest, output.digest);
        return raw;
    }
    download_cas_bytes(cas, &output.digest).await
}

struct ExecuteStreamOutcome {
    inline_blobs: Vec<InlineBlob>,
    terminal: execute_event::Event,
}

async fn run_execute(
    exec: &mut ExecutionServiceClient<CoordinatorChannel>,
    req: ExecuteRequest,
    timeout: Duration,
) -> ExecuteStreamOutcome {
    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev: ExecuteEvent = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream returned error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => {}
            Some(other) => {
                return ExecuteStreamOutcome {
                    inline_blobs: ev.inline_blobs,
                    terminal: other,
                };
            }
            None => panic!("ExecuteEvent had empty event"),
        }
    }
}

fn unwrap_completed(outcome: ExecuteStreamOutcome) -> (ActionResult, Vec<InlineBlob>) {
    match outcome.terminal {
        execute_event::Event::Completed(res) => (res, outcome.inline_blobs),
        other => panic!("expected Completed event, got {other:?}"),
    }
}

async fn read_doctest_manifest(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    res: &ActionResult,
    inline_blobs: &[InlineBlob],
) -> DoctestManifest {
    let manifest_out = res
        .outputs
        .iter()
        .find(|o| o.rel_path == DOCTEST_MANIFEST_FILENAME)
        .unwrap_or_else(|| {
            panic!(
                "missing {DOCTEST_MANIFEST_FILENAME} in outputs: {:?}",
                res.outputs
            )
        });
    assert!(!manifest_out.is_executable);
    let raw = fetch_output_bytes(cas, inline_blobs, manifest_out).await;
    let manifest: DoctestManifest =
        serde_json::from_slice(&raw).expect("failed parsing DoctestManifest JSON");
    validate_doctest_manifest(&manifest).expect("DoctestManifest failed validation");
    manifest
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
    data
}

fn find_darwin_rustdoc_toolchain() -> Option<DiscoveredToolchain> {
    discover_toolchains().into_iter().find(|tc| {
        tc.info.supports_darwin_lld_linking
            && tc.info.rustdoc_supported
            && tc.rustdoc_bin.as_ref().is_some_and(|p| p.is_file())
            && tc
                .info
                .target_triples
                .iter()
                .any(|t| t == "aarch64-apple-darwin")
    })
}

async fn compile_darwin_rlib_and_upload(
    tc: &DiscoveredToolchain,
    cas: &mut CasServiceClient<CoordinatorChannel>,
    dir: &Path,
    crate_name: &str,
    src_bytes: &[u8],
) -> (String, String) {
    let src_digest = upload_cas_bytes(cas, src_bytes).await;
    let src_path = dir.join(format!("{crate_name}.rs"));
    let rlib_path = dir.join(format!("lib{crate_name}.rlib"));
    fs::write(&src_path, src_bytes).unwrap();
    let out = Command::new(&tc.rustc_bin)
        .args([
            "--target",
            "aarch64-apple-darwin",
            "--edition",
            "2021",
            "--crate-name",
            crate_name,
            "--crate-type",
            "lib",
            "--emit=metadata,link",
            "-C",
            "debuginfo=0",
            "-o",
        ])
        .arg(&rlib_path)
        .arg(&src_path)
        .output()
        .await
        .expect("failed running local rustc to build darwin rlib");
    assert!(
        out.status.success(),
        "local rustc --target aarch64-apple-darwin failed building lib{crate_name}.rlib:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let rlib_bytes = fs::read(&rlib_path).unwrap();
    let rlib_digest = upload_cas_bytes(cas, &rlib_bytes).await;
    (src_digest, rlib_digest)
}

fn build_darwin_rustdoc_request(
    tc: &DiscoveredToolchain,
    crate_name: &str,
    src_digest: &str,
    rlib_digest: &str,
    sdk_digest: &str,
    meta_digest: &str,
) -> ExecuteRequest {
    let rlib_name = format!("lib{crate_name}.rlib");
    let mut input_manifest = vec![
        InputFile {
            canonical_path: "src/src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest.to_string(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: format!("deps/{rlib_name}"),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: rlib_digest.to_string(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: "sysroot/sdk".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: sdk_digest.to_string(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: "sysroot/metadata.json".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: meta_digest.to_string(),
            symlink_target: String::new(),
        },
    ];
    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));

    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.info.rustc_release.clone(),
        rustc_commit_hash: tc.info.commit_hash.clone(),
        rustc_commit_date: tc.info.commit_date.clone(),
        host_triple: tc.info.host_triple.clone(),
        target_triple: "aarch64-apple-darwin".to_string(),
        llvm_version: tc.info.llvm_version.clone(),
        normalized_args: vec![
            "--edition".to_string(),
            "2021".to_string(),
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--test".to_string(),
            "-C".to_string(),
            "debuginfo=0".to_string(),
            "-L".to_string(),
            "dependency=/__shardc__/deps".to_string(),
            "--extern".to_string(),
            format!("{crate_name}=/__shardc__/deps/{rlib_name}"),
            "--".to_string(),
            "src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest,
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
        driver_kind: DriverKind::RustdocTest as i32,
        rustdoc_merge_mode: RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14c_e2e_darwin_macho_rustdoc_linking_and_zero_exe() {
    let Some(tc) = find_darwin_rustdoc_toolchain() else {
        eprintln!(
            "skipping m14c_e2e_darwin_macho_rustdoc_linking_and_zero_exe: no local toolchain with aarch64-apple-darwin stdlib, supports_darwin_lld_linking, and rustdoc_supported"
        );
        return;
    };

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_, _| {})
            .await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14c-t1-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14c-darwin"),
        None,
        "m14c-t1-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14c-t1"),
        None,
        Some(TenantQuotas::pro()),
        "m14c-t1-tenant",
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m14c-darwin",
        Some(ca_pem),
        Some(worker_secret),
    );
    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    let mut tenant_exec = MultiTenantCoord::exec_client(coord.connect(&tenant_secret).await);
    let mut cas = MultiTenantCoord::cas_client(coord.connect(&tenant_secret).await);

    let tc_commit = tc.info.commit_hash.clone();
    wait_for_workers(
        &mut admin_exec,
        1,
        |w| {
            w.supports_tree_bundles
                && w.toolchains.iter().any(|wt| {
                    wt.commit_hash == tc_commit
                        && wt.supports_darwin_lld_linking
                        && wt.rustdoc_supported
                        && wt
                            .target_triples
                            .iter()
                            .any(|t| t == "aarch64-apple-darwin")
                })
        },
        "Darwin-LLD + rustdoc worker",
    )
    .await;

    let base_sdk = build_synthetic_macos_14_5_sdk(tmp.path());
    let sdk_digest = upload_cas_bytes(&mut cas, &base_sdk.bundle.bytes).await;
    let meta_digest =
        upload_cas_bytes(&mut cas, base_sdk.bundle.metadata_bytes.as_ref().unwrap()).await;

    // 1. Runnable Edition 2021 standalone doctest crate -> 1 valid ARM64 Mach-O executable + doctest-manifest.json.
    let runnable_src = br#"/// Adds two integers.
///
/// ```
/// assert_eq!(darwin_doc_run::add(2, 3), 5);
/// ```
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
"#;
    let (run_src_digest, run_rlib_digest) = compile_darwin_rlib_and_upload(
        &tc,
        &mut cas,
        tmp.path(),
        "darwin_doc_run",
        runnable_src,
    )
    .await;
    let run_req = build_darwin_rustdoc_request(
        &tc,
        "darwin_doc_run",
        &run_src_digest,
        &run_rlib_digest,
        &sdk_digest,
        &meta_digest,
    );
    let (run_res, run_blobs) = unwrap_completed(
        run_execute(&mut tenant_exec, run_req, Duration::from_secs(60)).await,
    );
    assert_eq!(
        run_res.exit_code,
        0,
        "Darwin 1-exe rustdoc --test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run_res.stdout),
        String::from_utf8_lossy(&run_res.stderr),
    );
    let run_manifest = read_doctest_manifest(&mut cas, &run_res, &run_blobs).await;
    assert_eq!(
        run_manifest.executables.len(),
        1,
        "expected 1 doctest executable, got {:?}",
        run_manifest.executables
    );
    assert_eq!(run_manifest.executables[0].rel_path, "doctests/0/rust_out");
    let exe_out = run_res
        .outputs
        .iter()
        .find(|o| o.rel_path == "doctests/0/rust_out" && o.is_executable)
        .unwrap_or_else(|| {
            panic!(
                "expected executable doctests/0/rust_out in {:?}",
                run_res.outputs
            )
        });
    let exe_bytes = fetch_output_bytes(&mut cas, &run_blobs, exe_out).await;
    assert_valid_arm64_macho_exe(&exe_bytes, "darwin_doc_run doctests/0/rust_out");

    // 2. 0-executable Darwin doctest crate (compile_fail + ignore only) -> Completed with doctest-manifest.json only.
    let zero_src = br#"/// Compile-fail doctest.
///
/// ```compile_fail
/// let bad: u32 = "not_a_u32";
/// ```
///
/// Ignored doctest.
///
/// ```ignore
/// compile_error!("ignored");
/// ```
pub fn noop() {}
"#;
    let (zero_src_digest, zero_rlib_digest) = compile_darwin_rlib_and_upload(
        &tc,
        &mut cas,
        tmp.path(),
        "darwin_doc_zero",
        zero_src,
    )
    .await;
    let zero_req = build_darwin_rustdoc_request(
        &tc,
        "darwin_doc_zero",
        &zero_src_digest,
        &zero_rlib_digest,
        &sdk_digest,
        &meta_digest,
    );
    let (zero_res, zero_blobs) = unwrap_completed(
        run_execute(&mut tenant_exec, zero_req, Duration::from_secs(60)).await,
    );
    assert_eq!(
        zero_res.exit_code,
        0,
        "Darwin 0-exe rustdoc --test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&zero_res.stdout),
        String::from_utf8_lossy(&zero_res.stderr),
    );
    assert_eq!(
        zero_res.outputs.len(),
        1,
        "expected only doctest-manifest.json for 0-exe Darwin crate, got {:?}",
        zero_res.outputs
    );
    assert_eq!(zero_res.outputs[0].rel_path, DOCTEST_MANIFEST_FILENAME);
    let zero_manifest = read_doctest_manifest(&mut cas, &zero_res, &zero_blobs).await;
    assert!(
        zero_manifest.executables.is_empty(),
        "expected 0 executables in manifest, got {:?}",
        zero_manifest.executables
    );

    worker.shutdown().await;
    coord.shutdown().await;
}

struct IsolatedCliEnv {
    _root: TempDir,
    xdg_config_home: PathBuf,
    xdg_runtime_dir: PathBuf,
    cargo_home: PathBuf,
}

impl IsolatedCliEnv {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let xdg_config_home = root.path().join("xdg_config");
        let xdg_runtime_dir = root.path().join("xdg_runtime");
        let cargo_home = root.path().join("cargo_home");
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&xdg_runtime_dir).unwrap();
        fs::set_permissions(&xdg_runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        Self {
            _root: root,
            xdg_config_home,
            xdg_runtime_dir,
            cargo_home,
        }
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        sanitize_cmd_env(&mut cmd);
        for (key, _) in std::env::vars_os() {
            if let Some(s) = key.to_str()
                && (s.starts_with("SHARDC_") || s.starts_with("CARGO_"))
            {
                cmd.env_remove(&key);
            }
        }
        cmd.env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime_dir)
            .env("CARGO_HOME", &self.cargo_home);
        cmd
    }

    async fn run_with_stdin(&self, cwd: &Path, args: &[&str], stdin_data: &str) -> Output {
        let mut child = self
            .command(cwd, args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn shardc {args:?}: {e}"));
        {
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin.write_all(stdin_data.as_bytes()).await.unwrap();
            stdin.shutdown().await.unwrap();
        }
        child.wait_with_output().await.unwrap()
    }
}

async fn connect_mock_worker(
    coord: &MultiTenantCoord,
    secret: &AuthTokenSecret,
    worker_id: &str,
    toolchain: ToolchainInfo,
    auto_install_toolchains: bool,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<shardc::proto::CoordinatorToWorker>,
) {
    let ch = coord.connect(secret).await;
    let mut wrk = MultiTenantCoord::worker_client(ch);
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains: vec![toolchain],
            glibc_version: detect_glibc_version().or(Some(GlibcVersion {
                major: 2,
                minor: 35,
            })),
            auto_install_toolchains,
            speed_score: 2.0,
            rtt_ms: 1.0,
            supports_tree_bundles: true,
            supports_native_linking: true,
            cas_advertise_url: String::new(),
            supports_conditional_overlapped_upload: false,
            tenant_pool: "default".to_string(),
            sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
            supports_manifest_dir_mount: false,
            supports_out_dir_mount: false,
            supports_workspace_layout: false,
            supports_ws_manifest: false,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            max_job_memory_bytes: 0,
            dtlto_clang_backends: Vec::new(),
            supports_binary_delta: false,
            supports_dtlto_split_debuginfo: false,
        })),
    })
    .await
    .unwrap();
    let mut inbound = wrk
        .worker_session(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let reg = inbound.message().await.unwrap().unwrap();
    assert!(matches!(
        reg.msg,
        Some(coordinator_to_worker::Msg::Registered(_))
    ));
    (tx, inbound)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14c_e2e_doctor_cluster_clippy_readiness() {
    let local_tc = probe_rustc_binary(Path::new("rustc"))
        .expect("probe local rustc")
        .expect("expected valid local rustc");

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_, _| {})
            .await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14c-t2-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14c-doc"),
        None,
        "m14c-t2-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14c-t2"),
        None,
        Some(TenantQuotas::pro()),
        "m14c-t2-tenant",
    );

    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);

    let env = IsolatedCliEnv::new();
    let work_dir = TempDir::new().unwrap();
    let login_out = env
        .run_with_stdin(
            work_dir.path(),
            &[
                "login",
                "--coordinator",
                &coord.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--token-stdin",
                "--json",
            ],
            &format!("{}\n", tenant_secret.as_str()),
        )
        .await;
    assert_output_ok(&login_out, "shardc login before doctor");

    let make_tc = |clippy_supported: bool, rustdoc_supported: bool| -> ToolchainInfo {
        let mut info = local_tc.info.clone();
        info.clippy_supported = clippy_supported;
        info.rustdoc_supported = rustdoc_supported;
        info
    };

    let find_check = |json: &serde_json::Value, id: &str| -> serde_json::Value {
        json["sections"]
            .as_array()
            .expect("sections array")
            .iter()
            .flat_map(|s| s["checks"].as_array().into_iter().flatten())
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing check {id} in {json}"))
            .clone()
    };

    // 1. Worker with clippy_supported=true, rustdoc_supported=true -> Pass ("clippy=1, rustdoc=1").
    let (w1_tx, w1_rx) = connect_mock_worker(
        &coord,
        &worker_secret,
        "w-m14c-doc-1",
        make_tc(true, true),
        false,
    )
    .await;
    wait_for_workers(&mut admin_exec, 1, |_| true, "mock worker 1").await;

    let out1 = env
        .command(work_dir.path(), &["doctor", "--json"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "shardc doctor --json (subcase 1)");
    let json1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(json1["schema_version"], 2);
    assert_eq!(json1["ok"], true);
    let c1 = find_check(&json1, "cluster.clippy");
    assert_eq!(c1["status"], "pass", "subcase 1: {c1:?}");
    let m1 = c1["meta"].as_str().unwrap_or("");
    assert!(
        m1.contains("clippy=1, rustdoc=1"),
        "expected clippy=1, rustdoc=1 in meta, got: {m1}"
    );
    drop(w1_tx);
    drop(w1_rx);
    wait_for_zero_workers(&mut admin_exec).await;

    // 2. Worker with clippy_supported=false, auto_install_toolchains=false -> Warn, ok == true.
    let (w2_tx, w2_rx) = connect_mock_worker(
        &coord,
        &worker_secret,
        "w-m14c-doc-2",
        make_tc(false, true),
        false,
    )
    .await;
    wait_for_workers(&mut admin_exec, 1, |_| true, "mock worker 2").await;

    let out2 = env
        .command(work_dir.path(), &["doctor", "--json"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "shardc doctor --json (subcase 2)");
    let json2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(json2["schema_version"], 2);
    assert_eq!(json2["ok"], true);
    let c2 = find_check(&json2, "cluster.clippy");
    assert_eq!(c2["status"], "warn", "subcase 2: {c2:?}");
    drop(w2_tx);
    drop(w2_rx);
    wait_for_zero_workers(&mut admin_exec).await;

    // 3. Worker with clippy_supported=false, auto_install_toolchains=true -> Pass ("auto_install=true").
    let (w3_tx, w3_rx) = connect_mock_worker(
        &coord,
        &worker_secret,
        "w-m14c-doc-3",
        make_tc(false, false),
        true,
    )
    .await;
    wait_for_workers(&mut admin_exec, 1, |_| true, "mock worker 3").await;

    let out3 = env
        .command(work_dir.path(), &["doctor", "--json"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "shardc doctor --json (subcase 3)");
    let json3: serde_json::Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(json3["schema_version"], 2);
    assert_eq!(json3["ok"], true);
    let c3 = find_check(&json3, "cluster.clippy");
    assert_eq!(c3["status"], "pass", "subcase 3: {c3:?}");
    let m3 = c3["meta"].as_str().unwrap_or("");
    assert!(
        m3.contains("auto_install=true"),
        "expected auto_install=true in meta, got: {m3}"
    );

    drop(w3_tx);
    drop(w3_rx);
    coord.shutdown().await;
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

struct TelemetryClientEnv {
    _client_dir: TempDir,
    client_data_dir: PathBuf,
    daemon_socket: PathBuf,
    xdg_config_home: PathBuf,
    cargo_home: PathBuf,
    pin_stable_toolchain: bool,
    toolchain: DiscoveredToolchain,
}

impl Drop for TelemetryClientEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl TelemetryClientEnv {
    async fn new() -> Self {
        let client_dir = TempDir::new().unwrap();
        let client_data_dir = client_dir.path().join("data");
        let daemon_socket = client_dir.path().join("daemon.sock");
        let xdg_config_home = client_dir.path().join("xdg_config");
        let cargo_home = client_dir.path().join("cargo_home");
        fs::create_dir_all(&client_data_dir).unwrap();
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        let stable_out = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await;
        let (pin_stable_toolchain, target_rustc) = match stable_out {
            Ok(out) if out.status.success() => {
                let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if p.is_empty() {
                    (false, PathBuf::from("rustc"))
                } else {
                    (true, PathBuf::from(p))
                }
            }
            _ => (false, PathBuf::from("rustc")),
        };

        let probed = probe_rustc_binary(&target_rustc)
            .expect("failed to probe target rustc")
            .expect("expected valid rustc binary for E2E test");
        let toolchain = discover_toolchains()
            .into_iter()
            .find(|tc| tc.info.commit_hash == probed.info.commit_hash)
            .unwrap_or(probed);
        assert!(
            toolchain.info.rustdoc_supported && toolchain.info.supports_sysroot_lld_linking,
            "pinned toolchain {} must support rustdoc and sysroot-lld linking: {:?}",
            toolchain.info.rustc_release,
            toolchain.info
        );

        Self {
            _client_dir: client_dir,
            client_data_dir,
            daemon_socket,
            xdg_config_home,
            cargo_home,
            pin_stable_toolchain,
            toolchain,
        }
    }

    fn write_client_config(
        &self,
        path: &Path,
        coord_url: &str,
        ca_pem: &Path,
        token_file: &Path,
    ) {
        write_file(
            path,
            &format!(
                "data_dir = \"{}\"\n\n[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\ndaemon_socket = \"{}\"\ncolocated_worker = true\nthin_target = true\ncache_linked_binaries = true\nremote_rustdoc_tests = true\nremote_clippy = true\nupload_build_telemetry = true\n",
                self.client_data_dir.display(),
                coord_url,
                ca_pem.display(),
                token_file.display(),
                self.daemon_socket.display(),
            ),
        );
    }

    fn shardc_cargo_command(&self, cwd: &Path, cfg_path: &Path, cargo_args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd)
            .arg("--config")
            .arg(cfg_path)
            .arg("cargo")
            .args(cargo_args);
        sanitize_cmd_env(&mut cmd);
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14c_e2e_telemetry_remote_rustdoc_test_and_clippy_persistence() {
    let env = TelemetryClientEnv::new().await;
    let tc_commit = env.toolchain.info.commit_hash.clone();
    let has_clippy = env.toolchain.info.clippy_supported
        && env
            .toolchain
            .clippy_bin
            .as_ref()
            .is_some_and(|p| p.is_file());

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord = MultiTenantCoord::start_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg, data_dir| {
            cfg.coordinator.auth_db_path = Some(data_dir.join("auth.db"));
        },
    )
    .await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14c-t3-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14c-tel"),
        None,
        "m14c-t3-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14c-t3"),
        None,
        Some(TenantQuotas::pro()),
        "m14c-t3-tenant",
    );
    let tenant_token_file =
        write_auth_token_file(&tmp.path().join("tenant.token"), tenant_secret.as_str());

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m14c-tel",
        Some(ca_pem.clone()),
        Some(worker_secret),
    );
    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    wait_for_workers(
        &mut admin_exec,
        1,
        |w| {
            w.supports_tree_bundles
                && w.toolchains.iter().any(|wt| {
                    wt.commit_hash == tc_commit
                        && wt.rustdoc_supported
                        && wt.supports_sysroot_lld_linking
                        && (!has_clippy || wt.clippy_supported)
                })
        },
        "worker matching pinned toolchain for rustdoc and clippy telemetry",
    )
    .await;

    let cfg_path = tmp.path().join("shardc-client.toml");
    env.write_client_config(&cfg_path, &coord.coord_url, &ca_pem, &tenant_token_file);

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"doc_tel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"/// Adds two numbers.
///
/// ```
/// assert_eq!(doc_tel::add(2, 3), 5);
/// ```
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );

    // 1. Run real `shardc cargo test --doc` with upload_build_telemetry = true.
    let target_doc = ws.path().join("target_doc");
    let mut doc_cmd = env.shardc_cargo_command(ws.path(), &cfg_path, &["test", "--doc"]);
    doc_cmd.env("CARGO_TARGET_DIR", &target_doc);
    let doc_out = doc_cmd.output().await.unwrap();
    assert_output_ok(&doc_out, "shardc cargo test --doc");

    let mut bt = MultiTenantCoord::telemetry_client(coord.connect(&tenant_secret).await);
    let list_doc = bt
        .list_builds(ListBuildsRequest::default())
        .await
        .unwrap()
        .into_inner();
    let doc_summary = list_doc
        .builds
        .iter()
        .find(|b| b.command.contains("--doc"))
        .unwrap_or_else(|| {
            panic!(
                "expected a persisted build with command containing --doc, got: {:?}",
                list_doc.builds
            )
        });
    assert!(doc_summary.command.contains("--doc"));
    assert!(
        doc_summary
            .offload_category_counts
            .get("remote_rustdoc_test")
            .copied()
            .unwrap_or(0)
            >= 1,
        "expected remote_rustdoc_test >= 1 in {:?}",
        doc_summary.offload_category_counts
    );

    let doc_detail = bt
        .get_build(GetBuildRequest {
            tenant_id: None,
            build_id: doc_summary.build_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        doc_detail.spans.iter().any(|s| {
            s.kind == CrateKindProto::CrateKindRustdocTest as i32
                && s.offload_category == "remote_rustdoc_test"
        }),
        "expected CrateKindRustdocTest span with remote_rustdoc_test in {:?}",
        doc_detail.spans
    );

    // 2. When host has clippy-driver, also run `shardc cargo clippy` and verify remote_clippy telemetry.
    if has_clippy {
        let target_clippy = ws.path().join("target_clippy");
        let mut clippy_cmd = env.shardc_cargo_command(ws.path(), &cfg_path, &["clippy"]);
        clippy_cmd.env("CARGO_TARGET_DIR", &target_clippy);
        let clippy_out = clippy_cmd.output().await.unwrap();
        assert_output_ok(&clippy_out, "shardc cargo clippy");

        let list_clippy = bt
            .list_builds(ListBuildsRequest::default())
            .await
            .unwrap()
            .into_inner();
        let clippy_summary = list_clippy
            .builds
            .iter()
            .find(|b| b.command.contains("clippy"))
            .unwrap_or_else(|| {
                panic!(
                    "expected a persisted build with command containing clippy, got: {:?}",
                    list_clippy.builds
                )
            });
        assert!(
            clippy_summary
                .offload_category_counts
                .get("remote_clippy")
                .copied()
                .unwrap_or(0)
                >= 1,
            "expected remote_clippy >= 1 in {:?}",
            clippy_summary.offload_category_counts
        );

        let clippy_detail = bt
            .get_build(GetBuildRequest {
                tenant_id: None,
                build_id: clippy_summary.build_id.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            clippy_detail.spans.iter().any(|s| {
                s.kind == CrateKindProto::CrateKindClippy as i32
                    && s.offload_category == "remote_clippy"
            }),
            "expected CrateKindClippy span with remote_clippy in {:?}",
            clippy_detail.spans
        );
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}
