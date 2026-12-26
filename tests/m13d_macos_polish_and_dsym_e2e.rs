#![cfg(all(unix, target_os = "linux", target_env = "gnu"))]

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shardc::action_cache::PUBLIC_NAMESPACE;
use shardc::cas::{decode_inline_blob, decompress_chunk, encode_blob_chunks};
use shardc::client::doctor::{CheckStatus, evaluate_macos_cluster_readiness};
use shardc::client::sysroot::darwin::build_darwin_base_sysroot_from_sdk_dir;
use shardc::client::sysroot::{BaseSysrootCacheData, SysrootFlavor};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::prewarm::extract_prewarm_spec_from_request;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::build_telemetry_service_client::BuildTelemetryServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::prewarm_service_client::PrewarmServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, BuildSourceProto, BuildStatusProto, CrateKindProto, CrateOutcomeProto,
    CrateSpanProto, CratesIoHint, DownloadBlobRequest, ExecuteEvent, ExecuteRequest,
    GetBuildRequest, GetClusterStatusRequest, GetPrewarmStatsRequest, InlineBlob, InputFile,
    InputKind, JobCompleted, LeasePrewarmSpecsRequest, LinkFallbackEvent, LinkMode,
    ListBuildsRequest, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES, OutputFile,
    PROTOCOL_VERSION, ReportBuildRequest, ToolchainInfo, WorkerRegister, WorkerSummary,
    WorkerToCoordinator, coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
use shardc::worker::bitcode::{
    extract_rlib_member_with_ar, is_llvm_bitcode_bytes, is_valid_bitcode_object_bytes,
    list_rlib_members_with_ar,
};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::executor::validate_macho_arm64_executable_header;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{
    DiscoveredToolchain, discover_darwin_dsymutil, discover_darwin_llvm_ar, discover_toolchains,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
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

const SIX_SUBMODULE_LIB_SRC: &str = r#"
#[inline(never)]
pub(crate) fn root_helper(x: u64) -> u64 {
    x.wrapping_mul(3).wrapping_add(1)
}

mod m1 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::root_helper(x).wrapping_add(10)
    }
}

mod m2 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m1::f(x).wrapping_add(20)
    }
}

mod m3 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m2::f(x).wrapping_add(30)
    }
}

mod m4 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m3::f(x).wrapping_add(40)
    }
}

mod m5 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m4::f(x).wrapping_add(50)
    }
}

mod m6 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m5::f(x).wrapping_add(60)
    }
}

#[inline(never)]
pub fn compute(x: u64) -> u64 {
    m1::f(x)
        .wrapping_add(m2::f(x))
        .wrapping_add(m3::f(x))
        .wrapping_add(m4::f(x))
        .wrapping_add(m5::f(x))
        .wrapping_add(m6::f(x))
}
"#;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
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
            "/CN=shardc-m13d-test-ca",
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
    _owned_dir: Option<TempDir>,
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
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let data_dir = owned_dir.path().to_path_buf();
        Self::start_in_dir(
            Some(owned_dir),
            data_dir,
            ca_pem,
            server_pem,
            server_key,
            configure,
        )
        .await
    }

    async fn start_at_dir(
        data_dir: PathBuf,
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        Self::start_in_dir(None, data_dir, ca_pem, server_pem, server_key, configure).await
    }

    async fn start_in_dir(
        owned_dir: Option<TempDir>,
        data_dir: PathBuf,
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        configure: impl FnOnce(&mut Config),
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
        coord_cfg.coordinator.queue_wait_ms = 500;
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;
        configure(&mut coord_cfg);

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

    fn prewarm_client(ch: CoordinatorChannel) -> PrewarmServiceClient<CoordinatorChannel> {
        PrewarmServiceClient::new(ch)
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
    fn spawn_with_config(
        coord_url: &str,
        worker_id: &str,
        tls_ca_cert: Option<PathBuf>,
        auth_token: Option<AuthTokenSecret>,
        configure: impl FnOnce(&mut Config),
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
        configure(&mut worker_cfg);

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

fn find_darwin_bitcode_toolchain() -> Option<DiscoveredToolchain> {
    discover_toolchains().into_iter().find(|tc| {
        tc.info.bitcode_sharding_supported
            && tc.llvm_lib_path.as_ref().is_some_and(|p| p.is_file())
            && tc.info.llvm_targets.iter().any(|arch| arch == "aarch64")
            && tc
                .info
                .target_triples
                .iter()
                .any(|t| t == "aarch64-apple-darwin")
    })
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

fn build_synthetic_macos_14_5_sdk(root: &Path) -> BaseSysrootCacheData {
    let sdk_dir = root.join("MacOSX14.5.sdk");
    fs::create_dir_all(sdk_dir.join("usr/lib")).unwrap();
    fs::write(sdk_dir.join("usr/lib/libSystem.tbd"), LIBSYSTEM_TBD_V4).unwrap();
    symlink("libSystem.tbd", sdk_dir.join("usr/lib/libc.tbd")).unwrap();
    symlink("libSystem.tbd", sdk_dir.join("usr/lib/libm.tbd")).unwrap();
    symlink("libSystem.tbd", sdk_dir.join("usr/lib/libiconv.tbd")).unwrap();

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
    download_cas_bytes(cas, &output.digest)
        .await
        .expect("cas.download_blob for output must succeed")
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
    link_mode: LinkMode,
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
        normalized_env: Vec::new(),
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
        link_mode: link_mode as i32,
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

enum ExecuteOutcomeKind {
    Completed(ActionResult),
    LinkFallback(LinkFallbackEvent),
    UnavailableReason(String),
}

struct CollectedExecuteOutcome {
    accepted: Vec<(String, bool)>,
    inline_blobs: Vec<InlineBlob>,
    was_sharded: bool,
    remote_duration_ms: u64,
    kind: ExecuteOutcomeKind,
}

async fn recv_execute_outcome(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> CollectedExecuteOutcome {
    let mut accepted = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended before terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(id)) => {
                accepted.push((id, ev.is_sharded));
            }
            Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(execute_event::Event::Completed(res)) => {
                return CollectedExecuteOutcome {
                    accepted,
                    inline_blobs: ev.inline_blobs,
                    was_sharded: ev.was_sharded,
                    remote_duration_ms: ev.remote_duration_ms,
                    kind: ExecuteOutcomeKind::Completed(res),
                };
            }
            Some(execute_event::Event::LinkFallback(fb)) => {
                return CollectedExecuteOutcome {
                    accepted,
                    inline_blobs: ev.inline_blobs,
                    was_sharded: ev.was_sharded,
                    remote_duration_ms: ev.remote_duration_ms,
                    kind: ExecuteOutcomeKind::LinkFallback(fb),
                };
            }
            Some(execute_event::Event::UnavailableReason(reason)) => {
                return CollectedExecuteOutcome {
                    accepted,
                    inline_blobs: ev.inline_blobs,
                    was_sharded: ev.was_sharded,
                    remote_duration_ms: ev.remote_duration_ms,
                    kind: ExecuteOutcomeKind::UnavailableReason(reason),
                };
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

fn assert_valid_arm64_macho_dsym(bytes: &[u8], context: &str) {
    assert!(
        bytes.len() >= 32,
        "{context}: Mach-O dSYM too small ({} bytes)",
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
        10,
        "{context}: expected MH_DSYM (10)"
    );
}

fn find_macho64_section<'a>(
    obj_bytes: &'a [u8],
    segname_target: &str,
    sectname_target: &str,
) -> Option<&'a [u8]> {
    if obj_bytes.len() < 32 || obj_bytes[0..4] != [0xcf, 0xfa, 0xed, 0xfe] {
        return None;
    }
    let ncmds = u32::from_le_bytes(obj_bytes[16..20].try_into().ok()?) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(obj_bytes.get(off..off + 4)?.try_into().ok()?);
        let cmdsize = u32::from_le_bytes(obj_bytes.get(off + 4..off + 8)?.try_into().ok()?) as usize;
        if cmdsize < 8 || off + cmdsize > obj_bytes.len() {
            return None;
        }
        if cmd == 0x19 {
            let nsects =
                u32::from_le_bytes(obj_bytes.get(off + 64..off + 68)?.try_into().ok()?) as usize;
            let mut sec_off = off + 72;
            for _ in 0..nsects {
                if sec_off + 80 > off + cmdsize {
                    return None;
                }
                let sect_raw = &obj_bytes[sec_off..sec_off + 16];
                let seg_raw = &obj_bytes[sec_off + 16..sec_off + 32];
                fn trim_nul(b: &[u8]) -> Option<&str> {
                    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                    std::str::from_utf8(&b[..end]).ok()
                }
                if trim_nul(seg_raw) == Some(segname_target)
                    && trim_nul(sect_raw) == Some(sectname_target)
                {
                    let size = u64::from_le_bytes(
                        obj_bytes[sec_off + 40..sec_off + 48].try_into().ok()?,
                    ) as usize;
                    let fileoff = u32::from_le_bytes(
                        obj_bytes[sec_off + 48..sec_off + 52].try_into().ok()?,
                    ) as usize;
                    return obj_bytes.get(fileoff..fileoff.checked_add(size)?);
                }
                sec_off += 80;
            }
        }
        off += cmdsize;
    }
    None
}

fn make_tree_bundle_bytes(rel_path: &str, contents: &[u8]) -> (Vec<u8>, String) {
    let mut entries = vec![TreeEntry {
        rel_path: rel_path.to_string(),
        kind: TreeEntryKind::Regular {
            is_executable: false,
            data: contents.to_vec(),
        },
    }];
    let bytes = encode_tree_bundle(&mut entries).unwrap();
    let digest = blake3::hash(&bytes).to_hex().to_string();
    (bytes, digest)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13d_real_darwin_dsym_debug_remote_link_and_fallback_e2e() {
    let tc = find_darwin_lld_toolchain()
        .expect("expected local toolchain with supports_darwin_lld_linking + aarch64-apple-darwin");
    let _dsymutil = discover_darwin_dsymutil(None)
        .expect("expected dsymutil installed on big-server-vm");
    let _llvm_ar = discover_darwin_llvm_ar(None)
        .expect("expected llvm-ar installed on big-server-vm");

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));

    // 1. Live Coordinator + real Worker with dsymutil-21 + llvm-ar-21 + rust-lld.
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem.clone(), server_key.clone(), |_| {})
            .await;

    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m13d-dsym"),
        None,
        "m13d-t1-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m13d-t1"),
        None,
        Some(TenantQuotas::pro()),
        "m13d-t1-tenant",
    );

    let worker = RealWorkerHandle::spawn_with_config(
        &coord.coord_url,
        "w-m13d-dsym",
        Some(ca_pem.clone()),
        Some(worker_secret),
        |_| {},
    );
    let mut exec = MultiTenantCoord::exec_client(coord.connect(&tenant_secret).await);
    let mut cas = MultiTenantCoord::cas_client(coord.connect(&tenant_secret).await);

    let ready_workers = wait_for_workers(
        &mut exec,
        1,
        |w| {
            w.supports_darwin_dsymutil
                && w.supports_darwin_llvm_ar
                && w.toolchains.iter().any(|info| {
                    info.supports_darwin_lld_linking
                        && info
                            .target_triples
                            .iter()
                            .any(|t| t == "aarch64-apple-darwin")
                })
        },
        "supports_darwin_dsymutil && supports_darwin_llvm_ar && darwin lld",
    )
    .await;
    assert!(ready_workers[0].supports_darwin_dsymutil);
    assert!(ready_workers[0].supports_darwin_llvm_ar);

    let base_sdk = build_synthetic_macos_14_5_sdk(tmp.path());
    let sdk_digest = upload_cas_blob(&mut cas, &base_sdk.bundle.bytes).await;
    let meta_digest =
        upload_cas_blob(&mut cas, base_sdk.bundle.metadata_bytes.as_ref().unwrap()).await;
    let src_digest = upload_cas_blob(
        &mut cas,
        b"#[inline(never)]\nfn helper(x: u64) -> u64 { x.wrapping_mul(7) }\nfn main() { println!(\"dsym={}\", helper(6)); }\n",
    )
    .await;

    let dsym_req = darwin_execute_request(
        &tc.info,
        vec![
            regular_manifest_entry("src/main.rs", &src_digest),
            tree_manifest_entry("sysroot/sdk", &sdk_digest),
            regular_manifest_entry("sysroot/metadata.json", &meta_digest),
        ],
        vec![
            "--crate-name".to_string(),
            "darwin_dsym_hello".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "-C".to_string(),
            "debuginfo=2".to_string(),
            "-C".to_string(),
            "split-debuginfo=packed".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ],
        LinkMode::ClientVirtualSysroot,
    );

    let mut stream = exec.execute(dsym_req.clone()).await.unwrap().into_inner();
    let outcome = recv_execute_outcome(&mut stream, Duration::from_secs(90)).await;
    assert_eq!(outcome.accepted.len(), 1);
    let res = match outcome.kind {
        ExecuteOutcomeKind::Completed(res) => res,
        ExecuteOutcomeKind::LinkFallback(fb) => {
            panic!("expected Darwin dSYM link to succeed, got LinkFallback: {fb:?}")
        }
        ExecuteOutcomeKind::UnavailableReason(r) => {
            panic!("expected Darwin dSYM link to succeed, got UnavailableReason({r})")
        }
    };

    assert_eq!(
        res.exit_code,
        0,
        "Darwin dSYM remote link failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&res.stdout),
        String::from_utf8_lossy(&res.stderr),
    );
    assert!(
        !res.embeds_canonical_src_path && !res.embeds_canonical_out_path,
        "expected no canonical path leak flags (src={}, out={})",
        res.embeds_canonical_src_path,
        res.embeds_canonical_out_path
    );

    let exe_out = res
        .outputs
        .iter()
        .find(|o| o.rel_path == "darwin_dsym_hello" && o.is_executable)
        .unwrap_or_else(|| panic!("expected darwin_dsym_hello executable in {:?}", res.outputs));
    let exe_bytes = fetch_output_bytes(&mut cas, &outcome.inline_blobs, exe_out).await;
    assert_valid_arm64_macho_exe(&exe_bytes, "darwin_dsym_hello");

    let plist_out = res
        .outputs
        .iter()
        .find(|o| o.rel_path == "darwin_dsym_hello.dSYM/Contents/Info.plist")
        .unwrap_or_else(|| {
            panic!(
                "expected darwin_dsym_hello.dSYM/Contents/Info.plist in {:?}",
                res.outputs
            )
        });
    let plist_bytes = fetch_output_bytes(&mut cas, &outcome.inline_blobs, plist_out).await;
    let plist_str = String::from_utf8_lossy(&plist_bytes);
    assert!(
        plist_str.contains("CFBundleIdentifier") && plist_str.contains("darwin_dsym_hello"),
        "unexpected .dSYM Info.plist content: {plist_str}"
    );

    let dwarf_out = res
        .outputs
        .iter()
        .find(|o| o.rel_path == "darwin_dsym_hello.dSYM/Contents/Resources/DWARF/darwin_dsym_hello")
        .unwrap_or_else(|| {
            panic!(
                "expected .dSYM/Contents/Resources/DWARF/darwin_dsym_hello in {:?}",
                res.outputs
            )
        });
    let dwarf_bytes = fetch_output_bytes(&mut cas, &outcome.inline_blobs, dwarf_out).await;
    assert_valid_arm64_macho_dsym(
        &dwarf_bytes,
        "darwin_dsym_hello.dSYM/Contents/Resources/DWARF/darwin_dsym_hello",
    );

    worker.shutdown().await;
    coord.shutdown().await;

    // 2. Second cluster with worker.dsymutil_path = /nonexistent/dsymutil (supports_darwin_dsymutil = false):
    // scheduler must NOT dispatch the split-debuginfo=packed debug request to it.
    let coord2 = MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |cfg| {
        cfg.coordinator.queue_wait_ms = 200;
    })
    .await;
    let worker2_secret = coord2.create_token(
        AuthRole::Worker,
        None,
        Some("w-m13d-nodsym"),
        None,
        "m13d-t1-worker2",
    );
    let tenant2_secret = coord2.create_token(
        AuthRole::Tenant,
        Some("tenant-m13d-t1-b"),
        None,
        Some(TenantQuotas::pro()),
        "m13d-t1-tenant2",
    );
    let worker2 = RealWorkerHandle::spawn_with_config(
        &coord2.coord_url,
        "w-m13d-nodsym",
        Some(ca_pem),
        Some(worker2_secret),
        |cfg| {
            cfg.worker.dsymutil_path = Some(PathBuf::from("/nonexistent/dsymutil"));
        },
    );
    let mut exec2 = MultiTenantCoord::exec_client(coord2.connect(&tenant2_secret).await);
    let mut cas2 = MultiTenantCoord::cas_client(coord2.connect(&tenant2_secret).await);
    let no_dsym_workers = wait_for_workers(
        &mut exec2,
        1,
        |w| {
            w.toolchains.iter().any(|info| {
                info.supports_darwin_lld_linking
                    && info
                        .target_triples
                        .iter()
                        .any(|t| t == "aarch64-apple-darwin")
            })
        },
        "worker without dsymutil",
    )
    .await;
    assert!(
        !no_dsym_workers[0].supports_darwin_dsymutil,
        "worker with /nonexistent/dsymutil must advertise supports_darwin_dsymutil=false"
    );

    // Re-upload inputs into coord2 CAS so missing-blobs check passes and scheduler runs.
    let _ = upload_cas_blob(&mut cas2, &base_sdk.bundle.bytes).await;
    let _ = upload_cas_blob(&mut cas2, base_sdk.bundle.metadata_bytes.as_ref().unwrap()).await;
    let _ = upload_cas_blob(
        &mut cas2,
        b"#[inline(never)]\nfn helper(x: u64) -> u64 { x.wrapping_mul(7) }\nfn main() { println!(\"dsym={}\", helper(6)); }\n",
    )
    .await;

    let mut stream2 = exec2.execute(dsym_req).await.unwrap().into_inner();
    let outcome2 = recv_execute_outcome(&mut stream2, Duration::from_secs(15)).await;
    assert!(
        outcome2.accepted.is_empty(),
        "scheduler must NOT dispatch split-debuginfo=packed job to non-dsymutil worker; accepted={:?}",
        outcome2.accepted
    );
    assert!(
        matches!(outcome2.kind, ExecuteOutcomeKind::UnavailableReason(_)),
        "expected UnavailableReason when no dsymutil-capable worker is online"
    );

    worker2.shutdown().await;
    coord2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m13d_real_darwin_macho_bitcode_cgu_sharding_and_llvm_ar_e2e() {
    let tc = find_darwin_bitcode_toolchain()
        .expect("expected local toolchain with bitcode_sharding_supported + aarch64-apple-darwin + libLLVM.so");
    let llvm_ar = discover_darwin_llvm_ar(None)
        .expect("expected llvm-ar installed on big-server-vm");

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord = MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |cfg| {
        cfg.coordinator.enable_bitcode_sharding = true;
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
    })
    .await;

    let admin_secret = coord.create_token(
        AuthRole::Admin,
        None,
        None,
        None,
        "m13d-t2-admin",
    );
    let w1_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m13d-bc-1"),
        None,
        "m13d-t2-w1",
    );
    let w2_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m13d-bc-2"),
        None,
        "m13d-t2-w2",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m13d-t2"),
        None,
        Some(TenantQuotas::pro()),
        "m13d-t2-tenant",
    );

    let w1 = RealWorkerHandle::spawn_with_config(
        &coord.coord_url,
        "w-m13d-bc-1",
        Some(ca_pem.clone()),
        Some(w1_secret),
        |cfg| {
            cfg.worker.enable_cgu_sharding = true;
            cfg.worker.max_concurrent_jobs = 4;
        },
    );
    let w2 = RealWorkerHandle::spawn_with_config(
        &coord.coord_url,
        "w-m13d-bc-2",
        Some(ca_pem),
        Some(w2_secret),
        |cfg| {
            cfg.worker.enable_cgu_sharding = true;
            cfg.worker.max_concurrent_jobs = 4;
        },
    );

    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    let mut exec = MultiTenantCoord::exec_client(coord.connect(&tenant_secret).await);
    let mut cas = MultiTenantCoord::cas_client(coord.connect(&tenant_secret).await);

    wait_for_workers(
        &mut admin_exec,
        2,
        |w| {
            w.supports_darwin_llvm_ar
                && w.toolchains.iter().any(|info| {
                    info.commit_hash == tc.info.commit_hash
                        && info.bitcode_sharding_supported
                        && info.llvm_targets.iter().any(|arch| arch == "aarch64")
                        && info
                            .target_triples
                            .iter()
                            .any(|t| t == "aarch64-apple-darwin")
                })
        },
        "2 workers with bitcode_sharding_supported + supports_darwin_llvm_ar + aarch64-apple-darwin",
    )
    .await;

    let src_digest = upload_cas_blob(&mut cas, SIX_SUBMODULE_LIB_SRC.as_bytes()).await;
    let mut req = darwin_execute_request(
        &tc.info,
        vec![regular_manifest_entry("src/lib.rs", &src_digest)],
        vec![
            "--edition".to_string(),
            "2021".to_string(),
            "--crate-name".to_string(),
            "darwin_bc_sharded".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "-C".to_string(),
            "codegen-units=4".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        LinkMode::None,
    );
    req.allow_cgu_sharding = true;

    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let outcome = recv_execute_outcome(&mut stream, Duration::from_secs(90)).await;
    assert_eq!(outcome.accepted.len(), 1);
    assert!(
        outcome.accepted[0].1,
        "expected AcceptedJobId.is_sharded == true for Darwin rlib"
    );
    assert!(outcome.was_sharded, "expected was_sharded == true");

    let res = match outcome.kind {
        ExecuteOutcomeKind::Completed(res) => res,
        ExecuteOutcomeKind::LinkFallback(fb) => {
            panic!("expected Darwin bitcode sharding to succeed, got LinkFallback: {fb:?}")
        }
        ExecuteOutcomeKind::UnavailableReason(r) => {
            panic!("expected Darwin bitcode sharding to succeed, got UnavailableReason({r})")
        }
    };
    assert_eq!(
        res.exit_code,
        0,
        "Darwin bitcode-sharded rlib compile failed:\n{}",
        String::from_utf8_lossy(&res.stderr)
    );

    let rlib_out = res
        .outputs
        .iter()
        .find(|o| o.rel_path == "libdarwin_bc_sharded.rlib")
        .unwrap_or_else(|| panic!("missing libdarwin_bc_sharded.rlib in {:?}", res.outputs));
    let rlib_bytes = fetch_output_bytes(&mut cas, &outcome.inline_blobs, rlib_out).await;

    assert!(
        rlib_bytes.starts_with(b"!<arch>\n"),
        "expected standard ar magic in Darwin .rlib"
    );
    assert!(
        rlib_bytes
            .windows(b"__.SYMDEF".len())
            .any(|w| w == b"__.SYMDEF"),
        "expected BSD/Darwin symbol table (__.SYMDEF) in repacked .rlib header; first 256 bytes: {:?}",
        &rlib_bytes[..256.min(rlib_bytes.len())]
    );

    let rlib_path = tmp.path().join("libdarwin_bc_sharded.rlib");
    fs::write(&rlib_path, &rlib_bytes).unwrap();

    let members = list_rlib_members_with_ar(&rlib_path, Some(&llvm_ar))
        .expect("list_rlib_members_with_ar must succeed");
    assert!(
        members.iter().any(|m| m == "lib.rmeta"),
        "expected lib.rmeta in Darwin .rlib: {members:?}"
    );
    assert!(
        members.iter().all(|m| !m.ends_with('/')),
        "BSD/Darwin archive member names must not end with '/': {members:?}"
    );
    let rcgu_members: Vec<&String> = members.iter().filter(|m| m.ends_with(".rcgu.o")).collect();
    assert!(
        !rcgu_members.is_empty(),
        "expected >= 1 .rcgu.o member in Darwin .rlib: {members:?}"
    );

    for member in rcgu_members {
        let obj_bytes = extract_rlib_member_with_ar(&rlib_path, member, Some(&llvm_ar))
            .unwrap_or_else(|e| panic!("extract_rlib_member_with_ar({member}) failed: {e:#}"));
        assert!(
            !is_llvm_bitcode_bytes(&obj_bytes),
            "raw LLVM bitcode leak detected in Darwin .rlib member {member}"
        );
        assert!(
            is_valid_bitcode_object_bytes(&obj_bytes, Some("aarch64-apple-darwin")),
            "expected valid ARM64 Mach-O MH_OBJECT for member {member}"
        );
        let bitcode_sec = find_macho64_section(&obj_bytes, "__LLVM", "__bitcode")
            .unwrap_or_else(|| panic!("expected __LLVM,__bitcode section in {member}"));
        assert!(
            is_llvm_bitcode_bytes(bitcode_sec),
            "expected __LLVM,__bitcode section in {member} to contain LLVM bitcode"
        );
        assert!(
            find_macho64_section(&obj_bytes, "__LLVM", "__cmdline").is_some(),
            "expected __LLVM,__cmdline section in {member}"
        );
    }

    w1.shutdown().await;
    w2.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13d_doctor_macos_readiness_against_live_cluster_e2e() {
    let tc = find_darwin_lld_toolchain()
        .expect("expected local toolchain with supports_darwin_lld_linking + aarch64-apple-darwin");

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));

    // 1. Full Darwin capability worker -> evaluate_macos_cluster_readiness returns Pass.
    let coord1 =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem.clone(), server_key.clone(), |_| {})
            .await;
    let w1_secret = coord1.create_token(
        AuthRole::Worker,
        None,
        Some("w-m13d-doc-ok"),
        None,
        "m13d-t3-w1",
    );
    let t1_secret = coord1.create_token(
        AuthRole::Tenant,
        Some("tenant-m13d-t3"),
        None,
        Some(TenantQuotas::pro()),
        "m13d-t3-t1",
    );

    let w1 = RealWorkerHandle::spawn_with_config(
        &coord1.coord_url,
        "w-m13d-doc-ok",
        Some(ca_pem.clone()),
        Some(w1_secret),
        |_| {},
    );
    let mut exec1 = MultiTenantCoord::exec_client(coord1.connect(&t1_secret).await);
    wait_for_workers(
        &mut exec1,
        1,
        |w| {
            w.supports_tree_bundles
                && w.supports_darwin_dsymutil
                && w.toolchains.iter().any(|info| {
                    info.commit_hash == tc.info.commit_hash
                        && info.supports_darwin_lld_linking
                        && info
                            .target_triples
                            .iter()
                            .any(|t| t == "aarch64-apple-darwin")
                })
                && w.clang.as_ref().is_some_and(|c| {
                    c.supported_targets
                        .iter()
                        .any(|t| t == "aarch64-apple-darwin")
                })
        },
        "full Darwin readiness worker (stdlib + lld + dsymutil + clang)",
    )
    .await;

    let status1 = exec1
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    let check_pass = evaluate_macos_cluster_readiness(&status1, Some(&tc.info.commit_hash));
    assert_eq!(check_pass.id, "cluster.macos_readiness");
    assert_eq!(
        check_pass.status,
        CheckStatus::Pass,
        "expected cluster.macos_readiness Pass, got: {check_pass:?}"
    );
    assert!(
        check_pass
            .meta
            .as_deref()
            .unwrap_or("")
            .contains("stdlib=1, lld=1, dsymutil=1, clang=1"),
        "unexpected pass meta: {:?}",
        check_pass.meta
    );

    w1.shutdown().await;
    coord1.shutdown().await;

    // 2. Worker with dsymutil_path = /nonexistent/dsymutil -> Warn with dsymutil=0.
    let coord2 =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_| {}).await;
    let w2_secret = coord2.create_token(
        AuthRole::Worker,
        None,
        Some("w-m13d-doc-nodsym"),
        None,
        "m13d-t3-w2",
    );
    let t2_secret = coord2.create_token(
        AuthRole::Tenant,
        Some("tenant-m13d-t3-b"),
        None,
        Some(TenantQuotas::pro()),
        "m13d-t3-t2",
    );

    let w2 = RealWorkerHandle::spawn_with_config(
        &coord2.coord_url,
        "w-m13d-doc-nodsym",
        Some(ca_pem),
        Some(w2_secret),
        |cfg| {
            cfg.worker.dsymutil_path = Some(PathBuf::from("/nonexistent/dsymutil"));
        },
    );
    let mut exec2 = MultiTenantCoord::exec_client(coord2.connect(&t2_secret).await);
    wait_for_workers(
        &mut exec2,
        1,
        |w| {
            w.toolchains.iter().any(|info| {
                info.commit_hash == tc.info.commit_hash
                    && info.supports_darwin_lld_linking
                    && info
                        .target_triples
                        .iter()
                        .any(|t| t == "aarch64-apple-darwin")
            })
        },
        "worker with /nonexistent/dsymutil",
    )
    .await;

    let status2 = exec2
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    let check_warn = evaluate_macos_cluster_readiness(&status2, Some(&tc.info.commit_hash));
    assert_eq!(
        check_warn.status,
        CheckStatus::Warn,
        "expected cluster.macos_readiness Warn when dsymutil is missing, got: {check_warn:?}"
    );
    assert!(
        check_warn
            .meta
            .as_deref()
            .unwrap_or("")
            .contains("dsymutil=0"),
        "expected dsymutil=0 in meta: {:?}",
        check_warn.meta
    );

    w2.shutdown().await;
    coord2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13d_mac_offload_telemetry_report_and_get_build_e2e() {
    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord_data_dir = tmp.path().join("coord_data");
    let auth_db_path = coord_data_dir.join("coordinator/auth.db");
    let builds_db_path = coord_data_dir.join("coordinator/builds.db");

    let coord1 = MultiTenantCoord::start_at_dir(
        coord_data_dir.clone(),
        ca_pem.clone(),
        server_pem.clone(),
        server_key.clone(),
        |cfg| {
            cfg.coordinator.auth_db_path = Some(auth_db_path.clone());
        },
    )
    .await;

    let tenant_secret = coord1.create_token(
        AuthRole::Tenant,
        Some("tenant-mac-telemetry"),
        None,
        Some(TenantQuotas::pro()),
        "m13d-t4-tenant",
    );

    let mut bt1 = MultiTenantCoord::telemetry_client(coord1.connect(&tenant_secret).await);

    let mut expected_offload_counts = HashMap::new();
    expected_offload_counts.insert("pure_rust".to_string(), 1);
    expected_offload_counts.insert("shadow_proc_macro".to_string(), 1);
    expected_offload_counts.insert("remote_macho_link_dsym".to_string(), 1);
    expected_offload_counts.insert("remote_c_obj".to_string(), 1);
    expected_offload_counts.insert("local_fallback".to_string(), 1);

    let mut expected_fallback_counts = HashMap::new();
    expected_fallback_counts.insert("darwin_debuginfo_local_link".to_string(), 1);

    let spans = vec![
        CrateSpanProto {
            crate_name: "core_lib".to_string(),
            kind: CrateKindProto::CrateKindLib as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
            start_ms: 0,
            duration_ms: 45,
            estimated_local_ms: 300,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "aarch64-apple-darwin".to_string(),
            link_mode: "none".to_string(),
            shadow_proc_macro_count: 0,
            offload_category: "pure_rust".to_string(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        },
        CrateSpanProto {
            crate_name: "dto_model".to_string(),
            kind: CrateKindProto::CrateKindLib as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
            start_ms: 45,
            duration_ms: 190,
            estimated_local_ms: 520,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "aarch64-apple-darwin".to_string(),
            link_mode: "none".to_string(),
            shadow_proc_macro_count: 2,
            offload_category: "shadow_proc_macro".to_string(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        },
        CrateSpanProto {
            crate_name: "mac_cli".to_string(),
            kind: CrateKindProto::CrateKindBin as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
            start_ms: 235,
            duration_ms: 310,
            estimated_local_ms: 700,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "aarch64-apple-darwin".to_string(),
            link_mode: "client_virtual_sysroot".to_string(),
            shadow_proc_macro_count: 0,
            offload_category: "remote_macho_link_dsym".to_string(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        },
        CrateSpanProto {
            crate_name: "zstd_sys_shim".to_string(),
            kind: CrateKindProto::CrateKindCObject as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
            start_ms: 20,
            duration_ms: 30,
            estimated_local_ms: 140,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "aarch64-apple-darwin".to_string(),
            link_mode: String::new(),
            shadow_proc_macro_count: 0,
            offload_category: "remote_c_obj".to_string(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        },
        CrateSpanProto {
            crate_name: "fallback_bin".to_string(),
            kind: CrateKindProto::CrateKindBin as i32,
            outcome: CrateOutcomeProto::CrateOutcomeLocalFallback as i32,
            start_ms: 545,
            duration_ms: 280,
            estimated_local_ms: 280,
            fallback_reason: "darwin_debuginfo_local_link".to_string(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "aarch64-apple-darwin".to_string(),
            link_mode: "client_virtual_sysroot".to_string(),
            shadow_proc_macro_count: 0,
            offload_category: "local_fallback".to_string(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        },
    ];

    let build_id = bt1
        .report_build(ReportBuildRequest {
            repo: "acme/mac-app".to_string(),
            branch: "main".to_string(),
            commit_sha: "cafebabe1234".to_string(),
            command: "shardc cargo build".to_string(),
            source: BuildSourceProto::BuildSourceLaptop as i32,
            status: BuildStatusProto::BuildStatusPassed as i32,
            started_at_unix_ms: now_unix_ms(),
            wall_ms: 825,
            estimated_local_ms: 1_940,
            cache_hits: 2,
            total_crates: 5,
            thin_target_bytes_skipped: 8192,
            peak_cores: 8,
            spans: spans.clone(),
            offload_category_counts: expected_offload_counts.clone(),
            fallback_reason_counts: expected_fallback_counts.clone(),
            client_version: String::new(),
            build_script_summary: None,
            build_script_events: Vec::new(),
            dtlto_summary: None,
        })
        .await
        .unwrap()
        .into_inner()
        .build_id;
    assert!(builds_db_path.is_file(), "expected builds.db persisted on disk");

    // Restart Coordinator on the same builds.db to prove SQLite persistence + schema round-trip.
    coord1.shutdown().await;
    let coord2 = MultiTenantCoord::start_at_dir(
        coord_data_dir,
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.auth_db_path = Some(auth_db_path);
        },
    )
    .await;
    let mut bt2 = MultiTenantCoord::telemetry_client(coord2.connect(&tenant_secret).await);

    let list_resp = bt2
        .list_builds(ListBuildsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list_resp.builds.len(), 1);
    let summary = &list_resp.builds[0];
    assert_eq!(summary.build_id, build_id);
    assert_eq!(summary.offload_category_counts, expected_offload_counts);
    assert_eq!(summary.fallback_reason_counts, expected_fallback_counts);

    let detail = bt2
        .get_build(GetBuildRequest {
            tenant_id: None,
            build_id,
        })
        .await
        .unwrap()
        .into_inner();
    let detail_summary = detail.summary.expect("GetBuild summary present");
    assert_eq!(detail_summary.offload_category_counts, expected_offload_counts);
    assert_eq!(detail_summary.fallback_reason_counts, expected_fallback_counts);
    assert_eq!(detail.spans.len(), 5);

    let by_name: HashMap<&str, &CrateSpanProto> = detail
        .spans
        .iter()
        .map(|s| (s.crate_name.as_str(), s))
        .collect();

    let s_pure = by_name["core_lib"];
    assert_eq!(s_pure.kind, CrateKindProto::CrateKindLib as i32);
    assert_eq!(s_pure.target_triple, "aarch64-apple-darwin");
    assert_eq!(s_pure.link_mode, "none");
    assert_eq!(s_pure.shadow_proc_macro_count, 0);
    assert_eq!(s_pure.offload_category, "pure_rust");

    let s_shadow = by_name["dto_model"];
    assert_eq!(s_shadow.kind, CrateKindProto::CrateKindLib as i32);
    assert_eq!(s_shadow.shadow_proc_macro_count, 2);
    assert_eq!(s_shadow.offload_category, "shadow_proc_macro");

    let s_macho = by_name["mac_cli"];
    assert_eq!(s_macho.kind, CrateKindProto::CrateKindBin as i32);
    assert_eq!(s_macho.link_mode, "client_virtual_sysroot");
    assert_eq!(s_macho.offload_category, "remote_macho_link_dsym");

    let s_c = by_name["zstd_sys_shim"];
    assert_eq!(s_c.kind, CrateKindProto::CrateKindCObject as i32);
    assert_eq!(s_c.target_triple, "aarch64-apple-darwin");
    assert_eq!(s_c.link_mode, "");
    assert_eq!(s_c.offload_category, "remote_c_obj");

    let s_fb = by_name["fallback_bin"];
    assert_eq!(s_fb.outcome, CrateOutcomeProto::CrateOutcomeLocalFallback as i32);
    assert_eq!(s_fb.fallback_reason, "darwin_debuginfo_local_link");
    assert_eq!(s_fb.offload_category, "local_fallback");

    coord2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m13d_prewarmer_darwin_target_demand_queue_e2e() {
    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord = MultiTenantCoord::start_with_config(ca_pem, server_pem, server_key, |cfg| {
        cfg.coordinator.prewarm_queue_enabled = true;
        cfg.coordinator.prewarm_min_compile_ms = 0;
    })
    .await;

    let pw_secret = coord.create_token(
        AuthRole::Prewarmer,
        None,
        None,
        None,
        "m13d-t5-pw",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m13d-t5"),
        None,
        Some(TenantQuotas::pro()),
        "m13d-t5-tenant",
    );
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m13d-pw"),
        None,
        "m13d-t5-worker",
    );

    let mut pw_cas = MultiTenantCoord::cas_client(coord.connect(&pw_secret).await);
    let mut pw_prewarm = MultiTenantCoord::prewarm_client(coord.connect(&pw_secret).await);
    let mut tenant_exec = MultiTenantCoord::exec_client(coord.connect(&tenant_secret).await);
    let mut wrk_cas = MultiTenantCoord::cas_client(coord.connect(&worker_secret).await);
    let wrk_client = MultiTenantCoord::worker_client(coord.connect(&worker_secret).await);

    // Register mock worker supporting aarch64-apple-darwin.
    let darwin_tc = ToolchainInfo {
        rustc_release: "1.99.1".to_string(),
        commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
        commit_date: "2026-08-01".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "21.1.8".to_string(),
        target_triples: vec![
            "x86_64-unknown-linux-gnu".to_string(),
            "aarch64-apple-darwin".to_string(),
        ],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: true,
        bitcode_sharding_supported: false,
        llvm_targets: vec!["X86".to_string(), "AArch64".to_string()],
        parallel_frontend_supported: false,
        cranelift_supported: false,
        supports_darwin_lld_linking: true,
        supports_msvc_lld_linking: false,
        clippy_supported: false,
        rustdoc_supported: false,
        supports_bundled_rust_lld: false,
        supports_dtlto_leader: false,
        supports_fast_rmeta: false,
    };

    let (wrk_tx, mut wrk_rx) = {
        let mut wrk = wrk_client;
        let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "w-m13d-pw-1".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![darwin_tc.clone()],
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 10.0,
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
        let mut stream = wrk
            .worker_session(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        let first = tokio::time::timeout(Duration::from_secs(5), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            first.msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));
        (tx, stream)
    };

    // Upload verified public crates.io TreeBundle.
    let (pub_bundle_bytes, pub_bundle_digest) =
        make_tree_bundle_bytes("lib.rs", b"pub fn darwin_serde() {}\n");
    let uploaded_pub = upload_cas_blob(&mut pw_cas, &pub_bundle_bytes).await;
    assert_eq!(uploaded_pub, pub_bundle_digest);
    coord
        .state
        .cas_visibility
        .as_ref()
        .unwrap()
        .record_blob(
            PUBLIC_NAMESPACE,
            &pub_bundle_digest,
            pub_bundle_bytes.len() as u64,
        )
        .unwrap();

    let out_bytes = b"darwin-rlib-output".to_vec();
    let out_digest = upload_cas_blob(&mut wrk_cas, &out_bytes).await;

    let make_darwin_crates_io_req = |crate_name: &str, crate_type: &str| {
        let mut req = darwin_execute_request(
            &darwin_tc,
            vec![tree_manifest_entry("src", &pub_bundle_digest)],
            vec![
                "--crate-name".to_string(),
                crate_name.replace('-', "_"),
                "--crate-type".to_string(),
                crate_type.to_string(),
                "--emit=metadata,link".to_string(),
                "-C".to_string(),
                "opt-level=3".to_string(),
                "-C".to_string(),
                "panic=abort".to_string(),
                "-C".to_string(),
                "linker-plugin-lto".to_string(),
                "-C".to_string(),
                "codegen-units=1".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            LinkMode::None,
        );
        req.no_cache = false;
        req.crates_io_hints = vec![CratesIoHint {
            bundle_digest: pub_bundle_digest.clone(),
            crate_name: crate_name.to_string(),
            crate_version: "1.0.140".to_string(),
            package_sha256: "a".repeat(64),
        }];
        req
    };

    // 1. aarch64-apple-darwin rlib request -> accepted & queued for AuthRole::Prewarmer.
    let rlib_req = make_darwin_crates_io_req("serde_json", "rlib");
    assert!(
        extract_prewarm_spec_from_request(&rlib_req, coord.state.cas_visibility.as_deref())
            .is_some(),
        "extract_prewarm_spec_from_request must accept aarch64-apple-darwin rlib"
    );

    let mut rlib_stream = tenant_exec.execute(rlib_req).await.unwrap().into_inner();
    let aj1 = match tokio::time::timeout(Duration::from_secs(5), wrk_rx.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
        other => panic!("expected AssignJob 1, got {other:?}"),
    };
    wrk_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: aj1.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libserde_json.rlib".to_string(),
                        digest: out_digest.clone(),
                        size_bytes: out_bytes.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 120,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    let ev1 = recv_execute_outcome(&mut rlib_stream, Duration::from_secs(10)).await;
    assert!(matches!(ev1.kind, ExecuteOutcomeKind::Completed(_)));
    assert!(ev1.remote_duration_ms > 0);

    // 2. aarch64-apple-darwin proc-macro request -> rejected by extract_prewarm_spec_from_request
    // and NOT queued in prewarm demand queue.
    let pm_req = make_darwin_crates_io_req("serde_derive", "proc-macro");
    assert!(
        extract_prewarm_spec_from_request(&pm_req, coord.state.cas_visibility.as_deref())
            .is_none(),
        "extract_prewarm_spec_from_request must reject aarch64-apple-darwin proc-macro"
    );

    let mut pm_stream = tenant_exec.execute(pm_req).await.unwrap().into_inner();
    let aj2 = match tokio::time::timeout(Duration::from_secs(5), wrk_rx.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
        other => panic!("expected AssignJob 2, got {other:?}"),
    };
    wrk_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: aj2.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libserde_derive.dylib".to_string(),
                        digest: out_digest,
                        size_bytes: out_bytes.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 150,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    let ev2 = recv_execute_outcome(&mut pm_stream, Duration::from_secs(10)).await;
    assert!(matches!(ev2.kind, ExecuteOutcomeKind::Completed(_)));

    // Poll prewarm stats until the rlib miss is recorded, then give a short window to verify proc-macro did not enqueue.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let stats = pw_prewarm
            .get_prewarm_stats(GetPrewarmStatsRequest {})
            .await
            .unwrap()
            .into_inner();
        if stats.total_demand_events >= 1 && stats.pending_count >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Darwin prewarm demand; got {stats:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let stats = pw_prewarm
        .get_prewarm_stats(GetPrewarmStatsRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        stats.total_demand_events, 1,
        "expected only Darwin rlib (not Darwin proc-macro) to enqueue"
    );
    assert_eq!(stats.pending_count, 1);

    // 3. AuthRole::Prewarmer leases the queued aarch64-apple-darwin spec.
    let leased = pw_prewarm
        .lease_prewarm_specs(LeasePrewarmSpecsRequest {
            limit: 8,
            lease_secs: 120,
            worker_id: "pw-darwin-1".to_string(),
            rustc_releases: vec![],
            target_triples: vec!["aarch64-apple-darwin".to_string()],
        })
        .await
        .unwrap()
        .into_inner()
        .specs;
    assert_eq!(leased.len(), 1);
    let spec = &leased[0];
    assert_eq!(spec.crate_name, "serde_json");
    assert_eq!(spec.crate_version, "1.0.140");
    assert_eq!(spec.target_triple, "aarch64-apple-darwin");
    assert_eq!(spec.profile_preset, "release-abort");
    assert_eq!(spec.demand_count, 1);

    drop(wrk_tx);
    coord.shutdown().await;
}
