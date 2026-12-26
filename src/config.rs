#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use anyhow::Context;

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize, Default)]
#[serde(default)]
pub struct Config {
    pub data_dir: Option<PathBuf>,
    pub client: ClientConfig,
    pub coordinator: CoordinatorConfig,
    pub worker: WorkerConfig,
}

pub const DEFAULT_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_CLIENT_CAS_POOL_SIZE: usize = 4;
pub const DEFAULT_CLIENT_MAX_SOURCE_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_CLIENT_LOCAL_CAS_MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
pub const DEFAULT_MAX_CACHED_BINARY_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_CACHED_BINARIES_PER_TARGET: u64 = 3;
pub const DEFAULT_MAX_CACHED_C_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_C_OBJECT_STDIO_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_CACHED_BUILD_SCRIPT_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_COLD_SHARD_MIN_WORKSPACE_SOURCE_BYTES: u64 = 64 * 1024;
pub const DEFAULT_COLD_SHARD_MIN_REGISTRY_SOURCE_BYTES: u64 = 512 * 1024;
pub const MAX_PARALLEL_FRONTEND_THREADS: u32 = 16;
pub const DEFAULT_CLIENT_PARALLEL_FRONTEND_THREADS: u32 = 16;
pub const DEFAULT_TENANT_POOL: &str = "default";
pub const DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const SANDBOX_MODE_NONE: &str = "none";
pub const SANDBOX_MODE_LINUX_NS: &str = "linux-ns";
pub const SANDBOX_MODE_KVM_MICROVM: &str = "kvm-microvm";
pub const MAX_WARM_TENANTS_PER_HEARTBEAT: usize = 256;

/// Returns true for isolation modes that isolate jobs from the host OS (`linux-ns` or `kvm-microvm`).
pub fn is_sandboxed_mode(mode: &str) -> bool {
    matches!(mode, SANDBOX_MODE_LINUX_NS | SANDBOX_MODE_KVM_MICROVM)
}

/// Returns true strictly for per-tenant KVM microVM isolation (`kvm-microvm`).
pub fn is_microvm_mode(mode: &str) -> bool {
    mode == SANDBOX_MODE_KVM_MICROVM
}
pub const SECCOMP_MODE_ENFORCE: &str = "enforce";
pub const SECCOMP_MODE_OFF: &str = "off";
pub const DEFAULT_MAX_JOB_FSIZE_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
pub const DEFAULT_JOB_MEMORY_BASE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const DEFAULT_JOB_MEMORY_PER_SLOT_BYTES: u64 = 1536 * 1024 * 1024; // 1.5 GiB
pub const DEFAULT_MAX_JOB_MEMORY_BYTES: u64 = 32 * 1024 * 1024 * 1024; // 32 GiB
/// Attempt-0 per-job memory floor (32 GiB) for LTO / linker-plugin-lto /
/// optimizing single-CGU compilations (clamped by assigned worker's max_job_memory_bytes).
pub const HIGH_MEMORY_JOB_FLOOR_BYTES: u64 = DEFAULT_MAX_JOB_MEMORY_BYTES; // 32 GiB
pub const DEFAULT_BITCODE_JOB_MEMORY_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const DEFAULT_DTLTO_JOB_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
pub const DEFAULT_COORDINATOR_DTLTO_TRANSIENT_CAS_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB
pub const DEFAULT_COORDINATOR_DTLTO_MAX_PARKED_LEADERS_PER_WORKER: usize = 4;
pub const DEFAULT_COORDINATOR_DTLTO_CACHE_MAX_ENTRIES_PER_TENANT: u64 = 20_000;
pub const DEFAULT_COORDINATOR_DTLTO_CACHE_MAX_BYTES_PER_TENANT: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB
pub const DEFAULT_COORDINATOR_RLIB_SPLIT_CACHE_MAX_ENTRIES_PER_TENANT: u64 = 4_096;
pub const DEFAULT_COORDINATOR_RLIB_SPLIT_CACHE_MAX_BYTES_PER_TENANT: u64 =
    16 * 1024 * 1024 * 1024; // 16 GiB
pub const DEFAULT_MAX_CLIENT_DTLTO_STREAMS_PER_TENANT: usize = 4;
pub const MIN_JOB_MEMORY_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB
pub const DEFAULT_JOBS_MEMORY_MAX_FRACTION: f64 = 0.85;
pub const MIN_JOBS_MEMORY_MAX_FRACTION: f64 = 0.10;
pub const MAX_JOBS_MEMORY_MAX_FRACTION: f64 = 0.95;
pub const DEFAULT_JOB_PIDS_BASE: u32 = 64;
pub const DEFAULT_JOB_PIDS_PER_SLOT: u32 = 16;
pub const DEFAULT_MAX_JOB_PIDS: u32 = 512;
pub const DEFAULT_BITCODE_JOB_PIDS: u32 = 64;
pub const MIN_JOB_PIDS: u32 = 8;
pub const DEFAULT_MAX_CPU_SLOTS_PER_JOB: u32 = 48;
pub const MAX_ALLOWED_CPU_SLOTS_PER_JOB: u32 = 64;
pub const CGROUP_CPU_MODE_AUTO: &str = "auto";
pub const CGROUP_CPU_MODE_REQUIRED: &str = "required";
pub const CGROUP_CPU_MODE_OFF: &str = "off";
pub const DEFAULT_WORKER_JOB_TIMEOUT_SECS: u64 = 1200;
pub const MIN_WORKER_JOB_TIMEOUT_SECS: u64 = 1;
pub const MAX_WORKER_JOB_TIMEOUT_SECS: u64 = 7200;
pub const DEFAULT_WORKER_DRAIN_TIMEOUT_SECS: u64 = 110;
pub const MIN_WORKER_DRAIN_TIMEOUT_SECS: u64 = 1;
pub const MAX_WORKER_DRAIN_TIMEOUT_SECS: u64 = 3600;
pub const DEFAULT_WORKER_DELTA_BASE_CACHE_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB
pub const MIN_WORKER_DELTA_BASE_CACHE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const DEFAULT_FAST_RMETA_MIN_SOURCE_BYTES: u64 = 256 * 1024;
pub const ENV_SHARDC_FAST_RMETA_BUNDLE_DIR: &str = "SHARDC_FAST_RMETA_BUNDLE_DIR";
pub const ENV_SHARDC_FAST_RMETA_BUNDLE_S3_URI: &str = "SHARDC_FAST_RMETA_BUNDLE_S3_URI";
pub const ENV_SHARDC_FAST_RMETA_BUNDLE_SHA256: &str = "SHARDC_FAST_RMETA_BUNDLE_SHA256";
pub const ENV_SHARDC_FAST_RMETA_MIN_SOURCE_BYTES: &str = "SHARDC_FAST_RMETA_MIN_SOURCE_BYTES";
pub const DEFAULT_MAX_AUTO_INSTALLED_TOOLCHAINS: usize = 12;
pub const DEFAULT_VM_MAX_VCPUS: u32 = 32;
pub const MAX_FIRECRACKER_VCPUS: u32 = 32;
pub const MIN_VM_MEM_MIB: u32 = 256;
pub const MAX_VM_MEM_MIB: u32 = 262_144; // 256 GiB
pub const DEFAULT_VM_AUTO_MEM_CAP_MIB: u32 = 16 * 1024; // 16 GiB
pub const MIN_VM_SCRATCH_SIZE_MIB: u64 = 256;
pub const MAX_VM_SCRATCH_SIZE_MIB: u64 = 1_048_576; // 1 TiB
pub const DEFAULT_VM_SCRATCH_SIZE_MIB: u64 = 16 * 1024; // 16 GiB
pub const DEFAULT_VMM_PARENT_CGROUP: &str = "shardc-vmm";
pub const DEFAULT_VMM_MEMORY_MAX_FRACTION: f64 = 0.85;
pub const DEFAULT_VMM_OVERHEAD_MIB: u64 = 256;
pub const DEFAULT_VM_UID_BASE: u32 = 300_000;
pub const DEFAULT_VM_UID_COUNT: u32 = 1024;
pub const DEFAULT_MAX_WARM_VMS: usize = 16;
pub const MAX_ALLOWED_WARM_VMS: usize = MAX_WARM_TENANTS_PER_HEARTBEAT; // 256
pub const DEFAULT_VM_IDLE_TTL_SECS: u64 = 240;
pub const DEFAULT_VM_DROP_CACHES_GRACE_SECS: u64 = 10;
pub const DEFAULT_VM_PRESSURE_EVICT_GRACE_SECS: u64 = 5;
pub const DEFAULT_VM_FREE_RAM_WATERMARK_FRACTION: f64 = 0.20;
pub const DEFAULT_VM_MAX_LIFETIME_SECS: u64 = 86_400;
pub const DEFAULT_VM_MAX_JOBS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThinBinariesMode {
    Off,
    Tests,
    All,
}

#[allow(clippy::derivable_impls)] // Default is Off on Windows and Tests elsewhere.
impl Default for ThinBinariesMode {
    fn default() -> Self {
        #[cfg(windows)]
        {
            Self::Off
        }
        #[cfg(not(windows))]
        {
            Self::Tests
        }
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum ThinLtoScope {
    #[serde(alias = "full_libs")]
    #[value(alias = "full_libs")]
    FullLibs,
    Full,
    Workspace,
    #[default]
    #[serde(alias = "workspace_libs")]
    #[value(alias = "workspace_libs")]
    WorkspaceLibs,
    Allowlist,
}

impl ThinLtoScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullLibs => "full-libs",
            Self::Full => "full",
            Self::Workspace => "workspace",
            Self::WorkspaceLibs => "workspace-libs",
            Self::Allowlist => "allowlist",
        }
    }
}

impl std::str::FromStr for ThinLtoScope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full-libs" | "full_libs" => Ok(Self::FullLibs),
            "full" => Ok(Self::Full),
            "workspace" => Ok(Self::Workspace),
            "workspace-libs" | "workspace_libs" => Ok(Self::WorkspaceLibs),
            "allowlist" => Ok(Self::Allowlist),
            other => Err(format!(
                "invalid thinlto_scope {other:?}: expected \"full-libs\", \"full\", \"workspace\", \"workspace-libs\", or \"allowlist\""
            )),
        }
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum ThinLtoLeaderMode {
    #[default]
    Remote,
    Local,
    Auto,
}

impl ThinLtoLeaderMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::Local => "local",
            Self::Auto => "auto",
        }
    }
}

impl std::str::FromStr for ThinLtoLeaderMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "remote" => Ok(Self::Remote),
            "local" => Ok(Self::Local),
            "auto" => Ok(Self::Auto),
            other => Err(format!(
                "invalid thinlto_leader {other:?}: expected \"remote\", \"local\", or \"auto\""
            )),
        }
    }
}

pub const DEFAULT_AUTO_THINLTO_CODEGEN_UNITS: u32 = 32;
pub const MIN_THINLTO_CODEGEN_UNITS: u32 = 2;
pub const MAX_THINLTO_CODEGEN_UNITS: u32 = 256;

/// Controls automatic `-C codegen-units=<N>` floor lifting on ThinLTO-enabled `lib`/`rlib` crates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThinLtoCodegenUnits {
    #[default]
    Auto,
    Off,
    Fixed(u32),
}

impl ThinLtoCodegenUnits {
    /// Target CGU floor (`Some(32)` for `Auto`, `None` for `Off`, `Some(n)` for `Fixed(n)`).
    pub const fn target_cgu(self) -> Option<u32> {
        match self {
            Self::Auto => Some(DEFAULT_AUTO_THINLTO_CODEGEN_UNITS),
            Self::Off => None,
            Self::Fixed(n) => Some(n),
        }
    }

    /// Whether `rewrite_thinlto_codegen_units_args` should inject `-C codegen-units=<N>` when
    /// the input args have no explicit `-C codegen-units=...` flag (`true` only for `Fixed(n)`).
    pub const fn rewrite_when_absent(self) -> bool {
        matches!(self, Self::Fixed(_))
    }

    pub fn to_env_string(self) -> String {
        match self {
            Self::Auto => "auto".to_string(),
            Self::Off => "off".to_string(),
            Self::Fixed(n) => n.to_string(),
        }
    }
}

impl std::str::FromStr for ThinLtoCodegenUnits {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "0" | "off" | "none" => Ok(Self::Off),
            _ => {
                if let Ok(n) = trimmed.parse::<u32>()
                    && (MIN_THINLTO_CODEGEN_UNITS..=MAX_THINLTO_CODEGEN_UNITS).contains(&n)
                {
                    return Ok(Self::Fixed(n));
                }
                Err(format!(
                    "expected \"auto\", \"off\", or an integer in {MIN_THINLTO_CODEGEN_UNITS}..={MAX_THINLTO_CODEGEN_UNITS}, got {s:?}"
                ))
            }
        }
    }
}

impl serde::Serialize for ThinLtoCodegenUnits {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Auto => serializer.serialize_str("auto"),
            Self::Off => serializer.serialize_str("off"),
            Self::Fixed(n) => serializer.serialize_u32(n),
        }
    }
}

impl<'de> serde::Deserialize<'de> for ThinLtoCodegenUnits {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ThinLtoCodegenUnitsVisitor;

        impl<'de> serde::de::Visitor<'de> for ThinLtoCodegenUnitsVisitor {
            type Value = ThinLtoCodegenUnits;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    f,
                    "\"auto\", \"off\", \"none\", 0, or an integer in {MIN_THINLTO_CODEGEN_UNITS}..={MAX_THINLTO_CODEGEN_UNITS}"
                )
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse::<ThinLtoCodegenUnits>().map_err(E::custom)
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                if v == 0 {
                    Ok(ThinLtoCodegenUnits::Off)
                } else if (u64::from(MIN_THINLTO_CODEGEN_UNITS)
                    ..=u64::from(MAX_THINLTO_CODEGEN_UNITS))
                    .contains(&v)
                {
                    Ok(ThinLtoCodegenUnits::Fixed(v as u32))
                } else {
                    Err(E::custom(format!(
                        "expected 0 or an integer in {MIN_THINLTO_CODEGEN_UNITS}..={MAX_THINLTO_CODEGEN_UNITS}, got {v}"
                    )))
                }
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                if v < 0 {
                    Err(E::custom(format!(
                        "expected 0 or an integer in {MIN_THINLTO_CODEGEN_UNITS}..={MAX_THINLTO_CODEGEN_UNITS}, got {v}"
                    )))
                } else {
                    self.visit_u64(v as u64)
                }
            }
        }

        deserializer.deserialize_any(ThinLtoCodegenUnitsVisitor)
    }
}

/// Controls transparent Linux `-C split-debuginfo=unpacked` activation on debuginfo builds.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum SplitDebuginfoMode {
    /// Transparently inject `-C split-debuginfo=unpacked` on Linux debuginfo compiles unless
    /// an explicit `-C split-debuginfo=...` flag is present (deferring on explicit
    /// `--thinlto-leader local|auto` linker-plugin-lto links).
    #[default]
    Auto,
    /// Force transparent `-C split-debuginfo=unpacked` on Linux debuginfo compiles (routing
    /// `--thinlto-leader local|auto` to remote leader) unless an explicit `-C split-debuginfo=...`
    /// flag is present.
    Unpacked,
    /// Disable transparent split-debuginfo injection (respects explicit user flags only).
    Off,
}

impl SplitDebuginfoMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Unpacked => "unpacked",
            Self::Off => "off",
        }
    }
}

impl std::str::FromStr for SplitDebuginfoMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "unpacked" => Ok(Self::Unpacked),
            "off" => Ok(Self::Off),
            other => Err(format!(
                "invalid split_debuginfo mode {other:?} (expected one of: auto, unpacked, off)"
            )),
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct ClientConfig {
    pub coordinator_url: String,
    pub no_cache: bool,
    pub disable: bool,
    pub colocated_worker: bool,
    pub max_source_bytes: u64,
    pub max_cargo_jobs: Option<u32>,
    pub max_local_jobs: Option<u32>,
    pub speculative_hedge_delay_ms: u64,
    pub daemon_idle_timeout_secs: u64,
    pub daemon_socket: Option<PathBuf>,
    pub exclude_crates: Vec<String>,
    pub forward_env: Vec<String>,
    pub cgu_sharding: bool,
    pub thin_target: Option<bool>,
    pub thin_target_local_overflow: bool,
    pub thin_target_hydrate_crates: Vec<String>,
    pub thin_target_max_local_hydrate_bytes: u64,
    pub thin_target_max_external_static_bytes: u64,
    pub out_dir_hygiene: bool,
    pub deterministic_build_scripts: bool,
    pub trace_file: Option<PathBuf>,
    pub cas_pool_size: usize,
    pub direct_fetch: bool,
    pub direct_fetch_connect_timeout_ms: u64,
    pub cache_linked_binaries: bool,
    pub parallel_frontend_threads: u32,
    pub wan_rtt_threshold_ms: u64,
    pub wan_zstd_level: u32,
    pub cache_c_compiles: bool,
    pub remote_c_compiles: bool,
    pub async_c_cache_puts: bool,
    pub tls_ca_cert: Option<PathBuf>,
    pub auth_token_file: Option<PathBuf>,
    #[serde(skip)]
    pub auth_token_env: Option<crate::transport::AuthTokenSecret>,
    pub allow_insecure_http_token: bool,
    pub auto_env_discovery: bool,
    pub upload_build_telemetry: bool,
    pub cargo_shim: Option<bool>,
    pub remote_clippy: bool,
    pub remote_rustdoc_tests: bool,
    pub remote_rustdoc_merge_bootstrap: bool,
    pub optimistic_execute: bool,
    pub local_ac_enabled: bool,
    pub local_ac_max_entries: u64,
    pub local_ac_max_bytes: u64,
    pub local_cas_max_bytes: u64,
    pub local_overlay_hydration: bool,
    pub thin_binaries: ThinBinariesMode,
    pub cache_build_scripts: bool,
    pub speculative_build_scripts: bool,
    pub transparent_thinlto: bool,
    pub thinlto_scope: ThinLtoScope,
    pub thinlto_crates: Vec<String>,
    pub thinlto_leader: ThinLtoLeaderMode,
    pub thinlto_codegen_units: ThinLtoCodegenUnits,
    pub split_debuginfo: SplitDebuginfoMode,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            coordinator_url: "http://127.0.0.1:9876".to_string(),
            no_cache: false,
            disable: false,
            colocated_worker: false,
            max_source_bytes: DEFAULT_CLIENT_MAX_SOURCE_BYTES,
            max_cargo_jobs: None,
            max_local_jobs: None,
            speculative_hedge_delay_ms: 0,
            daemon_idle_timeout_secs: 600,
            daemon_socket: None,
            exclude_crates: Vec::new(),
            forward_env: Vec::new(),
            cgu_sharding: true,
            thin_target: None,
            thin_target_local_overflow: false,
            thin_target_hydrate_crates: Vec::new(),
            thin_target_max_local_hydrate_bytes: 4 * 1024 * 1024,
            thin_target_max_external_static_bytes: DEFAULT_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES,
            out_dir_hygiene: true,
            deterministic_build_scripts: true,
            trace_file: None,
            cas_pool_size: DEFAULT_CLIENT_CAS_POOL_SIZE,
            direct_fetch: true,
            direct_fetch_connect_timeout_ms:
                crate::direct_fetch::DEFAULT_DIRECT_FETCH_CONNECT_TIMEOUT_MS,
            cache_linked_binaries: true,
            parallel_frontend_threads: DEFAULT_CLIENT_PARALLEL_FRONTEND_THREADS,
            wan_rtt_threshold_ms: 10,
            wan_zstd_level: 5,
            cache_c_compiles: true,
            remote_c_compiles: true,
            async_c_cache_puts: true,
            tls_ca_cert: None,
            auth_token_file: None,
            auth_token_env: None,
            allow_insecure_http_token: false,
            auto_env_discovery: true,
            upload_build_telemetry: true,
            cargo_shim: None,
            remote_clippy: true,
            remote_rustdoc_tests: true,
            remote_rustdoc_merge_bootstrap: false,
            optimistic_execute: true,
            local_ac_enabled: true,
            local_ac_max_entries: 50_000,
            local_ac_max_bytes: 256 * 1024 * 1024,
            local_cas_max_bytes: DEFAULT_CLIENT_LOCAL_CAS_MAX_BYTES,
            local_overlay_hydration: true,
            thin_binaries: ThinBinariesMode::default(),
            cache_build_scripts: true,
            speculative_build_scripts: true,
            transparent_thinlto: true,
            thinlto_scope: ThinLtoScope::default(),
            thinlto_crates: Vec::new(),
            thinlto_leader: ThinLtoLeaderMode::default(),
            thinlto_codegen_units: ThinLtoCodegenUnits::default(),
            split_debuginfo: SplitDebuginfoMode::default(),
        }
    }
}

impl ClientConfig {
    pub fn has_thinlto_rewrites(&self) -> bool {
        matches!(
            self.thinlto_scope,
            ThinLtoScope::FullLibs | ThinLtoScope::Workspace | ThinLtoScope::Allowlist
        ) || (self.thinlto_scope == ThinLtoScope::WorkspaceLibs
            && self.thinlto_crates.iter().any(|s| !s.trim().is_empty()))
            || matches!(self.thinlto_codegen_units, ThinLtoCodegenUnits::Fixed(_))
    }

    pub fn thinlto_scope_fingerprint(&self) -> String {
        let base = match self.thinlto_scope {
            ThinLtoScope::FullLibs => "full-libs".to_string(),
            ThinLtoScope::Full => "full".to_string(),
            ThinLtoScope::Workspace | ThinLtoScope::WorkspaceLibs | ThinLtoScope::Allowlist => {
                let prefix = self.thinlto_scope.as_str();
                let mut normalized = normalize_crate_name_list(&self.thinlto_crates);
                normalized.sort();
                normalized.dedup();
                if normalized.is_empty() {
                    prefix.to_string()
                } else {
                    let mut hasher = blake3::Hasher::new();
                    hasher.update(b"shardc:thinlto-scope:v1\0");
                    for name in &normalized {
                        hasher.update(&(name.len() as u64).to_le_bytes());
                        hasher.update(name.as_bytes());
                    }
                    let hex = hasher.finalize().to_hex();
                    format!("{prefix}:{}", &hex[..8])
                }
            }
        };
        match self.thinlto_codegen_units {
            ThinLtoCodegenUnits::Auto => base,
            ThinLtoCodegenUnits::Off => format!("{base}:cgu-off"),
            ThinLtoCodegenUnits::Fixed(cgu) => format!("{base}:cgu{cgu}"),
        }
    }

    /// Canonical target-dir marker value for `.shardc-split-debuginfo` on Linux.
    /// Independent of `thinlto_leader` so switching between `--thinlto-leader local` and `remote`
    /// in a shared target dir never false-positives.
    pub const fn split_debuginfo_marker_value(&self) -> &'static str {
        match self.split_debuginfo {
            SplitDebuginfoMode::Auto | SplitDebuginfoMode::Unpacked => "unpacked",
            SplitDebuginfoMode::Off => "off",
        }
    }
}

/// Normalizes a list of crate names by trimming whitespace, converting `-` to `_`,
/// and dropping empty entries.
pub fn normalize_crate_name_list<I, S>(items: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    items
        .into_iter()
        .map(|s| s.as_ref().trim().replace('-', "_"))
        .filter(|s| !s.is_empty())
        .collect()
}

pub const DEFAULT_CRATES_IO_BASE_URL: &str = "https://static.crates.io/crates";
pub const DEFAULT_COORDINATOR_MAX_SOURCE_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_CAS_PUBLIC_RESERVED_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
pub const DEFAULT_MAX_SESSIONS_PER_TENANT: usize = 64;
pub const DEFAULT_MAX_QUEUED_JOBS_PER_TENANT: usize = 512;
pub const DEFAULT_MAX_ESTIMATED_DURATION_MS: u64 = 600_000;
pub const DEFAULT_MAX_PRIVATE_AC_ENTRIES_PER_TENANT: u64 = 50_000;
pub const DEFAULT_CRATES_IO_MAX_CONCURRENT_PER_TENANT: usize = 4;
pub const DEFAULT_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT: u32 = 120;
pub const DEFAULT_S3_TIER_THRESHOLD_BYTES: u64 = 128 * 1024; // 128 KiB
pub const DEFAULT_S3_PRESIGN_TTL_SECS: u64 = 300;
pub const MIN_S3_PRESIGN_TTL_SECS: u64 = 30;
pub const MAX_S3_PRESIGN_TTL_SECS: u64 = 3600;
pub const DEFAULT_TENANT_AUTO_INSTALL_MAX_PER_DAY: u32 = 5;

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct CoordinatorConfig {
    pub listen_addr: String,
    pub cas_max_bytes: u64,
    pub hot_cache_max_bytes: u64,
    pub action_cache_max_entries: u64,
    pub action_cache_max_bytes: u64,
    pub heartbeat_interval_secs: u64,
    pub lease_ttl_secs: u64,
    pub queue_wait_ms: u64,
    pub auto_install_wait_secs: u64,
    pub cgu_shard_min_duration_ms: u64,
    pub cgu_max_shards: u32,
    pub crates_io_fetch: bool,
    pub crates_io_base_url: String,
    pub max_source_bytes: u64,
    pub thin_target_queue_wait_ms: u64,
    pub session_lease_ttl_secs: u64,
    pub session_lease_max_fraction: f64,
    pub enable_bitcode_sharding: bool,
    pub max_cached_binary_bytes: u64,
    pub max_cached_binaries_per_target: u64,
    pub cold_shard_min_workspace_source_bytes: u64,
    pub cold_shard_min_registry_source_bytes: u64,
    pub parallel_frontend_threads: u32,
    pub disable_parallel_frontend: bool,
    pub max_cached_c_object_bytes: u64,
    pub allow_client_c_cache_writes: bool,
    pub max_cached_build_script_bytes: u64,
    pub allow_client_build_script_cache_writes: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub auth_token_file: Option<PathBuf>,
    pub multi_tenant: bool,
    pub auth_db_path: Option<PathBuf>,
    pub allow_direct_fetch_in_multi_tenant: bool,
    /// `None` resolves to `true` when `multi_tenant = true`, `false` in legacy LAN mode.
    pub require_sandboxed_workers: Option<bool>,
    /// When true, only `"kvm-microvm"` workers are eligible for dispatch and non-admin status.
    pub require_microvm_workers: bool,
    pub cas_public_reserved_bytes: u64,
    pub max_sessions_per_tenant: usize,
    pub max_queued_jobs_per_tenant: usize,
    pub max_estimated_duration_ms: u64,
    pub max_private_ac_entries_per_tenant: u64,
    pub crates_io_max_concurrent_per_tenant: usize,
    pub crates_io_max_fetches_per_min_per_tenant: u32,
    pub metrics_listen_addr: Option<String>,
    pub prewarm_queue_enabled: bool,
    pub prewarm_min_compile_ms: u64,
    pub prewarm_max_queue_entries: usize,
    pub prewarm_max_attempts: u32,
    pub max_cpu_slots_per_job: u32,
    pub advertised_burst_cores: u32,
    pub s3_bucket: Option<String>,
    pub s3_region: String,
    pub s3_endpoint_url: Option<String>,
    pub s3_prefix: String,
    pub s3_tier_threshold_bytes: u64,
    pub s3_presign_ttl_secs: u64,
    pub s3_access_key_id: Option<String>,
    #[serde(skip)]
    pub s3_secret_access_key: Option<crate::transport::AuthTokenSecret>,
    #[serde(skip)]
    pub s3_session_token: Option<crate::transport::AuthTokenSecret>,
    pub tenant_auto_install_max_per_day: u32,
    pub latest_client_version: Option<String>,
    pub min_client_version: Option<String>,
    pub dtlto_transient_cas_max_bytes: u64,
    pub dtlto_max_parked_leaders_per_worker: usize,
    pub dtlto_cache_max_entries_per_tenant: u64,
    pub dtlto_cache_max_bytes_per_tenant: u64,
    pub rlib_split_cache_max_entries_per_tenant: u64,
    pub rlib_split_cache_max_bytes_per_tenant: u64,
    pub max_client_dtlto_streams_per_tenant: usize,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:9876".to_string(),
            cas_max_bytes: 50 * 1024 * 1024 * 1024,
            hot_cache_max_bytes: 256 * 1024 * 1024,
            action_cache_max_entries: 100_000,
            action_cache_max_bytes: 1024 * 1024 * 1024,
            heartbeat_interval_secs: 3,
            lease_ttl_secs: 20,
            queue_wait_ms: 2000,
            auto_install_wait_secs: 180,
            cgu_shard_min_duration_ms: 2000,
            cgu_max_shards: 4,
            crates_io_fetch: true,
            crates_io_base_url: DEFAULT_CRATES_IO_BASE_URL.to_string(),
            max_source_bytes: DEFAULT_COORDINATOR_MAX_SOURCE_BYTES,
            thin_target_queue_wait_ms: 300_000,
            session_lease_ttl_secs: 300,
            session_lease_max_fraction: 0.50,
            enable_bitcode_sharding: true,
            max_cached_binary_bytes: DEFAULT_MAX_CACHED_BINARY_BYTES,
            max_cached_binaries_per_target: DEFAULT_MAX_CACHED_BINARIES_PER_TARGET,
            cold_shard_min_workspace_source_bytes: DEFAULT_COLD_SHARD_MIN_WORKSPACE_SOURCE_BYTES,
            cold_shard_min_registry_source_bytes: DEFAULT_COLD_SHARD_MIN_REGISTRY_SOURCE_BYTES,
            parallel_frontend_threads: 0,
            disable_parallel_frontend: false,
            max_cached_c_object_bytes: DEFAULT_MAX_CACHED_C_OBJECT_BYTES,
            allow_client_c_cache_writes: true,
            max_cached_build_script_bytes: DEFAULT_MAX_CACHED_BUILD_SCRIPT_BYTES,
            allow_client_build_script_cache_writes: true,
            tls_cert: None,
            tls_key: None,
            auth_token_file: None,
            multi_tenant: false,
            auth_db_path: None,
            allow_direct_fetch_in_multi_tenant: false,
            require_sandboxed_workers: None,
            require_microvm_workers: false,
            cas_public_reserved_bytes: DEFAULT_CAS_PUBLIC_RESERVED_BYTES,
            max_sessions_per_tenant: DEFAULT_MAX_SESSIONS_PER_TENANT,
            max_queued_jobs_per_tenant: DEFAULT_MAX_QUEUED_JOBS_PER_TENANT,
            max_estimated_duration_ms: DEFAULT_MAX_ESTIMATED_DURATION_MS,
            max_private_ac_entries_per_tenant: DEFAULT_MAX_PRIVATE_AC_ENTRIES_PER_TENANT,
            crates_io_max_concurrent_per_tenant: DEFAULT_CRATES_IO_MAX_CONCURRENT_PER_TENANT,
            crates_io_max_fetches_per_min_per_tenant: DEFAULT_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT,
            metrics_listen_addr: None,
            prewarm_queue_enabled: true,
            prewarm_min_compile_ms: 500,
            prewarm_max_queue_entries: 50_000,
            prewarm_max_attempts: 3,
            max_cpu_slots_per_job: DEFAULT_MAX_CPU_SLOTS_PER_JOB,
            advertised_burst_cores: 0,
            s3_bucket: None,
            s3_region: "us-east-1".to_string(),
            s3_endpoint_url: None,
            s3_prefix: "cas/".to_string(),
            s3_tier_threshold_bytes: DEFAULT_S3_TIER_THRESHOLD_BYTES,
            s3_presign_ttl_secs: DEFAULT_S3_PRESIGN_TTL_SECS,
            s3_access_key_id: None,
            s3_secret_access_key: None,
            s3_session_token: None,
            tenant_auto_install_max_per_day: DEFAULT_TENANT_AUTO_INSTALL_MAX_PER_DAY,
            latest_client_version: None,
            min_client_version: None,
            dtlto_transient_cas_max_bytes: DEFAULT_COORDINATOR_DTLTO_TRANSIENT_CAS_MAX_BYTES,
            dtlto_max_parked_leaders_per_worker:
                DEFAULT_COORDINATOR_DTLTO_MAX_PARKED_LEADERS_PER_WORKER,
            dtlto_cache_max_entries_per_tenant:
                DEFAULT_COORDINATOR_DTLTO_CACHE_MAX_ENTRIES_PER_TENANT,
            dtlto_cache_max_bytes_per_tenant: DEFAULT_COORDINATOR_DTLTO_CACHE_MAX_BYTES_PER_TENANT,
            rlib_split_cache_max_entries_per_tenant:
                DEFAULT_COORDINATOR_RLIB_SPLIT_CACHE_MAX_ENTRIES_PER_TENANT,
            rlib_split_cache_max_bytes_per_tenant:
                DEFAULT_COORDINATOR_RLIB_SPLIT_CACHE_MAX_BYTES_PER_TENANT,
            max_client_dtlto_streams_per_tenant: DEFAULT_MAX_CLIENT_DTLTO_STREAMS_PER_TENANT,
        }
    }
}

impl CoordinatorConfig {
    pub fn resolved_require_sandboxed_workers(&self) -> bool {
        self.require_sandboxed_workers.unwrap_or(self.multi_tenant)
    }

    pub fn effective_latest_client_version(&self) -> String {
        self.latest_client_version
            .clone()
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
    }
}

pub fn normalize_optional_version_setting(
    name: &str,
    raw: Option<&str>,
) -> anyhow::Result<Option<String>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let normalized = crate::version::normalize_version_string(trimmed).ok_or_else(|| {
        anyhow::anyhow!("invalid {name} {trimmed:?}: expected semver (e.g. 0.3.6 or v0.3.6)")
    })?;
    Ok(Some(normalized))
}

pub fn default_worker_max_concurrent_jobs() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
        .max(1)
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct WorkerConfig {
    pub coordinator_url: String,
    pub worker_id: Option<String>,
    pub work_dir: Option<PathBuf>,
    pub cas_max_bytes: u64,
    pub max_concurrent_jobs: u32,
    pub job_timeout_secs: u64,
    pub allow_root: bool,
    pub auto_install_toolchains: bool,
    pub max_auto_installed_toolchains: usize,
    pub enable_cgu_sharding: bool,
    pub cas_listen: Option<String>,
    pub cas_advertise: Option<String>,
    pub tls_ca_cert: Option<PathBuf>,
    pub auth_token_file: Option<PathBuf>,
    pub auth_token_ssm_param: Option<String>,
    #[serde(skip)]
    pub auth_token_env: Option<crate::transport::AuthTokenSecret>,
    pub allow_insecure_http_token: bool,
    pub tenant_pool: String,
    pub sandbox_mode: String,
    pub seccomp_mode: String,
    pub bwrap_path: Option<PathBuf>,
    pub clang_path: Option<PathBuf>,
    pub dsymutil_path: Option<PathBuf>,
    pub llvm_ar_path: Option<PathBuf>,
    pub max_job_fsize_bytes: u64,
    pub job_memory_base_bytes: u64,
    pub job_memory_per_slot_bytes: u64,
    pub max_job_memory_bytes: u64,
    pub bitcode_job_memory_bytes: u64,
    pub dtlto_job_memory_bytes: u64,
    pub jobs_memory_max_fraction: f64,
    pub job_pids_base: u32,
    pub job_pids_per_slot: u32,
    pub max_job_pids: u32,
    pub bitcode_job_pids: u32,
    pub cgroup_cpu_mode: String,
    pub cgroup_root: Option<PathBuf>,
    pub discovery_cache_file: Option<PathBuf>,
    /// Root directory for single-filesystem KVM artifacts (EROFS toolchain store, base snapshot,
    /// scratch disks, jailer chroots). Defaults to `<data_dir>/worker/kvm`.
    pub kvm_data_dir: Option<PathBuf>,
    /// Optional explicit path to `mkfs.erofs` (defaults to `PATH` lookup).
    pub mkfs_erofs_path: Option<PathBuf>,
    pub kvm_launcher_socket: Option<PathBuf>,
    pub kvm_kernel_path: Option<PathBuf>,
    pub kvm_rootfs_path: Option<PathBuf>,
    pub firecracker_path: Option<PathBuf>,
    pub jailer_path: Option<PathBuf>,
    pub vm_max_vcpus: u32,
    pub vm_max_mem_mib: u32,
    pub vm_scratch_size_mib: u64,
    pub vm_scratch_cas_max_bytes: u64,
    pub max_warm_vms: usize,
    pub vm_idle_ttl_secs: u64,
    pub vm_drop_caches_grace_secs: u64,
    pub vm_pressure_evict_grace_secs: u64,
    pub vm_free_ram_watermark_fraction: f64,
    pub vm_max_lifetime_secs: u64,
    pub vm_max_jobs: u64,
    pub drain_timeout_secs: u64,
    pub imds_spot_monitor: bool,
    /// Optional explicit byte cap for `<cas_root>/delta_bases/` (0 or < 16 MiB disables).
    /// When `None`, resolves to `min(8 GiB, cas_max_bytes / 2)`.
    pub delta_base_cache_max_bytes: Option<u64>,
    pub fast_rmeta_bundle_dir: Option<PathBuf>,
    pub fast_rmeta_bundle_s3_uri: Option<String>,
    pub fast_rmeta_bundle_s3_sha256: Option<String>,
    pub fast_rmeta_min_source_bytes: u64,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            coordinator_url: "http://127.0.0.1:9876".to_string(),
            worker_id: None,
            work_dir: None,
            cas_max_bytes: 20 * 1024 * 1024 * 1024,
            max_concurrent_jobs: default_worker_max_concurrent_jobs(),
            job_timeout_secs: DEFAULT_WORKER_JOB_TIMEOUT_SECS,
            allow_root: false,
            auto_install_toolchains: false,
            max_auto_installed_toolchains: DEFAULT_MAX_AUTO_INSTALLED_TOOLCHAINS,
            enable_cgu_sharding: true,
            cas_listen: None,
            cas_advertise: None,
            tls_ca_cert: None,
            auth_token_file: None,
            auth_token_ssm_param: None,
            auth_token_env: None,
            allow_insecure_http_token: false,
            tenant_pool: String::new(),
            sandbox_mode: SANDBOX_MODE_NONE.to_string(),
            seccomp_mode: SECCOMP_MODE_ENFORCE.to_string(),
            bwrap_path: None,
            clang_path: None,
            dsymutil_path: None,
            llvm_ar_path: None,
            max_job_fsize_bytes: DEFAULT_MAX_JOB_FSIZE_BYTES,
            job_memory_base_bytes: DEFAULT_JOB_MEMORY_BASE_BYTES,
            job_memory_per_slot_bytes: DEFAULT_JOB_MEMORY_PER_SLOT_BYTES,
            max_job_memory_bytes: DEFAULT_MAX_JOB_MEMORY_BYTES,
            bitcode_job_memory_bytes: DEFAULT_BITCODE_JOB_MEMORY_BYTES,
            dtlto_job_memory_bytes: DEFAULT_DTLTO_JOB_MEMORY_BYTES,
            jobs_memory_max_fraction: DEFAULT_JOBS_MEMORY_MAX_FRACTION,
            job_pids_base: DEFAULT_JOB_PIDS_BASE,
            job_pids_per_slot: DEFAULT_JOB_PIDS_PER_SLOT,
            max_job_pids: DEFAULT_MAX_JOB_PIDS,
            bitcode_job_pids: DEFAULT_BITCODE_JOB_PIDS,
            cgroup_cpu_mode: CGROUP_CPU_MODE_AUTO.to_string(),
            cgroup_root: None,
            discovery_cache_file: None,
            kvm_data_dir: None,
            mkfs_erofs_path: None,
            kvm_launcher_socket: None,
            kvm_kernel_path: None,
            kvm_rootfs_path: None,
            firecracker_path: None,
            jailer_path: None,
            vm_max_vcpus: DEFAULT_VM_MAX_VCPUS,
            vm_max_mem_mib: 0,
            vm_scratch_size_mib: DEFAULT_VM_SCRATCH_SIZE_MIB,
            vm_scratch_cas_max_bytes: DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES,
            max_warm_vms: DEFAULT_MAX_WARM_VMS,
            vm_idle_ttl_secs: DEFAULT_VM_IDLE_TTL_SECS,
            vm_drop_caches_grace_secs: DEFAULT_VM_DROP_CACHES_GRACE_SECS,
            vm_pressure_evict_grace_secs: DEFAULT_VM_PRESSURE_EVICT_GRACE_SECS,
            vm_free_ram_watermark_fraction: DEFAULT_VM_FREE_RAM_WATERMARK_FRACTION,
            vm_max_lifetime_secs: DEFAULT_VM_MAX_LIFETIME_SECS,
            vm_max_jobs: DEFAULT_VM_MAX_JOBS,
            drain_timeout_secs: DEFAULT_WORKER_DRAIN_TIMEOUT_SECS,
            imds_spot_monitor: false,
            delta_base_cache_max_bytes: None,
            fast_rmeta_bundle_dir: None,
            fast_rmeta_bundle_s3_uri: None,
            fast_rmeta_bundle_s3_sha256: None,
            fast_rmeta_min_source_bytes: DEFAULT_FAST_RMETA_MIN_SOURCE_BYTES,
        }
    }
}

impl WorkerConfig {
    /// Resolves the effective byte cap for the worker's `DeltaBaseCache`.
    /// Values `< MIN_WORKER_DELTA_BASE_CACHE_BYTES` (including `0`) disable the cache.
    pub fn resolved_delta_base_cache_max_bytes(&self) -> u64 {
        self.delta_base_cache_max_bytes.unwrap_or_else(|| {
            DEFAULT_WORKER_DELTA_BASE_CACHE_MAX_BYTES.min(self.cas_max_bytes / 2)
        })
    }

    pub fn delta_base_cache_enabled(&self) -> bool {
        self.resolved_delta_base_cache_max_bytes() >= MIN_WORKER_DELTA_BASE_CACHE_BYTES
    }
}

impl Config {
    pub fn load(cli_config_path: Option<&Path>) -> anyhow::Result<Self> {
        Self::load_with_env(cli_config_path, &|k| std::env::var(k).ok())
    }

    pub fn load_without_file() -> anyhow::Result<Self> {
        Self::load_with_env_options(None, true, &|k| std::env::var(k).ok())
    }

    pub fn load_with_env(
        cli_config_path: Option<&Path>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        Self::load_with_env_options(cli_config_path, false, env)
    }

    pub fn load_with_env_options(
        cli_config_path: Option<&Path>,
        no_config: bool,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        let mut config = if no_config {
            Config::default()
        } else if let Some(path) = cli_config_path {
            let contents = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            toml::from_str(&contents)
                .with_context(|| format!("failed to parse config file {}", path.display()))?
        } else if let Some(env_path) = env("SHARDC_CONFIG").filter(|s| !s.is_empty()) {
            let path = Path::new(&env_path);
            let contents = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            toml::from_str(&contents)
                .with_context(|| format!("failed to parse config file {}", path.display()))?
        } else if let Some(default_path) =
            Self::resolved_config_dir_with_env(env).map(|d| d.join("config.toml"))
        {
            match std::fs::read_to_string(&default_path) {
                Ok(contents) => toml::from_str(&contents).with_context(|| {
                    format!("failed to parse config file {}", default_path.display())
                })?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("failed to read config file {}", default_path.display())
                    });
                }
            }
        } else {
            Config::default()
        };

        config.coordinator.latest_client_version = normalize_optional_version_setting(
            "coordinator.latest_client_version",
            config.coordinator.latest_client_version.as_deref(),
        )?;
        config.coordinator.min_client_version = normalize_optional_version_setting(
            "coordinator.min_client_version",
            config.coordinator.min_client_version.as_deref(),
        )?;

        if let Some(coord) = env("SHARDC_COORDINATOR").filter(|s| !s.is_empty()) {
            config.client.coordinator_url = coord.clone();
            config.worker.coordinator_url = coord;
        }
        if let Some(data_dir) = env("SHARDC_DATA_DIR").filter(|s| !s.is_empty()) {
            config.data_dir = Some(PathBuf::from(data_dir));
        }
        if let Some(work_dir) = env("SHARDC_WORK_DIR").filter(|s| !s.is_empty()) {
            config.worker.work_dir = Some(PathBuf::from(work_dir));
        }
        if let Some(val) = env("SHARDC_DISABLE") {
            config.client.disable = parse_env_bool("SHARDC_DISABLE", &val)?;
        }
        if let Some(val) = env("SHARDC_NO_CACHE") {
            config.client.no_cache = parse_env_bool("SHARDC_NO_CACHE", &val)?;
        }
        if let Some(val) = env("SHARDC_COLOCATED_WORKER") {
            config.client.colocated_worker = parse_env_bool("SHARDC_COLOCATED_WORKER", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_CAS_MAX_BYTES") {
            config.coordinator.cas_max_bytes =
                parse_env_int("SHARDC_COORDINATOR_CAS_MAX_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_HOT_CACHE_MAX_BYTES") {
            config.coordinator.hot_cache_max_bytes =
                parse_env_int("SHARDC_COORDINATOR_HOT_CACHE_MAX_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_QUEUE_WAIT_MS") {
            config.coordinator.queue_wait_ms =
                parse_env_int("SHARDC_COORDINATOR_QUEUE_WAIT_MS", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_AUTO_INSTALL_WAIT_SECS") {
            config.coordinator.auto_install_wait_secs =
                parse_env_int("SHARDC_COORDINATOR_AUTO_INSTALL_WAIT_SECS", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_THIN_TARGET_QUEUE_WAIT_MS") {
            config.coordinator.thin_target_queue_wait_ms =
                parse_env_int("SHARDC_COORDINATOR_THIN_TARGET_QUEUE_WAIT_MS", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_SESSION_LEASE_TTL_SECS") {
            config.coordinator.session_lease_ttl_secs =
                parse_env_int("SHARDC_COORDINATOR_SESSION_LEASE_TTL_SECS", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_SESSION_LEASE_MAX_FRACTION") {
            config.coordinator.session_lease_max_fraction = parse_env_f64(
                "SHARDC_COORDINATOR_SESSION_LEASE_MAX_FRACTION",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_CGU_SHARD_MIN_DURATION_MS") {
            config.coordinator.cgu_shard_min_duration_ms = parse_env_int(
                "SHARDC_COORDINATOR_CGU_SHARD_MIN_DURATION_MS",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_CGU_MAX_SHARDS") {
            let max_shards: u32 = parse_env_int("SHARDC_COORDINATOR_CGU_MAX_SHARDS", &val)?;
            anyhow::ensure!(
                (2..=8).contains(&max_shards),
                "SHARDC_COORDINATOR_CGU_MAX_SHARDS must be in 2..=8, got {max_shards}"
            );
            config.coordinator.cgu_max_shards = max_shards;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_CRATES_IO_FETCH") {
            config.coordinator.crates_io_fetch =
                parse_env_bool("SHARDC_COORDINATOR_CRATES_IO_FETCH", &val)?;
        }
        if let Some(base_url) = env("SHARDC_COORDINATOR_CRATES_IO_BASE_URL")
            .filter(|s| !s.is_empty())
        {
            config.coordinator.crates_io_base_url = base_url;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_SOURCE_BYTES") {
            config.coordinator.max_source_bytes =
                parse_env_int("SHARDC_COORDINATOR_MAX_SOURCE_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_ENABLE_BITCODE_SHARDING") {
            config.coordinator.enable_bitcode_sharding =
                parse_env_bool("SHARDC_COORDINATOR_ENABLE_BITCODE_SHARDING", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES") {
            config.coordinator.max_cached_binary_bytes =
                parse_env_int("SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_CACHED_BINARIES_PER_TARGET") {
            config.coordinator.max_cached_binaries_per_target = parse_env_int(
                "SHARDC_COORDINATOR_MAX_CACHED_BINARIES_PER_TARGET",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_COLD_SHARD_MIN_WORKSPACE_SOURCE_BYTES") {
            config.coordinator.cold_shard_min_workspace_source_bytes = parse_env_int(
                "SHARDC_COORDINATOR_COLD_SHARD_MIN_WORKSPACE_SOURCE_BYTES",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_COLD_SHARD_MIN_REGISTRY_SOURCE_BYTES") {
            config.coordinator.cold_shard_min_registry_source_bytes = parse_env_int(
                "SHARDC_COORDINATOR_COLD_SHARD_MIN_REGISTRY_SOURCE_BYTES",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_PARALLEL_FRONTEND_THREADS") {
            config.coordinator.parallel_frontend_threads = parse_env_int(
                "SHARDC_COORDINATOR_PARALLEL_FRONTEND_THREADS",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_DISABLE_PARALLEL_FRONTEND") {
            config.coordinator.disable_parallel_frontend = parse_env_bool(
                "SHARDC_COORDINATOR_DISABLE_PARALLEL_FRONTEND",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_CACHED_C_OBJECT_BYTES") {
            config.coordinator.max_cached_c_object_bytes = parse_env_int(
                "SHARDC_COORDINATOR_MAX_CACHED_C_OBJECT_BYTES",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_ALLOW_CLIENT_C_CACHE_WRITES") {
            config.coordinator.allow_client_c_cache_writes = parse_env_bool(
                "SHARDC_COORDINATOR_ALLOW_CLIENT_C_CACHE_WRITES",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_CACHED_BUILD_SCRIPT_BYTES") {
            config.coordinator.max_cached_build_script_bytes = parse_env_int(
                "SHARDC_COORDINATOR_MAX_CACHED_BUILD_SCRIPT_BYTES",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_ALLOW_CLIENT_BUILD_SCRIPT_CACHE_WRITES") {
            config.coordinator.allow_client_build_script_cache_writes = parse_env_bool(
                "SHARDC_COORDINATOR_ALLOW_CLIENT_BUILD_SCRIPT_CACHE_WRITES",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_WORKER_CAS_MAX_BYTES") {
            config.worker.cas_max_bytes = parse_env_int("SHARDC_WORKER_CAS_MAX_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_DELTA_BASE_CACHE_MAX_BYTES") {
            config.worker.delta_base_cache_max_bytes = Some(parse_env_int::<u64>(
                "SHARDC_WORKER_DELTA_BASE_CACHE_MAX_BYTES",
                &val,
            )?);
        }
        if let Some(val) = env("SHARDC_WORKER_MAX_JOBS") {
            config.worker.max_concurrent_jobs =
                parse_env_int("SHARDC_WORKER_MAX_JOBS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_AUTO_INSTALL") {
            config.worker.auto_install_toolchains =
                parse_env_bool("SHARDC_WORKER_AUTO_INSTALL", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_MAX_AUTO_INSTALLED_TOOLCHAINS") {
            config.worker.max_auto_installed_toolchains = parse_env_int(
                "SHARDC_WORKER_MAX_AUTO_INSTALLED_TOOLCHAINS",
                &val,
            )?;
        }
        if let Some(val) = env(ENV_SHARDC_FAST_RMETA_BUNDLE_DIR).filter(|s| !s.is_empty()) {
            config.worker.fast_rmeta_bundle_dir = Some(PathBuf::from(val));
        }
        if let Some(val) = env(ENV_SHARDC_FAST_RMETA_BUNDLE_S3_URI).filter(|s| !s.is_empty()) {
            config.worker.fast_rmeta_bundle_s3_uri = Some(val);
        }
        if let Some(val) = env(ENV_SHARDC_FAST_RMETA_BUNDLE_SHA256).filter(|s| !s.is_empty()) {
            config.worker.fast_rmeta_bundle_s3_sha256 = Some(val);
        }
        if let Some(val) = env(ENV_SHARDC_FAST_RMETA_MIN_SOURCE_BYTES) {
            config.worker.fast_rmeta_min_source_bytes =
                parse_env_int::<u64>(ENV_SHARDC_FAST_RMETA_MIN_SOURCE_BYTES, &val)?;
        }
        if let Some(val) = env("SHARDC_CGU_SHARDING") {
            config.client.cgu_sharding = parse_env_bool("SHARDC_CGU_SHARDING", &val)?;
        }
        if let Some(val) = env("SHARDC_THIN_TARGET") {
            config.client.thin_target = Some(parse_env_bool("SHARDC_THIN_TARGET", &val)?);
        }
        if let Some(val) = env("SHARDC_THIN_TARGET_LOCAL_OVERFLOW") {
            config.client.thin_target_local_overflow =
                parse_env_bool("SHARDC_THIN_TARGET_LOCAL_OVERFLOW", &val)?;
        }
        config.client.thin_target_hydrate_crates =
            normalize_crate_name_list(config.client.thin_target_hydrate_crates);
        if let Some(val) = env("SHARDC_HYDRATE_CRATES") {
            config.client.thin_target_hydrate_crates = normalize_crate_name_list(val.split(','));
        }
        config.client.thinlto_crates = normalize_crate_name_list(config.client.thinlto_crates);
        config.client.thinlto_crates.sort();
        config.client.thinlto_crates.dedup();
        if let Some(val) = env("SHARDC_THINLTO_SCOPE")
            && !val.trim().is_empty()
        {
            config.client.thinlto_scope = val
                .parse::<ThinLtoScope>()
                .map_err(|e| anyhow::anyhow!("invalid SHARDC_THINLTO_SCOPE={val:?}: {e}"))?;
        }
        if let Some(val) = env("SHARDC_THINLTO_LEADER")
            && !val.trim().is_empty()
        {
            config.client.thinlto_leader = val
                .parse::<ThinLtoLeaderMode>()
                .map_err(|e| anyhow::anyhow!("invalid SHARDC_THINLTO_LEADER={val:?}: {e}"))?;
        }
        if let Some(val) = env("SHARDC_THINLTO_CRATES") {
            config.client.thinlto_crates = normalize_crate_name_list(val.split(','));
            config.client.thinlto_crates.sort();
            config.client.thinlto_crates.dedup();
        }
        if let Some(val) = env("SHARDC_THINLTO_CODEGEN_UNITS") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                config.client.thinlto_codegen_units = trimmed
                    .parse::<ThinLtoCodegenUnits>()
                    .map_err(|e| {
                        anyhow::anyhow!("invalid SHARDC_THINLTO_CODEGEN_UNITS={val:?}: {e}")
                    })?;
            }
        }
        if let Some(val) = env("SHARDC_SPLIT_DEBUGINFO")
            && !val.trim().is_empty()
        {
            config.client.split_debuginfo = val
                .parse::<SplitDebuginfoMode>()
                .map_err(|e| anyhow::anyhow!("invalid SHARDC_SPLIT_DEBUGINFO={val:?}: {e}"))?;
        }
        if let Some(val) = env("SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES") {
            config.client.thin_target_max_local_hydrate_bytes =
                parse_env_int("SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES") {
            config.client.thin_target_max_external_static_bytes =
                parse_env_int("SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_CGU_SHARDING") {
            config.worker.enable_cgu_sharding =
                parse_env_bool("SHARDC_WORKER_CGU_SHARDING", &val)?;
        }
        if let Some(worker_id) = env("SHARDC_WORKER_ID").filter(|s| !s.is_empty()) {
            config.worker.worker_id = Some(worker_id);
        }
        if let Some(val) = env("SHARDC_MAX_LOCAL_JOBS") {
            config.client.max_local_jobs = Some(parse_env_int("SHARDC_MAX_LOCAL_JOBS", &val)?);
        }
        if let Some(val) = env("SHARDC_MAX_CARGO_JOBS") {
            config.client.max_cargo_jobs = Some(parse_env_int("SHARDC_MAX_CARGO_JOBS", &val)?);
        }
        if let Some(val) = env("SHARDC_HEDGE_DELAY_MS") {
            config.client.speculative_hedge_delay_ms =
                parse_env_int("SHARDC_HEDGE_DELAY_MS", &val)?;
        }
        if let Some(sock) = env("SHARDC_DAEMON_SOCKET").filter(|s| !s.is_empty()) {
            config.client.daemon_socket = Some(PathBuf::from(sock));
        }
        if let Some(val) = env("SHARDC_MAX_SOURCE_BYTES") {
            config.client.max_source_bytes =
                parse_env_int("SHARDC_MAX_SOURCE_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_OUT_DIR_HYGIENE") {
            config.client.out_dir_hygiene =
                parse_env_bool("SHARDC_OUT_DIR_HYGIENE", &val)?;
        }
        if let Some(val) = env("SHARDC_DETERMINISTIC_BUILD_SCRIPTS") {
            config.client.deterministic_build_scripts =
                parse_env_bool("SHARDC_DETERMINISTIC_BUILD_SCRIPTS", &val)?;
        }
        if let Some(tf) = env("SHARDC_TRACE_FILE").filter(|s| !s.is_empty()) {
            config.client.trace_file = Some(PathBuf::from(tf));
        }
        if let Some(val) = env("SHARDC_CLIENT_CAS_POOL_SIZE") {
            config.client.cas_pool_size =
                parse_env_int("SHARDC_CLIENT_CAS_POOL_SIZE", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_DIRECT_FETCH") {
            config.client.direct_fetch =
                parse_env_bool("SHARDC_CLIENT_DIRECT_FETCH", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_DIRECT_FETCH_TIMEOUT_MS") {
            config.client.direct_fetch_connect_timeout_ms =
                parse_env_int("SHARDC_CLIENT_DIRECT_FETCH_TIMEOUT_MS", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_CACHE_LINKED_BINARIES") {
            config.client.cache_linked_binaries =
                parse_env_bool("SHARDC_CLIENT_CACHE_LINKED_BINARIES", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_CACHE_BUILD_SCRIPTS") {
            config.client.cache_build_scripts =
                parse_env_bool("SHARDC_CLIENT_CACHE_BUILD_SCRIPTS", &val)?;
        }
        if let Some(val) = env("SHARDC_DISABLE_BUILD_SCRIPT_CACHE")
            && parse_env_bool("SHARDC_DISABLE_BUILD_SCRIPT_CACHE", &val)?
        {
            config.client.cache_build_scripts = false;
        }
        if let Some(val) = env("SHARDC_SPECULATIVE_BUILD_SCRIPTS") {
            config.client.speculative_build_scripts =
                parse_env_bool("SHARDC_SPECULATIVE_BUILD_SCRIPTS", &val)?;
        }
        if let Some(val) = env("SHARDC_TRANSPARENT_THINLTO") {
            config.client.transparent_thinlto =
                parse_env_bool("SHARDC_TRANSPARENT_THINLTO", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_PARALLEL_FRONTEND_THREADS") {
            config.client.parallel_frontend_threads =
                parse_env_int("SHARDC_CLIENT_PARALLEL_FRONTEND_THREADS", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_WAN_RTT_THRESHOLD_MS") {
            config.client.wan_rtt_threshold_ms =
                parse_env_int("SHARDC_CLIENT_WAN_RTT_THRESHOLD_MS", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_WAN_ZSTD_LEVEL") {
            config.client.wan_zstd_level =
                parse_env_int("SHARDC_CLIENT_WAN_ZSTD_LEVEL", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_CACHE_C_COMPILES") {
            config.client.cache_c_compiles =
                parse_env_bool("SHARDC_CLIENT_CACHE_C_COMPILES", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_REMOTE_C_COMPILES") {
            config.client.remote_c_compiles =
                parse_env_bool("SHARDC_CLIENT_REMOTE_C_COMPILES", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_ASYNC_C_CACHE_PUTS") {
            config.client.async_c_cache_puts =
                parse_env_bool("SHARDC_CLIENT_ASYNC_C_CACHE_PUTS", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_AUTO_ENV_DISCOVERY") {
            config.client.auto_env_discovery =
                parse_env_bool("SHARDC_CLIENT_AUTO_ENV_DISCOVERY", &val)?;
        }
        if let Some(val) = env("SHARDC_TELEMETRY") {
            config.client.upload_build_telemetry = parse_env_bool("SHARDC_TELEMETRY", &val)?;
        }
        if let Some(val) = env("SHARDC_CARGO_SHIM") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                config.client.cargo_shim = Some(parse_env_bool("SHARDC_CARGO_SHIM", trimmed)?);
            }
        }
        if let Some(val) = env("SHARDC_REMOTE_CLIPPY") {
            config.client.remote_clippy = parse_env_bool("SHARDC_REMOTE_CLIPPY", &val)?;
        }
        if let Some(val) = env("SHARDC_REMOTE_RUSTDOC_TESTS") {
            config.client.remote_rustdoc_tests =
                parse_env_bool("SHARDC_REMOTE_RUSTDOC_TESTS", &val)?;
        }
        if let Some(val) = env("SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP") {
            config.client.remote_rustdoc_merge_bootstrap =
                parse_env_bool("SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_OPTIMISTIC_EXECUTE") {
            config.client.optimistic_execute =
                parse_env_bool("SHARDC_CLIENT_OPTIMISTIC_EXECUTE", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_LOCAL_AC_ENABLED") {
            config.client.local_ac_enabled =
                parse_env_bool("SHARDC_CLIENT_LOCAL_AC_ENABLED", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES") {
            config.client.local_ac_max_entries =
                parse_env_int::<u64>("SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_LOCAL_AC_MAX_BYTES") {
            config.client.local_ac_max_bytes =
                parse_env_int::<u64>("SHARDC_CLIENT_LOCAL_AC_MAX_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES") {
            config.client.local_cas_max_bytes =
                parse_env_int::<u64>("SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_LOCAL_OVERLAY_HYDRATION") {
            config.client.local_overlay_hydration =
                parse_env_bool("SHARDC_LOCAL_OVERLAY_HYDRATION", &val)?;
        }
        if let Some(val) = env("SHARDC_THIN_BINARIES") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                config.client.thin_binaries = match trimmed.to_ascii_lowercase().as_str() {
                    "off" => ThinBinariesMode::Off,
                    "tests" => ThinBinariesMode::Tests,
                    "all" => ThinBinariesMode::All,
                    _ => anyhow::bail!(
                        "invalid value for SHARDC_THIN_BINARIES ({val:?}): expected \"off\", \"tests\", or \"all\""
                    ),
                };
            }
        }
        if let Some(val) = env("SHARDC_WORKER_CAS_LISTEN") {
            config.worker.cas_listen = Some(val);
        }
        if let Some(val) = env("SHARDC_WORKER_CAS_ADVERTISE") {
            config.worker.cas_advertise = Some(val);
        }
        if let Some(val) = env("SHARDC_COORDINATOR_TLS_CERT").filter(|s| !s.is_empty()) {
            config.coordinator.tls_cert = Some(PathBuf::from(val));
        }
        if let Some(val) = env("SHARDC_COORDINATOR_TLS_KEY").filter(|s| !s.is_empty()) {
            config.coordinator.tls_key = Some(PathBuf::from(val));
        }
        if let Some(val) = env("SHARDC_COORDINATOR_AUTH_TOKEN_FILE").filter(|s| !s.is_empty()) {
            config.coordinator.auth_token_file = Some(PathBuf::from(val));
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MULTI_TENANT") {
            config.coordinator.multi_tenant =
                parse_env_bool("SHARDC_COORDINATOR_MULTI_TENANT", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_AUTH_DB")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
        {
            config.coordinator.auth_db_path = Some(val);
        }
        if let Some(val) = env("SHARDC_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT") {
            config.coordinator.allow_direct_fetch_in_multi_tenant = parse_env_bool(
                "SHARDC_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_CAS_PUBLIC_RESERVED_BYTES") {
            config.coordinator.cas_public_reserved_bytes = parse_env_int(
                "SHARDC_COORDINATOR_CAS_PUBLIC_RESERVED_BYTES",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_SESSIONS_PER_TENANT") {
            config.coordinator.max_sessions_per_tenant = parse_env_int(
                "SHARDC_COORDINATOR_MAX_SESSIONS_PER_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_QUEUED_JOBS_PER_TENANT") {
            config.coordinator.max_queued_jobs_per_tenant = parse_env_int(
                "SHARDC_COORDINATOR_MAX_QUEUED_JOBS_PER_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_ESTIMATED_DURATION_MS") {
            config.coordinator.max_estimated_duration_ms = parse_env_int(
                "SHARDC_COORDINATOR_MAX_ESTIMATED_DURATION_MS",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_PRIVATE_AC_ENTRIES_PER_TENANT") {
            config.coordinator.max_private_ac_entries_per_tenant = parse_env_int(
                "SHARDC_COORDINATOR_MAX_PRIVATE_AC_ENTRIES_PER_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_CRATES_IO_MAX_CONCURRENT_PER_TENANT") {
            config.coordinator.crates_io_max_concurrent_per_tenant = parse_env_int(
                "SHARDC_COORDINATOR_CRATES_IO_MAX_CONCURRENT_PER_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT") {
            config.coordinator.crates_io_max_fetches_per_min_per_tenant = parse_env_int(
                "SHARDC_COORDINATOR_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_METRICS_LISTEN").filter(|s| !s.is_empty()) {
            config.coordinator.metrics_listen_addr = Some(val);
        }
        if let Some(val) = env("SHARDC_COORDINATOR_PREWARM_QUEUE_ENABLED") {
            config.coordinator.prewarm_queue_enabled =
                parse_env_bool("SHARDC_COORDINATOR_PREWARM_QUEUE_ENABLED", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_PREWARM_MIN_COMPILE_MS") {
            config.coordinator.prewarm_min_compile_ms =
                parse_env_int("SHARDC_COORDINATOR_PREWARM_MIN_COMPILE_MS", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_PREWARM_MAX_QUEUE_ENTRIES") {
            config.coordinator.prewarm_max_queue_entries =
                parse_env_int("SHARDC_COORDINATOR_PREWARM_MAX_QUEUE_ENTRIES", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_PREWARM_MAX_ATTEMPTS") {
            config.coordinator.prewarm_max_attempts =
                parse_env_int("SHARDC_COORDINATOR_PREWARM_MAX_ATTEMPTS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_TENANT_POOL") {
            config.worker.tenant_pool = val.trim().to_string();
        }
        if let Some(val) = env("SHARDC_COORDINATOR_REQUIRE_SANDBOXED_WORKERS") {
            config.coordinator.require_sandboxed_workers = Some(parse_env_bool(
                "SHARDC_COORDINATOR_REQUIRE_SANDBOXED_WORKERS",
                &val,
            )?);
        }
        if let Some(val) = env("SHARDC_COORDINATOR_REQUIRE_MICROVM_WORKERS") {
            config.coordinator.require_microvm_workers = parse_env_bool(
                "SHARDC_COORDINATOR_REQUIRE_MICROVM_WORKERS",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_WORKER_SANDBOX_MODE") {
            config.worker.sandbox_mode = val;
        }
        if let Some(val) = env("SHARDC_WORKER_SECCOMP_MODE") {
            config.worker.seccomp_mode = val;
        }
        if let Some(val) = env("SHARDC_WORKER_BWRAP_PATH")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
        {
            config.worker.bwrap_path = Some(val);
        }
        if let Some(val) = env("SHARDC_WORKER_CLANG_PATH")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
        {
            config.worker.clang_path = Some(val);
        }
        if let Some(val) = env("SHARDC_WORKER_DSYMUTIL_PATH")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
        {
            config.worker.dsymutil_path = Some(val);
        }
        if let Some(val) = env("SHARDC_WORKER_LLVM_AR_PATH")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
        {
            config.worker.llvm_ar_path = Some(val);
        }
        if let Some(val) = env("SHARDC_WORKER_MAX_JOB_FSIZE_BYTES") {
            config.worker.max_job_fsize_bytes =
                parse_env_int("SHARDC_WORKER_MAX_JOB_FSIZE_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_JOB_MEMORY_BASE_BYTES") {
            config.worker.job_memory_base_bytes =
                parse_env_int("SHARDC_WORKER_JOB_MEMORY_BASE_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_JOB_MEMORY_PER_SLOT_BYTES") {
            config.worker.job_memory_per_slot_bytes =
                parse_env_int("SHARDC_WORKER_JOB_MEMORY_PER_SLOT_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_MAX_JOB_MEMORY_BYTES") {
            config.worker.max_job_memory_bytes =
                parse_env_int("SHARDC_WORKER_MAX_JOB_MEMORY_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_BITCODE_JOB_MEMORY_BYTES") {
            config.worker.bitcode_job_memory_bytes =
                parse_env_int("SHARDC_WORKER_BITCODE_JOB_MEMORY_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_DTLTO_JOB_MEMORY_BYTES") {
            config.worker.dtlto_job_memory_bytes =
                parse_env_int("SHARDC_WORKER_DTLTO_JOB_MEMORY_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_JOBS_MEMORY_MAX_FRACTION") {
            config.worker.jobs_memory_max_fraction =
                parse_env_f64("SHARDC_WORKER_JOBS_MEMORY_MAX_FRACTION", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_JOB_PIDS_BASE") {
            config.worker.job_pids_base =
                parse_env_int("SHARDC_WORKER_JOB_PIDS_BASE", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_JOB_PIDS_PER_SLOT") {
            config.worker.job_pids_per_slot =
                parse_env_int("SHARDC_WORKER_JOB_PIDS_PER_SLOT", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_MAX_JOB_PIDS") {
            config.worker.max_job_pids =
                parse_env_int("SHARDC_WORKER_MAX_JOB_PIDS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_BITCODE_JOB_PIDS") {
            config.worker.bitcode_job_pids =
                parse_env_int("SHARDC_WORKER_BITCODE_JOB_PIDS", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MAX_CPU_SLOTS_PER_JOB") {
            config.coordinator.max_cpu_slots_per_job =
                parse_env_int("SHARDC_COORDINATOR_MAX_CPU_SLOTS_PER_JOB", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_ADVERTISED_BURST_CORES") {
            config.coordinator.advertised_burst_cores =
                parse_env_int("SHARDC_COORDINATOR_ADVERTISED_BURST_CORES", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_TENANT_AUTO_INSTALL_MAX_PER_DAY") {
            config.coordinator.tenant_auto_install_max_per_day = parse_env_int(
                "SHARDC_COORDINATOR_TENANT_AUTO_INSTALL_MAX_PER_DAY",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_DTLTO_TRANSIENT_CAS_MAX_BYTES") {
            config.coordinator.dtlto_transient_cas_max_bytes = parse_env_int(
                "SHARDC_COORDINATOR_DTLTO_TRANSIENT_CAS_MAX_BYTES",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_DTLTO_MAX_PARKED_LEADERS_PER_WORKER") {
            config.coordinator.dtlto_max_parked_leaders_per_worker = parse_env_int(
                "SHARDC_COORDINATOR_DTLTO_MAX_PARKED_LEADERS_PER_WORKER",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_DTLTO_CACHE_MAX_ENTRIES_PER_TENANT") {
            config.coordinator.dtlto_cache_max_entries_per_tenant = parse_env_int(
                "SHARDC_COORDINATOR_DTLTO_CACHE_MAX_ENTRIES_PER_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_DTLTO_CACHE_MAX_BYTES_PER_TENANT") {
            config.coordinator.dtlto_cache_max_bytes_per_tenant = parse_env_int(
                "SHARDC_COORDINATOR_DTLTO_CACHE_MAX_BYTES_PER_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_RLIB_SPLIT_CACHE_MAX_ENTRIES_PER_TENANT") {
            config.coordinator.rlib_split_cache_max_entries_per_tenant = parse_env_int(
                "SHARDC_COORDINATOR_RLIB_SPLIT_CACHE_MAX_ENTRIES_PER_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_RLIB_SPLIT_CACHE_MAX_BYTES_PER_TENANT") {
            config.coordinator.rlib_split_cache_max_bytes_per_tenant = parse_env_int(
                "SHARDC_COORDINATOR_RLIB_SPLIT_CACHE_MAX_BYTES_PER_TENANT",
                &val,
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_LATEST_CLIENT_VERSION") {
            config.coordinator.latest_client_version = normalize_optional_version_setting(
                "SHARDC_COORDINATOR_LATEST_CLIENT_VERSION",
                Some(&val),
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_MIN_CLIENT_VERSION") {
            config.coordinator.min_client_version = normalize_optional_version_setting(
                "SHARDC_COORDINATOR_MIN_CLIENT_VERSION",
                Some(&val),
            )?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_S3_BUCKET") {
            config.coordinator.s3_bucket = Some(val);
        }
        if let Some(val) = env("SHARDC_COORDINATOR_S3_REGION") {
            config.coordinator.s3_region = val;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_S3_ENDPOINT_URL") {
            config.coordinator.s3_endpoint_url = Some(val);
        }
        if let Some(val) = env("SHARDC_COORDINATOR_S3_PREFIX") {
            config.coordinator.s3_prefix = val;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_S3_TIER_THRESHOLD_BYTES") {
            config.coordinator.s3_tier_threshold_bytes =
                parse_env_int("SHARDC_COORDINATOR_S3_TIER_THRESHOLD_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_COORDINATOR_S3_PRESIGN_TTL_SECS") {
            config.coordinator.s3_presign_ttl_secs =
                parse_env_int("SHARDC_COORDINATOR_S3_PRESIGN_TTL_SECS", &val)?;
        }
        if let Some(val) =
            env("SHARDC_COORDINATOR_S3_ACCESS_KEY_ID").filter(|s| !s.trim().is_empty())
        {
            config.coordinator.s3_access_key_id = Some(val);
        } else if let Some(val) = env("AWS_ACCESS_KEY_ID").filter(|s| !s.trim().is_empty()) {
            config.coordinator.s3_access_key_id = Some(val);
        }
        if let Some(val) = env("SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env("AWS_SECRET_ACCESS_KEY").filter(|s| !s.trim().is_empty()))
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                config.coordinator.s3_secret_access_key =
                    Some(crate::transport::AuthTokenSecret::new(trimmed.to_string())?);
            }
        }
        if let Some(val) = env("SHARDC_COORDINATOR_S3_SESSION_TOKEN")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env("AWS_SESSION_TOKEN").filter(|s| !s.trim().is_empty()))
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                config.coordinator.s3_session_token =
                    Some(crate::transport::AuthTokenSecret::new(trimmed.to_string())?);
            }
        }
        if let Some(val) = env("SHARDC_WORKER_JOB_TIMEOUT_SECS") {
            config.worker.job_timeout_secs =
                parse_env_int("SHARDC_WORKER_JOB_TIMEOUT_SECS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_DRAIN_TIMEOUT_SECS") {
            config.worker.drain_timeout_secs =
                parse_env_int("SHARDC_WORKER_DRAIN_TIMEOUT_SECS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_IMDS_SPOT_MONITOR") {
            config.worker.imds_spot_monitor =
                parse_env_bool("SHARDC_WORKER_IMDS_SPOT_MONITOR", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_CGROUP_CPU_MODE") {
            config.worker.cgroup_cpu_mode = val;
        }
        if let Some(val) = env("SHARDC_WORKER_CGROUP_ROOT") {
            config.worker.cgroup_root = if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = env("SHARDC_WORKER_DISCOVERY_CACHE_FILE") {
            config.worker.discovery_cache_file = if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = env("SHARDC_WORKER_KVM_DATA_DIR") {
            config.worker.kvm_data_dir = if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = env("SHARDC_WORKER_MKFS_EROFS_PATH") {
            config.worker.mkfs_erofs_path = if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = env("SHARDC_WORKER_KVM_LAUNCHER_SOCKET") {
            config.worker.kvm_launcher_socket = if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = env("SHARDC_WORKER_KVM_KERNEL_PATH") {
            config.worker.kvm_kernel_path = if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = env("SHARDC_WORKER_KVM_ROOTFS_PATH") {
            config.worker.kvm_rootfs_path = if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = env("SHARDC_WORKER_FIRECRACKER_PATH") {
            config.worker.firecracker_path = if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = env("SHARDC_WORKER_JAILER_PATH") {
            config.worker.jailer_path = if val.is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = env("SHARDC_WORKER_VM_MAX_VCPUS") {
            config.worker.vm_max_vcpus = parse_env_int("SHARDC_WORKER_VM_MAX_VCPUS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_VM_MAX_MEM_MIB") {
            config.worker.vm_max_mem_mib = parse_env_int("SHARDC_WORKER_VM_MAX_MEM_MIB", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_VM_SCRATCH_SIZE_MIB") {
            config.worker.vm_scratch_size_mib =
                parse_env_int("SHARDC_WORKER_VM_SCRATCH_SIZE_MIB", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_VM_SCRATCH_CAS_MAX_BYTES") {
            config.worker.vm_scratch_cas_max_bytes =
                parse_env_int("SHARDC_WORKER_VM_SCRATCH_CAS_MAX_BYTES", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_MAX_WARM_VMS") {
            config.worker.max_warm_vms = parse_env_int("SHARDC_WORKER_MAX_WARM_VMS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_VM_IDLE_TTL_SECS") {
            config.worker.vm_idle_ttl_secs =
                parse_env_int("SHARDC_WORKER_VM_IDLE_TTL_SECS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_VM_DROP_CACHES_GRACE_SECS") {
            config.worker.vm_drop_caches_grace_secs =
                parse_env_int("SHARDC_WORKER_VM_DROP_CACHES_GRACE_SECS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_VM_PRESSURE_EVICT_GRACE_SECS") {
            config.worker.vm_pressure_evict_grace_secs =
                parse_env_int("SHARDC_WORKER_VM_PRESSURE_EVICT_GRACE_SECS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_VM_FREE_RAM_WATERMARK_FRACTION") {
            config.worker.vm_free_ram_watermark_fraction =
                parse_env_f64("SHARDC_WORKER_VM_FREE_RAM_WATERMARK_FRACTION", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_VM_MAX_LIFETIME_SECS") {
            config.worker.vm_max_lifetime_secs =
                parse_env_int("SHARDC_WORKER_VM_MAX_LIFETIME_SECS", &val)?;
        }
        if let Some(val) = env("SHARDC_WORKER_VM_MAX_JOBS") {
            config.worker.vm_max_jobs = parse_env_int("SHARDC_WORKER_VM_MAX_JOBS", &val)?;
        }
        if let Some(val) = env("SHARDC_TLS_CA_CERT").filter(|s| !s.is_empty()) {
            let path = PathBuf::from(val);
            config.client.tls_ca_cert = Some(path.clone());
            config.worker.tls_ca_cert = Some(path);
        }
        if let Some(val) = env("SHARDC_CLIENT_TLS_CA_CERT").filter(|s| !s.is_empty()) {
            config.client.tls_ca_cert = Some(PathBuf::from(val));
        }
        if let Some(val) = env("SHARDC_WORKER_TLS_CA_CERT").filter(|s| !s.is_empty()) {
            config.worker.tls_ca_cert = Some(PathBuf::from(val));
        }
        if let Some(val) = env("SHARDC_AUTH_TOKEN_FILE").filter(|s| !s.is_empty()) {
            let path = PathBuf::from(val);
            config.client.auth_token_file = Some(path.clone());
            config.worker.auth_token_file = Some(path);
        }
        if let Some(val) = env("SHARDC_CLIENT_AUTH_TOKEN_FILE").filter(|s| !s.is_empty()) {
            config.client.auth_token_file = Some(PathBuf::from(val));
        }
        if let Some(val) = env("SHARDC_WORKER_AUTH_TOKEN_FILE").filter(|s| !s.is_empty()) {
            config.worker.auth_token_file = Some(PathBuf::from(val));
        }
        if let Some(val) = env("SHARDC_WORKER_AUTH_TOKEN_SSM_PARAM") {
            let trimmed = val.trim();
            config.worker.auth_token_ssm_param = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(val) = env("SHARDC_AUTH_TOKEN").filter(|s| !s.is_empty()) {
            let secret = crate::transport::AuthTokenSecret::new(val)?;
            config.client.auth_token_env = Some(secret.clone());
            config.worker.auth_token_env = Some(secret);
        }
        if let Some(val) = env("SHARDC_ALLOW_INSECURE_HTTP_TOKEN") {
            let allow = parse_env_bool("SHARDC_ALLOW_INSECURE_HTTP_TOKEN", &val)?;
            config.client.allow_insecure_http_token = allow;
            config.worker.allow_insecure_http_token = allow;
        }
        if config
            .client
            .trace_file
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.client.trace_file = None;
        }
        if config
            .coordinator
            .auth_db_path
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.coordinator.auth_db_path = None;
        }
        config.worker.tenant_pool = config.worker.tenant_pool.trim().to_string();
        config.worker.sandbox_mode =
            normalize_and_validate_sandbox_mode(&config.worker.sandbox_mode)?;
        config.worker.seccomp_mode =
            normalize_and_validate_seccomp_mode(&config.worker.seccomp_mode)?;
        if config
            .worker
            .bwrap_path
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.worker.bwrap_path = None;
        }
        if config
            .worker
            .clang_path
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.worker.clang_path = None;
        }
        if config
            .worker
            .dsymutil_path
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.worker.dsymutil_path = None;
        }
        if config
            .worker
            .llvm_ar_path
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.worker.llvm_ar_path = None;
        }
        config.worker.cgroup_cpu_mode =
            normalize_and_validate_cgroup_cpu_mode(&config.worker.cgroup_cpu_mode)?;
        if config
            .worker
            .cgroup_root
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.worker.cgroup_root = None;
        }
        if config
            .worker
            .discovery_cache_file
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.worker.discovery_cache_file = None;
        }
        if config
            .worker
            .kvm_data_dir
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.worker.kvm_data_dir = None;
        }
        if config
            .worker
            .mkfs_erofs_path
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            config.worker.mkfs_erofs_path = None;
        }
        config.worker.kvm_launcher_socket =
            normalize_optional_path(config.worker.kvm_launcher_socket.take());
        config.worker.kvm_kernel_path =
            normalize_optional_path(config.worker.kvm_kernel_path.take());
        config.worker.kvm_rootfs_path =
            normalize_optional_path(config.worker.kvm_rootfs_path.take());
        config.worker.firecracker_path =
            normalize_optional_path(config.worker.firecracker_path.take());
        config.worker.jailer_path = normalize_optional_path(config.worker.jailer_path.take());
        validate_worker_kvm_config(&config.worker)?;
        config.worker.auth_token_ssm_param = config
            .worker
            .auth_token_ssm_param
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        anyhow::ensure!(
            !(config.worker.auth_token_ssm_param.is_some()
                && (config.worker.auth_token_file.is_some()
                    || config.worker.auth_token_env.is_some())),
            "worker.auth_token_ssm_param cannot be combined with worker.auth_token_file or SHARDC_AUTH_TOKEN"
        );

        anyhow::ensure!(
            !(config.coordinator.multi_tenant && config.coordinator.auth_token_file.is_some()),
            "coordinator.auth_token_file cannot be combined with coordinator.multi_tenant = true; use the Coordinator token registry instead"
        );
        if !config.worker.tenant_pool.is_empty() {
            validate_pool_name(&config.worker.tenant_pool)?;
        }

        anyhow::ensure!(
            config.client.max_source_bytes <= crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
            "client.max_source_bytes ({}) exceeds tree-bundle worker extraction limit ({})",
            config.client.max_source_bytes,
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES
        );
        anyhow::ensure!(
            (2..=8).contains(&config.coordinator.cgu_max_shards),
            "coordinator.cgu_max_shards must be in 2..=8, got {}",
            config.coordinator.cgu_max_shards
        );
        anyhow::ensure!(
            config.coordinator.session_lease_ttl_secs >= 1,
            "coordinator.session_lease_ttl_secs must be >= 1"
        );
        anyhow::ensure!(
            config.coordinator.max_sessions_per_tenant >= 1,
            "coordinator.max_sessions_per_tenant must be >= 1"
        );
        anyhow::ensure!(
            config.coordinator.session_lease_max_fraction.is_finite()
                && (0.0..=1.0).contains(&config.coordinator.session_lease_max_fraction),
            "coordinator.session_lease_max_fraction must be within [0.0, 1.0]"
        );
        anyhow::ensure!(
            (1..=16).contains(&config.client.cas_pool_size),
            "client.cas_pool_size must be in 1..=16, got {}",
            config.client.cas_pool_size
        );
        anyhow::ensure!(
            (10..=5000).contains(&config.client.direct_fetch_connect_timeout_ms),
            "client.direct_fetch_connect_timeout_ms must be in 10..=5000, got {}",
            config.client.direct_fetch_connect_timeout_ms
        );
        anyhow::ensure!(
            is_valid_parallel_frontend_threads(config.client.parallel_frontend_threads),
            "client.parallel_frontend_threads must be 0 or in 2..={MAX_PARALLEL_FRONTEND_THREADS}, got {}",
            config.client.parallel_frontend_threads
        );
        anyhow::ensure!(
            is_valid_parallel_frontend_threads(config.coordinator.parallel_frontend_threads),
            "coordinator.parallel_frontend_threads must be 0 or in 2..={MAX_PARALLEL_FRONTEND_THREADS}, got {}",
            config.coordinator.parallel_frontend_threads
        );
        anyhow::ensure!(
            config.client.wan_zstd_level <= 9,
            "client.wan_zstd_level must be in 0..=9, got {}",
            config.client.wan_zstd_level
        );
        if let ThinLtoCodegenUnits::Fixed(cgu) = config.client.thinlto_codegen_units {
            anyhow::ensure!(
                (MIN_THINLTO_CODEGEN_UNITS..=MAX_THINLTO_CODEGEN_UNITS).contains(&cgu),
                "client.thinlto_codegen_units must be in {MIN_THINLTO_CODEGEN_UNITS}..={MAX_THINLTO_CODEGEN_UNITS}, got {cgu}"
            );
        }
        if let Some(listen) = &config.worker.cas_listen {
            listen.parse::<std::net::SocketAddr>().with_context(|| {
                format!("invalid worker.cas_listen socket address {listen:?}")
            })?;
        }
        config.coordinator.metrics_listen_addr = config
            .coordinator
            .metrics_listen_addr
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref addr) = config.coordinator.metrics_listen_addr {
            addr.parse::<std::net::SocketAddr>().with_context(|| {
                format!("invalid coordinator.metrics_listen_addr socket address {addr:?}")
            })?;
        }
        validate_and_normalize_coordinator_s3_config(&mut config.coordinator)?;
        anyhow::ensure!(
            config.coordinator.max_queued_jobs_per_tenant >= 1,
            "coordinator.max_queued_jobs_per_tenant must be >= 1"
        );
        anyhow::ensure!(
            config.coordinator.max_estimated_duration_ms >= 1_000,
            "coordinator.max_estimated_duration_ms must be >= 1000"
        );
        anyhow::ensure!(
            config.coordinator.crates_io_max_concurrent_per_tenant >= 1,
            "coordinator.crates_io_max_concurrent_per_tenant must be >= 1"
        );
        anyhow::ensure!(
            config.coordinator.crates_io_max_fetches_per_min_per_tenant >= 1,
            "coordinator.crates_io_max_fetches_per_min_per_tenant must be >= 1"
        );
        anyhow::ensure!(
            config.coordinator.prewarm_max_queue_entries >= 1,
            "coordinator.prewarm_max_queue_entries must be >= 1"
        );
        anyhow::ensure!(
            config.coordinator.prewarm_max_attempts >= 1,
            "coordinator.prewarm_max_attempts must be >= 1"
        );
        anyhow::ensure!(
            (1..=MAX_ALLOWED_CPU_SLOTS_PER_JOB)
                .contains(&config.coordinator.max_cpu_slots_per_job),
            "coordinator.max_cpu_slots_per_job must be in 1..={MAX_ALLOWED_CPU_SLOTS_PER_JOB}, got {}",
            config.coordinator.max_cpu_slots_per_job
        );
        if config.worker.max_job_memory_bytes > 0 {
            anyhow::ensure!(
                config.worker.max_job_memory_bytes >= MIN_JOB_MEMORY_BYTES,
                "worker.max_job_memory_bytes ({}) must be 0 (disabled) or >= {MIN_JOB_MEMORY_BYTES} bytes",
                config.worker.max_job_memory_bytes
            );
            let one_slot_mem = config
                .worker
                .job_memory_base_bytes
                .saturating_add(config.worker.job_memory_per_slot_bytes)
                .min(config.worker.max_job_memory_bytes);
            anyhow::ensure!(
                one_slot_mem >= MIN_JOB_MEMORY_BYTES,
                "effective 1-slot worker job memory limit ({one_slot_mem} bytes) must be >= {MIN_JOB_MEMORY_BYTES} bytes when worker.max_job_memory_bytes > 0"
            );
        }
        if config.worker.bitcode_job_memory_bytes > 0 {
            anyhow::ensure!(
                config.worker.bitcode_job_memory_bytes >= MIN_JOB_MEMORY_BYTES,
                "worker.bitcode_job_memory_bytes ({}) must be 0 (disabled) or >= {MIN_JOB_MEMORY_BYTES} bytes",
                config.worker.bitcode_job_memory_bytes
            );
        }
        if config.worker.dtlto_job_memory_bytes > 0 {
            anyhow::ensure!(
                config.worker.dtlto_job_memory_bytes >= MIN_JOB_MEMORY_BYTES,
                "worker.dtlto_job_memory_bytes ({}) must be 0 (disabled) or >= {MIN_JOB_MEMORY_BYTES} bytes",
                config.worker.dtlto_job_memory_bytes
            );
        }
        let jobs_mem_frac = config.worker.jobs_memory_max_fraction;
        anyhow::ensure!(
            jobs_mem_frac.is_finite()
                && (jobs_mem_frac == 0.0
                    || (MIN_JOBS_MEMORY_MAX_FRACTION..=MAX_JOBS_MEMORY_MAX_FRACTION)
                        .contains(&jobs_mem_frac)),
            "invalid worker.jobs_memory_max_fraction ({jobs_mem_frac}): expected 0.0 (disabled) or {MIN_JOBS_MEMORY_MAX_FRACTION}..={MAX_JOBS_MEMORY_MAX_FRACTION}"
        );
        if config.worker.max_job_pids > 0 {
            anyhow::ensure!(
                config.worker.max_job_pids >= MIN_JOB_PIDS,
                "worker.max_job_pids ({}) must be 0 (disabled) or >= {MIN_JOB_PIDS}",
                config.worker.max_job_pids
            );
            let one_slot_pids = config
                .worker
                .job_pids_base
                .saturating_add(config.worker.job_pids_per_slot)
                .min(config.worker.max_job_pids);
            anyhow::ensure!(
                one_slot_pids >= MIN_JOB_PIDS,
                "effective 1-slot worker job pids limit ({one_slot_pids}) must be >= {MIN_JOB_PIDS} when worker.max_job_pids > 0"
            );
        }
        if config.worker.bitcode_job_pids > 0 {
            anyhow::ensure!(
                config.worker.bitcode_job_pids >= MIN_JOB_PIDS,
                "worker.bitcode_job_pids ({}) must be 0 (disabled) or >= {MIN_JOB_PIDS}",
                config.worker.bitcode_job_pids
            );
        }
        anyhow::ensure!(
            (MIN_WORKER_JOB_TIMEOUT_SECS..=MAX_WORKER_JOB_TIMEOUT_SECS)
                .contains(&config.worker.job_timeout_secs),
            "worker.job_timeout_secs must be in {MIN_WORKER_JOB_TIMEOUT_SECS}..={MAX_WORKER_JOB_TIMEOUT_SECS}, got {}",
            config.worker.job_timeout_secs
        );
        anyhow::ensure!(
            (MIN_WORKER_DRAIN_TIMEOUT_SECS..=MAX_WORKER_DRAIN_TIMEOUT_SECS)
                .contains(&config.worker.drain_timeout_secs),
            "worker.drain_timeout_secs must be in {MIN_WORKER_DRAIN_TIMEOUT_SECS}..={MAX_WORKER_DRAIN_TIMEOUT_SECS}, got {}",
            config.worker.drain_timeout_secs
        );
        if let Some(advertise) = &config.worker.cas_advertise {
            crate::direct_fetch::validate_direct_cas_url(advertise)?;
        }

        Ok(config)
    }

    pub fn resolved_data_dir(&self) -> PathBuf {
        self.resolved_data_dir_with_env(&|k| std::env::var(k).ok())
    }

    pub fn resolved_data_dir_with_env(&self, env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
        self.data_dir.clone().unwrap_or_else(|| {
            env("XDG_CACHE_HOME")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(dirs::cache_dir)
                .unwrap_or_else(std::env::temp_dir)
                .join("shardc")
        })
    }

    pub fn coordinator_cas_dir(&self) -> PathBuf {
        self.resolved_data_dir().join("coordinator").join("cas")
    }

    pub fn coordinator_dtlto_transient_cas_dir(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("coordinator")
            .join("dtlto-transient")
    }

    pub fn coordinator_action_cache_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("coordinator")
            .join("action-cache.db")
    }

    pub fn coordinator_auth_db_path(&self) -> PathBuf {
        self.coordinator.auth_db_path.clone().unwrap_or_else(|| {
            self.resolved_data_dir()
                .join("coordinator")
                .join("auth.db")
        })
    }

    pub fn coordinator_cas_visibility_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("coordinator")
            .join("cas-visibility.db")
    }

    pub fn coordinator_usage_db_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("coordinator")
            .join("usage.db")
    }

    pub fn coordinator_builds_db_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("coordinator")
            .join("builds.db")
    }

    pub fn coordinator_prewarm_queue_db_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("coordinator")
            .join("prewarm_queue.db")
    }

    pub fn coordinator_s3_index_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("coordinator")
            .join("s3_cas_index.db")
    }

    pub fn worker_cas_dir(&self) -> PathBuf {
        self.resolved_data_dir().join("worker").join("cas")
    }

    pub fn worker_work_dir(&self) -> PathBuf {
        self.worker
            .work_dir
            .clone()
            .unwrap_or_else(|| self.resolved_data_dir().join("worker").join("work"))
    }

    pub fn worker_discovery_cache_path(&self) -> PathBuf {
        self.worker
            .discovery_cache_file
            .clone()
            .unwrap_or_else(|| self.resolved_data_dir().join("worker").join("discovery-cache.json"))
    }

    pub fn worker_kvm_data_dir(&self) -> PathBuf {
        self.worker
            .kvm_data_dir
            .clone()
            .unwrap_or_else(|| self.resolved_data_dir().join("worker").join("kvm"))
    }

    pub fn worker_erofs_toolchains_dir(&self) -> PathBuf {
        self.worker_kvm_data_dir().join("toolchains")
    }

    pub fn worker_kvm_base_dir(&self) -> PathBuf {
        self.worker_kvm_data_dir().join("base")
    }

    pub fn worker_kvm_chroot_base_dir(&self) -> PathBuf {
        self.worker_kvm_data_dir().join("chroots")
    }

    pub fn worker_kvm_launcher_socket(&self) -> PathBuf {
        self.worker
            .kvm_launcher_socket
            .clone()
            .unwrap_or_else(|| self.worker_kvm_data_dir().join("vmm-launcher.sock"))
    }

    pub fn worker_kvm_kernel_path(&self) -> PathBuf {
        self.worker.kvm_kernel_path.clone().unwrap_or_else(|| {
            let filename =
                default_kvm_kernel_filename_for_arch(std::env::consts::ARCH).unwrap_or("vmlinux");
            self.worker_kvm_base_dir().join(filename)
        })
    }

    pub fn worker_kvm_rootfs_path(&self) -> PathBuf {
        self.worker.kvm_rootfs_path.clone().unwrap_or_else(|| {
            let filename = default_kvm_rootfs_filename_for_arch(std::env::consts::ARCH)
                .unwrap_or("rootfs.erofs");
            self.worker_kvm_base_dir().join(filename)
        })
    }

    pub fn client_dag_dir(&self) -> PathBuf {
        self.resolved_data_dir().join("client").join("dag")
    }

    pub fn client_staging_dir(&self) -> PathBuf {
        self.resolved_data_dir().join("client").join("staging")
    }

    pub fn client_crate_times_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("client")
            .join("crate_times.json")
    }

    pub fn client_binary_base_stat_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("client")
            .join("binary_base_stat_v1.json")
    }

    pub fn client_learned_env_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("client")
            .join("learned_env.json")
    }

    pub fn client_local_ac_path(&self) -> PathBuf {
        self.resolved_data_dir().join("client").join("local_ac.db")
    }

    pub fn client_cas_dir_for_key(&self, key: &str) -> PathBuf {
        self.resolved_data_dir()
            .join("client")
            .join(format!("cas-{key}"))
    }

    pub fn client_overlays_dir_for_key(&self, key: &str) -> PathBuf {
        self.resolved_data_dir()
            .join("client")
            .join(format!("overlays-{key}"))
    }

    pub fn client_overlays_direct_dir(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("client")
            .join("overlays-direct")
    }

    pub fn worker_codegen_plugins_dir(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("worker")
            .join("codegen-plugins")
    }

    pub fn client_codegen_plugins_dir(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("client")
            .join("codegen-plugins")
    }

    /// Resolves whether thin `./target` is enabled: `client.thin_target` when explicitly set (TOML/env/CLI),
    /// otherwise `true` for `shardc cargo` and `false` for direct raw `RUSTC_WRAPPER`.
    pub fn resolved_thin_target(&self, is_cargo_subcommand: bool) -> bool {
        self.client.thin_target.unwrap_or(is_cargo_subcommand)
    }

    pub fn client_bin_dir(&self) -> PathBuf {
        self.resolved_data_dir().join("client").join("bin")
    }

    pub fn worker_bin_dir(&self) -> PathBuf {
        self.resolved_data_dir().join("worker").join("bin")
    }

    pub fn worker_id_file_path(&self) -> PathBuf {
        self.resolved_data_dir().join("worker").join("worker_id")
    }

    /// Returns `$XDG_CONFIG_HOME/shardc` (when non-empty), else `dirs::config_dir()/shardc`.
    pub fn resolved_config_dir_with_env(
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Option<PathBuf> {
        env("XDG_CONFIG_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(dirs::config_dir)
            .map(|d| d.join("shardc"))
    }

    pub fn default_config_path() -> Option<PathBuf> {
        Self::resolved_config_dir_with_env(&|k| std::env::var(k).ok())
            .map(|d| d.join("config.toml"))
    }

    pub fn default_token_path() -> Option<PathBuf> {
        Self::resolved_config_dir_with_env(&|k| std::env::var(k).ok()).map(|d| d.join("token"))
    }

    /// Returns `$SHARDC_SHIM_DIR` (when non-empty), else `$HOME/.shardc/shims` (when `$HOME` is non-empty),
    /// else `$USERPROFILE/.shardc/shims` (when `$USERPROFILE` is non-empty).
    pub fn resolved_shim_dir_with_env(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
        if let Some(dir) = env("SHARDC_SHIM_DIR").filter(|s| !s.is_empty()) {
            return Some(PathBuf::from(dir));
        }
        env("HOME")
            .filter(|s| !s.is_empty())
            .or_else(|| env("USERPROFILE").filter(|s| !s.is_empty()))
            .map(|h| PathBuf::from(h).join(".shardc").join("shims"))
    }

    /// Calls `resolved_shim_dir_with_env(&|k| std::env::var(k).ok())`, falling back to `dirs::home_dir()` if `HOME` is unset.
    pub fn default_shim_dir() -> Option<PathBuf> {
        Self::resolved_shim_dir_with_env(&|k| std::env::var(k).ok())
            .or_else(|| dirs::home_dir().map(|h| h.join(".shardc").join("shims")))
    }

    pub fn default_daemon_socket_for_transport_with_env(
        transport: &crate::transport::CoordinatorClientTransport,
        xdg_runtime_dir: Option<&Path>,
        tmp_base: &Path,
    ) -> PathBuf {
        let default_fp = crate::transport::CoordinatorClientTransport::default();
        #[cfg(unix)]
        {
            let sock_name = if transport.fingerprint() == default_fp.fingerprint() {
                "daemon.sock".to_string()
            } else {
                format!("daemon-{}.sock", &transport.fingerprint()[..16])
            };

            let uid = unsafe { libc::geteuid() };
            let dir = if let Some(dir) = xdg_runtime_dir
                && !dir.as_os_str().is_empty()
                && dir.is_dir()
            {
                dir.join("shardc")
            } else {
                tmp_base.join(format!("shardc-{uid}"))
            };

            dir.join(&sock_name)
        }
        #[cfg(windows)]
        {
            let _ = (xdg_runtime_dir, tmp_base);
            let user_tag = crate::platform::current_user_tag();
            let pipe_name = if transport.fingerprint() == default_fp.fingerprint() {
                format!(r"\\.\pipe\shardc-{user_tag}")
            } else {
                format!(
                    r"\\.\pipe\shardc-{user_tag}-{}",
                    &transport.fingerprint()[..16]
                )
            };
            PathBuf::from(pipe_name)
        }
    }

    pub fn default_daemon_socket_for_transport(
        transport: &crate::transport::CoordinatorClientTransport,
    ) -> PathBuf {
        let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        Self::default_daemon_socket_for_transport_with_env(
            transport,
            xdg_runtime_dir.as_deref(),
            Path::new("/tmp"),
        )
    }

    /// Returns the 16-hex CAS/overlay scope key for a daemon listening at `actual_socket`:
    /// - If `lexical_normalize(actual_socket) == lexical_normalize(default_daemon_socket_for_transport(transport))`:
    ///   returns `&transport.fingerprint()[..16]` (shared across all worktrees of this account/transport).
    /// - Otherwise (explicit custom socket):
    ///   returns the first 16 hex chars of BLAKE3 over `lexical_normalize(actual_socket)` raw OS bytes
    ///   (`OsStr::as_encoded_bytes()`, strict 1:1 daemon <-> CasStore isolation).
    pub fn resolved_client_cas_key(
        actual_socket: &Path,
        transport: &crate::transport::CoordinatorClientTransport,
    ) -> String {
        let normalized_actual = crate::client::classify::lexical_normalize(actual_socket);
        let normalized_default = crate::client::classify::lexical_normalize(
            &Self::default_daemon_socket_for_transport(transport),
        );
        if normalized_actual == normalized_default {
            transport.fingerprint()[..16].to_string()
        } else {
            let hex = blake3::hash(normalized_actual.as_os_str().as_encoded_bytes()).to_hex();
            hex[..16].to_string()
        }
    }

    /// Computes the daemon socket path WITHOUT creating any parent directories.
    /// Returns `(socket_path, needs_private_dir_check)` where `needs_private_dir_check`
    /// is `false` when `client.daemon_socket` was explicitly configured, and `true`
    /// when using the default runtime directory (`$XDG_RUNTIME_DIR/shardc` or `/tmp/shardc-<uid>`).
    pub fn daemon_socket_path_readonly(&self) -> anyhow::Result<(PathBuf, bool)> {
        let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        self.daemon_socket_path_readonly_with_env(xdg_runtime_dir.as_deref(), Path::new("/tmp"))
    }

    pub fn daemon_socket_path_readonly_with_env(
        &self,
        xdg_runtime_dir: Option<&Path>,
        tmp_base: &Path,
    ) -> anyhow::Result<(PathBuf, bool)> {
        if let Some(p) = &self.client.daemon_socket {
            return Ok((p.clone(), false));
        }

        let transport =
            crate::transport::CoordinatorClientTransport::from_client_config(&self.client)?;
        Ok((
            Self::default_daemon_socket_for_transport_with_env(
                &transport,
                xdg_runtime_dir,
                tmp_base,
            ),
            cfg!(unix),
        ))
    }

    /// Read-only permission/ownership check for a daemon runtime directory.
    /// Returns `Ok(false)` if `dir` does not exist (`NotFound`), `Ok(true)` if it exists
    /// as a real directory owned by current `euid` with mode `0o700`, or `Err` if unsafe.
    pub fn inspect_private_dir_0700(dir: &Path) -> anyhow::Result<bool> {
        #[cfg(unix)]
        {
            let meta = match std::fs::symlink_metadata(dir) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed to inspect daemon socket directory {}",
                            dir.display()
                        )
                    });
                }
            };
            let uid = unsafe { libc::geteuid() };
            validate_private_dir_0700(dir, &meta, uid)?;
            Ok(true)
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            Ok(false)
        }
    }

    pub fn resolved_daemon_socket(&self) -> anyhow::Result<PathBuf> {
        let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        self.resolved_daemon_socket_with_env(xdg_runtime_dir.as_deref(), Path::new("/tmp"))
    }

    pub fn resolved_daemon_socket_with_env(
        &self,
        xdg_runtime_dir: Option<&Path>,
        tmp_base: &Path,
    ) -> anyhow::Result<PathBuf> {
        let (sock_path, needs_private_dir_check) =
            self.daemon_socket_path_readonly_with_env(xdg_runtime_dir, tmp_base)?;
        if crate::client::ipc::is_windows_named_pipe_path(&sock_path) {
            return Ok(sock_path);
        }
        if needs_private_dir_check {
            #[cfg(unix)]
            {
                let uid = unsafe { libc::geteuid() };
                let dir = sock_path
                    .parent()
                    .expect("default daemon socket path always has a parent directory");
                ensure_private_dir_0700(dir, uid)?;
            }
        } else if let Some(parent) = sock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create parent directory {} for daemon socket",
                    parent.display()
                )
            })?;
        }
        Ok(sock_path)
    }
}

pub fn validate_s3_identifier(label: &str, value: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!value.is_empty(), "{label} must not be empty");
    anyhow::ensure!(
        !value.chars().any(|c| {
            matches!(c, '/' | '?' | '#' | '@') || c.is_whitespace() || c.is_control()
        }),
        "{label} ({value:?}) must not contain '/', '?', '#', '@', whitespace, or control characters"
    );
    Ok(())
}

pub fn validate_s3_endpoint_url(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    let url = reqwest::Url::parse(trimmed)
        .with_context(|| format!("invalid coordinator.s3_endpoint_url {trimmed:?}"))?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "coordinator.s3_endpoint_url scheme must be http or https, got {:?}",
        url.scheme()
    );
    anyhow::ensure!(
        url.has_host(),
        "coordinator.s3_endpoint_url {trimmed:?} must include a host"
    );
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "coordinator.s3_endpoint_url must not contain userinfo"
    );
    anyhow::ensure!(
        url.query().is_none(),
        "coordinator.s3_endpoint_url must not contain a query string"
    );
    anyhow::ensure!(
        url.fragment().is_none(),
        "coordinator.s3_endpoint_url must not contain a fragment"
    );
    Ok(trimmed.trim_end_matches('/').to_string())
}

pub fn validate_and_normalize_coordinator_s3_config(
    cfg: &mut CoordinatorConfig,
) -> anyhow::Result<()> {
    cfg.s3_bucket = cfg
        .s3_bucket
        .take()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    cfg.s3_region = cfg.s3_region.trim().to_string();
    cfg.s3_endpoint_url = cfg
        .s3_endpoint_url
        .take()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    cfg.s3_access_key_id = cfg
        .s3_access_key_id
        .take()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    anyhow::ensure!(
        (MIN_S3_PRESIGN_TTL_SECS..=MAX_S3_PRESIGN_TTL_SECS).contains(&cfg.s3_presign_ttl_secs),
        "coordinator.s3_presign_ttl_secs must be in {MIN_S3_PRESIGN_TTL_SECS}..={MAX_S3_PRESIGN_TTL_SECS}, got {}",
        cfg.s3_presign_ttl_secs
    );

    if let Some(ref bucket) = cfg.s3_bucket {
        validate_s3_identifier("coordinator.s3_bucket", bucket)?;
        validate_s3_identifier("coordinator.s3_region", cfg.s3_region.trim())?;
        if let Some(ref ep) = cfg.s3_endpoint_url {
            let _ = validate_s3_endpoint_url(ep)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_private_dir_0700(
    dir: &Path,
    meta: &std::fs::Metadata,
    uid: u32,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        meta.file_type().is_dir(),
        "daemon socket directory {} is not a real directory",
        dir.display()
    );
    anyhow::ensure!(
        meta.uid() == uid,
        "daemon socket directory {} is owned by uid {}, expected {}",
        dir.display(),
        meta.uid(),
        uid
    );
    anyhow::ensure!(
        (meta.mode() & 0o777) == 0o700,
        "daemon socket directory {} has insecure permissions {:04o}, expected 0700",
        dir.display(),
        meta.mode() & 0o777
    );
    Ok(())
}

#[cfg(unix)]
fn ensure_private_dir_0700(dir: &Path, uid: u32) -> anyhow::Result<()> {
    create_dir_0700(dir)?;
    let meta = std::fs::symlink_metadata(dir).with_context(|| {
        format!(
            "failed to inspect daemon socket directory {}",
            dir.display()
        )
    })?;
    validate_private_dir_0700(dir, &meta, uid)
}

#[cfg(unix)]
fn create_dir_0700(dir: &Path) -> anyhow::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e).with_context(|| {
            format!(
                "failed to create daemon socket directory {}",
                dir.display()
            )
        }),
    }
}

pub(crate) fn parse_env_bool(name: &str, val: &str) -> anyhow::Result<bool> {
    match val.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" | "" => Ok(false),
        _ => anyhow::bail!("invalid boolean value for {name}: {val:?}"),
    }
}

fn is_valid_parallel_frontend_threads(v: u32) -> bool {
    v == 0 || (2..=MAX_PARALLEL_FRONTEND_THREADS).contains(&v)
}

pub fn normalize_optional_path(path: Option<PathBuf>) -> Option<PathBuf> {
    path.filter(|p| !p.as_os_str().is_empty())
}

pub fn validate_worker_kvm_config(worker: &WorkerConfig) -> anyhow::Result<()> {
    anyhow::ensure!(
        (1..=MAX_FIRECRACKER_VCPUS).contains(&worker.vm_max_vcpus),
        "worker.vm_max_vcpus must be in 1..={MAX_FIRECRACKER_VCPUS}, got {}",
        worker.vm_max_vcpus
    );
    anyhow::ensure!(
        worker.vm_max_mem_mib == 0
            || (MIN_VM_MEM_MIB..=MAX_VM_MEM_MIB).contains(&worker.vm_max_mem_mib),
        "worker.vm_max_mem_mib must be 0 (auto) or in {MIN_VM_MEM_MIB}..={MAX_VM_MEM_MIB}, got {}",
        worker.vm_max_mem_mib
    );
    anyhow::ensure!(
        (MIN_VM_SCRATCH_SIZE_MIB..=MAX_VM_SCRATCH_SIZE_MIB).contains(&worker.vm_scratch_size_mib),
        "worker.vm_scratch_size_mib must be in {MIN_VM_SCRATCH_SIZE_MIB}..={MAX_VM_SCRATCH_SIZE_MIB}, got {}",
        worker.vm_scratch_size_mib
    );
    anyhow::ensure!(
        (1..=MAX_ALLOWED_WARM_VMS).contains(&worker.max_warm_vms),
        "worker.max_warm_vms must be in 1..={MAX_ALLOWED_WARM_VMS}, got {}",
        worker.max_warm_vms
    );
    anyhow::ensure!(
        (1..=86_400).contains(&worker.vm_idle_ttl_secs),
        "worker.vm_idle_ttl_secs must be in 1..=86400, got {}",
        worker.vm_idle_ttl_secs
    );
    anyhow::ensure!(
        worker.vm_drop_caches_grace_secs <= 3_600,
        "worker.vm_drop_caches_grace_secs must be in 0..=3600, got {}",
        worker.vm_drop_caches_grace_secs
    );
    anyhow::ensure!(
        worker.vm_pressure_evict_grace_secs <= 300,
        "worker.vm_pressure_evict_grace_secs must be in 0..=300, got {}",
        worker.vm_pressure_evict_grace_secs
    );
    anyhow::ensure!(
        worker.vm_free_ram_watermark_fraction.is_finite()
            && (worker.vm_free_ram_watermark_fraction == 0.0
                || (0.05..=0.80).contains(&worker.vm_free_ram_watermark_fraction)),
        "worker.vm_free_ram_watermark_fraction must be 0.0 (disabled) or in 0.05..=0.80, got {}",
        worker.vm_free_ram_watermark_fraction
    );
    anyhow::ensure!(
        worker.vm_max_lifetime_secs == 0
            || (60..=604_800).contains(&worker.vm_max_lifetime_secs),
        "worker.vm_max_lifetime_secs must be 0 (disabled) or in 60..=604800, got {}",
        worker.vm_max_lifetime_secs
    );
    // worker.vm_max_jobs is u64: 0 disables job-count rotation, any >= 1 is valid.
    Ok(())
}

pub fn resolve_vm_mem_mib(configured_mib: u32, host_total_bytes: u64) -> u32 {
    if configured_mib > 0 {
        return configured_mib.clamp(MIN_VM_MEM_MIB, MAX_VM_MEM_MIB);
    }
    let mib = ((u128::from(host_total_bytes) * 75 / 100) / (1024 * 1024))
        .clamp(u128::from(MIN_VM_MEM_MIB), u128::from(DEFAULT_VM_AUTO_MEM_CAP_MIB));
    mib as u32
}

pub fn default_kvm_kernel_filename_for_arch(arch: &str) -> anyhow::Result<&'static str> {
    match arch {
        "x86_64" => Ok("vmlinux-x86_64"),
        "aarch64" => Ok("Image-aarch64"),
        _ => anyhow::bail!("unsupported KVM guest architecture {arch:?}"),
    }
}

pub fn default_kvm_rootfs_filename_for_arch(arch: &str) -> anyhow::Result<&'static str> {
    match arch {
        "x86_64" => Ok("rootfs-x86_64.erofs"),
        "aarch64" => Ok("rootfs-aarch64.erofs"),
        _ => anyhow::bail!("unsupported KVM guest architecture {arch:?}"),
    }
}

pub fn normalize_and_validate_sandbox_mode(mode: &str) -> anyhow::Result<String> {
    let normalized = mode.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | SANDBOX_MODE_NONE => Ok(SANDBOX_MODE_NONE.to_string()),
        SANDBOX_MODE_LINUX_NS => Ok(SANDBOX_MODE_LINUX_NS.to_string()),
        SANDBOX_MODE_KVM_MICROVM => Ok(SANDBOX_MODE_KVM_MICROVM.to_string()),
        _ => anyhow::bail!(
            "invalid worker.sandbox_mode {mode:?}: expected \"none\", \"linux-ns\", or \"kvm-microvm\""
        ),
    }
}

pub fn normalize_and_validate_seccomp_mode(mode: &str) -> anyhow::Result<String> {
    let normalized = mode.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | SECCOMP_MODE_ENFORCE => Ok(SECCOMP_MODE_ENFORCE.to_string()),
        SECCOMP_MODE_OFF => Ok(SECCOMP_MODE_OFF.to_string()),
        _ => anyhow::bail!(
            "invalid worker.seccomp_mode {mode:?}: expected \"enforce\" or \"off\""
        ),
    }
}

pub fn normalize_and_validate_cgroup_cpu_mode(mode: &str) -> anyhow::Result<String> {
    let normalized = mode.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | CGROUP_CPU_MODE_AUTO => Ok(CGROUP_CPU_MODE_AUTO.to_string()),
        CGROUP_CPU_MODE_REQUIRED => Ok(CGROUP_CPU_MODE_REQUIRED.to_string()),
        CGROUP_CPU_MODE_OFF => Ok(CGROUP_CPU_MODE_OFF.to_string()),
        _ => anyhow::bail!(
            "invalid worker.cgroup_cpu_mode {mode:?}: expected \"auto\", \"required\", or \"off\""
        ),
    }
}

pub fn normalize_tenant_pool(pool: &str) -> &str {
    let trimmed = pool.trim();
    if trimmed.is_empty() {
        DEFAULT_TENANT_POOL
    } else {
        trimmed
    }
}

pub fn validate_pool_name(pool: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!pool.is_empty(), "pool name must not be empty");
    anyhow::ensure!(
        pool.len() <= 64,
        "pool name {pool:?} exceeds maximum length of 64 bytes"
    );
    anyhow::ensure!(
        pool.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        "pool name {pool:?} must contain only ASCII [A-Za-z0-9_-]"
    );
    Ok(())
}

fn parse_env_int<T>(name: &str, val: &str) -> anyhow::Result<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    val.parse::<T>()
        .map_err(|e| anyhow::anyhow!("invalid integer value for {name} ({val:?}): {e}"))
}

fn parse_env_f64(name: &str, val: &str) -> anyhow::Result<f64> {
    val.parse::<f64>()
        .map_err(|e| anyhow::anyhow!("invalid float value for {name} ({val:?}): {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Write;

    #[test]
    fn config_defaults_and_role_partitioning() {
        let mut cfg = Config::default();
        assert_eq!(cfg.client.coordinator_url, "http://127.0.0.1:9876");
        assert_eq!(cfg.client.max_cargo_jobs, None);
        assert_eq!(cfg.client.speculative_hedge_delay_ms, 0);
        assert_eq!(cfg.worker.coordinator_url, "http://127.0.0.1:9876");
        assert_eq!(cfg.coordinator.listen_addr, "0.0.0.0:9876");
        assert_eq!(cfg.coordinator.cas_max_bytes, 50 * 1024 * 1024 * 1024);
        assert_eq!(cfg.coordinator.hot_cache_max_bytes, 256 * 1024 * 1024);
        assert_eq!(cfg.coordinator.queue_wait_ms, 2000);
        assert_eq!(
            cfg.coordinator.cold_shard_min_workspace_source_bytes,
            65_536
        );
        assert_eq!(
            cfg.coordinator.cold_shard_min_registry_source_bytes,
            524_288
        );
        assert_eq!(cfg.coordinator.parallel_frontend_threads, 0);
        assert_eq!(DEFAULT_CLIENT_PARALLEL_FRONTEND_THREADS, 16);
        assert_eq!(
            cfg.client.parallel_frontend_threads,
            DEFAULT_CLIENT_PARALLEL_FRONTEND_THREADS
        );
        assert_eq!(cfg.client.wan_rtt_threshold_ms, 10);
        assert_eq!(cfg.client.wan_zstd_level, 5);
        assert_eq!(
            cfg.worker.job_timeout_secs,
            DEFAULT_WORKER_JOB_TIMEOUT_SECS
        );
        assert_eq!(cfg.worker.cas_max_bytes, 20 * 1024 * 1024 * 1024);
        assert_eq!(
            cfg.worker.max_concurrent_jobs,
            default_worker_max_concurrent_jobs()
        );
        assert!(cfg.worker.worker_id.is_none());
        assert!(!cfg.worker.auto_install_toolchains);

        cfg.data_dir = Some(PathBuf::from("/var/lib/shardc"));
        assert_eq!(
            cfg.coordinator_cas_dir(),
            PathBuf::from("/var/lib/shardc/coordinator/cas")
        );
        assert_eq!(
            cfg.coordinator_action_cache_path(),
            PathBuf::from("/var/lib/shardc/coordinator/action-cache.db")
        );
        assert_eq!(
            cfg.worker_cas_dir(),
            PathBuf::from("/var/lib/shardc/worker/cas")
        );
        assert_eq!(
            cfg.worker_work_dir(),
            PathBuf::from("/var/lib/shardc/worker/work")
        );
        assert_eq!(
            cfg.client_dag_dir(),
            PathBuf::from("/var/lib/shardc/client/dag")
        );
        assert_eq!(
            cfg.client_crate_times_path(),
            PathBuf::from("/var/lib/shardc/client/crate_times.json")
        );

        cfg.worker.work_dir = Some(PathBuf::from("/nvme/work"));
        assert_eq!(cfg.worker_work_dir(), PathBuf::from("/nvme/work"));
    }

    #[test]
    fn config_precedence_env_over_toml() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            tmp,
            r#"
data_dir = "/toml/data"

[client]
coordinator_url = "http://toml-coord:9876"
no_cache = false
max_cargo_jobs = 16
speculative_hedge_delay_ms = 2500

[worker]
coordinator_url = "http://toml-worker-coord:9876"
cas_max_bytes = 1000
worker_id = "toml-worker"
max_concurrent_jobs = 2
auto_install_toolchains = false

[coordinator]
queue_wait_ms = 5000
"#
        )
        .unwrap();

        let mut vars = HashMap::new();
        vars.insert("SHARDC_COORDINATOR", "http://env-coord:9999");
        vars.insert("SHARDC_NO_CACHE", "YES");
        vars.insert("SHARDC_DISABLE", "0");
        vars.insert("SHARDC_COLOCATED_WORKER", "True");
        vars.insert("SHARDC_COORDINATOR_CAS_MAX_BYTES", "123456");
        vars.insert("SHARDC_COORDINATOR_HOT_CACHE_MAX_BYTES", "65536");
        vars.insert("SHARDC_COORDINATOR_QUEUE_WAIT_MS", "3500");
        vars.insert("SHARDC_WORKER_CAS_MAX_BYTES", "654321");
        vars.insert("SHARDC_WORKER_MAX_JOBS", "12");
        vars.insert("SHARDC_WORKER_AUTO_INSTALL", "true");
        vars.insert("SHARDC_WORKER_ID", "env-worker-01");
        vars.insert("SHARDC_MAX_LOCAL_JOBS", "8");
        vars.insert("SHARDC_MAX_CARGO_JOBS", "32");
        vars.insert("SHARDC_HEDGE_DELAY_MS", "500");
        vars.insert("SHARDC_WORK_DIR", "/env/work");

        let cfg = Config::load_with_env(Some(tmp.path()), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();

        assert_eq!(cfg.data_dir, Some(PathBuf::from("/toml/data")));
        assert_eq!(cfg.client.coordinator_url, "http://env-coord:9999");
        assert_eq!(cfg.worker.coordinator_url, "http://env-coord:9999");
        assert!(cfg.client.no_cache);
        assert!(!cfg.client.disable);
        assert!(cfg.client.colocated_worker);
        assert_eq!(cfg.coordinator.cas_max_bytes, 123_456);
        assert_eq!(cfg.coordinator.hot_cache_max_bytes, 65_536);
        assert_eq!(cfg.coordinator.queue_wait_ms, 3500);
        assert_eq!(cfg.worker.cas_max_bytes, 654_321);
        assert_eq!(cfg.worker.max_concurrent_jobs, 12);
        assert!(cfg.worker.auto_install_toolchains);
        assert_eq!(cfg.worker.worker_id.as_deref(), Some("env-worker-01"));
        assert_eq!(cfg.client.max_local_jobs, Some(8));
        assert_eq!(cfg.client.max_cargo_jobs, Some(32));
        assert_eq!(cfg.client.speculative_hedge_delay_ms, 500);
        assert_eq!(cfg.worker_work_dir(), PathBuf::from("/env/work"));

        let mut bad_bool = HashMap::new();
        bad_bool.insert("SHARDC_DISABLE", "maybe");
        assert!(
            Config::load_with_env(Some(tmp.path()), &|k| {
                bad_bool.get(k).map(|v| (*v).to_string())
            })
            .is_err()
        );

        let mut bad_int = HashMap::new();
        bad_int.insert("SHARDC_MAX_CARGO_JOBS", "not-an-int");
        assert!(
            Config::load_with_env(Some(tmp.path()), &|k| {
                bad_int.get(k).map(|v| (*v).to_string())
            })
            .is_err()
        );
    }

    #[test]
    fn config_missing_explicit_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist.toml");
        assert!(Config::load_with_env(Some(&missing), &|_| None).is_err());

        let missing_str = missing.to_string_lossy().to_string();
        assert!(
            Config::load_with_env(None, &|k| {
                if k == "SHARDC_CONFIG" {
                    Some(missing_str.clone())
                } else {
                    None
                }
            })
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn config_resolved_daemon_socket_verifies_tmp_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let uid = unsafe { libc::geteuid() };

        // 1. Creates 0o700 directory under tmp_base when XDG_RUNTIME_DIR is absent.
        let tmp1 = tempfile::tempdir().unwrap();
        let cfg = Config::default();
        let sock = cfg
            .resolved_daemon_socket_with_env(None, tmp1.path())
            .unwrap();
        let expected_dir = tmp1.path().join(format!("shardc-{uid}"));
        assert_eq!(sock, expected_dir.join("daemon.sock"));
        let meta = std::fs::symlink_metadata(&expected_dir).unwrap();
        assert!(meta.file_type().is_dir());
        assert_eq!(meta.mode() & 0o777, 0o700);

        // 2. Rejects tampered 0o755 directory.
        let tmp2 = tempfile::tempdir().unwrap();
        let bad_dir = tmp2.path().join(format!("shardc-{uid}"));
        std::fs::create_dir(&bad_dir).unwrap();
        std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = cfg
            .resolved_daemon_socket_with_env(None, tmp2.path())
            .unwrap_err();
        assert!(
            err.to_string().contains("0700") || err.to_string().contains("permissions"),
            "unexpected error: {err:#}"
        );

        // 3. Rejects symlinked directory.
        let tmp3 = tempfile::tempdir().unwrap();
        let target_dir = tmp3.path().join("real-target");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&target_dir)
            .unwrap();
        let link_dir = tmp3.path().join(format!("shardc-{uid}"));
        std::os::unix::fs::symlink(&target_dir, &link_dir).unwrap();
        let err = cfg
            .resolved_daemon_socket_with_env(None, tmp3.path())
            .unwrap_err();
        assert!(
            err.to_string().contains("not a real directory"),
            "unexpected error: {err:#}"
        );

        // 4. XDG_RUNTIME_DIR takes precedence over tmp_base when present and is a directory,
        //    and also verifies 0o700 real-directory invariants on `<XDG_RUNTIME_DIR>/shardc`.
        let xdg_dir = tempfile::tempdir().unwrap();
        let xdg_sock = cfg
            .resolved_daemon_socket_with_env(Some(xdg_dir.path()), tmp3.path())
            .unwrap();
        let xdg_sub = xdg_dir.path().join("shardc");
        assert_eq!(xdg_sock, xdg_sub.join("daemon.sock"));
        let xdg_meta = std::fs::symlink_metadata(&xdg_sub).unwrap();
        assert!(xdg_meta.file_type().is_dir());
        assert_eq!(xdg_meta.mode() & 0o777, 0o700);

        // Tampered permissions (0o755) on `<XDG_RUNTIME_DIR>/shardc` must be rejected.
        std::fs::set_permissions(&xdg_sub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let xdg_perm_err = cfg
            .resolved_daemon_socket_with_env(Some(xdg_dir.path()), tmp1.path())
            .unwrap_err();
        assert!(
            xdg_perm_err.to_string().contains("0700")
                || xdg_perm_err.to_string().contains("permissions"),
            "unexpected error: {xdg_perm_err:#}"
        );

        // Symlinked `<XDG_RUNTIME_DIR>/shardc` must be rejected.
        let xdg_symlink_base = tempfile::tempdir().unwrap();
        let xdg_target = xdg_symlink_base.path().join("real-xdg-target");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&xdg_target)
            .unwrap();
        std::os::unix::fs::symlink(&xdg_target, xdg_symlink_base.path().join("shardc"))
            .unwrap();
        let xdg_sym_err = cfg
            .resolved_daemon_socket_with_env(Some(xdg_symlink_base.path()), tmp1.path())
            .unwrap_err();
        assert!(
            xdg_sym_err.to_string().contains("not a real directory"),
            "unexpected error: {xdg_sym_err:#}"
        );

        // 5. Explicit SHARDC_DAEMON_SOCKET override takes highest precedence and creates parent.
        let override_base = tempfile::tempdir().unwrap();
        let explicit_sock = override_base.path().join("nested").join("custom.sock");
        let explicit_str = explicit_sock.to_string_lossy().to_string();
        let override_cfg = Config::load_with_env(None, &|k| {
            if k == "SHARDC_DAEMON_SOCKET" {
                Some(explicit_str.clone())
            } else {
                None
            }
        })
        .unwrap();
        assert_eq!(
            override_cfg.client.daemon_socket.as_deref(),
            Some(explicit_sock.as_path())
        );
        let resolved_override = override_cfg
            .resolved_daemon_socket_with_env(Some(xdg_dir.path()), tmp2.path())
            .unwrap();
        assert_eq!(resolved_override, explicit_sock);
        assert!(explicit_sock.parent().unwrap().is_dir());
    }

    #[test]
    fn config_honors_xdg_config_and_cache_home_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let xdg_config_home = dir.path().join("xdg-config");
        let cfg_dir = xdg_config_home.join("shardc");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(
            cfg_dir.join("config.toml"),
            r#"
[client]
coordinator_url = "http://xdg-config:7777"
max_cargo_jobs = 24
"#,
        )
        .unwrap();

        let xdg_cache_home = dir.path().join("xdg-cache");
        let xdg_config_str = xdg_config_home.to_string_lossy().to_string();
        let xdg_cache_str = xdg_cache_home.to_string_lossy().to_string();

        // Reads <XDG_CONFIG_HOME>/shardc/config.toml when neither CLI path nor SHARDC_CONFIG is set.
        let cfg = Config::load_with_env(None, &|k| match k {
            "XDG_CONFIG_HOME" => Some(xdg_config_str.clone()),
            "XDG_CACHE_HOME" => Some(xdg_cache_str.clone()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.client.coordinator_url, "http://xdg-config:7777");
        assert_eq!(cfg.client.max_cargo_jobs, Some(24));
        assert!(cfg.data_dir.is_none());

        // resolved_data_dir_with_env returns <XDG_CACHE_HOME>/shardc when data_dir is None.
        assert_eq!(
            cfg.resolved_data_dir_with_env(&|k| match k {
                "XDG_CACHE_HOME" => Some(xdg_cache_str.clone()),
                _ => None,
            }),
            xdg_cache_home.join("shardc")
        );

        // Explicit data_dir takes precedence over XDG_CACHE_HOME.
        let mut explicit_cfg = cfg;
        explicit_cfg.data_dir = Some(PathBuf::from("/explicit/data"));
        assert_eq!(
            explicit_cfg.resolved_data_dir_with_env(&|k| match k {
                "XDG_CACHE_HOME" => Some(xdg_cache_str.clone()),
                _ => None,
            }),
            PathBuf::from("/explicit/data")
        );
    }

    #[test]
    fn config_cgu_sharding_defaults_env_overrides_and_plugin_dirs() {
        let mut cfg = Config::default();
        assert!(cfg.client.cgu_sharding);
        assert!(cfg.worker.enable_cgu_sharding);

        cfg.data_dir = Some(PathBuf::from("/var/lib/shardc"));
        assert_eq!(
            cfg.worker_codegen_plugins_dir(),
            PathBuf::from("/var/lib/shardc/worker/codegen-plugins")
        );
        assert_eq!(
            cfg.client_codegen_plugins_dir(),
            PathBuf::from("/var/lib/shardc/client/codegen-plugins")
        );

        let mut vars = HashMap::new();
        vars.insert("SHARDC_CGU_SHARDING", "0");
        vars.insert("SHARDC_WORKER_CGU_SHARDING", "0");

        let overridden = Config::load_with_env(None, &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert!(!overridden.client.cgu_sharding);
        assert!(!overridden.worker.enable_cgu_sharding);

        let mut bad_client = HashMap::new();
        bad_client.insert("SHARDC_CGU_SHARDING", "maybe");
        assert!(
            Config::load_with_env(None, &|k| {
                bad_client.get(k).map(|v| (*v).to_string())
            })
            .is_err()
        );
    }

    #[test]
    fn config_coordinator_cgu_sharding_defaults_env_and_bounds() {
        let cfg = Config::default();
        assert_eq!(cfg.coordinator.cgu_shard_min_duration_ms, 2000);
        assert_eq!(cfg.coordinator.cgu_max_shards, 4);

        // Env overrides: 0 allowed for min duration, 2..=8 accepted for max shards.
        for max_shards in 2..=8 {
            let max_str = max_shards.to_string();
            let loaded = Config::load_with_env(None, &|k| match k {
                "SHARDC_COORDINATOR_CGU_SHARD_MIN_DURATION_MS" => Some("0".to_string()),
                "SHARDC_COORDINATOR_CGU_MAX_SHARDS" => Some(max_str.clone()),
                _ => None,
            })
            .unwrap();
            assert_eq!(loaded.coordinator.cgu_shard_min_duration_ms, 0);
            assert_eq!(loaded.coordinator.cgu_max_shards, max_shards);
        }

        // Env bounds: 1 and 9 rejected.
        for bad in ["1", "9"] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_COORDINATOR_CGU_MAX_SHARDS" => Some(bad.to_string()),
                    _ => None,
                })
                .is_err(),
                "expected error for SHARDC_COORDINATOR_CGU_MAX_SHARDS={bad}"
            );
        }

        // TOML bounds: 1 and 9 rejected.
        for bad in [1, 9] {
            let mut tmp = tempfile::NamedTempFile::new().unwrap();
            writeln!(
                tmp,
                "[coordinator]\ncgu_max_shards = {bad}\n"
            )
            .unwrap();
            assert!(
                Config::load_with_env(Some(tmp.path()), &|_| None).is_err(),
                "expected error for TOML cgu_max_shards={bad}"
            );
        }

        // Valid TOML values accepted.
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            tmp,
            "[coordinator]\ncgu_shard_min_duration_ms = 500\ncgu_max_shards = 6\n"
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert_eq!(toml_cfg.coordinator.cgu_shard_min_duration_ms, 500);
        assert_eq!(toml_cfg.coordinator.cgu_max_shards, 6);
    }

    #[test]
    fn config_worker_id_file_path_under_worker_role_dir() {
        let cfg = Config {
            data_dir: Some(PathBuf::from("/var/lib/shardc")),
            ..Config::default()
        };
        assert_eq!(
            cfg.worker_id_file_path(),
            PathBuf::from("/var/lib/shardc/worker/worker_id")
        );
    }

    #[test]
    fn config_coordinator_crates_io_defaults_and_env_overrides() {
        let cfg = Config::default();
        assert!(cfg.coordinator.crates_io_fetch);
        assert_eq!(
            cfg.coordinator.crates_io_base_url,
            "https://static.crates.io/crates"
        );
        assert_eq!(cfg.coordinator.max_source_bytes, 128 * 1024 * 1024);

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            tmp,
            r#"
[coordinator]
crates_io_fetch = false
crates_io_base_url = "https://mirror.example.test/crates"
max_source_bytes = 1048576
"#
        )
        .unwrap();

        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert!(!toml_cfg.coordinator.crates_io_fetch);
        assert_eq!(
            toml_cfg.coordinator.crates_io_base_url,
            "https://mirror.example.test/crates"
        );
        assert_eq!(toml_cfg.coordinator.max_source_bytes, 1_048_576);

        let mut vars = HashMap::new();
        vars.insert("SHARDC_COORDINATOR_CRATES_IO_FETCH", "true");
        vars.insert(
            "SHARDC_COORDINATOR_CRATES_IO_BASE_URL",
            "http://127.0.0.1:8080/crates",
        );
        vars.insert("SHARDC_COORDINATOR_MAX_SOURCE_BYTES", "2097152");

        let env_cfg = Config::load_with_env(Some(tmp.path()), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert!(env_cfg.coordinator.crates_io_fetch);
        assert_eq!(
            env_cfg.coordinator.crates_io_base_url,
            "http://127.0.0.1:8080/crates"
        );
        assert_eq!(env_cfg.coordinator.max_source_bytes, 2_097_152);

        // Empty base URL env override leaves TOML/default value intact.
        let mut empty_url = HashMap::new();
        empty_url.insert("SHARDC_COORDINATOR_CRATES_IO_BASE_URL", "");
        let empty_url_cfg = Config::load_with_env(Some(tmp.path()), &|k| {
            empty_url.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(
            empty_url_cfg.coordinator.crates_io_base_url,
            "https://mirror.example.test/crates"
        );

        let mut bad_bool = HashMap::new();
        bad_bool.insert("SHARDC_COORDINATOR_CRATES_IO_FETCH", "maybe");
        assert!(
            Config::load_with_env(None, &|k| bad_bool.get(k).map(|v| (*v).to_string())).is_err()
        );

        let mut bad_int = HashMap::new();
        bad_int.insert("SHARDC_COORDINATOR_MAX_SOURCE_BYTES", "not-an-int");
        assert!(
            Config::load_with_env(None, &|k| bad_int.get(k).map(|v| (*v).to_string())).is_err()
        );
    }

    #[test]
    fn config_thin_target_defaults_env_toml_and_bin_dir() {
        let mut cfg = Config::default();
        assert_eq!(cfg.client.thin_target, None);
        assert!(cfg.resolved_thin_target(true));
        assert!(!cfg.resolved_thin_target(false));

        cfg.data_dir = Some(PathBuf::from("/var/lib/shardc"));
        assert_eq!(
            cfg.client_bin_dir(),
            PathBuf::from("/var/lib/shardc/client/bin")
        );
        assert_eq!(
            cfg.worker_bin_dir(),
            PathBuf::from("/var/lib/shardc/worker/bin")
        );

        let mut tmp_false = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp_false, "[client]\nthin_target = false\n").unwrap();
        let toml_false = Config::load_with_env(Some(tmp_false.path()), &|_| None).unwrap();
        assert_eq!(toml_false.client.thin_target, Some(false));
        assert!(!toml_false.resolved_thin_target(true));
        assert!(!toml_false.resolved_thin_target(false));

        let mut tmp_true = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp_true, "[client]\nthin_target = true\n").unwrap();
        let toml_true = Config::load_with_env(Some(tmp_true.path()), &|_| None).unwrap();
        assert_eq!(toml_true.client.thin_target, Some(true));
        assert!(toml_true.resolved_thin_target(true));
        assert!(toml_true.resolved_thin_target(false));

        // SHARDC_THIN_TARGET=0 overrides TOML thin_target = true.
        let env_zero = Config::load_with_env(Some(tmp_true.path()), &|k| match k {
            "SHARDC_THIN_TARGET" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_zero.client.thin_target, Some(false));
        assert!(!env_zero.resolved_thin_target(true));
        assert!(!env_zero.resolved_thin_target(false));

        // SHARDC_THIN_TARGET=1 overrides TOML thin_target = false.
        let env_one = Config::load_with_env(Some(tmp_false.path()), &|k| match k {
            "SHARDC_THIN_TARGET" => Some("1".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_one.client.thin_target, Some(true));
        assert!(env_one.resolved_thin_target(true));
        assert!(env_one.resolved_thin_target(false));

        // Invalid boolean rejected.
        let err = Config::load_with_env(None, &|k| match k {
            "SHARDC_THIN_TARGET" => Some("maybe".to_string()),
            _ => None,
        });
        assert!(err.is_err());
    }

    #[test]
    fn config_m6b2_defaults_env_overrides_and_validation() {
        let cfg = Config::default();
        assert!(!cfg.client.thin_target_local_overflow);
        assert!(cfg.client.thin_target_hydrate_crates.is_empty());
        assert_eq!(cfg.client.thin_target_max_local_hydrate_bytes, 4 * 1024 * 1024);
        assert_eq!(cfg.coordinator.thin_target_queue_wait_ms, 300_000);
        assert_eq!(cfg.coordinator.session_lease_ttl_secs, 300);
        assert_eq!(cfg.coordinator.session_lease_max_fraction, 0.50);

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            tmp,
            r#"
[client]
thin_target_local_overflow = true
thin_target_hydrate_crates = ["my-crate", " goblin ", ""]
thin_target_max_local_hydrate_bytes = 1048576

[coordinator]
thin_target_queue_wait_ms = 60000
session_lease_ttl_secs = 120
session_lease_max_fraction = 0.25
"#
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert!(toml_cfg.client.thin_target_local_overflow);
        assert_eq!(
            toml_cfg.client.thin_target_hydrate_crates,
            vec!["my_crate", "goblin"]
        );
        assert_eq!(toml_cfg.client.thin_target_max_local_hydrate_bytes, 1_048_576);
        assert_eq!(toml_cfg.coordinator.thin_target_queue_wait_ms, 60_000);
        assert_eq!(toml_cfg.coordinator.session_lease_ttl_secs, 120);
        assert_eq!(toml_cfg.coordinator.session_lease_max_fraction, 0.25);

        let mut vars = HashMap::new();
        vars.insert("SHARDC_THIN_TARGET_LOCAL_OVERFLOW", "0");
        vars.insert("SHARDC_HYDRATE_CRATES", "foo-bar, baz , ");
        vars.insert("SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES", "8388608");
        vars.insert("SHARDC_COORDINATOR_THIN_TARGET_QUEUE_WAIT_MS", "450000");
        vars.insert("SHARDC_COORDINATOR_SESSION_LEASE_TTL_SECS", "900");
        vars.insert("SHARDC_COORDINATOR_SESSION_LEASE_MAX_FRACTION", "0.75");

        let env_cfg = Config::load_with_env(Some(tmp.path()), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert!(!env_cfg.client.thin_target_local_overflow);
        assert_eq!(env_cfg.client.thin_target_hydrate_crates, vec!["foo_bar", "baz"]);
        assert_eq!(env_cfg.client.thin_target_max_local_hydrate_bytes, 8_388_608);
        assert_eq!(env_cfg.coordinator.thin_target_queue_wait_ms, 450_000);
        assert_eq!(env_cfg.coordinator.session_lease_ttl_secs, 900);
        assert_eq!(env_cfg.coordinator.session_lease_max_fraction, 0.75);

        // Empty SHARDC_HYDRATE_CRATES clears TOML-configured list.
        let cleared_cfg = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_HYDRATE_CRATES" => Some(String::new()),
            _ => None,
        })
        .unwrap();
        assert!(cleared_cfg.client.thin_target_hydrate_crates.is_empty());

        // Validation: session_lease_ttl_secs = 0 rejected (env and TOML).
        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_COORDINATOR_SESSION_LEASE_TTL_SECS" => Some("0".to_string()),
                _ => None,
            })
            .is_err()
        );
        let mut bad_ttl = tempfile::NamedTempFile::new().unwrap();
        writeln!(bad_ttl, "[coordinator]\nsession_lease_ttl_secs = 0\n").unwrap();
        assert!(Config::load_with_env(Some(bad_ttl.path()), &|_| None).is_err());

        // Validation: session_lease_max_fraction out of [0.0, 1.0], NaN, or invalid float rejected.
        for bad in ["1.5", "-0.1", "NaN", "inf", "not-a-float"] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_COORDINATOR_SESSION_LEASE_MAX_FRACTION" => Some(bad.to_string()),
                    _ => None,
                })
                .is_err(),
                "expected error for session_lease_max_fraction={bad}"
            );
        }
        // Boundary values 0.0 and 1.0 are valid.
        for ok in ["0.0", "1.0"] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_COORDINATOR_SESSION_LEASE_MAX_FRACTION" => Some(ok.to_string()),
                    _ => None,
                })
                .is_ok(),
                "expected ok for session_lease_max_fraction={ok}"
            );
        }
    }

    #[test]
    fn config_thin_target_max_external_static_bytes_default_toml_and_env() {
        let cfg = Config::default();
        assert_eq!(
            cfg.client.thin_target_max_external_static_bytes,
            DEFAULT_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES
        );
        assert_eq!(cfg.client.thin_target_max_external_static_bytes, 64 * 1024 * 1024);

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            tmp,
            "[client]\nthin_target_max_external_static_bytes = 12582912\n"
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert_eq!(toml_cfg.client.thin_target_max_external_static_bytes, 12_582_912);

        let env_cfg = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES" => Some("33554432".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_cfg.client.thin_target_max_external_static_bytes, 33_554_432);

        for bad in ["not-an-int", "-1", ""] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES" => Some(bad.to_string()),
                    _ => None,
                })
                .is_err(),
                "expected error for SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES={bad:?}"
            );
        }
    }

    #[test]
    fn config_m7a_out_dir_hygiene_and_deterministic_build_scripts_defaults_toml_and_env() {
        let cfg = Config::default();
        assert!(cfg.client.out_dir_hygiene);
        assert!(cfg.client.deterministic_build_scripts);

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            tmp,
            r#"
[client]
out_dir_hygiene = false
deterministic_build_scripts = false
"#
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert!(!toml_cfg.client.out_dir_hygiene);
        assert!(!toml_cfg.client.deterministic_build_scripts);

        let mut vars = HashMap::new();
        vars.insert("SHARDC_OUT_DIR_HYGIENE", "1");
        vars.insert("SHARDC_DETERMINISTIC_BUILD_SCRIPTS", "true");
        let env_cfg = Config::load_with_env(Some(tmp.path()), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert!(env_cfg.client.out_dir_hygiene);
        assert!(env_cfg.client.deterministic_build_scripts);

        // Empty string parses as false via parse_env_bool.
        let empty_cfg = Config::load_with_env(None, &|k| match k {
            "SHARDC_OUT_DIR_HYGIENE" => Some(String::new()),
            "SHARDC_DETERMINISTIC_BUILD_SCRIPTS" => Some(String::new()),
            _ => None,
        })
        .unwrap();
        assert!(!empty_cfg.client.out_dir_hygiene);
        assert!(!empty_cfg.client.deterministic_build_scripts);

        // Invalid bool values return Err.
        for key in [
            "SHARDC_OUT_DIR_HYGIENE",
            "SHARDC_DETERMINISTIC_BUILD_SCRIPTS",
        ] {
            for bad in ["maybe", "2"] {
                assert!(
                    Config::load_with_env(None, &|k| {
                        if k == key {
                            Some(bad.to_string())
                        } else {
                            None
                        }
                    })
                    .is_err(),
                    "expected error for {key}={bad:?}"
                );
            }
        }
    }

    #[test]
    fn config_max_source_bytes_env_override_and_extract_limit_validation() {
        let default_cfg = Config::default();
        assert_eq!(default_cfg.client.max_source_bytes, 128 * 1024 * 1024);

        // Env overrides default (128 MiB).
        let env_over_default = Config::load_with_env(None, &|k| match k {
            "SHARDC_MAX_SOURCE_BYTES" => Some("201326592".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_over_default.client.max_source_bytes, 201_326_592);

        // Env overrides TOML value.
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp, "[client]\nmax_source_bytes = 1048576\n").unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert_eq!(toml_cfg.client.max_source_bytes, 1_048_576);

        let env_over_toml = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_MAX_SOURCE_BYTES" => Some("2097152".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_over_toml.client.max_source_bytes, 2_097_152);

        // 0 is allowed if explicitly configured.
        let zero_cfg = Config::load_with_env(None, &|k| match k {
            "SHARDC_MAX_SOURCE_BYTES" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(zero_cfg.client.max_source_bytes, 0);

        // Exact boundary 268435456 (256 MiB = MAX_TREE_BUNDLE_EXTRACT_BYTES) succeeds via TOML and env.
        assert_eq!(
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
            268_435_456
        );
        let mut tmp_limit = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp_limit, "[client]\nmax_source_bytes = 268435456\n").unwrap();
        let toml_at_limit = Config::load_with_env(Some(tmp_limit.path()), &|_| None).unwrap();
        assert_eq!(toml_at_limit.client.max_source_bytes, 268_435_456);

        let env_at_limit = Config::load_with_env(None, &|k| match k {
            "SHARDC_MAX_SOURCE_BYTES" => Some("268435456".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_at_limit.client.max_source_bytes, 268_435_456);

        // 268435457 (MAX_TREE_BUNDLE_EXTRACT_BYTES + 1) fails via both TOML and env.
        let mut tmp_over = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp_over, "[client]\nmax_source_bytes = 268435457\n").unwrap();
        let toml_over_err = Config::load_with_env(Some(tmp_over.path()), &|_| None).unwrap_err();
        assert!(
            toml_over_err
                .to_string()
                .contains("exceeds tree-bundle worker extraction limit"),
            "unexpected error: {toml_over_err:#}"
        );

        let env_over_err = Config::load_with_env(None, &|k| match k {
            "SHARDC_MAX_SOURCE_BYTES" => Some("268435457".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            env_over_err
                .to_string()
                .contains("exceeds tree-bundle worker extraction limit"),
            "unexpected error: {env_over_err:#}"
        );

        // Invalid integers fail via env.
        for bad in ["abc", "-1", ""] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_MAX_SOURCE_BYTES" => Some(bad.to_string()),
                    _ => None,
                })
                .is_err(),
                "expected error for SHARDC_MAX_SOURCE_BYTES={bad:?}"
            );
        }
    }

    #[test]
    fn config_trace_file_default_toml_and_env() {
        let default_cfg = Config::default();
        assert_eq!(default_cfg.client.trace_file, None);

        // TOML [client] trace_file parses relative path.
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp, "[client]\ntrace_file = \"out/trace.jsonl\"\n").unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert_eq!(
            toml_cfg.client.trace_file,
            Some(PathBuf::from("out/trace.jsonl"))
        );

        // TOML [client] trace_file = "" normalizes to None.
        let mut tmp_empty = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp_empty, "[client]\ntrace_file = \"\"\n").unwrap();
        let empty_toml_cfg = Config::load_with_env(Some(tmp_empty.path()), &|_| None).unwrap();
        assert_eq!(empty_toml_cfg.client.trace_file, None);

        // SHARDC_TRACE_FILE overrides TOML.
        let env_cfg = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_TRACE_FILE" => Some("/tmp/t.jsonl".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_cfg.client.trace_file, Some(PathBuf::from("/tmp/t.jsonl")));

        // Empty string SHARDC_TRACE_FILE="" is ignored (preserves TOML value).
        let empty_env_cfg = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_TRACE_FILE" => Some(String::new()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            empty_env_cfg.client.trace_file,
            Some(PathBuf::from("out/trace.jsonl"))
        );
    }

    #[test]
    fn config_client_cas_pool_size_bounds_and_env() {
        let default_cfg = Config::default();
        assert_eq!(default_cfg.client.cas_pool_size, DEFAULT_CLIENT_CAS_POOL_SIZE);
        assert_eq!(default_cfg.client.cas_pool_size, 4);

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp, "[client]\ncas_pool_size = 8\n").unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert_eq!(toml_cfg.client.cas_pool_size, 8);

        let env_cfg = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_CLIENT_CAS_POOL_SIZE" => Some("12".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_cfg.client.cas_pool_size, 12);

        for boundary in ["1", "16"] {
            let cfg = Config::load_with_env(None, &|k| match k {
                "SHARDC_CLIENT_CAS_POOL_SIZE" => Some(boundary.to_string()),
                _ => None,
            })
            .unwrap();
            assert_eq!(cfg.client.cas_pool_size, boundary.parse::<usize>().unwrap());
        }

        for bad in [0usize, 17] {
            let mut bad_toml = tempfile::NamedTempFile::new().unwrap();
            writeln!(bad_toml, "[client]\ncas_pool_size = {bad}\n").unwrap();
            assert!(
                Config::load_with_env(Some(bad_toml.path()), &|_| None).is_err(),
                "expected TOML rejection for cas_pool_size={bad}"
            );
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_CLIENT_CAS_POOL_SIZE" => Some(bad.to_string()),
                    _ => None,
                })
                .is_err(),
                "expected env rejection for SHARDC_CLIENT_CAS_POOL_SIZE={bad}"
            );
        }

        for bad_str in ["abc", "-1", ""] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_CLIENT_CAS_POOL_SIZE" => Some(bad_str.to_string()),
                    _ => None,
                })
                .is_err(),
                "expected parse error for SHARDC_CLIENT_CAS_POOL_SIZE={bad_str:?}"
            );
        }
    }

    #[test]
    fn config_client_staging_dir_path() {
        let cfg = Config {
            data_dir: Some(PathBuf::from("/tmp/mr-test-data")),
            ..Default::default()
        };
        let staging = cfg.client_staging_dir();
        assert_eq!(staging, PathBuf::from("/tmp/mr-test-data/client/staging"));
        assert!(staging.ends_with("client/staging"));
    }

    #[test]
    fn config_coordinator_enable_bitcode_sharding_defaults_toml_and_env() {
        let default_cfg = Config::default();
        assert!(default_cfg.coordinator.enable_bitcode_sharding);

        let mut tmp_false = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp_false, "[coordinator]\nenable_bitcode_sharding = false\n").unwrap();
        let toml_false = Config::load_with_env(Some(tmp_false.path()), &|_| None).unwrap();
        assert!(!toml_false.coordinator.enable_bitcode_sharding);

        let mut tmp_true = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp_true, "[coordinator]\nenable_bitcode_sharding = true\n").unwrap();
        let env_zero = Config::load_with_env(Some(tmp_true.path()), &|k| match k {
            "SHARDC_COORDINATOR_ENABLE_BITCODE_SHARDING" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(!env_zero.coordinator.enable_bitcode_sharding);

        let env_one = Config::load_with_env(Some(tmp_false.path()), &|k| match k {
            "SHARDC_COORDINATOR_ENABLE_BITCODE_SHARDING" => Some("1".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_one.coordinator.enable_bitcode_sharding);

        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_COORDINATOR_ENABLE_BITCODE_SHARDING" => Some("maybe".to_string()),
                _ => None,
            })
            .is_err()
        );
    }

    #[test]
    fn config_direct_fetch_worker_and_client_settings() {
        let default_cfg = Config::default();
        assert!(default_cfg.client.direct_fetch);
        assert_eq!(default_cfg.client.direct_fetch_connect_timeout_ms, 200);
        assert!(default_cfg.worker.cas_listen.is_none());
        assert!(default_cfg.worker.cas_advertise.is_none());

        // Single-sided worker config in TOML/env succeeds in load_with_env (paired completeness
        // is enforced after CLI merge and in worker startup).
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            tmp,
            r#"
[client]
direct_fetch = false
direct_fetch_connect_timeout_ms = 500

[worker]
cas_listen = "0.0.0.0:9900"
"#
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert!(!toml_cfg.client.direct_fetch);
        assert_eq!(toml_cfg.client.direct_fetch_connect_timeout_ms, 500);
        assert_eq!(toml_cfg.worker.cas_listen.as_deref(), Some("0.0.0.0:9900"));
        assert!(toml_cfg.worker.cas_advertise.is_none());

        // Env overrides TOML.
        let env_cfg = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_CLIENT_DIRECT_FETCH" => Some("true".to_string()),
            "SHARDC_CLIENT_DIRECT_FETCH_TIMEOUT_MS" => Some("150".to_string()),
            "SHARDC_WORKER_CAS_LISTEN" => Some("127.0.0.1:9910".to_string()),
            "SHARDC_WORKER_CAS_ADVERTISE" => Some("http://10.0.0.5:9910/".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_cfg.client.direct_fetch);
        assert_eq!(env_cfg.client.direct_fetch_connect_timeout_ms, 150);
        assert_eq!(
            env_cfg.worker.cas_listen.as_deref(),
            Some("127.0.0.1:9910")
        );
        assert_eq!(
            env_cfg.worker.cas_advertise.as_deref(),
            Some("http://10.0.0.5:9910/")
        );

        // Timeout bounds (10..=5000).
        for ok in ["10", "5000"] {
            let cfg = Config::load_with_env(None, &|k| match k {
                "SHARDC_CLIENT_DIRECT_FETCH_TIMEOUT_MS" => Some(ok.to_string()),
                _ => None,
            })
            .unwrap();
            assert_eq!(
                cfg.client.direct_fetch_connect_timeout_ms,
                ok.parse::<u64>().unwrap()
            );
        }
        for bad in ["9", "5001", "not-an-int"] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_CLIENT_DIRECT_FETCH_TIMEOUT_MS" => Some(bad.to_string()),
                    _ => None,
                })
                .is_err()
            );
        }

        // Individual worker syntax validation rejects invalid socket/URL/empty strings.
        for bad_listen in ["", "not-a-socket", "127.0.0.1"] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_WORKER_CAS_LISTEN" => Some(bad_listen.to_string()),
                    _ => None,
                })
                .is_err()
            );
        }
        for bad_adv in [
            "",
            "http://user:pass@10.0.0.1:9900",
            "http://10.0.0.1:9900/cas",
            "http://10.0.0.1:0",
        ] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_WORKER_CAS_ADVERTISE" => Some(bad_adv.to_string()),
                    _ => None,
                })
                .is_err()
            );
        }
    }

    #[test]
    fn config_m8b_binary_action_cache_defaults_toml_and_env() {
        let default_cfg = Config::default();
        assert!(default_cfg.client.cache_linked_binaries);
        assert_eq!(
            default_cfg.coordinator.max_cached_binary_bytes,
            4 * 1024 * 1024 * 1024
        );
        assert_eq!(
            default_cfg.coordinator.max_cached_binary_bytes,
            DEFAULT_MAX_CACHED_BINARY_BYTES
        );
        assert_eq!(default_cfg.coordinator.max_cached_binaries_per_target, 3);
        assert_eq!(
            default_cfg.coordinator.max_cached_binaries_per_target,
            DEFAULT_MAX_CACHED_BINARIES_PER_TARGET
        );

        // TOML overrides
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            tmp,
            r#"
[client]
cache_linked_binaries = false

[coordinator]
max_cached_binary_bytes = 67108864
max_cached_binaries_per_target = 5
"#
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert!(!toml_cfg.client.cache_linked_binaries);
        assert_eq!(toml_cfg.coordinator.max_cached_binary_bytes, 67_108_864);
        assert_eq!(toml_cfg.coordinator.max_cached_binaries_per_target, 5);

        // Env overrides (0 and large u64 for max_cached_binary_bytes; 0/false/1/true for cache_linked_binaries)
        let env_zero = Config::load_with_env(None, &|k| match k {
            "SHARDC_CLIENT_CACHE_LINKED_BINARIES" => Some("0".to_string()),
            "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES" => Some("0".to_string()),
            "SHARDC_COORDINATOR_MAX_CACHED_BINARIES_PER_TARGET" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(!env_zero.client.cache_linked_binaries);
        assert_eq!(env_zero.coordinator.max_cached_binary_bytes, 0);
        assert_eq!(env_zero.coordinator.max_cached_binaries_per_target, 0);

        let env_false = Config::load_with_env(None, &|k| match k {
            "SHARDC_CLIENT_CACHE_LINKED_BINARIES" => Some("false".to_string()),
            "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES" => Some("536870912".to_string()),
            "SHARDC_COORDINATOR_MAX_CACHED_BINARIES_PER_TARGET" => Some("7".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(!env_false.client.cache_linked_binaries);
        assert_eq!(env_false.coordinator.max_cached_binary_bytes, 536_870_912);
        assert_eq!(env_false.coordinator.max_cached_binaries_per_target, 7);

        let env_override_toml = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_CLIENT_CACHE_LINKED_BINARIES" => Some("true".to_string()),
            "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES" => Some("0".to_string()),
            "SHARDC_COORDINATOR_MAX_CACHED_BINARIES_PER_TARGET" => Some("2".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_override_toml.client.cache_linked_binaries);
        assert_eq!(env_override_toml.coordinator.max_cached_binary_bytes, 0);
        assert_eq!(
            env_override_toml.coordinator.max_cached_binaries_per_target,
            2
        );

        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_CLIENT_CACHE_LINKED_BINARIES" => Some("invalid".to_string()),
                _ => None,
            })
            .is_err()
        );
        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES" => Some("-1".to_string()),
                _ => None,
            })
            .is_err()
        );
        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_COORDINATOR_MAX_CACHED_BINARIES_PER_TARGET" => Some("-1".to_string()),
                _ => None,
            })
            .is_err()
        );
    }

    #[test]
    fn m8d_config_env_overrides_and_validation() {
        for valid in ["0", "2", "8", "16"] {
            let cfg = Config::load_with_env(None, &|k| match k {
                "SHARDC_CLIENT_PARALLEL_FRONTEND_THREADS" => Some(valid.to_string()),
                "SHARDC_COORDINATOR_PARALLEL_FRONTEND_THREADS" => Some(valid.to_string()),
                _ => None,
            })
            .unwrap();
            let expected = valid.parse::<u32>().unwrap();
            assert_eq!(cfg.client.parallel_frontend_threads, expected);
            assert_eq!(cfg.coordinator.parallel_frontend_threads, expected);
        }

        let too_high = (MAX_PARALLEL_FRONTEND_THREADS + 1).to_string();
        for invalid in ["1", too_high.as_str(), "abc", "-1"] {
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_CLIENT_PARALLEL_FRONTEND_THREADS" => Some(invalid.to_string()),
                    _ => None,
                })
                .is_err(),
                "expected client.parallel_frontend_threads={invalid:?} to fail"
            );
            assert!(
                Config::load_with_env(None, &|k| match k {
                    "SHARDC_COORDINATOR_PARALLEL_FRONTEND_THREADS" => Some(invalid.to_string()),
                    _ => None,
                })
                .is_err(),
                "expected coordinator.parallel_frontend_threads={invalid:?} to fail"
            );
        }

        // TOML validation also rejects 1 and MAX_PARALLEL_FRONTEND_THREADS + 1.
        for invalid in [1u32, MAX_PARALLEL_FRONTEND_THREADS + 1] {
            let mut bad_client = tempfile::NamedTempFile::new().unwrap();
            writeln!(bad_client, "[client]\nparallel_frontend_threads = {invalid}\n").unwrap();
            assert!(Config::load_with_env(Some(bad_client.path()), &|_| None).is_err());

            let mut bad_coord = tempfile::NamedTempFile::new().unwrap();
            writeln!(
                bad_coord,
                "[coordinator]\nparallel_frontend_threads = {invalid}\n"
            )
            .unwrap();
            assert!(Config::load_with_env(Some(bad_coord.path()), &|_| None).is_err());
        }

        // Cold-shard byte thresholds parse from env (including 0 to disable).
        let env_cfg = Config::load_with_env(None, &|k| match k {
            "SHARDC_COORDINATOR_COLD_SHARD_MIN_WORKSPACE_SOURCE_BYTES" => {
                Some("32768".to_string())
            }
            "SHARDC_COORDINATOR_COLD_SHARD_MIN_REGISTRY_SOURCE_BYTES" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_cfg.coordinator.cold_shard_min_workspace_source_bytes,
            32_768
        );
        assert_eq!(env_cfg.coordinator.cold_shard_min_registry_source_bytes, 0);
    }

    #[test]
    fn client_wan_zstd_env_overrides_and_validation() {
        let cfg = Config::load_with_env(None, &|k| match k {
            "SHARDC_CLIENT_WAN_RTT_THRESHOLD_MS" => Some("0".to_string()),
            "SHARDC_CLIENT_WAN_ZSTD_LEVEL" => Some("6".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.client.wan_rtt_threshold_ms, 0);
        assert_eq!(cfg.client.wan_zstd_level, 6);

        let disabled = Config::load_with_env(None, &|k| match k {
            "SHARDC_CLIENT_WAN_ZSTD_LEVEL" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(disabled.client.wan_zstd_level, 0);

        let err = Config::load_with_env(None, &|k| match k {
            "SHARDC_CLIENT_WAN_ZSTD_LEVEL" => Some("10".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("client.wan_zstd_level"));
    }

    #[test]
    fn config_m8c1_c_cache_defaults_toml_and_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.cache_c_compiles);
        assert_eq!(
            default_cfg.coordinator.max_cached_c_object_bytes,
            DEFAULT_MAX_CACHED_C_OBJECT_BYTES
        );
        assert_eq!(DEFAULT_MAX_CACHED_C_OBJECT_BYTES, 64 * 1024 * 1024);
        assert_eq!(MAX_C_OBJECT_STDIO_BYTES, 64 * 1024);
        assert!(default_cfg.coordinator.allow_client_c_cache_writes);

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"
[client]
cache_c_compiles = false

[coordinator]
max_cached_c_object_bytes = 33554432
allow_client_c_cache_writes = false
"#
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert!(!toml_cfg.client.cache_c_compiles);
        assert_eq!(toml_cfg.coordinator.max_cached_c_object_bytes, 33_554_432);
        assert!(!toml_cfg.coordinator.allow_client_c_cache_writes);

        let env_zero = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_CLIENT_CACHE_C_COMPILES" => Some("true".to_string()),
            "SHARDC_COORDINATOR_MAX_CACHED_C_OBJECT_BYTES" => Some("0".to_string()),
            "SHARDC_COORDINATOR_ALLOW_CLIENT_C_CACHE_WRITES" => Some("1".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_zero.client.cache_c_compiles);
        assert_eq!(env_zero.coordinator.max_cached_c_object_bytes, 0);
        assert!(env_zero.coordinator.allow_client_c_cache_writes);

        let env_false = Config::load_with_env(None, &|k| match k {
            "SHARDC_CLIENT_CACHE_C_COMPILES" => Some("0".to_string()),
            "SHARDC_COORDINATOR_MAX_CACHED_C_OBJECT_BYTES" => Some("16777216".to_string()),
            "SHARDC_COORDINATOR_ALLOW_CLIENT_C_CACHE_WRITES" => Some("false".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(!env_false.client.cache_c_compiles);
        assert_eq!(env_false.coordinator.max_cached_c_object_bytes, 16_777_216);
        assert!(!env_false.coordinator.allow_client_c_cache_writes);

        for invalid_bool in ["SHARDC_CLIENT_CACHE_C_COMPILES", "SHARDC_COORDINATOR_ALLOW_CLIENT_C_CACHE_WRITES"] {
            assert!(
                Config::load_with_env(None, &|k| if k == invalid_bool {
                    Some("invalid".to_string())
                } else {
                    None
                })
                .is_err()
            );
        }
        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_COORDINATOR_MAX_CACHED_C_OBJECT_BYTES" => Some("-1".to_string()),
                _ => None,
            })
            .is_err()
        );
    }

    #[test]
    fn async_c_cache_puts_defaults_true_and_env_overrides() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.async_c_cache_puts);

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"
[client]
async_c_cache_puts = false
"#
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert!(!toml_cfg.client.async_c_cache_puts);

        let env_zero = Config::load_with_env(None, &|k| match k {
            "SHARDC_CLIENT_ASYNC_C_CACHE_PUTS" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(!env_zero.client.async_c_cache_puts);

        let env_one = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_CLIENT_ASYNC_C_CACHE_PUTS" => Some("1".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_one.client.async_c_cache_puts);

        let env_true = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_CLIENT_ASYNC_C_CACHE_PUTS" => Some("true".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_true.client.async_c_cache_puts);

        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_CLIENT_ASYNC_C_CACHE_PUTS" => Some("not-a-bool".to_string()),
                _ => None,
            })
            .is_err()
        );
    }

    #[test]
    fn tls_and_auth_env_overrides_and_token_not_serialized() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.coordinator.tls_cert.is_none());
        assert!(default_cfg.coordinator.tls_key.is_none());
        assert!(default_cfg.coordinator.auth_token_file.is_none());
        assert!(default_cfg.client.tls_ca_cert.is_none());
        assert!(default_cfg.client.auth_token_file.is_none());
        assert!(default_cfg.client.auth_token_env.is_none());
        assert!(!default_cfg.client.allow_insecure_http_token);
        assert!(default_cfg.worker.tls_ca_cert.is_none());
        assert!(default_cfg.worker.auth_token_file.is_none());
        assert!(default_cfg.worker.auth_token_env.is_none());
        assert!(!default_cfg.worker.allow_insecure_http_token);

        // Half-configured tls_cert without tls_key is allowed by Config::load_with_env
        // (so CLI --tls-key can complement it); CoordinatorServerTransport checks the pair.
        let half_cfg = Config::load_with_env(None, &|k| match k {
            "SHARDC_COORDINATOR_TLS_CERT" => Some("/etc/mr/cert.pem".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            half_cfg.coordinator.tls_cert.as_deref(),
            Some(Path::new("/etc/mr/cert.pem"))
        );
        assert!(half_cfg.coordinator.tls_key.is_none());

        // Empty path env vars and empty SHARDC_AUTH_TOKEN are ignored.
        let empty_cfg = Config::load_with_env(None, &|k| match k {
            "SHARDC_COORDINATOR_TLS_CERT"
            | "SHARDC_COORDINATOR_TLS_KEY"
            | "SHARDC_COORDINATOR_AUTH_TOKEN_FILE"
            | "SHARDC_TLS_CA_CERT"
            | "SHARDC_CLIENT_TLS_CA_CERT"
            | "SHARDC_WORKER_TLS_CA_CERT"
            | "SHARDC_AUTH_TOKEN_FILE"
            | "SHARDC_CLIENT_AUTH_TOKEN_FILE"
            | "SHARDC_WORKER_AUTH_TOKEN_FILE"
            | "SHARDC_AUTH_TOKEN" => Some(String::new()),
            _ => None,
        })
        .unwrap();
        assert!(empty_cfg.coordinator.tls_cert.is_none());
        assert!(empty_cfg.coordinator.tls_key.is_none());
        assert!(empty_cfg.coordinator.auth_token_file.is_none());
        assert!(empty_cfg.client.tls_ca_cert.is_none());
        assert!(empty_cfg.worker.tls_ca_cert.is_none());
        assert!(empty_cfg.client.auth_token_file.is_none());
        assert!(empty_cfg.worker.auth_token_file.is_none());
        assert!(empty_cfg.client.auth_token_env.is_none());
        assert!(empty_cfg.worker.auth_token_env.is_none());

        // Shared vars apply to both client & worker, and role-specific vars override shared.
        let mut vars = HashMap::new();
        vars.insert("SHARDC_COORDINATOR_TLS_CERT", "/coord/cert.pem");
        vars.insert("SHARDC_COORDINATOR_TLS_KEY", "/coord/key.pem");
        vars.insert("SHARDC_COORDINATOR_AUTH_TOKEN_FILE", "/coord/token");
        vars.insert("SHARDC_TLS_CA_CERT", "/shared/ca.pem");
        vars.insert("SHARDC_CLIENT_TLS_CA_CERT", "/client/ca.pem");
        vars.insert("SHARDC_AUTH_TOKEN_FILE", "/shared/token");
        vars.insert("SHARDC_WORKER_AUTH_TOKEN_FILE", "/worker/token");
        vars.insert("SHARDC_AUTH_TOKEN", "ephemeral-secret-xyz");
        vars.insert("SHARDC_ALLOW_INSECURE_HTTP_TOKEN", "true");

        let cfg = Config::load_with_env(None, &|k| vars.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(
            cfg.coordinator.tls_cert.as_deref(),
            Some(Path::new("/coord/cert.pem"))
        );
        assert_eq!(
            cfg.coordinator.tls_key.as_deref(),
            Some(Path::new("/coord/key.pem"))
        );
        assert_eq!(
            cfg.coordinator.auth_token_file.as_deref(),
            Some(Path::new("/coord/token"))
        );
        assert_eq!(
            cfg.client.tls_ca_cert.as_deref(),
            Some(Path::new("/client/ca.pem"))
        );
        assert_eq!(
            cfg.worker.tls_ca_cert.as_deref(),
            Some(Path::new("/shared/ca.pem"))
        );
        assert_eq!(
            cfg.client.auth_token_file.as_deref(),
            Some(Path::new("/shared/token"))
        );
        assert_eq!(
            cfg.worker.auth_token_file.as_deref(),
            Some(Path::new("/worker/token"))
        );
        assert_eq!(
            cfg.client.auth_token_env.as_ref().map(|s| s.as_str()),
            Some("ephemeral-secret-xyz")
        );
        assert_eq!(
            cfg.worker.auth_token_env.as_ref().map(|s| s.as_str()),
            Some("ephemeral-secret-xyz")
        );
        assert!(cfg.client.allow_insecure_http_token);
        assert!(cfg.worker.allow_insecure_http_token);

        let serialized = toml::to_string(&cfg).unwrap();
        assert!(
            !serialized.contains("ephemeral-secret-xyz"),
            "auth_token_env must never be serialized to TOML:\n{serialized}"
        );
        assert!(!serialized.contains("auth_token_env"));
    }

    #[test]
    fn resolved_daemon_socket_scopes_by_transport_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tempfile::tempdir().unwrap();

        // Default config (daemon_socket = None, no TLS/auth)
        let default_cfg = Config::default();
        let default_sock = default_cfg
            .resolved_daemon_socket_with_env(Some(xdg.path()), tmp.path())
            .unwrap();
        let default_sock_tmp = default_cfg
            .resolved_daemon_socket_with_env(None, tmp.path())
            .unwrap();
        #[cfg(unix)]
        {
            assert_eq!(
                default_sock.file_name().and_then(|s| s.to_str()),
                Some("daemon.sock")
            );
            assert_eq!(
                default_sock_tmp.file_name().and_then(|s| s.to_str()),
                Some("daemon.sock")
            );
        }
        #[cfg(windows)]
        {
            let expected_prefix = format!(r"\\.\pipe\shardc-{}", crate::platform::current_user_tag());
            assert_eq!(default_sock.to_string_lossy(), expected_prefix);
            assert_eq!(default_sock_tmp.to_string_lossy(), expected_prefix);
        }

        // Config with auth_token_env = Some(token_a)
        let token_a = crate::transport::AuthTokenSecret::new("token-alpha".to_string()).unwrap();
        let mut cfg_a = Config::default();
        cfg_a.client.auth_token_env = Some(token_a);
        let sock_a = cfg_a
            .resolved_daemon_socket_with_env(Some(xdg.path()), tmp.path())
            .unwrap();
        #[cfg(unix)]
        {
            let name_a = sock_a.file_name().and_then(|s| s.to_str()).unwrap();
            assert_ne!(name_a, "daemon.sock");
            let hex_a = name_a
                .strip_prefix("daemon-")
                .and_then(|s| s.strip_suffix(".sock"))
                .expect("expected daemon-<16hex>.sock");
            assert_eq!(hex_a.len(), 16);
            assert!(hex_a.chars().all(|c| c.is_ascii_hexdigit()));
        }
        #[cfg(windows)]
        {
            let pipe_prefix = format!(r"\\.\pipe\shardc-{}-", crate::platform::current_user_tag());
            let sock_a_str = sock_a.to_string_lossy();
            let hex_a = sock_a_str
                .strip_prefix(&pipe_prefix)
                .expect("expected \\\\.\\pipe\\shardc-<tag>-<16hex>");
            assert_eq!(hex_a.len(), 16);
            assert!(hex_a.chars().all(|c| c.is_ascii_hexdigit()));
        }

        // Config with auth_token_env = Some(token_b) -> different scoped endpoint than token_a.
        let token_b = crate::transport::AuthTokenSecret::new("token-beta".to_string()).unwrap();
        let mut cfg_b = Config::default();
        cfg_b.client.auth_token_env = Some(token_b);
        let sock_b = cfg_b
            .resolved_daemon_socket_with_env(Some(xdg.path()), tmp.path())
            .unwrap();
        #[cfg(unix)]
        {
            let name_b = sock_b.file_name().and_then(|s| s.to_str()).unwrap();
            let hex_b = name_b
                .strip_prefix("daemon-")
                .and_then(|s| s.strip_suffix(".sock"))
                .expect("expected daemon-<16hex>.sock");
            assert_eq!(hex_b.len(), 16);
            assert!(hex_b.chars().all(|c| c.is_ascii_hexdigit()));
        }
        #[cfg(windows)]
        {
            let pipe_prefix = format!(r"\\.\pipe\shardc-{}-", crate::platform::current_user_tag());
            let sock_b_str = sock_b.to_string_lossy();
            let hex_b = sock_b_str
                .strip_prefix(&pipe_prefix)
                .expect("expected \\\\.\\pipe\\shardc-<tag>-<16hex>");
            assert_eq!(hex_b.len(), 16);
            assert!(hex_b.chars().all(|c| c.is_ascii_hexdigit()));
        }
        assert_ne!(sock_a, sock_b);

        // Explicit daemon_socket = Some(custom) -> returns custom unchanged.
        let custom = tmp.path().join("explicit").join("custom.sock");
        let mut cfg_custom = Config::default();
        cfg_custom.client.daemon_socket = Some(custom.clone());
        cfg_custom.client.auth_token_env =
            Some(crate::transport::AuthTokenSecret::new("token-alpha".to_string()).unwrap());
        let resolved_custom = cfg_custom
            .resolved_daemon_socket_with_env(Some(xdg.path()), tmp.path())
            .unwrap();
        assert_eq!(resolved_custom, custom);
    }

    #[test]
    fn auto_env_discovery_defaults_true_and_env_overrides() {
        assert!(Config::default().client.auto_env_discovery);
        let default_loaded = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_loaded.client.auto_env_discovery);
        assert!(
            default_loaded
                .client_learned_env_path()
                .ends_with(Path::new("client/learned_env.json"))
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(&cfg_path, "[client]\nauto_env_discovery = false\n").unwrap();

        let toml_false = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(!toml_false.client.auto_env_discovery);

        let env_one = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_CLIENT_AUTO_ENV_DISCOVERY").then(|| "1".to_string())
        })
        .unwrap();
        assert!(env_one.client.auto_env_discovery);

        let env_zero = Config::load_with_env(None, &|k| {
            (k == "SHARDC_CLIENT_AUTO_ENV_DISCOVERY").then(|| "0".to_string())
        })
        .unwrap();
        assert!(!env_zero.client.auto_env_discovery);

        let err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_CLIENT_AUTO_ENV_DISCOVERY").then(|| "maybe".to_string())
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("SHARDC_CLIENT_AUTO_ENV_DISCOVERY"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn multi_tenant_config_defaults_env_overrides_and_conflict_rejection() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(!default_cfg.coordinator.multi_tenant);
        assert!(!default_cfg.coordinator.allow_direct_fetch_in_multi_tenant);
        assert!(default_cfg.coordinator.auth_db_path.is_none());
        assert!(default_cfg.worker.tenant_pool.is_empty());
        assert_eq!(
            normalize_tenant_pool(&default_cfg.worker.tenant_pool),
            DEFAULT_TENANT_POOL
        );
        assert_eq!(normalize_tenant_pool("   "), DEFAULT_TENANT_POOL);
        assert_eq!(normalize_tenant_pool("  gpu-a  "), "gpu-a");
        assert!(
            default_cfg
                .coordinator_auth_db_path()
                .ends_with(Path::new("coordinator/auth.db"))
        );

        let mut vars = HashMap::new();
        vars.insert("SHARDC_COORDINATOR_MULTI_TENANT", "true");
        vars.insert("SHARDC_COORDINATOR_AUTH_DB", "/var/lib/mr/auth.db");
        vars.insert(
            "SHARDC_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT",
            "1",
        );
        vars.insert("SHARDC_WORKER_TENANT_POOL", "  gpu-pool_01  ");

        let env_cfg = Config::load_with_env(None, &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert!(env_cfg.coordinator.multi_tenant);
        assert!(env_cfg.coordinator.allow_direct_fetch_in_multi_tenant);
        assert_eq!(
            env_cfg.coordinator.auth_db_path.as_deref(),
            Some(Path::new("/var/lib/mr/auth.db"))
        );
        assert_eq!(
            env_cfg.coordinator_auth_db_path(),
            PathBuf::from("/var/lib/mr/auth.db")
        );
        assert_eq!(env_cfg.worker.tenant_pool, "gpu-pool_01");

        // Empty auth_db_path in TOML is normalized to None.
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "[coordinator]\nauth_db_path = \"\"\n[worker]\ntenant_pool = \"  \"\n",
        )
        .unwrap();
        let empty_db_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(empty_db_cfg.coordinator.auth_db_path.is_none());
        assert!(empty_db_cfg.worker.tenant_pool.is_empty());

        // Combining multi_tenant = true with auth_token_file is rejected.
        let conflict_err = Config::load_with_env(None, &|k| match k {
            "SHARDC_COORDINATOR_MULTI_TENANT" => Some("true".to_string()),
            "SHARDC_COORDINATOR_AUTH_TOKEN_FILE" => Some("/tmp/legacy.token".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            conflict_err
                .to_string()
                .contains("coordinator.auth_token_file cannot be combined with coordinator.multi_tenant = true"),
            "unexpected conflict error: {conflict_err:#}"
        );

        // Pool name validation checks.
        assert!(validate_pool_name("default").is_ok());
        assert!(validate_pool_name("A_z-09").is_ok());
        assert!(validate_pool_name(&"a".repeat(64)).is_ok());
        assert!(validate_pool_name("").is_err());
        assert!(validate_pool_name(&"a".repeat(65)).is_err());
        assert!(validate_pool_name("bad pool").is_err());
        assert!(validate_pool_name("bad/pool").is_err());

        let bad_pool_err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_WORKER_TENANT_POOL").then(|| "bad pool!".to_string())
        })
        .unwrap_err();
        assert!(
            bad_pool_err.to_string().contains("pool name"),
            "unexpected pool error: {bad_pool_err:#}"
        );
    }

    #[test]
    fn sandbox_config_defaults_and_validation() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(default_cfg.coordinator.require_sandboxed_workers, None);
        assert!(!default_cfg.coordinator.resolved_require_sandboxed_workers());
        assert_eq!(default_cfg.worker.sandbox_mode, SANDBOX_MODE_NONE);
        assert!(default_cfg.worker.bwrap_path.is_none());
        assert_eq!(
            default_cfg.worker.max_job_fsize_bytes,
            DEFAULT_MAX_JOB_FSIZE_BYTES
        );

        let mut mt_cfg = default_cfg.clone();
        mt_cfg.coordinator.multi_tenant = true;
        assert!(mt_cfg.coordinator.resolved_require_sandboxed_workers());
        mt_cfg.coordinator.require_sandboxed_workers = Some(false);
        assert!(!mt_cfg.coordinator.resolved_require_sandboxed_workers());
        let mut lan_forced = default_cfg;
        lan_forced.coordinator.require_sandboxed_workers = Some(true);
        assert!(lan_forced.coordinator.resolved_require_sandboxed_workers());

        assert_eq!(normalize_and_validate_sandbox_mode("").unwrap(), "none");
        assert_eq!(normalize_and_validate_sandbox_mode("  ").unwrap(), "none");
        assert_eq!(normalize_and_validate_sandbox_mode("NONE").unwrap(), "none");
        assert_eq!(
            normalize_and_validate_sandbox_mode("  LINUX-NS ").unwrap(),
            "linux-ns"
        );
        assert!(normalize_and_validate_sandbox_mode("invalid").is_err());

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "[worker]\nsandbox_mode = \" LINUX-NS \"\nbwrap_path = \"\"\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.worker.sandbox_mode, "linux-ns");
        assert!(toml_cfg.worker.bwrap_path.is_none());

        let mut vars = HashMap::new();
        vars.insert("SHARDC_COORDINATOR_REQUIRE_SANDBOXED_WORKERS", "true");
        vars.insert("SHARDC_WORKER_SANDBOX_MODE", "");
        vars.insert("SHARDC_WORKER_BWRAP_PATH", "/usr/local/bin/bwrap");
        vars.insert("SHARDC_WORKER_MAX_JOB_FSIZE_BYTES", "1048576");
        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.coordinator.require_sandboxed_workers, Some(true));
        assert!(env_cfg.coordinator.resolved_require_sandboxed_workers());
        assert_eq!(env_cfg.worker.sandbox_mode, "none");
        assert_eq!(
            env_cfg.worker.bwrap_path.as_deref(),
            Some(Path::new("/usr/local/bin/bwrap"))
        );
        assert_eq!(env_cfg.worker.max_job_fsize_bytes, 1_048_576);

        let bad_toml_path = dir.path().join("bad.toml");
        std::fs::write(&bad_toml_path, "[worker]\nsandbox_mode = \"docker\"\n").unwrap();
        assert!(Config::load_with_env(Some(&bad_toml_path), &|_| None).is_err());
        assert!(
            Config::load_with_env(None, &|k| {
                (k == "SHARDC_WORKER_SANDBOX_MODE").then(|| "invalid".to_string())
            })
            .is_err()
        );
    }

    #[test]
    fn microvm_sandbox_config_and_predicates() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(!default_cfg.coordinator.require_microvm_workers);

        assert_eq!(
            normalize_and_validate_sandbox_mode("  KVM-MICROVM ").unwrap(),
            SANDBOX_MODE_KVM_MICROVM
        );

        assert!(is_sandboxed_mode(SANDBOX_MODE_LINUX_NS));
        assert!(is_sandboxed_mode(SANDBOX_MODE_KVM_MICROVM));
        assert!(!is_sandboxed_mode(SANDBOX_MODE_NONE));
        assert!(!is_sandboxed_mode(""));
        assert!(!is_sandboxed_mode("other"));

        assert!(is_microvm_mode(SANDBOX_MODE_KVM_MICROVM));
        assert!(!is_microvm_mode(SANDBOX_MODE_LINUX_NS));
        assert!(!is_microvm_mode(SANDBOX_MODE_NONE));
        assert!(!is_microvm_mode(""));

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("microvm.toml");
        std::fs::write(
            &cfg_path,
            "[coordinator]\nrequire_microvm_workers = true\n[worker]\nsandbox_mode = \"  KVM-MICROVM \"\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(toml_cfg.coordinator.require_microvm_workers);
        assert_eq!(toml_cfg.worker.sandbox_mode, SANDBOX_MODE_KVM_MICROVM);

        let env_cfg = Config::load_with_env(None, &|k| match k {
            "SHARDC_COORDINATOR_REQUIRE_MICROVM_WORKERS" => Some("true".to_string()),
            "SHARDC_WORKER_SANDBOX_MODE" => Some("kvm-microvm".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_cfg.coordinator.require_microvm_workers);
        assert_eq!(env_cfg.worker.sandbox_mode, SANDBOX_MODE_KVM_MICROVM);
    }

    #[test]
    fn worker_seccomp_mode_defaults_to_enforce_and_validates_env_and_toml() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(default_cfg.worker.seccomp_mode, SECCOMP_MODE_ENFORCE);

        assert_eq!(normalize_and_validate_seccomp_mode("").unwrap(), "enforce");
        assert_eq!(normalize_and_validate_seccomp_mode("  ").unwrap(), "enforce");
        assert_eq!(
            normalize_and_validate_seccomp_mode(" ENFORCE ").unwrap(),
            "enforce"
        );
        assert_eq!(normalize_and_validate_seccomp_mode("OFF").unwrap(), "off");
        assert!(normalize_and_validate_seccomp_mode("permissive").is_err());

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(&cfg_path, "[worker]\nseccomp_mode = \" OFF \"\n").unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.worker.seccomp_mode, "off");

        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_WORKER_SECCOMP_MODE").then(|| "  ENFORCE ".to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.worker.seccomp_mode, "enforce");

        let env_empty_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_WORKER_SECCOMP_MODE").then(|| "".to_string())
        })
        .unwrap();
        assert_eq!(env_empty_cfg.worker.seccomp_mode, "enforce");

        let bad_toml_path = dir.path().join("bad_seccomp.toml");
        std::fs::write(&bad_toml_path, "[worker]\nseccomp_mode = \"audit\"\n").unwrap();
        assert!(Config::load_with_env(Some(&bad_toml_path), &|_| None).is_err());
        assert!(
            Config::load_with_env(None, &|k| {
                (k == "SHARDC_WORKER_SECCOMP_MODE").then(|| "permissive".to_string())
            })
            .is_err()
        );
    }

    #[test]
    fn cas_visibility_and_session_limit_config_defaults_env_and_validation() {
        let mut default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(
            default_cfg.coordinator.cas_public_reserved_bytes,
            DEFAULT_CAS_PUBLIC_RESERVED_BYTES
        );
        assert_eq!(
            default_cfg.coordinator.max_sessions_per_tenant,
            DEFAULT_MAX_SESSIONS_PER_TENANT
        );
        default_cfg.data_dir = Some(PathBuf::from("/var/lib/shardc"));
        assert_eq!(
            default_cfg.coordinator_cas_visibility_path(),
            PathBuf::from("/var/lib/shardc/coordinator/cas-visibility.db")
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "[coordinator]\ncas_public_reserved_bytes = 2048\nmax_sessions_per_tenant = 16\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.coordinator.cas_public_reserved_bytes, 2048);
        assert_eq!(toml_cfg.coordinator.max_sessions_per_tenant, 16);

        let mut vars = HashMap::new();
        vars.insert(
            "SHARDC_COORDINATOR_CAS_PUBLIC_RESERVED_BYTES",
            "4096",
        );
        vars.insert("SHARDC_COORDINATOR_MAX_SESSIONS_PER_TENANT", "8");
        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.coordinator.cas_public_reserved_bytes, 4096);
        assert_eq!(env_cfg.coordinator.max_sessions_per_tenant, 8);

        let zero_env_err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_COORDINATOR_MAX_SESSIONS_PER_TENANT").then(|| "0".to_string())
        })
        .unwrap_err();
        assert!(
            zero_env_err
                .to_string()
                .contains("coordinator.max_sessions_per_tenant must be >= 1"),
            "unexpected error: {zero_env_err:#}"
        );

        std::fs::write(
            &cfg_path,
            "[coordinator]\nmax_sessions_per_tenant = 0\n",
        )
        .unwrap();
        let zero_toml_err = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap_err();
        assert!(
            zero_toml_err
                .to_string()
                .contains("coordinator.max_sessions_per_tenant must be >= 1"),
            "unexpected error: {zero_toml_err:#}"
        );
    }

    #[test]
    fn resolved_config_dir_with_env_precedence() {
        let non_empty = Config::resolved_config_dir_with_env(&|k| {
            (k == "XDG_CONFIG_HOME").then(|| "/custom/xdg-cfg".to_string())
        });
        assert_eq!(
            non_empty,
            Some(PathBuf::from("/custom/xdg-cfg/shardc"))
        );

        let expected_fallback = dirs::config_dir().map(|d| d.join("shardc"));
        let empty = Config::resolved_config_dir_with_env(&|k| {
            (k == "XDG_CONFIG_HOME").then(String::new)
        });
        assert_eq!(empty, expected_fallback);

        let unset = Config::resolved_config_dir_with_env(&|_| None);
        assert_eq!(unset, expected_fallback);
    }

    #[cfg(unix)]
    #[test]
    fn daemon_socket_path_readonly_does_not_create_dirs() {
        use std::os::unix::fs::PermissionsExt;

        let uid = unsafe { libc::geteuid() };
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let tmp_base = tmp.path().join("tmp");
        std::fs::create_dir_all(&tmp_base).unwrap();

        let cfg = Config::default();
        let (xdg_sock, needs_check) = cfg
            .daemon_socket_path_readonly_with_env(Some(&xdg), &tmp_base)
            .unwrap();
        assert!(needs_check);
        assert_eq!(xdg_sock, xdg.join("shardc/daemon.sock"));
        assert!(!xdg.join("shardc").exists());
        assert!(!Config::inspect_private_dir_0700(&xdg.join("shardc")).unwrap());

        let (tmp_sock, needs_check) = cfg
            .daemon_socket_path_readonly_with_env(None, &tmp_base)
            .unwrap();
        assert!(needs_check);
        let expected_tmp_dir = tmp_base.join(format!("shardc-{uid}"));
        assert_eq!(tmp_sock, expected_tmp_dir.join("daemon.sock"));
        assert!(!expected_tmp_dir.exists());
        assert!(!Config::inspect_private_dir_0700(&expected_tmp_dir).unwrap());

        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&expected_tmp_dir)
            .unwrap();
        assert!(Config::inspect_private_dir_0700(&expected_tmp_dir).unwrap());

        std::fs::set_permissions(&expected_tmp_dir, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(Config::inspect_private_dir_0700(&expected_tmp_dir).is_err());

        let mut explicit_cfg = Config::default();
        let custom_parent = tmp.path().join("custom-nonexistent");
        let custom_sock = custom_parent.join("my.sock");
        explicit_cfg.client.daemon_socket = Some(custom_sock.clone());
        let (resolved_custom, needs_check) = explicit_cfg
            .daemon_socket_path_readonly_with_env(Some(&xdg), &tmp_base)
            .unwrap();
        assert!(!needs_check);
        assert_eq!(resolved_custom, custom_sock);
        assert!(!custom_parent.exists());
    }

    #[test]
    fn m9d_quota_and_metrics_config_defaults_env_and_validation() {
        let mut default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(DEFAULT_MAX_QUEUED_JOBS_PER_TENANT, 512);
        assert_eq!(
            default_cfg.coordinator.max_queued_jobs_per_tenant,
            DEFAULT_MAX_QUEUED_JOBS_PER_TENANT
        );
        assert_eq!(
            default_cfg.coordinator.max_estimated_duration_ms,
            DEFAULT_MAX_ESTIMATED_DURATION_MS
        );
        assert_eq!(
            default_cfg.coordinator.max_private_ac_entries_per_tenant,
            DEFAULT_MAX_PRIVATE_AC_ENTRIES_PER_TENANT
        );
        assert_eq!(
            default_cfg.coordinator.crates_io_max_concurrent_per_tenant,
            DEFAULT_CRATES_IO_MAX_CONCURRENT_PER_TENANT
        );
        assert_eq!(
            default_cfg.coordinator.crates_io_max_fetches_per_min_per_tenant,
            DEFAULT_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT
        );
        assert!(default_cfg.coordinator.metrics_listen_addr.is_none());

        default_cfg.data_dir = Some(PathBuf::from("/var/lib/shardc"));
        assert_eq!(
            default_cfg.coordinator_usage_db_path(),
            PathBuf::from("/var/lib/shardc/coordinator/usage.db")
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "[coordinator]\n\
             max_queued_jobs_per_tenant = 64\n\
             max_estimated_duration_ms = 300000\n\
             max_private_ac_entries_per_tenant = 0\n\
             crates_io_max_concurrent_per_tenant = 2\n\
             crates_io_max_fetches_per_min_per_tenant = 30\n\
             metrics_listen_addr = \"  127.0.0.1:9100  \"\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.coordinator.max_queued_jobs_per_tenant, 64);
        assert_eq!(toml_cfg.coordinator.max_estimated_duration_ms, 300_000);
        assert_eq!(toml_cfg.coordinator.max_private_ac_entries_per_tenant, 0);
        assert_eq!(toml_cfg.coordinator.crates_io_max_concurrent_per_tenant, 2);
        assert_eq!(
            toml_cfg.coordinator.crates_io_max_fetches_per_min_per_tenant,
            30
        );
        assert_eq!(
            toml_cfg.coordinator.metrics_listen_addr.as_deref(),
            Some("127.0.0.1:9100")
        );

        let mut vars = HashMap::new();
        vars.insert("SHARDC_COORDINATOR_MAX_QUEUED_JOBS_PER_TENANT", "256");
        vars.insert("SHARDC_COORDINATOR_MAX_ESTIMATED_DURATION_MS", "90000");
        vars.insert(
            "SHARDC_COORDINATOR_MAX_PRIVATE_AC_ENTRIES_PER_TENANT",
            "12345",
        );
        vars.insert(
            "SHARDC_COORDINATOR_CRATES_IO_MAX_CONCURRENT_PER_TENANT",
            "8",
        );
        vars.insert(
            "SHARDC_COORDINATOR_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT",
            "240",
        );
        vars.insert("SHARDC_COORDINATOR_METRICS_LISTEN", " 0.0.0.0:9095 ");
        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.coordinator.max_queued_jobs_per_tenant, 256);
        assert_eq!(env_cfg.coordinator.max_estimated_duration_ms, 90_000);
        assert_eq!(
            env_cfg.coordinator.max_private_ac_entries_per_tenant,
            12_345
        );
        assert_eq!(env_cfg.coordinator.crates_io_max_concurrent_per_tenant, 8);
        assert_eq!(
            env_cfg.coordinator.crates_io_max_fetches_per_min_per_tenant,
            240
        );
        assert_eq!(
            env_cfg.coordinator.metrics_listen_addr.as_deref(),
            Some("0.0.0.0:9095")
        );

        // Empty or whitespace metrics_listen_addr normalizes to None in both TOML and env.
        std::fs::write(&cfg_path, "[coordinator]\nmetrics_listen_addr = \"   \"\n").unwrap();
        let empty_metrics = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(empty_metrics.coordinator.metrics_listen_addr.is_none());
        let ws_env_metrics = Config::load_with_env(None, &|k| {
            (k == "SHARDC_COORDINATOR_METRICS_LISTEN").then(|| "  ".to_string())
        })
        .unwrap();
        assert!(ws_env_metrics.coordinator.metrics_listen_addr.is_none());

        // Invalid SocketAddr fails in both TOML and env.
        std::fs::write(&cfg_path, "[coordinator]\nmetrics_listen_addr = \"not-a-sock\"\n").unwrap();
        assert!(Config::load_with_env(Some(&cfg_path), &|_| None).is_err());
        assert!(
            Config::load_with_env(None, &|k| {
                (k == "SHARDC_COORDINATOR_METRICS_LISTEN").then(|| "bad:addr".to_string())
            })
            .is_err()
        );

        // Bounds checks on both TOML and env.
        for (env_key, bad_val, expected_msg) in [
            (
                "SHARDC_COORDINATOR_MAX_QUEUED_JOBS_PER_TENANT",
                "0",
                "max_queued_jobs_per_tenant must be >= 1",
            ),
            (
                "SHARDC_COORDINATOR_MAX_ESTIMATED_DURATION_MS",
                "999",
                "max_estimated_duration_ms must be >= 1000",
            ),
            (
                "SHARDC_COORDINATOR_CRATES_IO_MAX_CONCURRENT_PER_TENANT",
                "0",
                "crates_io_max_concurrent_per_tenant must be >= 1",
            ),
            (
                "SHARDC_COORDINATOR_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT",
                "0",
                "crates_io_max_fetches_per_min_per_tenant must be >= 1",
            ),
        ] {
            let err =
                Config::load_with_env(None, &|k| (k == env_key).then(|| bad_val.to_string()))
                    .unwrap_err();
            assert!(
                err.to_string().contains(expected_msg),
                "unexpected error for {env_key}: {err:#}"
            );
        }

        std::fs::write(&cfg_path, "[coordinator]\nmax_estimated_duration_ms = 500\n").unwrap();
        let toml_err = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap_err();
        assert!(
            toml_err
                .to_string()
                .contains("max_estimated_duration_ms must be >= 1000")
        );
    }

    #[test]
    fn upload_build_telemetry_default_and_env_override() {
        assert!(Config::default().client.upload_build_telemetry);
        let mut default_loaded = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_loaded.client.upload_build_telemetry);

        default_loaded.data_dir = Some(PathBuf::from("/var/lib/shardc"));
        assert_eq!(
            default_loaded.coordinator_builds_db_path(),
            PathBuf::from("/var/lib/shardc/coordinator/builds.db")
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(&cfg_path, "[client]\nupload_build_telemetry = false\n").unwrap();

        let toml_false = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(!toml_false.client.upload_build_telemetry);

        let env_one = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_TELEMETRY").then(|| "1".to_string())
        })
        .unwrap();
        assert!(env_one.client.upload_build_telemetry);

        let env_zero = Config::load_with_env(None, &|k| {
            (k == "SHARDC_TELEMETRY").then(|| "0".to_string())
        })
        .unwrap();
        assert!(!env_zero.client.upload_build_telemetry);

        let err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_TELEMETRY").then(|| "maybe".to_string())
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("SHARDC_TELEMETRY"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn cargo_shim_defaults_to_none_and_parses_toml_and_env() {
        assert_eq!(Config::default().client.cargo_shim, None);
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let xdg_str = xdg.to_string_lossy().to_string();

        let default_loaded = Config::load_with_env(None, &|k| {
            (k == "XDG_CONFIG_HOME").then(|| xdg_str.clone())
        })
        .unwrap();
        assert_eq!(default_loaded.client.cargo_shim, None);

        let cfg_path = tmp.path().join("config.toml");
        std::fs::write(&cfg_path, "[client]\ncargo_shim = false\n").unwrap();
        let toml_false = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_false.client.cargo_shim, Some(false));

        std::fs::write(&cfg_path, "[client]\ncargo_shim = true\n").unwrap();
        let toml_true = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_true.client.cargo_shim, Some(true));

        for (raw, expected) in [("0", false), ("false", false), ("1", true), ("true", true)] {
            let loaded = Config::load_with_env(Some(&cfg_path), &|k| {
                (k == "SHARDC_CARGO_SHIM").then(|| raw.to_string())
            })
            .unwrap();
            assert_eq!(loaded.client.cargo_shim, Some(expected), "raw={raw}");
        }

        // Empty/whitespace env value leaves config untouched.
        let untouched = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_CARGO_SHIM").then(|| "   ".to_string())
        })
        .unwrap();
        assert_eq!(untouched.client.cargo_shim, Some(true));

        let err = Config::load_with_env(None, &|k| match k {
            "XDG_CONFIG_HOME" => Some(xdg_str.clone()),
            "SHARDC_CARGO_SHIM" => Some("maybe".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("SHARDC_CARGO_SHIM"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn resolved_shim_dir_prefers_env_then_home() {
        let from_env = Config::resolved_shim_dir_with_env(&|k| match k {
            "SHARDC_SHIM_DIR" => Some("/custom/shims".to_string()),
            "HOME" => Some("/home/alice".to_string()),
            _ => None,
        });
        assert_eq!(from_env, Some(PathBuf::from("/custom/shims")));

        let empty_env_falls_back = Config::resolved_shim_dir_with_env(&|k| match k {
            "SHARDC_SHIM_DIR" => Some(String::new()),
            "HOME" => Some("/home/alice".to_string()),
            _ => None,
        });
        assert_eq!(
            empty_env_falls_back,
            Some(PathBuf::from("/home/alice/.shardc/shims"))
        );

        let neither = Config::resolved_shim_dir_with_env(&|_| None);
        assert_eq!(neither, None);

        let empty_home = Config::resolved_shim_dir_with_env(&|k| {
            (k == "HOME").then(String::new)
        });
        assert_eq!(empty_home, None);
    }

    #[test]
    fn resolved_shim_dir_falls_back_to_userprofile_when_home_unset() {
        let from_userprofile = Config::resolved_shim_dir_with_env(&|k| match k {
            "USERPROFILE" => Some(r"C:\Users\alice".to_string()),
            _ => None,
        });
        assert_eq!(
            from_userprofile,
            Some(PathBuf::from(r"C:\Users\alice").join(".shardc").join("shims"))
        );

        let empty_home_uses_userprofile = Config::resolved_shim_dir_with_env(&|k| match k {
            "HOME" => Some(String::new()),
            "USERPROFILE" => Some(r"C:\Users\alice".to_string()),
            _ => None,
        });
        assert_eq!(
            empty_home_uses_userprofile,
            Some(PathBuf::from(r"C:\Users\alice").join(".shardc").join("shims"))
        );

        let empty_both = Config::resolved_shim_dir_with_env(&|k| match k {
            "HOME" | "USERPROFILE" => Some(String::new()),
            _ => None,
        });
        assert_eq!(empty_both, None);
    }

    #[test]
    fn cpu_slots_and_cgroup_config_defaults_env_and_validation() {
        assert_eq!(DEFAULT_MAX_CPU_SLOTS_PER_JOB, 48);
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(
            default_cfg.coordinator.max_cpu_slots_per_job,
            DEFAULT_MAX_CPU_SLOTS_PER_JOB
        );
        assert_eq!(default_cfg.worker.cgroup_cpu_mode, CGROUP_CPU_MODE_AUTO);
        assert!(default_cfg.worker.cgroup_root.is_none());

        assert_eq!(
            normalize_and_validate_cgroup_cpu_mode("").unwrap(),
            CGROUP_CPU_MODE_AUTO
        );
        assert_eq!(
            normalize_and_validate_cgroup_cpu_mode("  AUTO ").unwrap(),
            CGROUP_CPU_MODE_AUTO
        );
        assert_eq!(
            normalize_and_validate_cgroup_cpu_mode(" Required ").unwrap(),
            CGROUP_CPU_MODE_REQUIRED
        );
        assert_eq!(
            normalize_and_validate_cgroup_cpu_mode("OFF").unwrap(),
            CGROUP_CPU_MODE_OFF
        );
        assert!(normalize_and_validate_cgroup_cpu_mode("strict").is_err());

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "[coordinator]\nmax_cpu_slots_per_job = 24\n[worker]\ncgroup_cpu_mode = \" REQUIRED \"\ncgroup_root = \"/sys/fs/cgroup/shardc\"\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.coordinator.max_cpu_slots_per_job, 24);
        assert_eq!(toml_cfg.worker.cgroup_cpu_mode, CGROUP_CPU_MODE_REQUIRED);
        assert_eq!(
            toml_cfg.worker.cgroup_root.as_deref(),
            Some(Path::new("/sys/fs/cgroup/shardc"))
        );

        let empty_root_toml = dir.path().join("empty_root.toml");
        std::fs::write(&empty_root_toml, "[worker]\ncgroup_root = \"\"\n").unwrap();
        let empty_root_cfg = Config::load_with_env(Some(&empty_root_toml), &|_| None).unwrap();
        assert!(empty_root_cfg.worker.cgroup_root.is_none());

        // Empty SHARDC_WORKER_CGROUP_ROOT explicitly clears TOML cgroup_root.
        let mut vars = HashMap::new();
        vars.insert("SHARDC_COORDINATOR_MAX_CPU_SLOTS_PER_JOB", "64");
        vars.insert("SHARDC_WORKER_CGROUP_CPU_MODE", "off");
        vars.insert("SHARDC_WORKER_CGROUP_ROOT", "");
        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.coordinator.max_cpu_slots_per_job, 64);
        assert_eq!(env_cfg.worker.cgroup_cpu_mode, CGROUP_CPU_MODE_OFF);
        assert!(env_cfg.worker.cgroup_root.is_none());

        vars.insert("SHARDC_WORKER_CGROUP_ROOT", "/sys/fs/cgroup/override");
        let env_cfg2 = Config::load_with_env(Some(&cfg_path), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(
            env_cfg2.worker.cgroup_root.as_deref(),
            Some(Path::new("/sys/fs/cgroup/override"))
        );

        for invalid_slots in ["0", "65"] {
            assert!(
                Config::load_with_env(None, &|k| {
                    (k == "SHARDC_COORDINATOR_MAX_CPU_SLOTS_PER_JOB")
                        .then(|| invalid_slots.to_string())
                })
                .is_err(),
                "expected error for max_cpu_slots_per_job={invalid_slots}"
            );
        }
        assert!(
            Config::load_with_env(None, &|k| {
                (k == "SHARDC_WORKER_CGROUP_CPU_MODE").then(|| "bogus".to_string())
            })
            .is_err()
        );
    }

    #[test]
    fn worker_cgroup_memory_and_pids_config_defaults_toml_env_and_validation() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(
            default_cfg.worker.job_memory_base_bytes,
            DEFAULT_JOB_MEMORY_BASE_BYTES
        );
        assert_eq!(
            default_cfg.worker.job_memory_per_slot_bytes,
            DEFAULT_JOB_MEMORY_PER_SLOT_BYTES
        );
        assert_eq!(
            default_cfg.worker.max_job_memory_bytes,
            DEFAULT_MAX_JOB_MEMORY_BYTES
        );
        assert_eq!(
            default_cfg.worker.bitcode_job_memory_bytes,
            DEFAULT_BITCODE_JOB_MEMORY_BYTES
        );
        assert_eq!(
            default_cfg.worker.jobs_memory_max_fraction,
            DEFAULT_JOBS_MEMORY_MAX_FRACTION
        );
        assert_eq!(default_cfg.worker.job_pids_base, DEFAULT_JOB_PIDS_BASE);
        assert_eq!(
            default_cfg.worker.job_pids_per_slot,
            DEFAULT_JOB_PIDS_PER_SLOT
        );
        assert_eq!(default_cfg.worker.max_job_pids, DEFAULT_MAX_JOB_PIDS);
        assert_eq!(default_cfg.worker.bitcode_job_pids, DEFAULT_BITCODE_JOB_PIDS);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("cgroup_mem_pids.toml");
        std::fs::write(
            &cfg_path,
            "[worker]\n\
             job_memory_base_bytes = 1073741824\n\
             job_memory_per_slot_bytes = 536870912\n\
             max_job_memory_bytes = 8589934592\n\
             bitcode_job_memory_bytes = 1073741824\n\
             jobs_memory_max_fraction = 0.75\n\
             job_pids_base = 32\n\
             job_pids_per_slot = 8\n\
             max_job_pids = 256\n\
             bitcode_job_pids = 48\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.worker.job_memory_base_bytes, 1_073_741_824);
        assert_eq!(toml_cfg.worker.job_memory_per_slot_bytes, 536_870_912);
        assert_eq!(toml_cfg.worker.max_job_memory_bytes, 8_589_934_592);
        assert_eq!(toml_cfg.worker.bitcode_job_memory_bytes, 1_073_741_824);
        assert_eq!(toml_cfg.worker.jobs_memory_max_fraction, 0.75);
        assert_eq!(toml_cfg.worker.job_pids_base, 32);
        assert_eq!(toml_cfg.worker.job_pids_per_slot, 8);
        assert_eq!(toml_cfg.worker.max_job_pids, 256);
        assert_eq!(toml_cfg.worker.bitcode_job_pids, 48);

        let mut vars = HashMap::new();
        vars.insert("SHARDC_WORKER_JOB_MEMORY_BASE_BYTES", "536870912");
        vars.insert("SHARDC_WORKER_JOB_MEMORY_PER_SLOT_BYTES", "268435456");
        vars.insert("SHARDC_WORKER_MAX_JOB_MEMORY_BYTES", "4294967296");
        vars.insert("SHARDC_WORKER_BITCODE_JOB_MEMORY_BYTES", "536870912");
        vars.insert("SHARDC_WORKER_JOBS_MEMORY_MAX_FRACTION", "0.60");
        vars.insert("SHARDC_WORKER_JOB_PIDS_BASE", "40");
        vars.insert("SHARDC_WORKER_JOB_PIDS_PER_SLOT", "12");
        vars.insert("SHARDC_WORKER_MAX_JOB_PIDS", "192");
        vars.insert("SHARDC_WORKER_BITCODE_JOB_PIDS", "32");
        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.worker.job_memory_base_bytes, 536_870_912);
        assert_eq!(env_cfg.worker.job_memory_per_slot_bytes, 268_435_456);
        assert_eq!(env_cfg.worker.max_job_memory_bytes, 4_294_967_296);
        assert_eq!(env_cfg.worker.bitcode_job_memory_bytes, 536_870_912);
        assert_eq!(env_cfg.worker.jobs_memory_max_fraction, 0.60);
        assert_eq!(env_cfg.worker.job_pids_base, 40);
        assert_eq!(env_cfg.worker.job_pids_per_slot, 12);
        assert_eq!(env_cfg.worker.max_job_pids, 192);
        assert_eq!(env_cfg.worker.bitcode_job_pids, 32);

        // 0 / 0.0 explicitly disables each limit.
        let mut disable_vars = HashMap::new();
        disable_vars.insert("SHARDC_WORKER_MAX_JOB_MEMORY_BYTES", "0");
        disable_vars.insert("SHARDC_WORKER_BITCODE_JOB_MEMORY_BYTES", "0");
        disable_vars.insert("SHARDC_WORKER_JOBS_MEMORY_MAX_FRACTION", "0.0");
        disable_vars.insert("SHARDC_WORKER_MAX_JOB_PIDS", "0");
        disable_vars.insert("SHARDC_WORKER_BITCODE_JOB_PIDS", "0");
        let disabled_cfg = Config::load_with_env(None, &|k| {
            disable_vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(disabled_cfg.worker.max_job_memory_bytes, 0);
        assert_eq!(disabled_cfg.worker.bitcode_job_memory_bytes, 0);
        assert_eq!(disabled_cfg.worker.jobs_memory_max_fraction, 0.0);
        assert_eq!(disabled_cfg.worker.max_job_pids, 0);
        assert_eq!(disabled_cfg.worker.bitcode_job_pids, 0);

        // Invalid bounds must be rejected.
        assert!(
            Config::load_with_env(None, &|k| {
                (k == "SHARDC_WORKER_MAX_JOB_MEMORY_BYTES").then(|| "1024".to_string())
            })
            .is_err()
        );
        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_WORKER_JOB_MEMORY_BASE_BYTES" => Some("1024".to_string()),
                "SHARDC_WORKER_JOB_MEMORY_PER_SLOT_BYTES" => Some("0".to_string()),
                _ => None,
            })
            .is_err()
        );
        assert!(
            Config::load_with_env(None, &|k| {
                (k == "SHARDC_WORKER_BITCODE_JOB_MEMORY_BYTES").then(|| "1024".to_string())
            })
            .is_err()
        );
        for bad_frac in ["-0.1", "0.05", "0.99", "NaN"] {
            assert!(
                Config::load_with_env(None, &|k| {
                    (k == "SHARDC_WORKER_JOBS_MEMORY_MAX_FRACTION")
                        .then(|| bad_frac.to_string())
                })
                .is_err(),
                "expected error for jobs_memory_max_fraction={bad_frac}"
            );
        }
        assert!(
            Config::load_with_env(None, &|k| {
                (k == "SHARDC_WORKER_MAX_JOB_PIDS").then(|| "4".to_string())
            })
            .is_err()
        );
        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_WORKER_JOB_PIDS_BASE" => Some("1".to_string()),
                "SHARDC_WORKER_JOB_PIDS_PER_SLOT" => Some("0".to_string()),
                _ => None,
            })
            .is_err()
        );
        assert!(
            Config::load_with_env(None, &|k| {
                (k == "SHARDC_WORKER_BITCODE_JOB_PIDS").then(|| "3".to_string())
            })
            .is_err()
        );
    }

    #[test]
    fn config_loads_remote_c_compiles_and_worker_clang_path_from_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.remote_c_compiles);
        assert!(default_cfg.worker.clang_path.is_none());

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("remote_clang.toml");
        std::fs::write(
            &cfg_path,
            "[client]\n\
             remote_c_compiles = false\n\
             [worker]\n\
             clang_path = \"/usr/bin/clang-19\"\n",
        )
        .unwrap();

        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(!toml_cfg.client.remote_c_compiles);
        assert_eq!(
            toml_cfg.worker.clang_path.as_deref(),
            Some(Path::new("/usr/bin/clang-19"))
        );

        let mut vars = HashMap::new();
        vars.insert("SHARDC_CLIENT_REMOTE_C_COMPILES", "true");
        vars.insert("SHARDC_WORKER_CLANG_PATH", "/opt/llvm-21/bin/clang");
        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert!(env_cfg.client.remote_c_compiles);
        assert_eq!(
            env_cfg.worker.clang_path.as_deref(),
            Some(Path::new("/opt/llvm-21/bin/clang"))
        );

        let mut disable_vars = HashMap::new();
        disable_vars.insert("SHARDC_CLIENT_REMOTE_C_COMPILES", "0");
        disable_vars.insert("SHARDC_WORKER_CLANG_PATH", "");
        let env_cfg2 = Config::load_with_env(None, &|k| {
            disable_vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert!(!env_cfg2.client.remote_c_compiles);
        assert!(env_cfg2.worker.clang_path.is_none());
    }

    #[test]
    fn config_loads_worker_dsymutil_and_llvm_ar_paths_from_toml_and_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.worker.dsymutil_path.is_none());
        assert!(default_cfg.worker.llvm_ar_path.is_none());

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("darwin_tools.toml");
        std::fs::write(
            &cfg_path,
            "[worker]\n\
             dsymutil_path = \"/usr/bin/dsymutil-19\"\n\
             llvm_ar_path = \"/usr/bin/llvm-ar-19\"\n",
        )
        .unwrap();

        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(
            toml_cfg.worker.dsymutil_path.as_deref(),
            Some(Path::new("/usr/bin/dsymutil-19"))
        );
        assert_eq!(
            toml_cfg.worker.llvm_ar_path.as_deref(),
            Some(Path::new("/usr/bin/llvm-ar-19"))
        );

        let mut vars = HashMap::new();
        vars.insert("SHARDC_WORKER_DSYMUTIL_PATH", "/opt/llvm-21/bin/dsymutil");
        vars.insert("SHARDC_WORKER_LLVM_AR_PATH", "/opt/llvm-21/bin/llvm-ar");
        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(
            env_cfg.worker.dsymutil_path.as_deref(),
            Some(Path::new("/opt/llvm-21/bin/dsymutil"))
        );
        assert_eq!(
            env_cfg.worker.llvm_ar_path.as_deref(),
            Some(Path::new("/opt/llvm-21/bin/llvm-ar"))
        );

        let empty_cfg_path = dir.path().join("darwin_tools_empty.toml");
        std::fs::write(
            &empty_cfg_path,
            "[worker]\n\
             dsymutil_path = \"\"\n\
             llvm_ar_path = \"\"\n",
        )
        .unwrap();
        let mut empty_vars = HashMap::new();
        empty_vars.insert("SHARDC_WORKER_DSYMUTIL_PATH", "");
        empty_vars.insert("SHARDC_WORKER_LLVM_AR_PATH", "");
        let env_cfg2 = Config::load_with_env(Some(&empty_cfg_path), &|k| {
            empty_vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert!(env_cfg2.worker.dsymutil_path.is_none());
        assert!(env_cfg2.worker.llvm_ar_path.is_none());
    }

    #[test]
    fn config_m11a_defaults_toml_env_and_validation() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(default_cfg.coordinator.advertised_burst_cores, 0);
        assert_eq!(default_cfg.worker.job_timeout_secs, 1200);
        assert_eq!(default_cfg.worker.drain_timeout_secs, 110);
        assert!(!default_cfg.worker.imds_spot_monitor);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m11a.toml");
        std::fs::write(
            &cfg_path,
            "[coordinator]\n\
             advertised_burst_cores = 64\n\
             [worker]\n\
             drain_timeout_secs = 90\n\
             imds_spot_monitor = true\n",
        )
        .unwrap();

        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.coordinator.advertised_burst_cores, 64);
        assert_eq!(toml_cfg.worker.drain_timeout_secs, 90);
        assert!(toml_cfg.worker.imds_spot_monitor);

        let mut vars = HashMap::new();
        vars.insert("SHARDC_COORDINATOR_ADVERTISED_BURST_CORES", "128");
        vars.insert("SHARDC_WORKER_JOB_TIMEOUT_SECS", "1800");
        vars.insert("SHARDC_WORKER_DRAIN_TIMEOUT_SECS", "45");
        vars.insert("SHARDC_WORKER_IMDS_SPOT_MONITOR", "false");
        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.coordinator.advertised_burst_cores, 128);
        assert_eq!(env_cfg.worker.job_timeout_secs, 1800);
        assert_eq!(env_cfg.worker.drain_timeout_secs, 45);
        assert!(!env_cfg.worker.imds_spot_monitor);

        for bad_job_timeout in ["0", "7201"] {
            let err = Config::load_with_env(None, &|k| {
                (k == "SHARDC_WORKER_JOB_TIMEOUT_SECS").then(|| bad_job_timeout.to_string())
            })
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains("worker.job_timeout_secs must be in 1..=7200"),
                "unexpected error for job_timeout_secs={bad_job_timeout}: {err}"
            );
        }

        for bad_timeout in ["0", "3601"] {
            let err = Config::load_with_env(None, &|k| {
                (k == "SHARDC_WORKER_DRAIN_TIMEOUT_SECS").then(|| bad_timeout.to_string())
            })
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains("worker.drain_timeout_secs must be in 1..=3600"),
                "unexpected error for drain_timeout_secs={bad_timeout}: {err}"
            );
        }
    }

    #[test]
    fn config_m11c_s3_defaults_env_validation_and_redacted_secret() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.coordinator.s3_bucket.is_none());
        assert_eq!(default_cfg.coordinator.s3_region, "us-east-1");
        assert!(default_cfg.coordinator.s3_endpoint_url.is_none());
        assert_eq!(default_cfg.coordinator.s3_prefix, "cas/");
        assert_eq!(
            default_cfg.coordinator.s3_tier_threshold_bytes,
            DEFAULT_S3_TIER_THRESHOLD_BYTES
        );
        assert_eq!(
            default_cfg.coordinator.s3_presign_ttl_secs,
            DEFAULT_S3_PRESIGN_TTL_SECS
        );
        assert!(default_cfg.coordinator.s3_access_key_id.is_none());
        assert!(default_cfg.coordinator.s3_secret_access_key.is_none());
        assert!(default_cfg.coordinator.s3_session_token.is_none());
        assert!(
            default_cfg
                .coordinator_s3_index_path()
                .ends_with("coordinator/s3_cas_index.db")
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m11c.toml");
        std::fs::write(
            &cfg_path,
            "[coordinator]\n\
             s3_bucket = \"  my-cas-bucket  \"\n\
             s3_region = \"eu-west-1\"\n\
             s3_endpoint_url = \"  http://127.0.0.1:9000/  \"\n\
             s3_prefix = \"team-a/\"\n\
             s3_tier_threshold_bytes = 262144\n\
             s3_presign_ttl_secs = 120\n\
             s3_access_key_id = \"  AKIA_FROM_TOML  \"\n\
             s3_secret_access_key = \"ignored-in-toml\"\n",
        )
        .unwrap();

        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(
            toml_cfg.coordinator.s3_bucket.as_deref(),
            Some("my-cas-bucket")
        );
        assert_eq!(toml_cfg.coordinator.s3_region, "eu-west-1");
        assert_eq!(
            toml_cfg.coordinator.s3_endpoint_url.as_deref(),
            Some("http://127.0.0.1:9000/")
        );
        assert_eq!(toml_cfg.coordinator.s3_prefix, "team-a/");
        assert_eq!(toml_cfg.coordinator.s3_tier_threshold_bytes, 262_144);
        assert_eq!(toml_cfg.coordinator.s3_presign_ttl_secs, 120);
        assert_eq!(
            toml_cfg.coordinator.s3_access_key_id.as_deref(),
            Some("AKIA_FROM_TOML")
        );
        // Secret access key is #[serde(skip)] so TOML must not populate it.
        assert!(toml_cfg.coordinator.s3_secret_access_key.is_none());

        // AWS_* fallback + SHARDC_* override + redacted Debug.
        let mut aws_vars = HashMap::new();
        aws_vars.insert("AWS_ACCESS_KEY_ID", "AKIA_AWS_FALLBACK");
        aws_vars.insert("AWS_SECRET_ACCESS_KEY", "super-secret-aws-key");
        aws_vars.insert("AWS_SESSION_TOKEN", "aws-session-tok-123");
        let aws_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            aws_vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(
            aws_cfg.coordinator.s3_access_key_id.as_deref(),
            Some("AKIA_AWS_FALLBACK")
        );
        assert_eq!(
            aws_cfg
                .coordinator
                .s3_secret_access_key
                .as_ref()
                .map(|s| s.as_str()),
            Some("super-secret-aws-key")
        );
        assert_eq!(
            aws_cfg
                .coordinator
                .s3_session_token
                .as_ref()
                .map(|s| s.as_str()),
            Some("aws-session-tok-123")
        );
        let dbg = format!("{:?}", aws_cfg.coordinator);
        assert!(!dbg.contains("super-secret-aws-key"));
        assert!(!dbg.contains("aws-session-tok-123"));
        assert!(dbg.contains("AuthTokenSecret(<redacted>)"));

        // SHARDC_COORDINATOR_S3_* overrides AWS_* and empty/whitespace values normalize to None.
        let mut override_vars = HashMap::new();
        override_vars.insert("SHARDC_COORDINATOR_S3_BUCKET", "   ");
        override_vars.insert("SHARDC_COORDINATOR_S3_ENDPOINT_URL", " ");
        override_vars.insert("SHARDC_COORDINATOR_S3_ACCESS_KEY_ID", "AKIA_SHARDC");
        override_vars.insert("AWS_ACCESS_KEY_ID", "AKIA_AWS_FALLBACK");
        override_vars.insert("SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY", "   ");
        override_vars.insert("AWS_SECRET_ACCESS_KEY", "fallback-secret");
        let ov_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            override_vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert!(ov_cfg.coordinator.s3_bucket.is_none());
        assert!(ov_cfg.coordinator.s3_endpoint_url.is_none());
        assert_eq!(
            ov_cfg.coordinator.s3_access_key_id.as_deref(),
            Some("AKIA_SHARDC")
        );
        assert_eq!(
            ov_cfg
                .coordinator
                .s3_secret_access_key
                .as_ref()
                .map(|s| s.as_str()),
            Some("fallback-secret")
        );

        // TTL bounds always validated.
        for bad_ttl in ["29", "3601"] {
            let err = Config::load_with_env(None, &|k| {
                (k == "SHARDC_COORDINATOR_S3_PRESIGN_TTL_SECS").then(|| bad_ttl.to_string())
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("s3_presign_ttl_secs"),
                "unexpected error for ttl={bad_ttl}: {err}"
            );
        }

        // Invalid bucket/region/endpoint rejected when s3_bucket is set.
        for bad_bucket in ["bad/bucket", "bad?bucket", "bad@bucket", "bad bucket"] {
            let err = Config::load_with_env(None, &|k| {
                (k == "SHARDC_COORDINATOR_S3_BUCKET").then(|| bad_bucket.to_string())
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("s3_bucket"),
                "unexpected error for bucket={bad_bucket:?}: {err}"
            );
        }

        let bad_region_err = Config::load_with_env(None, &|k| match k {
            "SHARDC_COORDINATOR_S3_BUCKET" => Some("valid-bucket".to_string()),
            "SHARDC_COORDINATOR_S3_REGION" => Some("   ".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(bad_region_err.to_string().contains("s3_region"));

        for bad_ep in [
            "ftp://s3.local:9000",
            "http://user:pass@s3.local:9000",
            "http://s3.local:9000?foo=bar",
            "http://s3.local:9000#frag",
            "not-a-url",
        ] {
            let err = Config::load_with_env(None, &|k| match k {
                "SHARDC_COORDINATOR_S3_BUCKET" => Some("valid-bucket".to_string()),
                "SHARDC_COORDINATOR_S3_ENDPOINT_URL" => Some(bad_ep.to_string()),
                _ => None,
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("s3_endpoint_url"),
                "unexpected error for endpoint={bad_ep:?}: {err}"
            );
        }
    }

    #[test]
    fn config_m11d_tenant_auto_install_max_per_day_default_and_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(
            default_cfg.coordinator.tenant_auto_install_max_per_day,
            DEFAULT_TENANT_AUTO_INSTALL_MAX_PER_DAY
        );
        assert_eq!(default_cfg.coordinator.tenant_auto_install_max_per_day, 5);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m11d.toml");
        std::fs::write(
            &cfg_path,
            "[coordinator]\n\
             tenant_auto_install_max_per_day = 10\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.coordinator.tenant_auto_install_max_per_day, 10);

        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_COORDINATOR_TENANT_AUTO_INSTALL_MAX_PER_DAY").then(|| "0".to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.coordinator.tenant_auto_install_max_per_day, 0);

        let err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_COORDINATOR_TENANT_AUTO_INSTALL_MAX_PER_DAY")
                .then(|| "not-a-num".to_string())
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("SHARDC_COORDINATOR_TENANT_AUTO_INSTALL_MAX_PER_DAY"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn config_m11d_worker_max_auto_installed_toolchains_default_and_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(
            default_cfg.worker.max_auto_installed_toolchains,
            DEFAULT_MAX_AUTO_INSTALLED_TOOLCHAINS
        );
        assert_eq!(default_cfg.worker.max_auto_installed_toolchains, 12);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m11d_worker.toml");
        std::fs::write(
            &cfg_path,
            "[worker]\n\
             max_auto_installed_toolchains = 20\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.worker.max_auto_installed_toolchains, 20);

        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_WORKER_MAX_AUTO_INSTALLED_TOOLCHAINS").then(|| "0".to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.worker.max_auto_installed_toolchains, 0);

        let err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_WORKER_MAX_AUTO_INSTALLED_TOOLCHAINS")
                .then(|| "not-a-num".to_string())
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("SHARDC_WORKER_MAX_AUTO_INSTALLED_TOOLCHAINS"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn config_loads_remote_clippy_default_toml_and_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.remote_clippy);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m14a_clippy.toml");
        std::fs::write(
            &cfg_path,
            "[client]\n\
             remote_clippy = false\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(!toml_cfg.client.remote_clippy);

        let env_enable = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_REMOTE_CLIPPY").then(|| "1".to_string())
        })
        .unwrap();
        assert!(env_enable.client.remote_clippy);

        let env_disable = Config::load_with_env(None, &|k| {
            (k == "SHARDC_REMOTE_CLIPPY").then(|| "0".to_string())
        })
        .unwrap();
        assert!(!env_disable.client.remote_clippy);

        let err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_REMOTE_CLIPPY").then(|| "not-a-bool".to_string())
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("SHARDC_REMOTE_CLIPPY"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn config_loads_remote_rustdoc_toggles_defaults_toml_and_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.remote_rustdoc_tests);
        assert!(!default_cfg.client.remote_rustdoc_merge_bootstrap);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m14b3_rustdoc.toml");
        std::fs::write(
            &cfg_path,
            "[client]\n\
             remote_rustdoc_tests = false\n\
             remote_rustdoc_merge_bootstrap = true\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(!toml_cfg.client.remote_rustdoc_tests);
        assert!(toml_cfg.client.remote_rustdoc_merge_bootstrap);

        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| match k {
            "SHARDC_REMOTE_RUSTDOC_TESTS" => Some("1".to_string()),
            "SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_cfg.client.remote_rustdoc_tests);
        assert!(!env_cfg.client.remote_rustdoc_merge_bootstrap);

        let env_flip = Config::load_with_env(None, &|k| match k {
            "SHARDC_REMOTE_RUSTDOC_TESTS" => Some("0".to_string()),
            "SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP" => Some("1".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(!env_flip.client.remote_rustdoc_tests);
        assert!(env_flip.client.remote_rustdoc_merge_bootstrap);

        let err_tests = Config::load_with_env(None, &|k| {
            (k == "SHARDC_REMOTE_RUSTDOC_TESTS").then(|| "not-a-bool".to_string())
        })
        .unwrap_err();
        assert!(
            err_tests.to_string().contains("SHARDC_REMOTE_RUSTDOC_TESTS"),
            "unexpected error: {err_tests}"
        );

        let err_merge = Config::load_with_env(None, &|k| {
            (k == "SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP").then(|| "not-a-bool".to_string())
        })
        .unwrap_err();
        assert!(
            err_merge
                .to_string()
                .contains("SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP"),
            "unexpected error: {err_merge}"
        );
    }

    #[test]
    fn config_loads_worker_discovery_cache_file_from_toml_and_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.worker.discovery_cache_file.is_none());
        let expected_default = default_cfg
            .resolved_data_dir()
            .join("worker")
            .join("discovery-cache.json");
        assert_eq!(default_cfg.worker_discovery_cache_path(), expected_default);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("discovery_cache.toml");
        std::fs::write(
            &cfg_path,
            "[worker]\ndiscovery_cache_file = \"/opt/rustup/.shardc-discovery-cache.json\"\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(
            toml_cfg.worker.discovery_cache_file.as_deref(),
            Some(Path::new("/opt/rustup/.shardc-discovery-cache.json"))
        );
        assert_eq!(
            toml_cfg.worker_discovery_cache_path(),
            Path::new("/opt/rustup/.shardc-discovery-cache.json")
        );

        let empty_toml = dir.path().join("empty_discovery_cache.toml");
        std::fs::write(&empty_toml, "[worker]\ndiscovery_cache_file = \"\"\n").unwrap();
        let empty_cfg = Config::load_with_env(Some(&empty_toml), &|_| None).unwrap();
        assert!(empty_cfg.worker.discovery_cache_file.is_none());

        // Empty SHARDC_WORKER_DISCOVERY_CACHE_FILE clears TOML value -> None.
        let cleared_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_WORKER_DISCOVERY_CACHE_FILE").then(|| "".to_string())
        })
        .unwrap();
        assert!(cleared_cfg.worker.discovery_cache_file.is_none());

        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_WORKER_DISCOVERY_CACHE_FILE")
                .then(|| "/var/cache/shardc/worker-cache.json".to_string())
        })
        .unwrap();
        assert_eq!(
            env_cfg.worker.discovery_cache_file.as_deref(),
            Some(Path::new("/var/cache/shardc/worker-cache.json"))
        );
        assert_eq!(
            env_cfg.worker_discovery_cache_path(),
            Path::new("/var/cache/shardc/worker-cache.json")
        );
    }

    #[test]
    fn config_loads_worker_auth_token_ssm_param_and_rejects_conflicts() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.worker.auth_token_ssm_param.is_none());

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("ssm_param.toml");
        std::fs::write(
            &cfg_path,
            "[worker]\nauth_token_ssm_param = \"  /shardc/prod/worker-token  \"\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(
            toml_cfg.worker.auth_token_ssm_param.as_deref(),
            Some("/shardc/prod/worker-token")
        );

        let empty_toml = dir.path().join("empty_ssm_param.toml");
        std::fs::write(&empty_toml, "[worker]\nauth_token_ssm_param = \"   \"\n").unwrap();
        let empty_cfg = Config::load_with_env(Some(&empty_toml), &|_| None).unwrap();
        assert!(empty_cfg.worker.auth_token_ssm_param.is_none());

        // Whitespace-only SHARDC_WORKER_AUTH_TOKEN_SSM_PARAM clears TOML value -> None.
        let cleared_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_WORKER_AUTH_TOKEN_SSM_PARAM").then(|| "  \t ".to_string())
        })
        .unwrap();
        assert!(cleared_cfg.worker.auth_token_ssm_param.is_none());

        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_WORKER_AUTH_TOKEN_SSM_PARAM")
                .then(|| " /shardc/staging/worker-token ".to_string())
        })
        .unwrap();
        assert_eq!(
            env_cfg.worker.auth_token_ssm_param.as_deref(),
            Some("/shardc/staging/worker-token")
        );

        // Fail-closed when combined with auth_token_file.
        let conflict_file_err = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_WORKER_AUTH_TOKEN_FILE").then(|| "/run/shardc/worker.token".to_string())
        })
        .unwrap_err();
        assert!(
            conflict_file_err
                .to_string()
                .contains("auth_token_ssm_param cannot be combined"),
            "unexpected error: {conflict_file_err}"
        );

        // Fail-closed when combined with SHARDC_AUTH_TOKEN.
        let conflict_env_err = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_AUTH_TOKEN").then(|| "secret-token-123".to_string())
        })
        .unwrap_err();
        assert!(
            conflict_env_err
                .to_string()
                .contains("auth_token_ssm_param cannot be combined"),
            "unexpected error: {conflict_env_err}"
        );
    }

    #[test]
    fn kvm_erofs_config_defaults_toml_and_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.worker.kvm_data_dir.is_none());
        assert!(default_cfg.worker.mkfs_erofs_path.is_none());
        let expected_kvm = default_cfg.resolved_data_dir().join("worker").join("kvm");
        assert_eq!(default_cfg.worker_kvm_data_dir(), expected_kvm);
        assert_eq!(
            default_cfg.worker_erofs_toolchains_dir(),
            expected_kvm.join("toolchains")
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("kvm_erofs.toml");
        std::fs::write(
            &cfg_path,
            "[worker]\nkvm_data_dir = \"/var/lib/shardc-kvm\"\nmkfs_erofs_path = \"/usr/sbin/mkfs.erofs\"\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(
            toml_cfg.worker.kvm_data_dir.as_deref(),
            Some(Path::new("/var/lib/shardc-kvm"))
        );
        assert_eq!(
            toml_cfg.worker.mkfs_erofs_path.as_deref(),
            Some(Path::new("/usr/sbin/mkfs.erofs"))
        );
        assert_eq!(
            toml_cfg.worker_kvm_data_dir(),
            Path::new("/var/lib/shardc-kvm")
        );
        assert_eq!(
            toml_cfg.worker_erofs_toolchains_dir(),
            Path::new("/var/lib/shardc-kvm/toolchains")
        );

        let empty_toml = dir.path().join("empty_kvm_erofs.toml");
        std::fs::write(
            &empty_toml,
            "[worker]\nkvm_data_dir = \"\"\nmkfs_erofs_path = \"\"\n",
        )
        .unwrap();
        let empty_cfg = Config::load_with_env(Some(&empty_toml), &|_| None).unwrap();
        assert!(empty_cfg.worker.kvm_data_dir.is_none());
        assert!(empty_cfg.worker.mkfs_erofs_path.is_none());

        // Empty SHARDC_WORKER_KVM_DATA_DIR & SHARDC_WORKER_MKFS_EROFS_PATH clear TOML values -> None.
        let cleared_cfg = Config::load_with_env(Some(&cfg_path), &|k| match k {
            "SHARDC_WORKER_KVM_DATA_DIR" | "SHARDC_WORKER_MKFS_EROFS_PATH" => {
                Some("".to_string())
            }
            _ => None,
        })
        .unwrap();
        assert!(cleared_cfg.worker.kvm_data_dir.is_none());
        assert!(cleared_cfg.worker.mkfs_erofs_path.is_none());

        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| match k {
            "SHARDC_WORKER_KVM_DATA_DIR" => Some("/nvme/shardc-kvm".to_string()),
            "SHARDC_WORKER_MKFS_EROFS_PATH" => Some("/opt/erofs/bin/mkfs.erofs".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_cfg.worker.kvm_data_dir.as_deref(),
            Some(Path::new("/nvme/shardc-kvm"))
        );
        assert_eq!(
            env_cfg.worker.mkfs_erofs_path.as_deref(),
            Some(Path::new("/opt/erofs/bin/mkfs.erofs"))
        );
        assert_eq!(env_cfg.worker_kvm_data_dir(), Path::new("/nvme/shardc-kvm"));
        assert_eq!(
            env_cfg.worker_erofs_toolchains_dir(),
            Path::new("/nvme/shardc-kvm/toolchains")
        );
    }

    #[test]
    fn kvm_worker_config_defaults_validation_and_mem_resolution() {
        let mut cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(cfg.worker.vm_max_vcpus, DEFAULT_VM_MAX_VCPUS);
        assert_eq!(cfg.worker.vm_max_mem_mib, 0);
        assert_eq!(cfg.worker.vm_scratch_size_mib, DEFAULT_VM_SCRATCH_SIZE_MIB);
        assert_eq!(
            cfg.worker.vm_scratch_cas_max_bytes,
            DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES
        );
        assert!(cfg.worker.kvm_launcher_socket.is_none());
        assert!(cfg.worker.kvm_kernel_path.is_none());
        assert!(cfg.worker.kvm_rootfs_path.is_none());
        assert!(cfg.worker.firecracker_path.is_none());
        assert!(cfg.worker.jailer_path.is_none());

        cfg.worker.kvm_data_dir = Some(PathBuf::from("/var/lib/shardc-kvm"));
        assert_eq!(
            cfg.worker_kvm_base_dir(),
            PathBuf::from("/var/lib/shardc-kvm/base")
        );
        assert_eq!(
            cfg.worker_kvm_chroot_base_dir(),
            PathBuf::from("/var/lib/shardc-kvm/chroots")
        );
        assert_eq!(
            cfg.worker_kvm_launcher_socket(),
            PathBuf::from("/var/lib/shardc-kvm/vmm-launcher.sock")
        );
        assert_eq!(
            default_kvm_kernel_filename_for_arch("x86_64").unwrap(),
            "vmlinux-x86_64"
        );
        assert_eq!(
            default_kvm_kernel_filename_for_arch("aarch64").unwrap(),
            "Image-aarch64"
        );
        assert_eq!(
            default_kvm_rootfs_filename_for_arch("x86_64").unwrap(),
            "rootfs-x86_64.erofs"
        );
        assert_eq!(
            default_kvm_rootfs_filename_for_arch("aarch64").unwrap(),
            "rootfs-aarch64.erofs"
        );
        assert!(default_kvm_kernel_filename_for_arch("riscv64").is_err());

        // resolve_vm_mem_mib: u128 75% calculation, 256 MiB floor, 16 GiB auto cap, explicit override.
        assert_eq!(resolve_vm_mem_mib(0, 128 * 1024 * 1024), MIN_VM_MEM_MIB);
        assert_eq!(resolve_vm_mem_mib(0, 8 * 1024 * 1024 * 1024), 6 * 1024);
        assert_eq!(
            resolve_vm_mem_mib(0, 64 * 1024 * 1024 * 1024),
            DEFAULT_VM_AUTO_MEM_CAP_MIB
        );
        assert_eq!(resolve_vm_mem_mib(0, u64::MAX), DEFAULT_VM_AUTO_MEM_CAP_MIB);
        assert_eq!(resolve_vm_mem_mib(32_768, 8 * 1024 * 1024 * 1024), 32_768);
        assert_eq!(resolve_vm_mem_mib(64, 8 * 1024 * 1024 * 1024), MIN_VM_MEM_MIB);

        // normalize_optional_path
        assert_eq!(normalize_optional_path(Some(PathBuf::from(""))), None);
        assert_eq!(
            normalize_optional_path(Some(PathBuf::from("/tmp/fc"))),
            Some(PathBuf::from("/tmp/fc"))
        );

        // validate_worker_kvm_config bounds
        let mut bad = cfg.worker.clone();
        bad.vm_max_vcpus = 0;
        assert!(validate_worker_kvm_config(&bad).is_err());
        bad.vm_max_vcpus = MAX_FIRECRACKER_VCPUS + 1;
        assert!(validate_worker_kvm_config(&bad).is_err());

        let mut bad_mem = cfg.worker.clone();
        bad_mem.vm_max_mem_mib = 128;
        assert!(validate_worker_kvm_config(&bad_mem).is_err());
        bad_mem.vm_max_mem_mib = MAX_VM_MEM_MIB + 1;
        assert!(validate_worker_kvm_config(&bad_mem).is_err());

        let mut bad_scratch = cfg.worker.clone();
        bad_scratch.vm_scratch_size_mib = MIN_VM_SCRATCH_SIZE_MIB - 1;
        assert!(validate_worker_kvm_config(&bad_scratch).is_err());
        bad_scratch.vm_scratch_size_mib = MAX_VM_SCRATCH_SIZE_MIB + 1;
        assert!(validate_worker_kvm_config(&bad_scratch).is_err());

        // Env overrides + empty-path clearing
        let env_cfg = Config::load_with_env(None, &|k| match k {
            "SHARDC_WORKER_KVM_LAUNCHER_SOCKET" => Some("/run/shardc/vmm.sock".to_string()),
            "SHARDC_WORKER_KVM_KERNEL_PATH" => Some("/opt/kvm/vmlinux".to_string()),
            "SHARDC_WORKER_KVM_ROOTFS_PATH" => Some("/opt/kvm/rootfs.erofs".to_string()),
            "SHARDC_WORKER_FIRECRACKER_PATH" => Some("/opt/bin/firecracker".to_string()),
            "SHARDC_WORKER_JAILER_PATH" => Some("/opt/bin/jailer".to_string()),
            "SHARDC_WORKER_VM_MAX_VCPUS" => Some("16".to_string()),
            "SHARDC_WORKER_VM_MAX_MEM_MIB" => Some("8192".to_string()),
            "SHARDC_WORKER_VM_SCRATCH_SIZE_MIB" => Some("4096".to_string()),
            "SHARDC_WORKER_VM_SCRATCH_CAS_MAX_BYTES" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_cfg.worker_kvm_launcher_socket(),
            Path::new("/run/shardc/vmm.sock")
        );
        assert_eq!(env_cfg.worker_kvm_kernel_path(), Path::new("/opt/kvm/vmlinux"));
        assert_eq!(
            env_cfg.worker_kvm_rootfs_path(),
            Path::new("/opt/kvm/rootfs.erofs")
        );
        assert_eq!(
            env_cfg.worker.firecracker_path.as_deref(),
            Some(Path::new("/opt/bin/firecracker"))
        );
        assert_eq!(
            env_cfg.worker.jailer_path.as_deref(),
            Some(Path::new("/opt/bin/jailer"))
        );
        assert_eq!(env_cfg.worker.vm_max_vcpus, 16);
        assert_eq!(env_cfg.worker.vm_max_mem_mib, 8192);
        assert_eq!(env_cfg.worker.vm_scratch_size_mib, 4096);
        assert_eq!(env_cfg.worker.vm_scratch_cas_max_bytes, 0);

        // B4b pool config defaults, validation, and env overrides.
        assert_eq!(cfg.worker.max_warm_vms, DEFAULT_MAX_WARM_VMS);
        assert_eq!(cfg.worker.vm_idle_ttl_secs, DEFAULT_VM_IDLE_TTL_SECS);
        assert_eq!(
            cfg.worker.vm_drop_caches_grace_secs,
            DEFAULT_VM_DROP_CACHES_GRACE_SECS
        );
        assert_eq!(
            cfg.worker.vm_pressure_evict_grace_secs,
            DEFAULT_VM_PRESSURE_EVICT_GRACE_SECS
        );
        assert!(
            (cfg.worker.vm_free_ram_watermark_fraction - DEFAULT_VM_FREE_RAM_WATERMARK_FRACTION)
                .abs()
                < f64::EPSILON
        );
        assert_eq!(cfg.worker.vm_max_lifetime_secs, DEFAULT_VM_MAX_LIFETIME_SECS);
        assert_eq!(cfg.worker.vm_max_jobs, DEFAULT_VM_MAX_JOBS);

        let mut bad_pool = cfg.worker.clone();
        bad_pool.max_warm_vms = 0;
        assert!(validate_worker_kvm_config(&bad_pool).is_err());
        bad_pool.max_warm_vms = MAX_ALLOWED_WARM_VMS + 1;
        assert!(validate_worker_kvm_config(&bad_pool).is_err());

        let mut bad_ttl = cfg.worker.clone();
        bad_ttl.vm_idle_ttl_secs = 0;
        assert!(validate_worker_kvm_config(&bad_ttl).is_err());
        bad_ttl.vm_idle_ttl_secs = 86_401;
        assert!(validate_worker_kvm_config(&bad_ttl).is_err());

        let mut bad_drop = cfg.worker.clone();
        bad_drop.vm_drop_caches_grace_secs = 3_601;
        assert!(validate_worker_kvm_config(&bad_drop).is_err());

        let mut bad_pressure = cfg.worker.clone();
        bad_pressure.vm_pressure_evict_grace_secs = 301;
        assert!(validate_worker_kvm_config(&bad_pressure).is_err());

        let mut bad_ram = cfg.worker.clone();
        bad_ram.vm_free_ram_watermark_fraction = f64::NAN;
        assert!(validate_worker_kvm_config(&bad_ram).is_err());
        bad_ram.vm_free_ram_watermark_fraction = 0.04;
        assert!(validate_worker_kvm_config(&bad_ram).is_err());
        bad_ram.vm_free_ram_watermark_fraction = 0.81;
        assert!(validate_worker_kvm_config(&bad_ram).is_err());
        bad_ram.vm_free_ram_watermark_fraction = 0.0;
        assert!(validate_worker_kvm_config(&bad_ram).is_ok());

        let mut bad_life = cfg.worker.clone();
        bad_life.vm_max_lifetime_secs = 59;
        assert!(validate_worker_kvm_config(&bad_life).is_err());
        bad_life.vm_max_lifetime_secs = 604_801;
        assert!(validate_worker_kvm_config(&bad_life).is_err());
        bad_life.vm_max_lifetime_secs = 0;
        assert!(validate_worker_kvm_config(&bad_life).is_ok());

        let env_pool_cfg = Config::load_with_env(None, &|k| match k {
            "SHARDC_WORKER_MAX_WARM_VMS" => Some("32".to_string()),
            "SHARDC_WORKER_VM_IDLE_TTL_SECS" => Some("120".to_string()),
            "SHARDC_WORKER_VM_DROP_CACHES_GRACE_SECS" => Some("0".to_string()),
            "SHARDC_WORKER_VM_PRESSURE_EVICT_GRACE_SECS" => Some("15".to_string()),
            "SHARDC_WORKER_VM_FREE_RAM_WATERMARK_FRACTION" => Some("0.25".to_string()),
            "SHARDC_WORKER_VM_MAX_LIFETIME_SECS" => Some("3600".to_string()),
            "SHARDC_WORKER_VM_MAX_JOBS" => Some("1000".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_pool_cfg.worker.max_warm_vms, 32);
        assert_eq!(env_pool_cfg.worker.vm_idle_ttl_secs, 120);
        assert_eq!(env_pool_cfg.worker.vm_drop_caches_grace_secs, 0);
        assert_eq!(env_pool_cfg.worker.vm_pressure_evict_grace_secs, 15);
        assert!((env_pool_cfg.worker.vm_free_ram_watermark_fraction - 0.25).abs() < f64::EPSILON);
        assert_eq!(env_pool_cfg.worker.vm_max_lifetime_secs, 3600);
        assert_eq!(env_pool_cfg.worker.vm_max_jobs, 1000);
    }

    #[test]
    fn coordinator_version_gate_settings_from_toml_and_env() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "[coordinator]\nlatest_client_version = \"v0.3.7\"\nmin_client_version = \"0.3.5\"\n",
        )
        .unwrap();
        let loaded = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(
            loaded.coordinator.latest_client_version.as_deref(),
            Some("0.3.7")
        );
        assert_eq!(
            loaded.coordinator.min_client_version.as_deref(),
            Some("0.3.5")
        );
        assert_eq!(loaded.coordinator.effective_latest_client_version(), "0.3.7");

        // Empty env var clears TOML value to None.
        let cleared = Config::load_with_env(Some(&cfg_path), &|k| match k {
            "SHARDC_COORDINATOR_LATEST_CLIENT_VERSION" => Some("".to_string()),
            "SHARDC_COORDINATOR_MIN_CLIENT_VERSION" => Some("   ".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cleared.coordinator.latest_client_version, None);
        assert_eq!(cleared.coordinator.min_client_version, None);
        assert_eq!(
            cleared.coordinator.effective_latest_client_version(),
            env!("CARGO_PKG_VERSION")
        );

        // Env overrides normalize leading 'v'.
        let overridden = Config::load_with_env(Some(&cfg_path), &|k| match k {
            "SHARDC_COORDINATOR_LATEST_CLIENT_VERSION" => Some("V0.4.0-rc1".to_string()),
            "SHARDC_COORDINATOR_MIN_CLIENT_VERSION" => Some("v0.3.6".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            overridden.coordinator.latest_client_version.as_deref(),
            Some("0.4.0-rc1")
        );
        assert_eq!(
            overridden.coordinator.min_client_version.as_deref(),
            Some("0.3.6")
        );

        // Invalid TOML or env value returns Err.
        let bad_toml = dir.path().join("bad.toml");
        std::fs::write(&bad_toml, "[coordinator]\nmin_client_version = \"nope\"\n").unwrap();
        assert!(Config::load_with_env(Some(&bad_toml), &|_| None).is_err());

        assert!(
            Config::load_with_env(None, &|k| {
                (k == "SHARDC_COORDINATOR_LATEST_CLIENT_VERSION").then(|| "not-semver".to_string())
            })
            .is_err()
        );
    }

    #[test]
    fn client_optimistic_execute_default_toml_and_env_override() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.optimistic_execute);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m18a_optimistic.toml");
        std::fs::write(
            &cfg_path,
            "[client]\n\
             optimistic_execute = false\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(!toml_cfg.client.optimistic_execute);

        let env_enable = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_CLIENT_OPTIMISTIC_EXECUTE").then(|| "1".to_string())
        })
        .unwrap();
        assert!(env_enable.client.optimistic_execute);

        let env_disable = Config::load_with_env(None, &|k| {
            (k == "SHARDC_CLIENT_OPTIMISTIC_EXECUTE").then(|| "0".to_string())
        })
        .unwrap();
        assert!(!env_disable.client.optimistic_execute);

        let err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_CLIENT_OPTIMISTIC_EXECUTE").then(|| "not-a-bool".to_string())
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("SHARDC_CLIENT_OPTIMISTIC_EXECUTE"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn client_local_ac_defaults_toml_and_env_overrides() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.local_ac_enabled);
        assert_eq!(default_cfg.client.local_ac_max_entries, 50_000);
        assert_eq!(default_cfg.client.local_ac_max_bytes, 256 * 1024 * 1024);
        assert_eq!(
            default_cfg.client_local_ac_path(),
            default_cfg
                .resolved_data_dir()
                .join("client")
                .join("local_ac.db")
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m18b2_local_ac.toml");
        std::fs::write(
            &cfg_path,
            "data_dir = \"/tmp/shardc-custom-data\"\n\
             [client]\n\
             local_ac_enabled = false\n\
             local_ac_max_entries = 1234\n\
             local_ac_max_bytes = 65536\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(!toml_cfg.client.local_ac_enabled);
        assert_eq!(toml_cfg.client.local_ac_max_entries, 1234);
        assert_eq!(toml_cfg.client.local_ac_max_bytes, 65536);
        assert_eq!(
            toml_cfg.client_local_ac_path(),
            PathBuf::from("/tmp/shardc-custom-data/client/local_ac.db")
        );

        let env_cfg = Config::load_with_env(Some(&cfg_path), &|k| match k {
            "SHARDC_CLIENT_LOCAL_AC_ENABLED" => Some("1".to_string()),
            "SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES" => Some("999".to_string()),
            "SHARDC_CLIENT_LOCAL_AC_MAX_BYTES" => Some("1048576".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_cfg.client.local_ac_enabled);
        assert_eq!(env_cfg.client.local_ac_max_entries, 999);
        assert_eq!(env_cfg.client.local_ac_max_bytes, 1_048_576);

        let env_disable = Config::load_with_env(None, &|k| {
            (k == "SHARDC_CLIENT_LOCAL_AC_ENABLED").then(|| "0".to_string())
        })
        .unwrap();
        assert!(!env_disable.client.local_ac_enabled);

        for (key, bad_val) in [
            ("SHARDC_CLIENT_LOCAL_AC_ENABLED", "not-a-bool"),
            ("SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES", "not-an-int"),
            ("SHARDC_CLIENT_LOCAL_AC_MAX_BYTES", "-5"),
        ] {
            let err = Config::load_with_env(None, &|k| (k == key).then(|| bad_val.to_string()))
                .unwrap_err();
            assert!(
                err.to_string().contains(key),
                "expected error for {key} to mention key, got: {err}"
            );
        }
    }

    #[test]
    fn client_local_cas_defaults_toml_and_env_overrides() {
        assert_eq!(DEFAULT_CLIENT_LOCAL_CAS_MAX_BYTES, 10 * 1024 * 1024 * 1024);

        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(
            default_cfg.client.local_cas_max_bytes,
            DEFAULT_CLIENT_LOCAL_CAS_MAX_BYTES
        );
        assert_eq!(
            default_cfg.client_cas_dir_for_key("0123456789abcdef"),
            default_cfg
                .resolved_data_dir()
                .join("client")
                .join("cas-0123456789abcdef")
        );
        assert_eq!(
            default_cfg.client_overlays_dir_for_key("0123456789abcdef"),
            default_cfg
                .resolved_data_dir()
                .join("client")
                .join("overlays-0123456789abcdef")
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m3a_local_cas.toml");
        std::fs::write(
            &cfg_path,
            "data_dir = \"/tmp/shardc-custom-cas\"\n\
             [client]\n\
             local_cas_max_bytes = 524288\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert_eq!(toml_cfg.client.local_cas_max_bytes, 524_288);
        assert_eq!(
            toml_cfg.client_cas_dir_for_key("abcdef0123456789"),
            PathBuf::from("/tmp/shardc-custom-cas/client/cas-abcdef0123456789")
        );
        assert_eq!(
            toml_cfg.client_overlays_dir_for_key("abcdef0123456789"),
            PathBuf::from("/tmp/shardc-custom-cas/client/overlays-abcdef0123456789")
        );

        let env_zero = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES").then(|| "0".to_string())
        })
        .unwrap();
        assert_eq!(env_zero.client.local_cas_max_bytes, 0);

        let env_override = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES").then(|| "2097152".to_string())
        })
        .unwrap();
        assert_eq!(env_override.client.local_cas_max_bytes, 2_097_152);

        for bad_val in ["not-an-int", "-1"] {
            let err = Config::load_with_env(None, &|k| {
                (k == "SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES").then(|| bad_val.to_string())
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES"),
                "expected error to mention SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES, got: {err}"
            );
        }
    }

    #[test]
    fn resolved_client_cas_key_shares_default_socket_and_isolates_custom_sockets() {
        let default_transport = crate::transport::CoordinatorClientTransport::default();
        let default_sock = Config::default_daemon_socket_for_transport(&default_transport);
        let default_key = Config::resolved_client_cas_key(&default_sock, &default_transport);
        assert_eq!(default_key, &default_transport.fingerprint()[..16]);
        assert_eq!(default_key.len(), 16);

        // Lexically equivalent default socket (e.g. with ./ component) resolves to same shared key.
        let default_parent = default_sock.parent().unwrap();
        let default_name = default_sock.file_name().unwrap();
        let unnormalized_default = default_parent.join(".").join(default_name);
        assert_eq!(
            Config::resolved_client_cas_key(&unnormalized_default, &default_transport),
            default_key
        );

        // Different auth token changes transport fingerprint -> different shared CAS key.
        let secret =
            crate::transport::AuthTokenSecret::new("m3a-tenant-token-alpha".to_string()).unwrap();
        let authed_transport =
            crate::transport::CoordinatorClientTransport::new(None, None, Some(&secret), false)
                .unwrap();
        let authed_default_sock = Config::default_daemon_socket_for_transport(&authed_transport);
        let authed_key =
            Config::resolved_client_cas_key(&authed_default_sock, &authed_transport);
        assert_eq!(authed_key, &authed_transport.fingerprint()[..16]);
        assert_ne!(authed_key, default_key);

        // Explicit custom sockets get distinct 16-hex hashes distinct from default and each other.
        let custom_a = Path::new("/tmp/shardc-custom-a.sock");
        let custom_b = Path::new("/tmp/shardc-custom-b.sock");
        let key_a = Config::resolved_client_cas_key(custom_a, &default_transport);
        let key_b = Config::resolved_client_cas_key(custom_b, &default_transport);
        for k in [&key_a, &key_b] {
            assert_eq!(k.len(), 16);
            assert!(
                k.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "expected lowercase 16-hex key, got {k}"
            );
            assert_ne!(k, &default_key);
            assert_ne!(k, &authed_key);
        }
        assert_ne!(key_a, key_b);

        // Lexically equivalent custom socket maps to the exact same key.
        let custom_a_equiv = Path::new("/tmp/subdir/../shardc-custom-a.sock");
        assert_eq!(
            Config::resolved_client_cas_key(custom_a_equiv, &default_transport),
            key_a
        );
    }

    #[test]
    fn client_local_overlay_hydration_default_and_env_override() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.local_overlay_hydration);
        assert_eq!(
            default_cfg.client_overlays_direct_dir(),
            default_cfg
                .resolved_data_dir()
                .join("client")
                .join("overlays-direct")
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("m3b_overlay_hydration.toml");
        std::fs::write(
            &cfg_path,
            "data_dir = \"/tmp/shardc-custom-overlays\"\n\
             [client]\n\
             local_overlay_hydration = false\n",
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
        assert!(!toml_cfg.client.local_overlay_hydration);
        assert_eq!(
            toml_cfg.client_overlays_direct_dir(),
            PathBuf::from("/tmp/shardc-custom-overlays/client/overlays-direct")
        );

        let env_enable = Config::load_with_env(Some(&cfg_path), &|k| {
            (k == "SHARDC_LOCAL_OVERLAY_HYDRATION").then(|| "1".to_string())
        })
        .unwrap();
        assert!(env_enable.client.local_overlay_hydration);

        let env_disable = Config::load_with_env(None, &|k| {
            (k == "SHARDC_LOCAL_OVERLAY_HYDRATION").then(|| "0".to_string())
        })
        .unwrap();
        assert!(!env_disable.client.local_overlay_hydration);

        let err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_LOCAL_OVERLAY_HYDRATION").then(|| "not-a-bool".to_string())
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("SHARDC_LOCAL_OVERLAY_HYDRATION"),
            "expected error to mention SHARDC_LOCAL_OVERLAY_HYDRATION, got: {err}"
        );
    }

    #[test]
    fn client_thin_binaries_mode_defaults_toml_and_env_overrides() {
        let default_cfg = Config::default();
        #[cfg(windows)]
        assert_eq!(default_cfg.client.thin_binaries, ThinBinariesMode::Off);
        #[cfg(not(windows))]
        assert_eq!(default_cfg.client.thin_binaries, ThinBinariesMode::Tests);

        let dir = tempfile::tempdir().unwrap();
        for (raw, expected) in [
            ("off", ThinBinariesMode::Off),
            ("tests", ThinBinariesMode::Tests),
            ("all", ThinBinariesMode::All),
        ] {
            let cfg_path = dir.path().join(format!("thin_bin_{raw}.toml"));
            std::fs::write(&cfg_path, format!("[client]\nthin_binaries = \"{raw}\"\n")).unwrap();
            let parsed = Config::load_with_env(Some(&cfg_path), &|_| None).unwrap();
            assert_eq!(parsed.client.thin_binaries, expected);
        }

        let bad_toml_path = dir.path().join("thin_bin_bad.toml");
        std::fs::write(&bad_toml_path, "[client]\nthin_binaries = \"bogus\"\n").unwrap();
        assert!(Config::load_with_env(Some(&bad_toml_path), &|_| None).is_err());

        let toml_off_path = dir.path().join("thin_bin_off.toml");
        for (env_val, expected) in [
            ("OFF", ThinBinariesMode::Off),
            ("Tests", ThinBinariesMode::Tests),
            (" aLl ", ThinBinariesMode::All),
        ] {
            let overridden = Config::load_with_env(Some(&toml_off_path), &|k| {
                (k == "SHARDC_THIN_BINARIES").then(|| env_val.to_string())
            })
            .unwrap();
            assert_eq!(overridden.client.thin_binaries, expected);
        }

        let err = Config::load_with_env(None, &|k| {
            (k == "SHARDC_THIN_BINARIES").then(|| "invalid_mode".to_string())
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("SHARDC_THIN_BINARIES"),
            "expected error to mention SHARDC_THIN_BINARIES, got: {err}"
        );
    }

    #[test]
    fn config_load_without_file_ignores_config_file_and_keeps_env_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let bad_cfg = dir.path().join("shardc").join("config.toml");
        std::fs::create_dir_all(bad_cfg.parent().unwrap()).unwrap();
        std::fs::write(&bad_cfg, "this is not valid toml = [").unwrap();
        let explicit_cfg = dir.path().join("explicit.toml");
        std::fs::write(&explicit_cfg, "this is also invalid toml = [").unwrap();

        let xdg = dir.path().to_string_lossy().into_owned();
        let cfg = Config::load_with_env_options(Some(&explicit_cfg), true, &|k| match k {
            "XDG_CONFIG_HOME" => Some(xdg.clone()),
            "SHARDC_COORDINATOR" => Some("http://127.0.0.1:9999".to_string()),
            "SHARDC_DISABLE" => Some("1".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.client.coordinator_url, "http://127.0.0.1:9999");
        assert!(cfg.client.disable);

        // And Config::load_without_file() compiles and returns a valid Config.
        let _ = Config::load_without_file();
    }

    #[test]
    fn coordinator_build_script_cache_config_defaults_toml_and_env_overrides() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(
            default_cfg.coordinator.max_cached_build_script_bytes,
            DEFAULT_MAX_CACHED_BUILD_SCRIPT_BYTES
        );
        assert_eq!(DEFAULT_MAX_CACHED_BUILD_SCRIPT_BYTES, 512 * 1024 * 1024);
        assert!(
            default_cfg
                .coordinator
                .allow_client_build_script_cache_writes
        );

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"
[coordinator]
max_cached_build_script_bytes = 67108864
allow_client_build_script_cache_writes = false
"#
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(tmp.path()), &|_| None).unwrap();
        assert_eq!(
            toml_cfg.coordinator.max_cached_build_script_bytes,
            67_108_864
        );
        assert!(!toml_cfg.coordinator.allow_client_build_script_cache_writes);

        let env_disabled = Config::load_with_env(Some(tmp.path()), &|k| match k {
            "SHARDC_COORDINATOR_MAX_CACHED_BUILD_SCRIPT_BYTES" => Some("0".to_string()),
            "SHARDC_COORDINATOR_ALLOW_CLIENT_BUILD_SCRIPT_CACHE_WRITES" => Some("true".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_disabled.coordinator.max_cached_build_script_bytes, 0);
        assert!(
            env_disabled
                .coordinator
                .allow_client_build_script_cache_writes
        );

        let env_writes_false = Config::load_with_env(None, &|k| match k {
            "SHARDC_COORDINATOR_MAX_CACHED_BUILD_SCRIPT_BYTES" => Some("134217728".to_string()),
            "SHARDC_COORDINATOR_ALLOW_CLIENT_BUILD_SCRIPT_CACHE_WRITES" => Some("false".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_writes_false.coordinator.max_cached_build_script_bytes,
            134_217_728
        );
        assert!(
            !env_writes_false
                .coordinator
                .allow_client_build_script_cache_writes
        );

        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_COORDINATOR_ALLOW_CLIENT_BUILD_SCRIPT_CACHE_WRITES" => {
                    Some("invalid".to_string())
                }
                _ => None,
            })
            .is_err()
        );
        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_COORDINATOR_MAX_CACHED_BUILD_SCRIPT_BYTES" => Some("-1".to_string()),
                _ => None,
            })
            .is_err()
        );
    }

    #[test]
    fn client_cache_build_scripts_default_and_disable_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.cache_build_scripts);

        let disabled_client_env = Config::load_with_env(None, &|k| match k {
            "SHARDC_CLIENT_CACHE_BUILD_SCRIPTS" => Some("false".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(!disabled_client_env.client.cache_build_scripts);

        let forced_disabled = Config::load_with_env(None, &|k| match k {
            "SHARDC_CLIENT_CACHE_BUILD_SCRIPTS" => Some("true".to_string()),
            "SHARDC_DISABLE_BUILD_SCRIPT_CACHE" => Some("1".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(!forced_disabled.client.cache_build_scripts);

        let disable_false = Config::load_with_env(None, &|k| match k {
            "SHARDC_DISABLE_BUILD_SCRIPT_CACHE" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(disable_false.client.cache_build_scripts);

        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_DISABLE_BUILD_SCRIPT_CACHE" => Some("invalid".to_string()),
                _ => None,
            })
            .is_err()
        );
    }

    #[test]
    fn dtlto_config_defaults_validation_and_env_overrides() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(
            default_cfg.worker.dtlto_job_memory_bytes,
            4 * 1024 * 1024 * 1024
        );
        assert_eq!(
            default_cfg.coordinator.dtlto_transient_cas_max_bytes,
            16 * 1024 * 1024 * 1024
        );
        assert_eq!(
            default_cfg.coordinator.dtlto_max_parked_leaders_per_worker,
            4
        );
        assert_eq!(
            default_cfg.coordinator.dtlto_cache_max_entries_per_tenant,
            20_000
        );
        assert_eq!(
            default_cfg.coordinator.dtlto_cache_max_bytes_per_tenant,
            8 * 1024 * 1024 * 1024
        );
        assert_eq!(
            default_cfg
                .coordinator
                .rlib_split_cache_max_entries_per_tenant,
            4_096
        );
        assert_eq!(
            default_cfg.coordinator.rlib_split_cache_max_bytes_per_tenant,
            16 * 1024 * 1024 * 1024
        );
        assert_eq!(
            default_cfg.coordinator_dtlto_transient_cas_dir(),
            default_cfg
                .resolved_data_dir()
                .join("coordinator")
                .join("dtlto-transient")
        );

        let overridden = Config::load_with_env(None, &|k| match k {
            "SHARDC_DATA_DIR" => Some("/tmp/shardc-dtlto-test".to_string()),
            "SHARDC_WORKER_DTLTO_JOB_MEMORY_BYTES" => Some("8589934592".to_string()),
            "SHARDC_COORDINATOR_DTLTO_TRANSIENT_CAS_MAX_BYTES" => {
                Some("17179869184".to_string())
            }
            "SHARDC_COORDINATOR_DTLTO_MAX_PARKED_LEADERS_PER_WORKER" => Some("8".to_string()),
            "SHARDC_COORDINATOR_DTLTO_CACHE_MAX_ENTRIES_PER_TENANT" => Some("5000".to_string()),
            "SHARDC_COORDINATOR_DTLTO_CACHE_MAX_BYTES_PER_TENANT" => {
                Some("1073741824".to_string())
            }
            "SHARDC_COORDINATOR_RLIB_SPLIT_CACHE_MAX_ENTRIES_PER_TENANT" => {
                Some("1024".to_string())
            }
            "SHARDC_COORDINATOR_RLIB_SPLIT_CACHE_MAX_BYTES_PER_TENANT" => {
                Some("2147483648".to_string())
            }
            _ => None,
        })
        .unwrap();
        assert_eq!(overridden.worker.dtlto_job_memory_bytes, 8_589_934_592);
        assert_eq!(
            overridden.coordinator.dtlto_transient_cas_max_bytes,
            17_179_869_184
        );
        assert_eq!(overridden.coordinator.dtlto_max_parked_leaders_per_worker, 8);
        assert_eq!(
            overridden.coordinator.dtlto_cache_max_entries_per_tenant,
            5_000
        );
        assert_eq!(
            overridden.coordinator.dtlto_cache_max_bytes_per_tenant,
            1_073_741_824
        );
        assert_eq!(
            overridden
                .coordinator
                .rlib_split_cache_max_entries_per_tenant,
            1_024
        );
        assert_eq!(
            overridden.coordinator.rlib_split_cache_max_bytes_per_tenant,
            2_147_483_648
        );
        assert_eq!(
            overridden.coordinator_dtlto_transient_cas_dir(),
            PathBuf::from("/tmp/shardc-dtlto-test/coordinator/dtlto-transient")
        );

        let zero_mem = Config::load_with_env(None, &|k| match k {
            "SHARDC_WORKER_DTLTO_JOB_MEMORY_BYTES" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(zero_mem.worker.dtlto_job_memory_bytes, 0);

        let too_low = Config::load_with_env(None, &|k| match k {
            "SHARDC_WORKER_DTLTO_JOB_MEMORY_BYTES" => {
                Some((MIN_JOB_MEMORY_BYTES - 1).to_string())
            }
            _ => None,
        });
        assert!(too_low.is_err());
    }

    #[test]
    fn transparent_thinlto_defaults_true_and_respects_env_kill_switch() {
        assert!(ClientConfig::default().transparent_thinlto);
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.transparent_thinlto);

        for off in ["0", "false"] {
            let disabled = Config::load_with_env(None, &|k| match k {
                "SHARDC_TRANSPARENT_THINLTO" => Some(off.to_string()),
                _ => None,
            })
            .unwrap();
            assert!(
                !disabled.client.transparent_thinlto,
                "expected SHARDC_TRANSPARENT_THINLTO={off} to disable"
            );
        }

        for on in ["1", "true"] {
            let enabled = Config::load_with_env(None, &|k| match k {
                "SHARDC_TRANSPARENT_THINLTO" => Some(on.to_string()),
                _ => None,
            })
            .unwrap();
            assert!(
                enabled.client.transparent_thinlto,
                "expected SHARDC_TRANSPARENT_THINLTO={on} to enable"
            );
        }

        assert!(
            Config::load_with_env(None, &|k| match k {
                "SHARDC_TRANSPARENT_THINLTO" => Some("invalid".to_string()),
                _ => None,
            })
            .is_err()
        );
    }

    #[test]
    fn thinlto_scope_defaults_toml_env_normalization_and_fingerprint() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(default_cfg.client.thinlto_scope, ThinLtoScope::WorkspaceLibs);
        assert_eq!(default_cfg.client.thinlto_scope.as_str(), "workspace-libs");
        assert!(default_cfg.client.thinlto_crates.is_empty());
        assert_eq!(default_cfg.client.thinlto_scope_fingerprint(), "workspace-libs");
        assert_eq!("full-libs".parse::<ThinLtoScope>().unwrap(), ThinLtoScope::FullLibs);
        assert_eq!("full_libs".parse::<ThinLtoScope>().unwrap(), ThinLtoScope::FullLibs);
        assert_eq!("full".parse::<ThinLtoScope>().unwrap(), ThinLtoScope::Full);
        assert_eq!(
            serde_json::to_string(&ThinLtoScope::FullLibs).unwrap(),
            "\"full-libs\""
        );

        let mut toml_file = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            toml_file,
            r#"[client]
thinlto_scope = "workspace"
thinlto_crates = ["arrow-arith", "databend_common", "arrow_arith", " "]
"#
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(toml_file.path()), &|_| None).unwrap();
        assert_eq!(toml_cfg.client.thinlto_scope, ThinLtoScope::Workspace);
        assert_eq!(
            toml_cfg.client.thinlto_crates,
            vec!["arrow_arith", "databend_common"]
        );
        let fp1 = toml_cfg.client.thinlto_scope_fingerprint();
        assert!(
            fp1.starts_with("workspace:") && fp1.len() == "workspace:".len() + 8,
            "unexpected fingerprint: {fp1}"
        );

        // Fingerprint is deterministic and invariant under order, dash/underscore, and duplicates.
        let reordered = ClientConfig {
            thinlto_scope: ThinLtoScope::Workspace,
            thinlto_crates: vec![
                "databend-common".to_string(),
                "arrow_arith".to_string(),
                "databend_common".to_string(),
            ],
            ..ClientConfig::default()
        };
        assert_eq!(reordered.thinlto_scope_fingerprint(), fp1);

        // Fingerprint returns "workspace" when allowlist has only blank entries.
        let blank_only = ClientConfig {
            thinlto_scope: ThinLtoScope::Workspace,
            thinlto_crates: vec!["".to_string(), "   ".to_string()],
            ..ClientConfig::default()
        };
        assert_eq!(blank_only.thinlto_scope_fingerprint(), "workspace");

        // Full and FullLibs scopes ignore thinlto_crates in fingerprint.
        let full_with_crates = ClientConfig {
            thinlto_scope: ThinLtoScope::Full,
            thinlto_crates: vec!["arrow_arith".to_string()],
            ..ClientConfig::default()
        };
        assert_eq!(full_with_crates.thinlto_scope_fingerprint(), "full");
        let full_libs_with_crates = ClientConfig {
            thinlto_scope: ThinLtoScope::FullLibs,
            thinlto_crates: vec!["arrow_arith".to_string()],
            ..ClientConfig::default()
        };
        assert_eq!(
            full_libs_with_crates.thinlto_scope_fingerprint(),
            "full-libs"
        );

        // Env overrides: SHARDC_THINLTO_SCOPE=full overrides TOML, empty SHARDC_THINLTO_SCOPE is ignored,
        // and SHARDC_THINLTO_CRATES="" clears TOML list.
        let env_full = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_THINLTO_SCOPE" => Some("full".to_string()),
            "SHARDC_THINLTO_CRATES" => Some(String::new()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_full.client.thinlto_scope, ThinLtoScope::Full);
        assert!(env_full.client.thinlto_crates.is_empty());

        let empty_scope_ignored = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_THINLTO_SCOPE" => Some("   ".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            empty_scope_ignored.client.thinlto_scope,
            ThinLtoScope::Workspace
        );
        assert_eq!(
            empty_scope_ignored.client.thinlto_crates,
            vec!["arrow_arith", "databend_common"]
        );

        let cleared_crates = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_THINLTO_CRATES" => Some(String::new()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cleared_crates.client.thinlto_scope, ThinLtoScope::Workspace);
        assert!(cleared_crates.client.thinlto_crates.is_empty());
        assert_eq!(cleared_crates.client.thinlto_scope_fingerprint(), "workspace");

        let err = Config::load_with_env(None, &|k| match k {
            "SHARDC_THINLTO_SCOPE" => Some("bogus".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("SHARDC_THINLTO_SCOPE"),
            "expected error to mention SHARDC_THINLTO_SCOPE, got: {err}"
        );

        // WorkspaceLibs (canonical kebab-case + underscore alias via TOML and env) and Allowlist.
        let mut wsl_toml = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            wsl_toml,
            "[client]\nthinlto_scope = \"workspace-libs\"\nthinlto_crates = [\"arrow-arith\"]\n"
        )
        .unwrap();
        let wsl_cfg = Config::load_with_env(Some(wsl_toml.path()), &|_| None).unwrap();
        assert_eq!(wsl_cfg.client.thinlto_scope, ThinLtoScope::WorkspaceLibs);
        assert_eq!(wsl_cfg.client.thinlto_scope.as_str(), "workspace-libs");
        let fp_wsl = wsl_cfg.client.thinlto_scope_fingerprint();
        assert!(
            fp_wsl.starts_with("workspace-libs:") && fp_wsl.len() == "workspace-libs:".len() + 8,
            "unexpected workspace-libs fingerprint: {fp_wsl}"
        );

        let mut wsl_alias_toml = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            wsl_alias_toml,
            "[client]\nthinlto_scope = \"workspace_libs\"\n"
        )
        .unwrap();
        let wsl_alias_cfg = Config::load_with_env(Some(wsl_alias_toml.path()), &|_| None).unwrap();
        assert_eq!(
            wsl_alias_cfg.client.thinlto_scope,
            ThinLtoScope::WorkspaceLibs
        );
        assert_eq!(
            wsl_alias_cfg.client.thinlto_scope_fingerprint(),
            "workspace-libs"
        );

        let env_wsl_alias = Config::load_with_env(None, &|k| match k {
            "SHARDC_THINLTO_SCOPE" => Some("workspace_libs".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_wsl_alias.client.thinlto_scope,
            ThinLtoScope::WorkspaceLibs
        );

        let env_wsl = Config::load_with_env(None, &|k| match k {
            "SHARDC_THINLTO_SCOPE" => Some("workspace-libs".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_wsl.client.thinlto_scope, ThinLtoScope::WorkspaceLibs);

        let env_al = Config::load_with_env(None, &|k| match k {
            "SHARDC_THINLTO_SCOPE" => Some("allowlist".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_al.client.thinlto_scope, ThinLtoScope::Allowlist);

        assert_eq!(
            serde_json::to_string(&ThinLtoScope::WorkspaceLibs).unwrap(),
            "\"workspace-libs\""
        );
        assert_eq!(
            serde_json::to_string(&ThinLtoScope::Allowlist).unwrap(),
            "\"allowlist\""
        );

        let mut al_toml = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            al_toml,
            "[client]\nthinlto_scope = \"allowlist\"\nthinlto_crates = [\"arrow-arith\"]\n"
        )
        .unwrap();
        let al_cfg = Config::load_with_env(Some(al_toml.path()), &|_| None).unwrap();
        assert_eq!(al_cfg.client.thinlto_scope, ThinLtoScope::Allowlist);
        assert_eq!(al_cfg.client.thinlto_scope.as_str(), "allowlist");
        let fp_al = al_cfg.client.thinlto_scope_fingerprint();
        assert!(
            fp_al.starts_with("allowlist:") && fp_al.len() == "allowlist:".len() + 8,
            "unexpected allowlist fingerprint: {fp_al}"
        );

        let al_empty = ClientConfig {
            thinlto_scope: ThinLtoScope::Allowlist,
            thinlto_crates: Vec::new(),
            ..ClientConfig::default()
        };
        assert_eq!(al_empty.thinlto_scope_fingerprint(), "allowlist");

        let ws_same_crate = ClientConfig {
            thinlto_scope: ThinLtoScope::Workspace,
            thinlto_crates: vec!["arrow_arith".to_string()],
            ..ClientConfig::default()
        };
        let fp_ws_same = ws_same_crate.thinlto_scope_fingerprint();
        assert_ne!(fp_ws_same, fp_wsl);
        assert_ne!(fp_ws_same, fp_al);
        assert_ne!(fp_wsl, fp_al);
        assert_eq!(
            fp_ws_same.strip_prefix("workspace:"),
            fp_wsl.strip_prefix("workspace-libs:")
        );
        assert_eq!(
            fp_ws_same.strip_prefix("workspace:"),
            fp_al.strip_prefix("allowlist:")
        );
    }

    #[test]
    fn thinlto_leader_defaults_toml_and_env() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(default_cfg.client.thinlto_leader, ThinLtoLeaderMode::Remote);
        assert_eq!(
            default_cfg.coordinator.max_client_dtlto_streams_per_tenant,
            4
        );

        for (raw, expected) in [
            ("local", ThinLtoLeaderMode::Local),
            ("auto", ThinLtoLeaderMode::Auto),
            ("remote", ThinLtoLeaderMode::Remote),
        ] {
            let mut toml_file = tempfile::NamedTempFile::new().unwrap();
            writeln!(
                toml_file,
                "[client]\nthinlto_leader = \"{raw}\"\n"
            )
            .unwrap();
            let toml_cfg = Config::load_with_env(Some(toml_file.path()), &|_| None).unwrap();
            assert_eq!(toml_cfg.client.thinlto_leader, expected);
        }

        let mut toml_file = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            toml_file,
            "[client]\nthinlto_leader = \"local\"\n"
        )
        .unwrap();

        let env_auto = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_THINLTO_LEADER" => Some("auto".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_auto.client.thinlto_leader, ThinLtoLeaderMode::Auto);

        let empty_ignored = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_THINLTO_LEADER" => Some("   ".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(empty_ignored.client.thinlto_leader, ThinLtoLeaderMode::Local);

        let err = Config::load_with_env(None, &|k| match k {
            "SHARDC_THINLTO_LEADER" => Some("bogus".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("SHARDC_THINLTO_LEADER"),
            "expected error to mention SHARDC_THINLTO_LEADER, got: {err}"
        );
    }

    #[test]
    fn thinlto_codegen_units_defaults_toml_env_validation_and_fingerprint() {
        assert_eq!(ThinLtoCodegenUnits::Auto.target_cgu(), Some(32));
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(
            default_cfg.client.thinlto_codegen_units,
            ThinLtoCodegenUnits::Auto
        );
        assert!(!default_cfg.client.has_thinlto_rewrites());
        assert_eq!(default_cfg.client.thinlto_scope_fingerprint(), "workspace-libs");

        let wsl_off = ClientConfig {
            thinlto_scope: ThinLtoScope::WorkspaceLibs,
            thinlto_codegen_units: ThinLtoCodegenUnits::Off,
            ..ClientConfig::default()
        };
        assert!(!wsl_off.has_thinlto_rewrites());
        assert_eq!(wsl_off.thinlto_scope_fingerprint(), "workspace-libs:cgu-off");

        let wsl_blank_crates = ClientConfig {
            thinlto_scope: ThinLtoScope::WorkspaceLibs,
            thinlto_crates: vec!["  ".to_string()],
            thinlto_codegen_units: ThinLtoCodegenUnits::Auto,
            ..ClientConfig::default()
        };
        assert!(!wsl_blank_crates.has_thinlto_rewrites());

        let full_libs_off = ClientConfig {
            thinlto_scope: ThinLtoScope::FullLibs,
            thinlto_codegen_units: ThinLtoCodegenUnits::Off,
            ..ClientConfig::default()
        };
        assert!(full_libs_off.has_thinlto_rewrites());
        assert_eq!(full_libs_off.thinlto_scope_fingerprint(), "full-libs:cgu-off");

        let full_auto = ClientConfig {
            thinlto_scope: ThinLtoScope::Full,
            thinlto_codegen_units: ThinLtoCodegenUnits::Auto,
            ..ClientConfig::default()
        };
        assert!(!full_auto.has_thinlto_rewrites());
        assert_eq!(full_auto.thinlto_scope_fingerprint(), "full");

        let mut toml_file = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            toml_file,
            "[client]\nthinlto_scope = \"workspace-libs\"\nthinlto_crates = [\"arrow-arith\"]\nthinlto_codegen_units = 64\n"
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(toml_file.path()), &|_| None).unwrap();
        assert_eq!(
            toml_cfg.client.thinlto_codegen_units,
            ThinLtoCodegenUnits::Fixed(64)
        );
        assert!(toml_cfg.client.has_thinlto_rewrites());
        let fp_wsl_cgu = toml_cfg.client.thinlto_scope_fingerprint();
        assert!(
            fp_wsl_cgu.starts_with("workspace-libs:")
                && fp_wsl_cgu.ends_with(":cgu64")
                && fp_wsl_cgu.len() == "workspace-libs:".len() + 8 + ":cgu64".len(),
            "unexpected fingerprint: {fp_wsl_cgu}"
        );

        let full_libs_cgu = ClientConfig {
            thinlto_scope: ThinLtoScope::FullLibs,
            thinlto_codegen_units: ThinLtoCodegenUnits::Fixed(64),
            ..ClientConfig::default()
        };
        assert!(full_libs_cgu.has_thinlto_rewrites());
        assert_eq!(full_libs_cgu.thinlto_scope_fingerprint(), "full-libs:cgu64");

        let wsl_crates = ClientConfig {
            thinlto_scope: ThinLtoScope::WorkspaceLibs,
            thinlto_crates: vec!["foo".to_string()],
            thinlto_codegen_units: ThinLtoCodegenUnits::Auto,
            ..ClientConfig::default()
        };
        assert!(wsl_crates.has_thinlto_rewrites());

        let full_cgu = ClientConfig {
            thinlto_scope: ThinLtoScope::Full,
            thinlto_codegen_units: ThinLtoCodegenUnits::Fixed(64),
            ..ClientConfig::default()
        };
        assert!(full_cgu.has_thinlto_rewrites());
        assert_eq!(full_cgu.thinlto_scope_fingerprint(), "full:cgu64");

        let wsl_no_crates = ClientConfig {
            thinlto_scope: ThinLtoScope::WorkspaceLibs,
            thinlto_codegen_units: ThinLtoCodegenUnits::Fixed(64),
            ..ClientConfig::default()
        };
        assert!(wsl_no_crates.has_thinlto_rewrites());
        assert_eq!(
            wsl_no_crates.thinlto_scope_fingerprint(),
            "workspace-libs:cgu64"
        );

        let ws_auto = ClientConfig {
            thinlto_scope: ThinLtoScope::Workspace,
            ..ClientConfig::default()
        };
        assert!(ws_auto.has_thinlto_rewrites());

        let al_auto = ClientConfig {
            thinlto_scope: ThinLtoScope::Allowlist,
            ..ClientConfig::default()
        };
        assert!(al_auto.has_thinlto_rewrites());

        for (toml_val, expected) in [
            ("\"auto\"", ThinLtoCodegenUnits::Auto),
            ("\"off\"", ThinLtoCodegenUnits::Off),
            ("\"none\"", ThinLtoCodegenUnits::Off),
            ("\"0\"", ThinLtoCodegenUnits::Off),
            ("0", ThinLtoCodegenUnits::Off),
            ("16", ThinLtoCodegenUnits::Fixed(16)),
            ("64", ThinLtoCodegenUnits::Fixed(64)),
        ] {
            let mut tf = tempfile::NamedTempFile::new().unwrap();
            writeln!(tf, "[client]\nthinlto_codegen_units = {toml_val}\n").unwrap();
            let parsed = Config::load_with_env(Some(tf.path()), &|_| None).unwrap();
            assert_eq!(
                parsed.client.thinlto_codegen_units, expected,
                "failed for TOML thinlto_codegen_units = {toml_val}"
            );
        }

        let env_override = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_THINLTO_CODEGEN_UNITS" => Some("32".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_override.client.thinlto_codegen_units,
            ThinLtoCodegenUnits::Fixed(32)
        );

        let env_empty_ignored = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_THINLTO_CODEGEN_UNITS" => Some("   ".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_empty_ignored.client.thinlto_codegen_units,
            ThinLtoCodegenUnits::Fixed(64)
        );

        for (env_val, expected) in [
            ("auto", ThinLtoCodegenUnits::Auto),
            ("AUTO", ThinLtoCodegenUnits::Auto),
            ("0", ThinLtoCodegenUnits::Off),
            ("off", ThinLtoCodegenUnits::Off),
            ("NONE", ThinLtoCodegenUnits::Off),
            ("Off", ThinLtoCodegenUnits::Off),
            ("16", ThinLtoCodegenUnits::Fixed(16)),
            ("64", ThinLtoCodegenUnits::Fixed(64)),
        ] {
            let overridden = Config::load_with_env(Some(toml_file.path()), &|k| match k {
                "SHARDC_THINLTO_CODEGEN_UNITS" => Some(env_val.to_string()),
                _ => None,
            })
            .unwrap();
            assert_eq!(
                overridden.client.thinlto_codegen_units, expected,
                "expected {env_val:?} to parse as {expected:?}"
            );
        }

        for bad in ["1", "257", "-1", "bogus"] {
            let err = Config::load_with_env(None, &|k| match k {
                "SHARDC_THINLTO_CODEGEN_UNITS" => Some(bad.to_string()),
                _ => None,
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("thinlto_codegen_units")
                    || err.to_string().contains("SHARDC_THINLTO_CODEGEN_UNITS"),
                "expected error for {bad:?} to mention thinlto_codegen_units, got: {err}"
            );
        }

        for bad_toml_val in ["1", "257", "-1", "\"bogus\""] {
            let mut bad_toml = tempfile::NamedTempFile::new().unwrap();
            writeln!(
                bad_toml,
                "[client]\nthinlto_codegen_units = {bad_toml_val}\n"
            )
            .unwrap();
            let err_toml = Config::load_with_env(Some(bad_toml.path()), &|_| None).unwrap_err();
            let msg = format!("{err_toml:#}");
            assert!(
                msg.contains("thinlto_codegen_units"),
                "expected TOML error for {bad_toml_val} to mention thinlto_codegen_units, got: {msg}"
            );
        }
    }

    #[test]
    fn worker_delta_base_cache_max_bytes_defaults_and_resolver() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(default_cfg.worker.cas_max_bytes, 20 * 1024 * 1024 * 1024);
        assert_eq!(default_cfg.worker.delta_base_cache_max_bytes, None);
        assert_eq!(
            default_cfg.worker.resolved_delta_base_cache_max_bytes(),
            8 * 1024 * 1024 * 1024
        );
        assert!(default_cfg.worker.delta_base_cache_enabled());

        let cas_8g = WorkerConfig {
            cas_max_bytes: 8 * 1024 * 1024 * 1024,
            ..WorkerConfig::default()
        };
        assert_eq!(
            cas_8g.resolved_delta_base_cache_max_bytes(),
            4 * 1024 * 1024 * 1024
        );
        assert!(cas_8g.delta_base_cache_enabled());

        let cas_16m = WorkerConfig {
            cas_max_bytes: 16 * 1024 * 1024,
            ..WorkerConfig::default()
        };
        assert_eq!(
            cas_16m.resolved_delta_base_cache_max_bytes(),
            8 * 1024 * 1024
        );
        assert!(!cas_16m.delta_base_cache_enabled());

        let cas_zero = WorkerConfig {
            cas_max_bytes: 0,
            ..WorkerConfig::default()
        };
        assert_eq!(cas_zero.resolved_delta_base_cache_max_bytes(), 0);
        assert!(!cas_zero.delta_base_cache_enabled());
    }

    #[test]
    fn worker_delta_base_cache_max_bytes_toml_and_env_overrides() {
        let mut toml_zero = tempfile::NamedTempFile::new().unwrap();
        writeln!(toml_zero, "[worker]\ndelta_base_cache_max_bytes = 0\n").unwrap();
        let cfg_zero = Config::load_with_env(Some(toml_zero.path()), &|_| None).unwrap();
        assert_eq!(cfg_zero.worker.delta_base_cache_max_bytes, Some(0));
        assert_eq!(cfg_zero.worker.resolved_delta_base_cache_max_bytes(), 0);
        assert!(!cfg_zero.worker.delta_base_cache_enabled());

        let mut toml_16g = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            toml_16g,
            "[worker]\ncas_max_bytes = 21474836480\ndelta_base_cache_max_bytes = 17179869184\n"
        )
        .unwrap();
        let cfg_16g = Config::load_with_env(Some(toml_16g.path()), &|_| None).unwrap();
        assert_eq!(
            cfg_16g.worker.delta_base_cache_max_bytes,
            Some(17_179_869_184)
        );
        assert_eq!(
            cfg_16g.worker.resolved_delta_base_cache_max_bytes(),
            17_179_869_184
        );
        assert!(cfg_16g.worker.delta_base_cache_enabled());

        let cfg_env_override = Config::load_with_env(Some(toml_16g.path()), &|k| match k {
            "SHARDC_WORKER_DELTA_BASE_CACHE_MAX_BYTES" => Some("33554432".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            cfg_env_override.worker.delta_base_cache_max_bytes,
            Some(33_554_432)
        );
        assert_eq!(
            cfg_env_override
                .worker
                .resolved_delta_base_cache_max_bytes(),
            33_554_432
        );
        assert!(cfg_env_override.worker.delta_base_cache_enabled());

        let cfg_env_disable = Config::load_with_env(Some(toml_16g.path()), &|k| match k {
            "SHARDC_WORKER_DELTA_BASE_CACHE_MAX_BYTES" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg_env_disable.worker.delta_base_cache_max_bytes, Some(0));
        assert!(!cfg_env_disable.worker.delta_base_cache_enabled());

        let err = Config::load_with_env(None, &|k| match k {
            "SHARDC_WORKER_DELTA_BASE_CACHE_MAX_BYTES" => Some("not-a-number".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("SHARDC_WORKER_DELTA_BASE_CACHE_MAX_BYTES"),
            "expected error to mention SHARDC_WORKER_DELTA_BASE_CACHE_MAX_BYTES, got: {err}"
        );
    }

    #[test]
    fn split_debuginfo_defaults_toml_env_validation_and_marker_value() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert_eq!(default_cfg.client.split_debuginfo, SplitDebuginfoMode::Auto);
        assert_eq!(default_cfg.client.split_debuginfo_marker_value(), "unpacked");

        for (raw, expected, expected_marker) in [
            ("auto", SplitDebuginfoMode::Auto, "unpacked"),
            ("unpacked", SplitDebuginfoMode::Unpacked, "unpacked"),
            ("off", SplitDebuginfoMode::Off, "off"),
        ] {
            let mut toml_file = tempfile::NamedTempFile::new().unwrap();
            writeln!(toml_file, "[client]\nsplit_debuginfo = \"{raw}\"\n").unwrap();
            let toml_cfg = Config::load_with_env(Some(toml_file.path()), &|_| None).unwrap();
            assert_eq!(toml_cfg.client.split_debuginfo, expected);
            assert_eq!(toml_cfg.client.split_debuginfo.as_str(), raw);
            assert_eq!(
                toml_cfg.client.split_debuginfo_marker_value(),
                expected_marker
            );
        }

        let mut toml_file = tempfile::NamedTempFile::new().unwrap();
        writeln!(toml_file, "[client]\nsplit_debuginfo = \"off\"\n").unwrap();

        let env_unpacked = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_SPLIT_DEBUGINFO" => Some("unpacked".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_unpacked.client.split_debuginfo,
            SplitDebuginfoMode::Unpacked
        );

        let empty_ignored = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_SPLIT_DEBUGINFO" => Some("   ".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(empty_ignored.client.split_debuginfo, SplitDebuginfoMode::Off);

        let err = Config::load_with_env(None, &|k| match k {
            "SHARDC_SPLIT_DEBUGINFO" => Some("packed".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("SHARDC_SPLIT_DEBUGINFO"),
            "expected error to mention SHARDC_SPLIT_DEBUGINFO, got: {err}"
        );
    }

    #[test]
    fn speculative_build_scripts_defaults_true_and_honors_env_override() {
        let default_cfg = Config::load_with_env(None, &|_| None).unwrap();
        assert!(default_cfg.client.speculative_build_scripts);

        let disabled_env = Config::load_with_env(None, &|k| match k {
            "SHARDC_SPECULATIVE_BUILD_SCRIPTS" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(!disabled_env.client.speculative_build_scripts);

        let mut toml_file = tempfile::NamedTempFile::new().unwrap();
        writeln!(toml_file, "[client]\nspeculative_build_scripts = false\n").unwrap();
        let toml_disabled = Config::load_with_env(Some(toml_file.path()), &|_| None).unwrap();
        assert!(!toml_disabled.client.speculative_build_scripts);

        let env_enabled = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            "SHARDC_SPECULATIVE_BUILD_SCRIPTS" => Some("true".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(env_enabled.client.speculative_build_scripts);

        let err = Config::load_with_env(None, &|k| match k {
            "SHARDC_SPECULATIVE_BUILD_SCRIPTS" => Some("notabool".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("SHARDC_SPECULATIVE_BUILD_SCRIPTS"),
            "expected error to mention SHARDC_SPECULATIVE_BUILD_SCRIPTS, got: {err}"
        );
    }

    #[test]
    fn worker_fast_rmeta_config_defaults_toml_and_env_overrides() {
        let default_cfg = Config::load_with_env_options(None, true, &|_| None).unwrap();
        assert_eq!(default_cfg.worker.fast_rmeta_bundle_dir, None);
        assert_eq!(default_cfg.worker.fast_rmeta_bundle_s3_uri, None);
        assert_eq!(default_cfg.worker.fast_rmeta_bundle_s3_sha256, None);
        assert_eq!(
            default_cfg.worker.fast_rmeta_min_source_bytes,
            262_144
        );

        let mut toml_file = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            toml_file,
            "[worker]\n\
             fast_rmeta_bundle_dir = \"/opt/fast-rmeta\"\n\
             fast_rmeta_bundle_s3_uri = \"s3://bucket/worker-releases/bundle.tar.zst\"\n\
             fast_rmeta_bundle_s3_sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\
             fast_rmeta_min_source_bytes = 524288\n"
        )
        .unwrap();
        let toml_cfg = Config::load_with_env(Some(toml_file.path()), &|_| None).unwrap();
        assert_eq!(
            toml_cfg.worker.fast_rmeta_bundle_dir,
            Some(PathBuf::from("/opt/fast-rmeta"))
        );
        assert_eq!(
            toml_cfg.worker.fast_rmeta_bundle_s3_uri.as_deref(),
            Some("s3://bucket/worker-releases/bundle.tar.zst")
        );
        assert_eq!(
            toml_cfg.worker.fast_rmeta_bundle_s3_sha256.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(toml_cfg.worker.fast_rmeta_min_source_bytes, 524_288);

        let empty_ignored = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            ENV_SHARDC_FAST_RMETA_BUNDLE_DIR => Some(String::new()),
            ENV_SHARDC_FAST_RMETA_BUNDLE_S3_URI => Some(String::new()),
            ENV_SHARDC_FAST_RMETA_BUNDLE_SHA256 => Some(String::new()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            empty_ignored.worker.fast_rmeta_bundle_dir,
            Some(PathBuf::from("/opt/fast-rmeta"))
        );
        assert_eq!(
            empty_ignored.worker.fast_rmeta_bundle_s3_uri.as_deref(),
            Some("s3://bucket/worker-releases/bundle.tar.zst")
        );
        assert_eq!(
            empty_ignored.worker.fast_rmeta_bundle_s3_sha256.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );

        let env_override = Config::load_with_env(Some(toml_file.path()), &|k| match k {
            ENV_SHARDC_FAST_RMETA_BUNDLE_DIR => Some("/var/lib/fast-rmeta".to_string()),
            ENV_SHARDC_FAST_RMETA_BUNDLE_S3_URI => {
                Some("s3://other-bucket/worker-releases/new.tar.zst".to_string())
            }
            ENV_SHARDC_FAST_RMETA_BUNDLE_SHA256 => {
                Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string())
            }
            ENV_SHARDC_FAST_RMETA_MIN_SOURCE_BYTES => Some("1048576".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_override.worker.fast_rmeta_bundle_dir,
            Some(PathBuf::from("/var/lib/fast-rmeta"))
        );
        assert_eq!(
            env_override.worker.fast_rmeta_bundle_s3_uri.as_deref(),
            Some("s3://other-bucket/worker-releases/new.tar.zst")
        );
        assert_eq!(
            env_override.worker.fast_rmeta_bundle_s3_sha256.as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(env_override.worker.fast_rmeta_min_source_bytes, 1_048_576);

        let err = Config::load_with_env_options(None, true, &|k| match k {
            ENV_SHARDC_FAST_RMETA_MIN_SOURCE_BYTES => Some("not-a-number".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains(ENV_SHARDC_FAST_RMETA_MIN_SOURCE_BYTES),
            "expected error to mention {ENV_SHARDC_FAST_RMETA_MIN_SOURCE_BYTES}, got: {err}"
        );
    }
}
