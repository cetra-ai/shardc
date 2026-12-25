use std::path::{Path, PathBuf};

use clap::Parser;

pub const CARGO_LOCATE_BIN_NAME: &str = "shardc-cargo-locate";
pub const GUEST_INIT_BIN_NAME: &str = "shardc-guest-init";
pub const LOCAL_DTLTO_CC_BIN_NAME: &str = "shardc-local-dtlto-cc";
pub const LOCAL_DTLTO_LD_BIN_NAME: &str = "ld.lld";
pub const INTERNAL_BITCODE_COMPILE_SUBCOMMAND: &str = "__internal-bitcode-compile";
pub const INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND: &str = "__internal-dtlto-distributor";
pub const INTERNAL_GUEST_INIT_SUBCOMMAND: &str = "__internal-guest-init";
pub const INTERNAL_GUEST_WORKER_SUBCOMMAND: &str = "__internal-guest-worker";

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Invocation {
    Command(Cli),
    Wrapper {
        rustc_path: PathBuf,
        args: Vec<String>,
    },
    Rustdoc {
        args: Vec<String>,
    },
    LldDriver {
        args: Vec<String>,
    },
    DoctestCapture {
        args: Vec<String>,
    },
    CargoLocate {
        args: Vec<String>,
    },
    InternalBitcodeCompile {
        args: Vec<String>,
    },
    InternalDtltoDistributor {
        args: Vec<String>,
    },
    LocalDtltoCc {
        args: Vec<String>,
    },
    LocalDtltoLd {
        args: Vec<String>,
    },
    GuestInit {
        args: Vec<String>,
    },
    InternalGuestWorker {
        args: Vec<String>,
    },
    CcWrapper {
        is_cxx: bool,
        is_msvc: bool,
        args: Vec<String>,
    },
    CargoShim {
        args: Vec<String>,
    },
}

#[derive(Debug, Clone, clap::Parser)]
#[command(name = "shardc", version, about = "Distributed Rust compilation")]
pub struct Cli {
    #[arg(long, global = false)]
    pub config: Option<PathBuf>,
    #[arg(long, global = false, conflicts_with = "config")]
    pub no_config: bool,
    #[arg(long, global = false)]
    pub no_cache: bool,
    #[arg(long, global = false, conflicts_with = "no_thin_target")]
    pub thin_target: bool,
    #[arg(long, global = false, conflicts_with = "thin_target")]
    pub no_thin_target: bool,
    /// Control which crates emit ThinLTO bitcode (`workspace-libs` = workspace libraries + allowlisted crates only [default], `full-libs` = all third-party + workspace libs keep ThinLTO bitcode while `bin` crates with `-C linker-plugin-lto` compile native `.o` and link via DTLTO, `full` = all crates including `bin` CGUs, `workspace` = workspace + allowlisted crates only, `allowlist` = allowlisted crates only).
    #[arg(long, value_enum, global = false)]
    pub thinlto_scope: Option<crate::config::ThinLtoScope>,
    /// Control where the ThinLTO DTLTO leader runs (`remote` = remote worker, `local` = local Linux workstation, `auto` = local when eligible).
    #[arg(long, value_enum, global = false)]
    pub thinlto_leader: Option<crate::config::ThinLtoLeaderMode>,
    /// Additional crate name to keep ThinLTO enabled on when `--thinlto-scope` is `workspace`, `workspace-libs`, or `allowlist` (repeatable or comma-separated).
    #[arg(long = "thinlto-crate", global = false)]
    pub thinlto_crates: Vec<String>,
    /// Override `-C codegen-units=N` on ThinLTO-enabled `lib`/`rlib` crates (`auto` = lift explicit `<32` to `32` [default], `off`/`0`/`none` = disable, `2..=256` = force floor `N` even when absent).
    #[arg(long, global = false, value_name = "N|auto|off")]
    pub thinlto_codegen_units: Option<crate::config::ThinLtoCodegenUnits>,
    /// Control transparent Linux `-C split-debuginfo=unpacked` activation on debuginfo builds (`auto` = enabled unless `--thinlto-leader local|auto` link, `unpacked` = force, `off` = disable).
    #[arg(long, value_enum, global = false)]
    pub split_debuginfo: Option<crate::config::SplitDebuginfoMode>,
    #[arg(long, global = false)]
    pub tls_ca_cert: Option<PathBuf>,
    #[arg(long, global = false)]
    pub auth_token_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, clap::Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    Coordinator {
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        multi_tenant: bool,
        #[arg(long)]
        auth_db: Option<PathBuf>,
        #[arg(long)]
        require_sandboxed_workers: Option<bool>,
        #[arg(long)]
        require_microvm_workers: Option<bool>,
        #[arg(long)]
        metrics_listen: Option<String>,
        #[arg(long)]
        advertised_burst_cores: Option<u32>,
        #[arg(long)]
        s3_bucket: Option<String>,
        #[arg(long)]
        s3_region: Option<String>,
        #[arg(long)]
        s3_endpoint_url: Option<String>,
        #[arg(long)]
        s3_prefix: Option<String>,
        #[arg(long)]
        s3_tier_threshold_bytes: Option<u64>,
        #[arg(long)]
        s3_presign_ttl_secs: Option<u64>,
        #[arg(long)]
        tenant_auto_install_max_per_day: Option<u32>,
        #[arg(long, value_name = "SEMVER")]
        latest_client_version: Option<String>,
        #[arg(long, value_name = "SEMVER")]
        min_client_version: Option<String>,
    },
    Worker {
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        work_dir: Option<PathBuf>,
        #[arg(long)]
        max_jobs: Option<u32>,
        #[arg(long)]
        worker_id: Option<String>,
        #[arg(long)]
        allow_root: bool,
        #[arg(long)]
        auto_install_toolchains: bool,
        #[arg(long)]
        max_auto_installed_toolchains: Option<usize>,
        #[arg(long)]
        cas_listen: Option<String>,
        #[arg(long)]
        cas_advertise: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        auth_token_ssm_param: Option<String>,
        #[arg(long)]
        tenant_pool: Option<String>,
        #[arg(long)]
        sandbox_mode: Option<String>,
        #[arg(long)]
        bwrap_path: Option<PathBuf>,
        #[arg(long)]
        seccomp_mode: Option<String>,
        #[arg(long)]
        cgroup_cpu_mode: Option<String>,
        #[arg(long)]
        cgroup_root: Option<PathBuf>,
        #[arg(long)]
        drain_timeout_secs: Option<u64>,
        #[arg(long)]
        imds_spot_monitor: bool,
        #[arg(long)]
        discovery_cache_file: Option<PathBuf>,
        #[arg(long)]
        warm_discovery_cache: bool,
        #[arg(long)]
        kvm_data_dir: Option<PathBuf>,
        #[arg(long)]
        mkfs_erofs_path: Option<PathBuf>,
        #[arg(long)]
        prepack_erofs_toolchains: bool,
        #[arg(long)]
        kvm_launcher_socket: Option<PathBuf>,
        #[arg(long)]
        kvm_kernel_path: Option<PathBuf>,
        #[arg(long)]
        kvm_rootfs_path: Option<PathBuf>,
        #[arg(long)]
        firecracker_path: Option<PathBuf>,
        #[arg(long)]
        jailer_path: Option<PathBuf>,
        #[arg(long)]
        vm_max_vcpus: Option<u32>,
        #[arg(long)]
        vm_max_mem_mib: Option<u32>,
        #[arg(long)]
        vm_scratch_size_mib: Option<u64>,
        #[arg(long)]
        max_warm_vms: Option<usize>,
        #[arg(long)]
        vm_idle_ttl_secs: Option<u64>,
        #[arg(long)]
        vm_drop_caches_grace_secs: Option<u64>,
        #[arg(long)]
        vm_pressure_evict_grace_secs: Option<u64>,
        #[arg(long)]
        vm_free_ram_watermark_fraction: Option<f64>,
        #[arg(long)]
        vm_max_lifetime_secs: Option<u64>,
        #[arg(long)]
        vm_max_jobs: Option<u64>,
    },
    /// Privileged host VMM launcher daemon managing jailed Firecracker microVMs.
    VmmLauncher {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        kvm_data_dir: PathBuf,
        #[arg(long)]
        kernel_path: Option<PathBuf>,
        #[arg(long)]
        rootfs_path: Option<PathBuf>,
        #[arg(long, default_value = "/usr/local/bin/firecracker")]
        firecracker_path: PathBuf,
        #[arg(long, default_value = "/usr/local/bin/jailer")]
        jailer_path: PathBuf,
        #[arg(long, default_value = "/usr/sbin/mkfs.ext4")]
        mkfs_ext4_path: PathBuf,
        /// Unprivileged host `worker` UID permitted to call this launcher (MUST be > 0).
        #[arg(long)]
        worker_uid: u32,
        #[arg(long)]
        worker_gid: u32,
        #[arg(long, default_value_t = crate::config::DEFAULT_VM_UID_BASE)]
        vm_uid_base: u32,
        #[arg(long, default_value_t = crate::config::DEFAULT_VM_UID_COUNT)]
        vm_uid_count: u32,
        #[arg(long, default_value = crate::config::DEFAULT_VMM_PARENT_CGROUP)]
        parent_cgroup: String,
        #[arg(long, default_value_t = crate::config::DEFAULT_VMM_MEMORY_MAX_FRACTION)]
        vmm_memory_max_fraction: f64,
        #[arg(long, default_value_t = crate::config::DEFAULT_VMM_OVERHEAD_MIB)]
        vmm_overhead_mib: u64,
    },
    #[command(disable_help_flag = true, disable_version_flag = true)]
    Wrap {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        args: Vec<String>,
    },
    Status {
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        /// Show detailed per-worker metrics and installed toolchains
        #[arg(short, long)]
        verbose: bool,
        /// Output status as structured JSON
        #[arg(long)]
        json: bool,
    },
    #[command(disable_help_flag = true, disable_version_flag = true)]
    Cargo {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    Daemon {
        /// Override Unix socket path
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        /// Idle shutdown timeout in seconds (applies to foreground daemon or restart)
        #[arg(long)]
        idle_timeout: Option<u64>,
        #[command(subcommand)]
        action: Option<DaemonCommand>,
    },
    Hydrate {
        path: Option<PathBuf>,
        /// Show why stubs were hydrated in the target directory (read-only; does not download stubs).
        #[arg(long)]
        why: bool,
        /// Emit machine-readable JSON (requires `--why`).
        #[arg(long, requires = "why")]
        json: bool,
    },
    Whoami {
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
    },
    /// Authenticate with a Coordinator, store token in a 0600 file, and update client config.
    Login {
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        allow_insecure_http_token: bool,
        #[arg(long, conflicts_with = "token_file_in")]
        token_stdin: bool,
        #[arg(long = "token-file")]
        token_file_in: Option<PathBuf>,
        #[arg(long = "token-out")]
        token_file_out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect a Cargo workspace and optionally configure .cargo/config.toml.
    Init {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        write_cargo_config: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run end-to-end diagnostics for config, auth, local toolchain, cluster, and CAS.
    Doctor {
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        fix: bool,
        #[arg(long, short = 'v')]
        verbose: bool,
        #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
        color: ColorChoice,
    },
    Usage {
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        tenant_id: Option<String>,
        #[arg(long)]
        days: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    Token {
        #[command(subcommand)]
        action: TokenCommand,
    },
    Tenant {
        #[command(subcommand)]
        action: TenantCommand,
    },
    Prewarm {
        #[command(subcommand)]
        action: PrewarmCommand,
    },
    /// Enable the passive `cargo` PATH shim (`~/.shardc/shims/cargo`).
    Enable {
        #[arg(long)]
        shim_dir: Option<PathBuf>,
        #[arg(long)]
        no_symlink: bool,
        #[arg(long)]
        json: bool,
    },
    /// Disable the passive `cargo` PATH shim (explicit `shardc cargo` still works).
    Disable {
        #[arg(long)]
        json: bool,
    },
    /// Update the shardc CLI to the latest (or a specific) GitHub release.
    Update {
        /// Specific release tag to install (e.g. "v0.3.6" or "0.3.6"). Defaults to latest.
        #[arg(long)]
        version: Option<String>,
        /// Check whether a newer version is available without modifying the binary.
        #[arg(long)]
        check: bool,
        /// Reinstall even if already on the target version.
        #[arg(long)]
        force: bool,
        /// Print machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Uninstall shardc, remove its passive cargo shim and shell PATH entries, and stop the local daemon.
    Uninstall {
        /// Also remove configuration and credentials (~/.config/shardc or ~/Library/Application Support/shardc).
        #[arg(long)]
        purge: bool,
        /// Skip interactive confirmation prompt.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Print what would be removed without modifying any files.
        #[arg(long)]
        dry_run: bool,
        /// Print machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run a local stdio MCP (Model Context Protocol) server for AI coding agents
    Mcp {
        /// Optional default working directory for shardc_cargo tool invocations
        #[arg(long)]
        default_cwd: Option<PathBuf>,
        /// Maximum execution timeout in seconds for shardc_cargo (default 300, max 1800)
        #[arg(long, default_value_t = 300)]
        default_timeout_secs: u64,
    },
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum DaemonCommand {
    /// Show live status of the local shardc daemon
    Status {
        /// Output daemon info as JSON
        #[arg(long)]
        json: bool,
        /// Override TLS CA certificate path (affects socket fingerprint)
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        /// Override auth token file path (affects socket fingerprint)
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
    },
    /// Gracefully stop the local shardc daemon
    Stop {
        /// Stop even if active builds or client connections exist, or if the daemon speaks an older protocol
        #[arg(long)]
        force: bool,
        /// Override TLS CA certificate path (affects socket fingerprint)
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        /// Override auth token file path (affects socket fingerprint)
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
    },
    /// Gracefully restart the local shardc daemon
    Restart {
        /// Restart even if active builds or client connections exist, or if the daemon speaks an older protocol
        #[arg(long)]
        force: bool,
        /// Override idle timeout in seconds for the newly started daemon
        #[arg(long)]
        idle_timeout: Option<u64>,
        /// Override TLS CA certificate path (affects socket fingerprint)
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        /// Override auth token file path (affects socket fingerprint)
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum PrewarmCommand {
    GenerateSeed {
        #[arg(long)]
        dump: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        #[arg(long, default_value_t = 5)]
        max_deps: u32,
        #[arg(long, default_value_t = 1)]
        versions_per_crate: usize,
    },
    Seed {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value = "dev,release-unwind,release-abort")]
        profiles: String,
        #[arg(long)]
        toolchain: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value_t = 25)]
        batch_size: usize,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    Stats {
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Daemon {
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        worker_id: Option<String>,
        #[arg(long, default_value_t = 15)]
        poll_interval_secs: u64,
        #[arg(long, default_value_t = 4)]
        batch_size: u32,
        #[arg(long, default_value_t = 600)]
        lease_secs: u64,
        #[arg(long = "rustc-release")]
        rustc_releases: Vec<String>,
        #[arg(long = "target-triple")]
        target_triples: Vec<String>,
        #[arg(long)]
        once: bool,
    },
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum TokenCommand {
    Create {
        #[arg(long)]
        role: String,
        #[arg(long)]
        tenant_id: Option<String>,
        #[arg(long = "pool")]
        pools: Vec<String>,
        #[arg(long)]
        worker_id_prefix: Option<String>,
        #[arg(long)]
        plan: Option<String>,
        #[arg(long)]
        fair_share_weight: Option<u32>,
        #[arg(long)]
        max_concurrent_jobs: Option<u32>,
        #[arg(long)]
        max_private_cas_bytes: Option<u64>,
        #[arg(long)]
        max_session_pin_bytes: Option<u64>,
        #[arg(long)]
        expires_in_days: Option<u64>,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long)]
        auth_db: Option<PathBuf>,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    List {
        #[arg(long)]
        include_revoked: bool,
        #[arg(long)]
        tenant_id: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        auth_db: Option<PathBuf>,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Revoke {
        token_id: String,
        #[arg(long)]
        auth_db: Option<PathBuf>,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Rotate {
        token_id: String,
        #[arg(long)]
        expires_in_days: Option<u64>,
        #[arg(long)]
        auth_db: Option<PathBuf>,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum TenantCommand {
    SetQuotas {
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        plan: Option<String>,
        #[arg(long)]
        fair_share_weight: Option<u32>,
        #[arg(long)]
        max_concurrent_jobs: Option<u32>,
        #[arg(long)]
        max_private_cas_bytes: Option<u64>,
        #[arg(long)]
        max_session_pin_bytes: Option<u64>,
        #[arg(long)]
        auth_db: Option<PathBuf>,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Suspend {
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        auth_db: Option<PathBuf>,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Resume {
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        auth_db: Option<PathBuf>,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    PurgeCache {
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

const KNOWN_SUBCOMMANDS: &[&str] = &[
    "coordinator",
    "worker",
    "vmm-launcher",
    "wrap",
    "status",
    "cargo",
    "daemon",
    "hydrate",
    "login",
    "init",
    "doctor",
    "token",
    "tenant",
    "prewarm",
    "whoami",
    "usage",
    "enable",
    "disable",
    "update",
    "uninstall",
    "mcp",
    "help",
];

fn extract_argv_basename(arg: &str) -> Option<&str> {
    arg.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
}

pub fn parse_invocation(
    raw_args: &[String],
    wrapper_mode_env: bool,
) -> Result<Invocation, clap::Error> {
    if raw_args.get(1).map(String::as_str) == Some(INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND) {
        return Ok(Invocation::InternalDtltoDistributor {
            args: raw_args[2..].to_vec(),
        });
    }
    let argv0_name = raw_args
        .first()
        .and_then(|a| extract_argv_basename(a))
        .map(|n| crate::platform::strip_exe_suffix(n).to_ascii_lowercase());
    if argv0_name.as_deref() == Some("shardc-rustdoc") {
        return Ok(Invocation::Rustdoc {
            args: raw_args[1..].to_vec(),
        });
    }
    if argv0_name.as_deref() == Some("shardc-lld-driver") {
        return Ok(Invocation::LldDriver {
            args: raw_args[1..].to_vec(),
        });
    }
    if argv0_name.as_deref() == Some(LOCAL_DTLTO_CC_BIN_NAME) {
        return Ok(Invocation::LocalDtltoCc {
            args: raw_args[1..].to_vec(),
        });
    }
    if argv0_name.as_deref() == Some(LOCAL_DTLTO_LD_BIN_NAME) {
        return Ok(Invocation::LocalDtltoLd {
            args: raw_args[1..].to_vec(),
        });
    }
    if argv0_name.as_deref() == Some(crate::doctest::DOCTEST_CAPTURE_BIN_NAME) {
        return Ok(Invocation::DoctestCapture {
            args: raw_args[1..].to_vec(),
        });
    }
    if argv0_name.as_deref() == Some(CARGO_LOCATE_BIN_NAME) {
        return Ok(Invocation::CargoLocate {
            args: raw_args[1..].to_vec(),
        });
    }
    if argv0_name.as_deref() == Some(GUEST_INIT_BIN_NAME) {
        return Ok(Invocation::GuestInit {
            args: raw_args[1..].to_vec(),
        });
    }
    if matches!(argv0_name.as_deref(), Some("shardc-cc" | "cc")) {
        return Ok(Invocation::CcWrapper {
            is_cxx: false,
            is_msvc: false,
            args: raw_args[1..].to_vec(),
        });
    }
    if matches!(argv0_name.as_deref(), Some("shardc-cxx" | "c++")) {
        return Ok(Invocation::CcWrapper {
            is_cxx: true,
            is_msvc: false,
            args: raw_args[1..].to_vec(),
        });
    }
    if matches!(argv0_name.as_deref(), Some("cl" | "clang-cl")) {
        return Ok(Invocation::CcWrapper {
            is_cxx: false,
            is_msvc: true,
            args: raw_args[1..].to_vec(),
        });
    }
    if argv0_name.as_deref() == Some("cargo") {
        return Ok(Invocation::CargoShim {
            args: raw_args[1..].to_vec(),
        });
    }

    if raw_args.get(1).map(String::as_str) == Some(INTERNAL_BITCODE_COMPILE_SUBCOMMAND) {
        return Ok(Invocation::InternalBitcodeCompile {
            args: raw_args[2..].to_vec(),
        });
    }
    if raw_args.get(1).map(String::as_str) == Some(INTERNAL_GUEST_INIT_SUBCOMMAND) {
        return Ok(Invocation::GuestInit {
            args: raw_args[2..].to_vec(),
        });
    }
    if raw_args.get(1).map(String::as_str) == Some(INTERNAL_GUEST_WORKER_SUBCOMMAND) {
        return Ok(Invocation::InternalGuestWorker {
            args: raw_args[2..].to_vec(),
        });
    }

    if wrapper_mode_env && raw_args.len() >= 2 {
        return Ok(Invocation::Wrapper {
            rustc_path: PathBuf::from(&raw_args[1]),
            args: raw_args[2..].to_vec(),
        });
    }

    if raw_args.len() >= 2 {
        let arg1 = &raw_args[1];
        if !arg1.starts_with('-') && !KNOWN_SUBCOMMANDS.contains(&arg1.as_str()) {
            let p = Path::new(arg1);
            let is_known_driver = extract_argv_basename(arg1)
                .map(|n| crate::platform::strip_exe_suffix(n).to_ascii_lowercase())
                .is_some_and(|n| matches!(n.as_str(), "rustc" | "clippy-driver" | "miri"));
            if is_known_driver || crate::platform::is_executable_file(p) {
                return Ok(Invocation::Wrapper {
                    rustc_path: p.to_path_buf(),
                    args: raw_args[2..].to_vec(),
                });
            }
        }
    }

    let cli = Cli::try_parse_from(raw_args)?;
    Ok(Invocation::Command(cli))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cli_auto_detects_rustc_wrapper() {
        let inv = parse_invocation(
            &args(&["shardc", "/usr/bin/rustc", "--crate-name", "foo"]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Wrapper { rustc_path, args } => {
                assert_eq!(rustc_path, PathBuf::from("/usr/bin/rustc"));
                assert_eq!(args, vec!["--crate-name", "foo"]);
            }
            Invocation::Command(_)
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => {
                panic!("expected wrapper invocation")
            }
        }

        let inv2 = parse_invocation(
            &args(&["shardc", "clippy-driver", "--crate-name", "bar"]),
            false,
        )
        .unwrap();
        match inv2 {
            Invocation::Wrapper { rustc_path, args } => {
                assert_eq!(rustc_path, PathBuf::from("clippy-driver"));
                assert_eq!(args, vec!["--crate-name", "bar"]);
            }
            Invocation::Command(_)
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => {
                panic!("expected wrapper invocation")
            }
        }

        // Non-driver name that is an existing executable file on disk also enters wrapper mode.
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("custom-driver");
        {
            let mut f = std::fs::File::create(&exe).unwrap();
            writeln!(f, "#!/bin/sh\nexit 0").unwrap();
        }
        crate::platform::set_unix_mode(&exe, 0o755).unwrap();

        let exe_str = exe.to_string_lossy().to_string();
        let inv3 = parse_invocation(
            &args(&["shardc", &exe_str, "--version"]),
            false,
        )
        .unwrap();
        match inv3 {
            Invocation::Wrapper { rustc_path, args } => {
                assert_eq!(rustc_path, exe);
                assert_eq!(args, vec!["--version"]);
            }
            Invocation::Command(_)
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => {
                panic!("expected wrapper invocation")
            }
        }
    }

    #[test]
    fn cli_rejects_unknown_non_executable_subcommand() {
        let err = parse_invocation(&args(&["shardc", "foobar"]), false).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn cli_parses_global_flags_before_subcommand() {
        let inv = parse_invocation(
            &args(&[
                "shardc",
                "--config",
                "/tmp/a.toml",
                "--no-cache",
                "cargo",
                "build",
                "--release",
            ]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Command(cli) => {
                assert_eq!(cli.config, Some(PathBuf::from("/tmp/a.toml")));
                assert!(cli.no_cache);
                match cli.command {
                    Command::Cargo { args } => {
                        assert_eq!(args, vec!["build", "--release"]);
                    }
                    other => panic!("expected Cargo subcommand, got {other:?}"),
                }
            }
            Invocation::Wrapper { .. }
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => {
                panic!("expected Command invocation")
            }
        }
    }

    #[test]
    fn cli_cargo_and_wrap_pass_help_and_version_verbatim() {
        let inv_cargo =
            parse_invocation(&args(&["shardc", "cargo", "--help"]), false).unwrap();
        match inv_cargo {
            Invocation::Command(cli) => match cli.command {
                Command::Cargo { args } => assert_eq!(args, vec!["--help"]),
                other => panic!("expected Cargo, got {other:?}"),
            },
            Invocation::Wrapper { .. }
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => panic!("expected Command"),
        }

        let inv_wrap =
            parse_invocation(&args(&["shardc", "wrap", "rustc", "-V"]), false).unwrap();
        match inv_wrap {
            Invocation::Command(cli) => match cli.command {
                Command::Wrap { args } => assert_eq!(args, vec!["rustc", "-V"]),
                other => panic!("expected Wrap, got {other:?}"),
            },
            Invocation::Wrapper { .. }
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => panic!("expected Command"),
        }
    }

    #[test]
    fn cli_wrapper_mode_env_forces_wrapper() {
        let inv = parse_invocation(&args(&["shardc", "status"]), true).unwrap();
        match inv {
            Invocation::Wrapper { rustc_path, args } => {
                assert_eq!(rustc_path, PathBuf::from("status"));
                assert!(args.is_empty());
            }
            Invocation::Command(_)
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => {
                panic!("expected wrapper invocation")
            }
        }
    }

    #[test]
    fn cli_parses_daemon_flags() {
        let inv = parse_invocation(
            &args(&[
                "shardc",
                "daemon",
                "--socket",
                "/tmp/custom.sock",
                "--idle-timeout",
                "120",
            ]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Command(cli) => match cli.command {
                Command::Daemon {
                    socket,
                    idle_timeout,
                    action,
                } => {
                    assert_eq!(socket, Some(PathBuf::from("/tmp/custom.sock")));
                    assert_eq!(idle_timeout, Some(120));
                    assert!(action.is_none());
                }
                other => panic!("expected Daemon, got {other:?}"),
            },
            Invocation::Wrapper { .. }
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => panic!("expected Command"),
        }
    }

    #[test]
    fn cli_parses_daemon_lifecycle_subcommands() {
        match parse_invocation(&args(&["shardc", "daemon", "status"]), false).unwrap() {
            Invocation::Command(cli) => match cli.command {
                Command::Daemon {
                    socket,
                    idle_timeout,
                    action:
                        Some(DaemonCommand::Status {
                            json,
                            tls_ca_cert,
                            auth_token_file,
                        }),
                } => {
                    assert_eq!(socket, None);
                    assert_eq!(idle_timeout, None);
                    assert!(!json);
                    assert_eq!(tls_ca_cert, None);
                    assert_eq!(auth_token_file, None);
                }
                other => panic!("expected Daemon status, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        match parse_invocation(
            &args(&["shardc", "daemon", "status", "--socket", "/tmp/a.sock", "--json"]),
            false,
        )
        .unwrap()
        {
            Invocation::Command(cli) => match cli.command {
                Command::Daemon {
                    socket,
                    action: Some(DaemonCommand::Status { json, .. }),
                    ..
                } => {
                    assert_eq!(socket, Some(PathBuf::from("/tmp/a.sock")));
                    assert!(json);
                }
                other => panic!("expected Daemon status, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        match parse_invocation(
            &args(&["shardc", "daemon", "--socket", "/tmp/a.sock", "status"]),
            false,
        )
        .unwrap()
        {
            Invocation::Command(cli) => match cli.command {
                Command::Daemon {
                    socket,
                    action: Some(DaemonCommand::Status { json, .. }),
                    ..
                } => {
                    assert_eq!(socket, Some(PathBuf::from("/tmp/a.sock")));
                    assert!(!json);
                }
                other => panic!("expected Daemon status, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        match parse_invocation(&args(&["shardc", "daemon", "stop", "--force"]), false).unwrap() {
            Invocation::Command(cli) => match cli.command {
                Command::Daemon {
                    action: Some(DaemonCommand::Stop { force, .. }),
                    ..
                } => assert!(force),
                other => panic!("expected Daemon stop, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        match parse_invocation(
            &args(&[
                "shardc",
                "daemon",
                "restart",
                "--idle-timeout",
                "30",
                "--force",
            ]),
            false,
        )
        .unwrap()
        {
            Invocation::Command(cli) => match cli.command {
                Command::Daemon {
                    action:
                        Some(DaemonCommand::Restart {
                            force,
                            idle_timeout,
                            ..
                        }),
                    ..
                } => {
                    assert!(force);
                    assert_eq!(idle_timeout, Some(30));
                }
                other => panic!("expected Daemon restart, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        assert!(
            parse_invocation(
                &args(&["shardc", "daemon", "status", "--idle-timeout", "30"]),
                false
            )
            .is_err(),
            "daemon status must reject --idle-timeout"
        );
    }

    #[test]
    fn cli_parses_worker_auto_install_and_worker_id() {
        let inv = parse_invocation(
            &args(&[
                "shardc",
                "worker",
                "--coordinator",
                "http://10.0.0.1:9876",
                "--max-jobs",
                "8",
                "--worker-id",
                "rig-01",
                "--auto-install-toolchains",
                "--cas-listen",
                "0.0.0.0:9900",
                "--cas-advertise",
                "http://10.0.0.5:9900",
            ]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    coordinator,
                    data_dir,
                    work_dir,
                    max_jobs,
                    worker_id,
                    allow_root,
                    auto_install_toolchains,
                    max_auto_installed_toolchains,
                    cas_listen,
                    cas_advertise,
                    tls_ca_cert,
                    auth_token_file,
                    auth_token_ssm_param,
                    tenant_pool,
                    sandbox_mode,
                    bwrap_path,
                    seccomp_mode,
                    cgroup_cpu_mode,
                    cgroup_root,
                    drain_timeout_secs,
                    imds_spot_monitor,
                    discovery_cache_file,
                    warm_discovery_cache,
                    kvm_data_dir,
                    mkfs_erofs_path,
                    prepack_erofs_toolchains,
                    kvm_launcher_socket,
                    kvm_kernel_path,
                    kvm_rootfs_path,
                    firecracker_path,
                    jailer_path,
                    vm_max_vcpus,
                    vm_max_mem_mib,
                    vm_scratch_size_mib,
                    max_warm_vms,
                    vm_idle_ttl_secs,
                    vm_drop_caches_grace_secs,
                    vm_pressure_evict_grace_secs,
                    vm_free_ram_watermark_fraction,
                    vm_max_lifetime_secs,
                    vm_max_jobs,
                } => {
                    assert_eq!(coordinator.as_deref(), Some("http://10.0.0.1:9876"));
                    assert!(data_dir.is_none());
                    assert!(work_dir.is_none());
                    assert_eq!(max_jobs, Some(8));
                    assert_eq!(worker_id.as_deref(), Some("rig-01"));
                    assert!(!allow_root);
                    assert!(auto_install_toolchains);
                    assert!(max_auto_installed_toolchains.is_none());
                    assert_eq!(cas_listen.as_deref(), Some("0.0.0.0:9900"));
                    assert_eq!(cas_advertise.as_deref(), Some("http://10.0.0.5:9900"));
                    assert!(tls_ca_cert.is_none());
                    assert!(auth_token_file.is_none());
                    assert!(auth_token_ssm_param.is_none());
                    assert!(tenant_pool.is_none());
                    assert!(sandbox_mode.is_none());
                    assert!(bwrap_path.is_none());
                    assert!(seccomp_mode.is_none());
                    assert!(cgroup_cpu_mode.is_none());
                    assert!(cgroup_root.is_none());
                    assert!(drain_timeout_secs.is_none());
                    assert!(!imds_spot_monitor);
                    assert!(discovery_cache_file.is_none());
                    assert!(!warm_discovery_cache);
                    assert!(kvm_data_dir.is_none());
                    assert!(mkfs_erofs_path.is_none());
                    assert!(!prepack_erofs_toolchains);
                    assert!(kvm_launcher_socket.is_none());
                    assert!(kvm_kernel_path.is_none());
                    assert!(kvm_rootfs_path.is_none());
                    assert!(firecracker_path.is_none());
                    assert!(jailer_path.is_none());
                    assert!(vm_max_vcpus.is_none());
                    assert!(vm_max_mem_mib.is_none());
                    assert!(vm_scratch_size_mib.is_none());
                    assert!(max_warm_vms.is_none());
                    assert!(vm_idle_ttl_secs.is_none());
                    assert!(vm_drop_caches_grace_secs.is_none());
                    assert!(vm_pressure_evict_grace_secs.is_none());
                    assert!(vm_free_ram_watermark_fraction.is_none());
                    assert!(vm_max_lifetime_secs.is_none());
                    assert!(vm_max_jobs.is_none());
                }
                other => panic!("expected Worker, got {other:?}"),
            },
            Invocation::Wrapper { .. }
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => panic!("expected Command"),
        }

        let inv_default =
            parse_invocation(&args(&["shardc", "worker"]), false).unwrap();
        match inv_default {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    worker_id,
                    auto_install_toolchains,
                    cas_listen,
                    cas_advertise,
                    ..
                } => {
                    assert!(worker_id.is_none());
                    assert!(!auto_install_toolchains);
                    assert!(cas_listen.is_none());
                    assert!(cas_advertise.is_none());
                }
                other => panic!("expected Worker, got {other:?}"),
            },
            Invocation::Wrapper { .. }
            | Invocation::Rustdoc { .. }
            | Invocation::LldDriver { .. }
            | Invocation::DoctestCapture { .. }
            | Invocation::CargoLocate { .. }
            | Invocation::InternalBitcodeCompile { .. }
            | Invocation::InternalDtltoDistributor { .. }
            | Invocation::LocalDtltoCc { .. }
            | Invocation::LocalDtltoLd { .. }
            | Invocation::GuestInit { .. }
            | Invocation::InternalGuestWorker { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. } => panic!("expected Command"),
        }
    }

    #[test]
    fn cli_dispatches_shardc_rustdoc_before_wrapper_mode_and_parses_thin_target_hydrate() {
        let rustdoc_inv = parse_invocation(
            &args(&["/some/dir/shardc-rustdoc", "--test", "src/lib.rs"]),
            true,
        )
        .unwrap();
        match rustdoc_inv {
            Invocation::Rustdoc { args } => {
                assert_eq!(args, vec!["--test", "src/lib.rs"]);
            }
            other => panic!("expected Invocation::Rustdoc, got {other:?}"),
        }

        let no_thin_target_inv =
            parse_invocation(&args(&["shardc", "--no-thin-target", "cargo", "build"]), false).unwrap();
        match no_thin_target_inv {
            Invocation::Command(cli) => {
                assert!(!cli.thin_target);
                assert!(cli.no_thin_target);
                assert!(matches!(cli.command, Command::Cargo { .. }));
            }
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let thin_target_inv =
            parse_invocation(&args(&["shardc", "--thin-target", "cargo", "build"]), false).unwrap();
        match thin_target_inv {
            Invocation::Command(cli) => {
                assert!(cli.thin_target);
                assert!(!cli.no_thin_target);
            }
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let conflict_err = parse_invocation(
            &args(&["shardc", "--thin-target", "--no-thin-target", "cargo", "build"]),
            false,
        )
        .unwrap_err();
        assert_eq!(conflict_err.kind(), clap::error::ErrorKind::ArgumentConflict);

        let hydrate_path_inv =
            parse_invocation(&args(&["shardc", "hydrate", "target/shardc"]), false).unwrap();
        match hydrate_path_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Hydrate { path, why, json } => {
                    assert_eq!(path, Some(PathBuf::from("target/shardc")));
                    assert!(!why);
                    assert!(!json);
                }
                other => panic!("expected Command::Hydrate, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let hydrate_default_inv =
            parse_invocation(&args(&["shardc", "hydrate"]), false).unwrap();
        match hydrate_default_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Hydrate { path, why, json } => {
                    assert!(path.is_none());
                    assert!(!why);
                    assert!(!json);
                }
                other => panic!("expected Command::Hydrate, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let hydrate_why_inv =
            parse_invocation(&args(&["shardc", "hydrate", "--why"]), false).unwrap();
        match hydrate_why_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Hydrate { path, why, json } => {
                    assert!(path.is_none());
                    assert!(why);
                    assert!(!json);
                }
                other => panic!("expected Command::Hydrate, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let hydrate_why_json_inv =
            parse_invocation(&args(&["shardc", "hydrate", "--why", "--json"]), false).unwrap();
        match hydrate_why_json_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Hydrate { path, why, json } => {
                    assert!(path.is_none());
                    assert!(why);
                    assert!(json);
                }
                other => panic!("expected Command::Hydrate, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let hydrate_path_why_inv =
            parse_invocation(&args(&["shardc", "hydrate", "/tmp/t", "--why"]), false).unwrap();
        match hydrate_path_why_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Hydrate { path, why, json } => {
                    assert_eq!(path, Some(PathBuf::from("/tmp/t")));
                    assert!(why);
                    assert!(!json);
                }
                other => panic!("expected Command::Hydrate, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let hydrate_json_only_err =
            parse_invocation(&args(&["shardc", "hydrate", "--json"]), false).unwrap_err();
        assert_eq!(
            hydrate_json_only_err.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn cli_dispatches_shardc_lld_driver_before_wrapper_mode() {
        let lld_inv = parse_invocation(
            &args(&["/some/dir/shardc-lld-driver", "-pie", "main.o", "-o", "app"]),
            true,
        )
        .unwrap();
        match lld_inv {
            Invocation::LldDriver { args } => {
                assert_eq!(args, vec!["-pie", "main.o", "-o", "app"]);
            }
            other => panic!("expected Invocation::LldDriver, got {other:?}"),
        }
    }

    #[test]
    fn cli_dispatches_shardc_cc_and_cxx_before_wrapper_mode() {
        for (argv0, expected_cxx) in [
            ("/some/dir/shardc-cc", false),
            ("shardc-cc", false),
            ("/cache/cc-wrap/cc", false),
            ("cc", false),
            ("/some/dir/shardc-cxx", true),
            ("shardc-cxx", true),
            ("/cache/cc-wrap/c++", true),
            ("c++", true),
        ] {
            let inv = parse_invocation(
                &args(&[argv0, "-c", "foo.c", "-o", "foo.o"]),
                true,
            )
            .unwrap();
            match inv {
                Invocation::CcWrapper {
                    is_cxx,
                    is_msvc,
                    args,
                } => {
                    assert_eq!(is_cxx, expected_cxx, "argv0={argv0}");
                    assert!(!is_msvc, "argv0={argv0}");
                    assert_eq!(args, vec!["-c", "foo.c", "-o", "foo.o"]);
                }
                other => panic!("expected Invocation::CcWrapper for {argv0}, got {other:?}"),
            }
        }

        for argv0 in [
            "cl",
            "cl.exe",
            "CL.EXE",
            r"C:\shardc\bin\cc-wrap\cl.exe",
            "clang-cl",
            "clang-cl.exe",
            r"C:\shardc\bin\cc-wrap\clang-cl.exe",
        ] {
            let inv = parse_invocation(
                &args(&[argv0, "/nologo", "/c", "foo.c", "/Fo:foo.obj"]),
                false,
            )
            .unwrap();
            match inv {
                Invocation::CcWrapper {
                    is_cxx,
                    is_msvc,
                    args,
                } => {
                    assert!(!is_cxx, "argv0={argv0}");
                    assert!(is_msvc, "argv0={argv0}");
                    assert_eq!(args, vec!["/nologo", "/c", "foo.c", "/Fo:foo.obj"]);
                }
                other => panic!("expected MSVC CcWrapper for {argv0}, got {other:?}"),
            }
        }
    }

    #[test]
    fn cli_parses_tls_and_auth_flags_for_coordinator_worker_status_and_cargo() {
        let coord_inv = parse_invocation(
            &args(&[
                "shardc",
                "coordinator",
                "--listen",
                "0.0.0.0:9443",
                "--tls-cert",
                "/etc/mr/cert.pem",
                "--tls-key",
                "/etc/mr/key.pem",
                "--auth-token-file",
                "/etc/mr/token",
            ]),
            false,
        )
        .unwrap();
        match coord_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Coordinator {
                    listen,
                    data_dir,
                    tls_cert,
                    tls_key,
                    auth_token_file,
                    multi_tenant,
                    auth_db,
                    require_sandboxed_workers,
                    require_microvm_workers,
                    metrics_listen,
                    advertised_burst_cores,
                    s3_bucket,
                    s3_region,
                    s3_endpoint_url,
                    s3_prefix,
                    s3_tier_threshold_bytes,
                    s3_presign_ttl_secs,
                    tenant_auto_install_max_per_day,
                    latest_client_version,
                    min_client_version,
                } => {
                    assert_eq!(listen.as_deref(), Some("0.0.0.0:9443"));
                    assert!(data_dir.is_none());
                    assert_eq!(tls_cert, Some(PathBuf::from("/etc/mr/cert.pem")));
                    assert_eq!(tls_key, Some(PathBuf::from("/etc/mr/key.pem")));
                    assert_eq!(auth_token_file, Some(PathBuf::from("/etc/mr/token")));
                    assert!(!multi_tenant);
                    assert!(auth_db.is_none());
                    assert!(require_sandboxed_workers.is_none());
                    assert!(require_microvm_workers.is_none());
                    assert!(metrics_listen.is_none());
                    assert!(advertised_burst_cores.is_none());
                    assert!(s3_bucket.is_none());
                    assert!(s3_region.is_none());
                    assert!(s3_endpoint_url.is_none());
                    assert!(s3_prefix.is_none());
                    assert!(s3_tier_threshold_bytes.is_none());
                    assert!(s3_presign_ttl_secs.is_none());
                    assert!(tenant_auto_install_max_per_day.is_none());
                    assert!(latest_client_version.is_none());
                    assert!(min_client_version.is_none());
                }
                other => panic!("expected Coordinator, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let worker_inv = parse_invocation(
            &args(&[
                "shardc",
                "worker",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/worker-token",
            ]),
            false,
        )
        .unwrap();
        match worker_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    coordinator,
                    tls_ca_cert,
                    auth_token_file,
                    ..
                } => {
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(auth_token_file, Some(PathBuf::from("/etc/mr/worker-token")));
                }
                other => panic!("expected Worker, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let status_inv = parse_invocation(
            &args(&[
                "shardc",
                "status",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/status-token",
            ]),
            false,
        )
        .unwrap();
        match status_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Status {
                    coordinator,
                    tls_ca_cert,
                    auth_token_file,
                    verbose,
                    json,
                } => {
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(auth_token_file, Some(PathBuf::from("/etc/mr/status-token")));
                    assert!(!verbose);
                    assert!(!json);
                }
                other => panic!("expected Status, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let cargo_inv = parse_invocation(
            &args(&[
                "shardc",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/client-token",
                "cargo",
                "build",
                "--release",
            ]),
            false,
        )
        .unwrap();
        match cargo_inv {
            Invocation::Command(cli) => {
                assert_eq!(cli.tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                assert_eq!(
                    cli.auth_token_file,
                    Some(PathBuf::from("/etc/mr/client-token"))
                );
                match cli.command {
                    Command::Cargo { args } => assert_eq!(args, vec!["build", "--release"]),
                    other => panic!("expected Cargo, got {other:?}"),
                }
            }
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_multitenant_coordinator_worker_token_and_whoami_commands() {
        let coord_inv = parse_invocation(
            &args(&[
                "shardc",
                "coordinator",
                "--multi-tenant",
                "--auth-db",
                "/var/lib/mr/auth.db",
            ]),
            false,
        )
        .unwrap();
        match coord_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Coordinator {
                    multi_tenant,
                    auth_db,
                    ..
                } => {
                    assert!(multi_tenant);
                    assert_eq!(auth_db, Some(PathBuf::from("/var/lib/mr/auth.db")));
                }
                other => panic!("expected Coordinator, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let worker_inv = parse_invocation(
            &args(&[
                "shardc",
                "worker",
                "--tenant-pool",
                "org-a",
                "--sandbox-mode",
                "linux-ns",
                "--bwrap-path",
                "/usr/bin/bwrap",
            ]),
            false,
        )
        .unwrap();
        match worker_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    tenant_pool,
                    sandbox_mode,
                    bwrap_path,
                    ..
                } => {
                    assert_eq!(tenant_pool.as_deref(), Some("org-a"));
                    assert_eq!(sandbox_mode.as_deref(), Some("linux-ns"));
                    assert_eq!(bwrap_path, Some(PathBuf::from("/usr/bin/bwrap")));
                }
                other => panic!("expected Worker, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let coord_sandbox_inv = parse_invocation(
            &args(&[
                "shardc",
                "coordinator",
                "--require-sandboxed-workers",
                "false",
            ]),
            false,
        )
        .unwrap();
        match coord_sandbox_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Coordinator {
                    require_sandboxed_workers,
                    ..
                } => {
                    assert_eq!(require_sandboxed_workers, Some(false));
                }
                other => panic!("expected Coordinator, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let create_inv = parse_invocation(
            &args(&[
                "shardc",
                "token",
                "create",
                "--role",
                "tenant",
                "--tenant-id",
                "acme",
                "--plan",
                "pro",
                "--pool",
                "org-a",
                "--pool",
                "default",
                "--label",
                "ci",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match create_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Token {
                    action:
                        TokenCommand::Create {
                            role,
                            tenant_id,
                            pools,
                            plan,
                            label,
                            json,
                            ..
                        },
                } => {
                    assert_eq!(role, "tenant");
                    assert_eq!(tenant_id.as_deref(), Some("acme"));
                    assert_eq!(pools, vec!["org-a", "default"]);
                    assert_eq!(plan.as_deref(), Some("pro"));
                    assert_eq!(label, "ci");
                    assert!(json);
                }
                other => panic!("expected Token Create, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let list_inv = parse_invocation(
            &args(&[
                "shardc",
                "token",
                "list",
                "--include-revoked",
                "--tenant-id",
                "acme",
                "--role",
                "tenant",
                "--coordinator",
                "https://coord.example:9443",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match list_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Token {
                    action:
                        TokenCommand::List {
                            include_revoked,
                            tenant_id,
                            role,
                            coordinator,
                            json,
                            ..
                        },
                } => {
                    assert!(include_revoked);
                    assert_eq!(tenant_id.as_deref(), Some("acme"));
                    assert_eq!(role.as_deref(), Some("tenant"));
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert!(json);
                }
                other => panic!("expected Token List, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let revoke_inv = parse_invocation(
            &args(&[
                "shardc",
                "token",
                "revoke",
                "tok_abc123",
                "--auth-db",
                "/tmp/auth.db",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match revoke_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Token {
                    action:
                        TokenCommand::Revoke {
                            token_id,
                            auth_db,
                            json,
                            ..
                        },
                } => {
                    assert_eq!(token_id, "tok_abc123");
                    assert_eq!(auth_db, Some(PathBuf::from("/tmp/auth.db")));
                    assert!(json);
                }
                other => panic!("expected Token Revoke, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let rotate_inv = parse_invocation(
            &args(&[
                "shardc",
                "token",
                "rotate",
                "tok_abc123",
                "--expires-in-days",
                "30",
                "--coordinator",
                "https://coord.example:9443",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match rotate_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Token {
                    action:
                        TokenCommand::Rotate {
                            token_id,
                            expires_in_days,
                            coordinator,
                            json,
                            ..
                        },
                } => {
                    assert_eq!(token_id, "tok_abc123");
                    assert_eq!(expires_in_days, Some(30));
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert!(json);
                }
                other => panic!("expected Token Rotate, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let whoami_inv = parse_invocation(
            &args(&[
                "shardc",
                "whoami",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/tok",
            ]),
            false,
        )
        .unwrap();
        match whoami_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Whoami {
                    coordinator,
                    tls_ca_cert,
                    auth_token_file,
                } => {
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(auth_token_file, Some(PathBuf::from("/etc/mr/tok")));
                }
                other => panic!("expected Whoami, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_usage_and_coordinator_metrics_listen() {
        let coord_inv = parse_invocation(
            &args(&[
                "shardc",
                "coordinator",
                "--metrics-listen",
                "127.0.0.1:9090",
            ]),
            false,
        )
        .unwrap();
        match coord_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Coordinator { metrics_listen, .. } => {
                    assert_eq!(metrics_listen.as_deref(), Some("127.0.0.1:9090"));
                }
                other => panic!("expected Coordinator, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let usage_inv = parse_invocation(
            &args(&[
                "shardc",
                "usage",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/tok",
                "--tenant-id",
                "acme",
                "--days",
                "14",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match usage_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Usage {
                    coordinator,
                    tls_ca_cert,
                    auth_token_file,
                    tenant_id,
                    days,
                    json,
                } => {
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(auth_token_file, Some(PathBuf::from("/etc/mr/tok")));
                    assert_eq!(tenant_id.as_deref(), Some("acme"));
                    assert_eq!(days, Some(14));
                    assert!(json);
                }
                other => panic!("expected Usage, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let usage_default = parse_invocation(&args(&["shardc", "usage"]), false).unwrap();
        match usage_default {
            Invocation::Command(cli) => match cli.command {
                Command::Usage {
                    coordinator,
                    tls_ca_cert,
                    auth_token_file,
                    tenant_id,
                    days,
                    json,
                } => {
                    assert!(coordinator.is_none());
                    assert!(tls_ca_cert.is_none());
                    assert!(auth_token_file.is_none());
                    assert!(tenant_id.is_none());
                    assert!(days.is_none());
                    assert!(!json);
                }
                other => panic!("expected Usage, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn parse_invocation_internal_bitcode_compile() {
        for wrapper_mode in [false, true] {
            let inv = parse_invocation(
                &args(&[
                    "shardc",
                    "__internal-bitcode-compile",
                    "--llvm-lib",
                    "/sysroot/lib/libLLVM.so.19",
                    "--input",
                    "/__shardc__/in/input.bc",
                    "--spec",
                    "/__shardc__/in/spec.json",
                    "--output",
                    "/__shardc__/out/output.o",
                ]),
                wrapper_mode,
            )
            .unwrap();
            match inv {
                Invocation::InternalBitcodeCompile { args } => {
                    assert_eq!(
                        args,
                        vec![
                            "--llvm-lib",
                            "/sysroot/lib/libLLVM.so.19",
                            "--input",
                            "/__shardc__/in/input.bc",
                            "--spec",
                            "/__shardc__/in/spec.json",
                            "--output",
                            "/__shardc__/out/output.o",
                        ]
                    );
                }
                other => panic!(
                    "expected Invocation::InternalBitcodeCompile (wrapper_mode={wrapper_mode}), got {other:?}"
                ),
            }
        }

        use clap::CommandFactory as _;
        let help = Cli::command().render_help().to_string();
        assert!(
            !help.contains("__internal-bitcode-compile"),
            "hidden internal subcommand must not appear in --help"
        );
    }

    #[test]
    fn cli_parses_login_init_and_doctor_and_blocks_raw_token_arg() {
        let login_stdin_inv = parse_invocation(
            &args(&[
                "shardc",
                "login",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--allow-insecure-http-token",
                "--token-stdin",
                "--token-out",
                "/tmp/mr-token",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match login_stdin_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Login {
                    coordinator,
                    tls_ca_cert,
                    allow_insecure_http_token,
                    token_stdin,
                    token_file_in,
                    token_file_out,
                    json,
                } => {
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert!(allow_insecure_http_token);
                    assert!(token_stdin);
                    assert!(token_file_in.is_none());
                    assert_eq!(token_file_out, Some(PathBuf::from("/tmp/mr-token")));
                    assert!(json);
                }
                other => panic!("expected Login, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let login_file_inv = parse_invocation(
            &args(&["shardc", "login", "--token-file", "/tmp/in-token"]),
            false,
        )
        .unwrap();
        match login_file_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Login {
                    token_stdin,
                    token_file_in,
                    ..
                } => {
                    assert!(!token_stdin);
                    assert_eq!(token_file_in, Some(PathBuf::from("/tmp/in-token")));
                }
                other => panic!("expected Login, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let conflict_err = parse_invocation(
            &args(&[
                "shardc",
                "login",
                "--token-stdin",
                "--token-file",
                "/tmp/in-token",
            ]),
            false,
        )
        .unwrap_err();
        assert_eq!(conflict_err.kind(), clap::error::ErrorKind::ArgumentConflict);

        let raw_token_err = parse_invocation(
            &args(&["shardc", "login", "--token", "secret-value"]),
            false,
        )
        .unwrap_err();
        assert_eq!(raw_token_err.kind(), clap::error::ErrorKind::UnknownArgument);

        let init_inv = parse_invocation(
            &args(&[
                "shardc",
                "init",
                "--dir",
                "/tmp/my-workspace",
                "--write-cargo-config",
                "--force",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match init_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Init {
                    dir,
                    write_cargo_config,
                    force,
                    json,
                } => {
                    assert_eq!(dir, Some(PathBuf::from("/tmp/my-workspace")));
                    assert!(write_cargo_config);
                    assert!(force);
                    assert!(json);
                }
                other => panic!("expected Init, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let doctor_inv = parse_invocation(
            &args(&[
                "shardc",
                "doctor",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/tok",
                "--dir",
                "/tmp/my-workspace",
                "--json",
                "--fix",
                "-v",
                "--color",
                "always",
            ]),
            false,
        )
        .unwrap();
        match doctor_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Doctor {
                    coordinator,
                    tls_ca_cert,
                    auth_token_file,
                    dir,
                    json,
                    fix,
                    verbose,
                    color,
                } => {
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(auth_token_file, Some(PathBuf::from("/etc/mr/tok")));
                    assert_eq!(dir, Some(PathBuf::from("/tmp/my-workspace")));
                    assert!(json);
                    assert!(fix);
                    assert!(verbose);
                    assert_eq!(color, ColorChoice::Always);
                }
                other => panic!("expected Doctor, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        for (flag, expected_color) in [
            ("never", ColorChoice::Never),
            ("auto", ColorChoice::Auto),
            ("always", ColorChoice::Always),
        ] {
            let inv = parse_invocation(&args(&["shardc", "doctor", "--color", flag]), false)
                .unwrap();
            match inv {
                Invocation::Command(cli) => match cli.command {
                    Command::Doctor {
                        fix,
                        verbose,
                        color,
                        dir,
                        ..
                    } => {
                        assert!(!fix);
                        assert!(!verbose);
                        assert!(dir.is_none());
                        assert_eq!(color, expected_color);
                    }
                    other => panic!("expected Doctor, got {other:?}"),
                },
                other => panic!("expected Command, got {other:?}"),
            }
        }

        let verbose_long_inv =
            parse_invocation(&args(&["shardc", "doctor", "--verbose"]), false).unwrap();
        match verbose_long_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Doctor {
                    verbose,
                    color,
                    fix,
                    ..
                } => {
                    assert!(verbose);
                    assert!(!fix);
                    assert_eq!(color, ColorChoice::Auto);
                }
                other => panic!("expected Doctor, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_tenant_set_quotas_suspend_and_resume() {
        let set_quotas_inv = parse_invocation(
            &args(&[
                "shardc",
                "tenant",
                "set-quotas",
                "--tenant-id",
                "acme",
                "--plan",
                "pro",
                "--fair-share-weight",
                "8",
                "--max-concurrent-jobs",
                "64",
                "--max-private-cas-bytes",
                "1048576",
                "--max-session-pin-bytes",
                "524288",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/admin.tok",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match set_quotas_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Tenant {
                    action:
                        TenantCommand::SetQuotas {
                            tenant_id,
                            plan,
                            fair_share_weight,
                            max_concurrent_jobs,
                            max_private_cas_bytes,
                            max_session_pin_bytes,
                            coordinator,
                            tls_ca_cert,
                            auth_token_file,
                            json,
                            ..
                        },
                } => {
                    assert_eq!(tenant_id, "acme");
                    assert_eq!(plan.as_deref(), Some("pro"));
                    assert_eq!(fair_share_weight, Some(8));
                    assert_eq!(max_concurrent_jobs, Some(64));
                    assert_eq!(max_private_cas_bytes, Some(1_048_576));
                    assert_eq!(max_session_pin_bytes, Some(524_288));
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(auth_token_file, Some(PathBuf::from("/etc/mr/admin.tok")));
                    assert!(json);
                }
                other => panic!("expected Tenant SetQuotas, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let suspend_inv = parse_invocation(
            &args(&[
                "shardc",
                "tenant",
                "suspend",
                "--tenant-id",
                "acme",
                "--auth-db",
                "/tmp/auth.db",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match suspend_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Tenant {
                    action:
                        TenantCommand::Suspend {
                            tenant_id,
                            auth_db,
                            json,
                            ..
                        },
                } => {
                    assert_eq!(tenant_id, "acme");
                    assert_eq!(auth_db, Some(PathBuf::from("/tmp/auth.db")));
                    assert!(json);
                }
                other => panic!("expected Tenant Suspend, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let resume_inv = parse_invocation(
            &args(&[
                "shardc",
                "tenant",
                "resume",
                "--tenant-id",
                "acme",
                "--coordinator",
                "https://coord.example:9443",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match resume_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Tenant {
                    action:
                        TenantCommand::Resume {
                            tenant_id,
                            coordinator,
                            json,
                            ..
                        },
                } => {
                    assert_eq!(tenant_id, "acme");
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert!(json);
                }
                other => panic!("expected Tenant Resume, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let purge_inv = parse_invocation(
            &args(&[
                "shardc",
                "tenant",
                "purge-cache",
                "--tenant-id",
                "acme",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/admin.tok",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match purge_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Tenant {
                    action:
                        TenantCommand::PurgeCache {
                            tenant_id,
                            coordinator,
                            tls_ca_cert,
                            auth_token_file,
                            json,
                        },
                } => {
                    assert_eq!(tenant_id, "acme");
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(auth_token_file, Some(PathBuf::from("/etc/mr/admin.tok")));
                    assert!(json);
                }
                other => panic!("expected Tenant PurgeCache, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_prewarm_generate_seed_seed_and_stats() {
        let gen_inv = parse_invocation(
            &args(&[
                "shardc",
                "prewarm",
                "generate-seed",
                "--dump",
                "/tmp/db-dump.tar.gz",
                "--out",
                "/tmp/seed.json",
                "--limit",
                "250",
                "--max-deps",
                "3",
                "--versions-per-crate",
                "2",
            ]),
            false,
        )
        .unwrap();
        match gen_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Prewarm {
                    action:
                        PrewarmCommand::GenerateSeed {
                            dump,
                            out,
                            limit,
                            max_deps,
                            versions_per_crate,
                        },
                } => {
                    assert_eq!(dump, PathBuf::from("/tmp/db-dump.tar.gz"));
                    assert_eq!(out, PathBuf::from("/tmp/seed.json"));
                    assert_eq!(limit, 250);
                    assert_eq!(max_deps, 3);
                    assert_eq!(versions_per_crate, 2);
                }
                other => panic!("expected Prewarm GenerateSeed, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let seed_inv = parse_invocation(
            &args(&[
                "shardc",
                "prewarm",
                "seed",
                "--manifest",
                "/tmp/seed.json",
                "--profiles",
                "dev,release-abort",
                "--toolchain",
                "1.99.1",
                "--batch-size",
                "10",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/prewarmer.tok",
                "--dry-run",
            ]),
            false,
        )
        .unwrap();
        match seed_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Prewarm {
                    action:
                        PrewarmCommand::Seed {
                            manifest,
                            profiles,
                            toolchain,
                            target,
                            batch_size,
                            coordinator,
                            tls_ca_cert,
                            auth_token_file,
                            dry_run,
                        },
                } => {
                    assert_eq!(manifest, PathBuf::from("/tmp/seed.json"));
                    assert_eq!(profiles, "dev,release-abort");
                    assert_eq!(toolchain.as_deref(), Some("1.99.1"));
                    assert!(target.is_none());
                    assert_eq!(batch_size, 10);
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(
                        auth_token_file,
                        Some(PathBuf::from("/etc/mr/prewarmer.tok"))
                    );
                    assert!(dry_run);
                }
                other => panic!("expected Prewarm Seed, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let stats_inv = parse_invocation(
            &args(&[
                "shardc",
                "prewarm",
                "stats",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/prewarmer.tok",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match stats_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Prewarm {
                    action:
                        PrewarmCommand::Stats {
                            coordinator,
                            tls_ca_cert,
                            auth_token_file,
                            json,
                        },
                } => {
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(
                        auth_token_file,
                        Some(PathBuf::from("/etc/mr/prewarmer.tok"))
                    );
                    assert!(json);
                }
                other => panic!("expected Prewarm Stats, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_prewarm_daemon() {
        let inv = parse_invocation(
            &args(&[
                "shardc",
                "prewarm",
                "daemon",
                "--coordinator",
                "https://coord.example:9443",
                "--tls-ca-cert",
                "/etc/mr/ca.pem",
                "--auth-token-file",
                "/etc/mr/prewarmer.tok",
                "--worker-id",
                "pw-node-1",
                "--poll-interval-secs",
                "30",
                "--batch-size",
                "8",
                "--lease-secs",
                "900",
                "--rustc-release",
                "1.99.1",
                "--rustc-release",
                "1.100.0",
                "--target-triple",
                "x86_64-unknown-linux-gnu",
                "--once",
            ]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Command(cli) => match cli.command {
                Command::Prewarm {
                    action:
                        PrewarmCommand::Daemon {
                            coordinator,
                            tls_ca_cert,
                            auth_token_file,
                            worker_id,
                            poll_interval_secs,
                            batch_size,
                            lease_secs,
                            rustc_releases,
                            target_triples,
                            once,
                        },
                } => {
                    assert_eq!(coordinator.as_deref(), Some("https://coord.example:9443"));
                    assert_eq!(tls_ca_cert, Some(PathBuf::from("/etc/mr/ca.pem")));
                    assert_eq!(
                        auth_token_file,
                        Some(PathBuf::from("/etc/mr/prewarmer.tok"))
                    );
                    assert_eq!(worker_id.as_deref(), Some("pw-node-1"));
                    assert_eq!(poll_interval_secs, 30);
                    assert_eq!(batch_size, 8);
                    assert_eq!(lease_secs, 900);
                    assert_eq!(rustc_releases, vec!["1.99.1", "1.100.0"]);
                    assert_eq!(target_triples, vec!["x86_64-unknown-linux-gnu"]);
                    assert!(once);
                }
                other => panic!("expected Prewarm Daemon, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let inv_default =
            parse_invocation(&args(&["shardc", "prewarm", "daemon"]), false).unwrap();
        match inv_default {
            Invocation::Command(cli) => match cli.command {
                Command::Prewarm {
                    action:
                        PrewarmCommand::Daemon {
                            coordinator,
                            tls_ca_cert,
                            auth_token_file,
                            worker_id,
                            poll_interval_secs,
                            batch_size,
                            lease_secs,
                            rustc_releases,
                            target_triples,
                            once,
                        },
                } => {
                    assert!(coordinator.is_none());
                    assert!(tls_ca_cert.is_none());
                    assert!(auth_token_file.is_none());
                    assert!(worker_id.is_none());
                    assert_eq!(poll_interval_secs, 15);
                    assert_eq!(batch_size, 4);
                    assert_eq!(lease_secs, 600);
                    assert!(rustc_releases.is_empty());
                    assert!(target_triples.is_empty());
                    assert!(!once);
                }
                other => panic!("expected Prewarm Daemon, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn argv0_cargo_dispatches_to_cargo_shim() {
        for argv0 in ["cargo", "/home/u/.shardc/shims/cargo"] {
            for wrapper_mode in [false, true] {
                let inv =
                    parse_invocation(&args(&[argv0, "build", "--release"]), wrapper_mode).unwrap();
                match inv {
                    Invocation::CargoShim { args } => {
                        assert_eq!(args, vec!["build", "--release"]);
                    }
                    other => panic!(
                        "expected Invocation::CargoShim for {argv0} (wrapper_mode={wrapper_mode}), got {other:?}"
                    ),
                }
            }
        }
    }

    #[test]
    fn enable_and_disable_subcommands_parse() {
        let inv_enable_default = parse_invocation(&args(&["shardc", "enable"]), false).unwrap();
        match inv_enable_default {
            Invocation::Command(cli) => match cli.command {
                Command::Enable {
                    shim_dir,
                    no_symlink,
                    json,
                } => {
                    assert!(shim_dir.is_none());
                    assert!(!no_symlink);
                    assert!(!json);
                }
                other => panic!("expected Command::Enable, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let inv_enable_flags = parse_invocation(
            &args(&[
                "shardc",
                "enable",
                "--shim-dir",
                "/tmp/s",
                "--no-symlink",
                "--json",
            ]),
            false,
        )
        .unwrap();
        match inv_enable_flags {
            Invocation::Command(cli) => match cli.command {
                Command::Enable {
                    shim_dir,
                    no_symlink,
                    json,
                } => {
                    assert_eq!(shim_dir, Some(PathBuf::from("/tmp/s")));
                    assert!(no_symlink);
                    assert!(json);
                }
                other => panic!("expected Command::Enable, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let inv_disable_default = parse_invocation(&args(&["shardc", "disable"]), false).unwrap();
        match inv_disable_default {
            Invocation::Command(cli) => match cli.command {
                Command::Disable { json } => assert!(!json),
                other => panic!("expected Command::Disable, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let inv_disable_json =
            parse_invocation(&args(&["shardc", "disable", "--json"]), false).unwrap();
        match inv_disable_json {
            Invocation::Command(cli) => match cli.command {
                Command::Disable { json } => assert!(json),
                other => panic!("expected Command::Disable, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_prewarm_seed_parses_target_flag() {
        let with_target = parse_invocation(
            &args(&[
                "shardc",
                "prewarm",
                "seed",
                "--manifest",
                "/tmp/seed.json",
                "--target",
                "aarch64-apple-darwin",
            ]),
            false,
        )
        .unwrap();
        match with_target {
            Invocation::Command(cli) => match cli.command {
                Command::Prewarm {
                    action: PrewarmCommand::Seed { target, .. },
                } => assert_eq!(target.as_deref(), Some("aarch64-apple-darwin")),
                other => panic!("expected Prewarm Seed, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }

        let without_target = parse_invocation(
            &args(&["shardc", "prewarm", "seed", "--manifest", "/tmp/seed.json"]),
            false,
        )
        .unwrap();
        match without_target {
            Invocation::Command(cli) => match cli.command {
                Command::Prewarm {
                    action: PrewarmCommand::Seed { target, .. },
                } => assert!(target.is_none()),
                other => panic!("expected Prewarm Seed, got {other:?}"),
            },
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_m11a_coordinator_and_worker_flags() {
        let coord_inv = parse_invocation(
            &args(&["shardc", "coordinator", "--advertised-burst-cores", "128"]),
            false,
        )
        .unwrap();
        match coord_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Coordinator {
                    advertised_burst_cores,
                    ..
                } => {
                    assert_eq!(advertised_burst_cores, Some(128));
                }
                other => panic!("expected Command::Coordinator, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let worker_inv = parse_invocation(
            &args(&[
                "shardc",
                "worker",
                "--drain-timeout-secs",
                "90",
                "--imds-spot-monitor",
            ]),
            false,
        )
        .unwrap();
        match worker_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    drain_timeout_secs,
                    imds_spot_monitor,
                    ..
                } => {
                    assert_eq!(drain_timeout_secs, Some(90));
                    assert!(imds_spot_monitor);
                }
                other => panic!("expected Command::Worker, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_worker_seccomp_mode_flag() {
        let off_inv =
            parse_invocation(&args(&["shardc", "worker", "--seccomp-mode", "off"]), false).unwrap();
        match off_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker { seccomp_mode, .. } => {
                    assert_eq!(seccomp_mode.as_deref(), Some("off"));
                }
                other => panic!("expected Command::Worker, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let enforce_inv = parse_invocation(
            &args(&["shardc", "worker", "--seccomp-mode", "enforce"]),
            false,
        )
        .unwrap();
        match enforce_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker { seccomp_mode, .. } => {
                    assert_eq!(seccomp_mode.as_deref(), Some("enforce"));
                }
                other => panic!("expected Command::Worker, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_m11d_coordinator_flags() {
        let coord_inv = parse_invocation(
            &args(&[
                "shardc",
                "coordinator",
                "--tenant-auto-install-max-per-day",
                "7",
            ]),
            false,
        )
        .unwrap();
        match coord_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Coordinator {
                    tenant_auto_install_max_per_day,
                    ..
                } => {
                    assert_eq!(tenant_auto_install_max_per_day, Some(7));
                }
                other => panic!("expected Command::Coordinator, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let worker_inv = parse_invocation(
            &args(&[
                "shardc",
                "worker",
                "--max-auto-installed-toolchains",
                "12",
            ]),
            false,
        )
        .unwrap();
        match worker_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    max_auto_installed_toolchains,
                    ..
                } => {
                    assert_eq!(max_auto_installed_toolchains, Some(12));
                }
                other => panic!("expected Command::Worker, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_worker_discovery_cache_flags() {
        let inv = parse_invocation(
            &args(&[
                "shardc",
                "worker",
                "--discovery-cache-file",
                "/opt/rustup/.shardc-discovery-cache.json",
                "--warm-discovery-cache",
            ]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    discovery_cache_file,
                    warm_discovery_cache,
                    ..
                } => {
                    assert_eq!(
                        discovery_cache_file,
                        Some(PathBuf::from("/opt/rustup/.shardc-discovery-cache.json"))
                    );
                    assert!(warm_discovery_cache);
                }
                other => panic!("expected Command::Worker, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_require_microvm_workers_and_kvm_sandbox_mode() {
        let coord_true = parse_invocation(
            &args(&["shardc", "coordinator", "--require-microvm-workers", "true"]),
            false,
        )
        .unwrap();
        match coord_true {
            Invocation::Command(cli) => match cli.command {
                Command::Coordinator {
                    require_microvm_workers,
                    ..
                } => {
                    assert_eq!(require_microvm_workers, Some(true));
                }
                other => panic!("expected Command::Coordinator, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let coord_false = parse_invocation(
            &args(&["shardc", "coordinator", "--require-microvm-workers", "false"]),
            false,
        )
        .unwrap();
        match coord_false {
            Invocation::Command(cli) => match cli.command {
                Command::Coordinator {
                    require_microvm_workers,
                    ..
                } => {
                    assert_eq!(require_microvm_workers, Some(false));
                }
                other => panic!("expected Command::Coordinator, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let worker_kvm = parse_invocation(
            &args(&["shardc", "worker", "--sandbox-mode", "kvm-microvm"]),
            false,
        )
        .unwrap();
        match worker_kvm {
            Invocation::Command(cli) => match cli.command {
                Command::Worker { sandbox_mode, .. } => {
                    assert_eq!(sandbox_mode.as_deref(), Some("kvm-microvm"));
                }
                other => panic!("expected Command::Worker, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_worker_auth_token_ssm_param_flag() {
        let inv = parse_invocation(
            &args(&[
                "shardc",
                "worker",
                "--auth-token-ssm-param",
                "/shardc/prod/worker-token",
            ]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    auth_token_ssm_param,
                    ..
                } => {
                    assert_eq!(
                        auth_token_ssm_param.as_deref(),
                        Some("/shardc/prod/worker-token")
                    );
                }
                other => panic!("expected Command::Worker, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_kvm_erofs_worker_flags() {
        let inv = parse_invocation(
            &args(&[
                "shardc",
                "worker",
                "--kvm-data-dir",
                "/var/lib/shardc-kvm",
                "--mkfs-erofs-path",
                "/usr/sbin/mkfs.erofs",
                "--prepack-erofs-toolchains",
            ]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    kvm_data_dir,
                    mkfs_erofs_path,
                    prepack_erofs_toolchains,
                    ..
                } => {
                    assert_eq!(kvm_data_dir, Some(PathBuf::from("/var/lib/shardc-kvm")));
                    assert_eq!(mkfs_erofs_path, Some(PathBuf::from("/usr/sbin/mkfs.erofs")));
                    assert!(prepack_erofs_toolchains);
                }
                other => panic!("expected Command::Worker, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_guest_init_and_internal_guest_worker_invocations() {
        let inv_bin = parse_invocation(
            &args(&["/usr/local/bin/shardc-guest-init", "--no-sys-setup"]),
            false,
        )
        .unwrap();
        match inv_bin {
            Invocation::GuestInit { args } => {
                assert_eq!(args, vec!["--no-sys-setup"]);
            }
            other => panic!("expected Invocation::GuestInit, got {other:?}"),
        }

        for wrapper_mode in [false, true] {
            let inv_init = parse_invocation(
                &args(&["shardc", "__internal-guest-init", "--sandbox-mode", "none"]),
                wrapper_mode,
            )
            .unwrap();
            match inv_init {
                Invocation::GuestInit { args } => {
                    assert_eq!(args, vec!["--sandbox-mode", "none"]);
                }
                other => panic!(
                    "expected Invocation::GuestInit (wrapper_mode={wrapper_mode}), got {other:?}"
                ),
            }

            let inv_worker = parse_invocation(
                &args(&[
                    "shardc",
                    "__internal-guest-worker",
                    "--listen-uds",
                    "/tmp/worker.sock",
                ]),
                wrapper_mode,
            )
            .unwrap();
            match inv_worker {
                Invocation::InternalGuestWorker { args } => {
                    assert_eq!(args, vec!["--listen-uds", "/tmp/worker.sock"]);
                }
                other => panic!(
                    "expected Invocation::InternalGuestWorker (wrapper_mode={wrapper_mode}), got {other:?}"
                ),
            }
        }
    }

    #[test]
    fn cli_parses_vmm_launcher_and_kvm_worker_flags() {
        let launcher_default_inv = parse_invocation(
            &args(&[
                "shardc",
                "vmm-launcher",
                "--socket",
                "/run/shardc/vmm-launcher.sock",
                "--kvm-data-dir",
                "/var/lib/shardc-kvm",
                "--worker-uid",
                "999",
                "--worker-gid",
                "998",
            ]),
            false,
        )
        .unwrap();
        match launcher_default_inv {
            Invocation::Command(cli) => match cli.command {
                Command::VmmLauncher {
                    socket,
                    kvm_data_dir,
                    kernel_path,
                    rootfs_path,
                    firecracker_path,
                    jailer_path,
                    mkfs_ext4_path,
                    worker_uid,
                    worker_gid,
                    vm_uid_base,
                    vm_uid_count,
                    parent_cgroup,
                    vmm_memory_max_fraction,
                    vmm_overhead_mib,
                } => {
                    assert_eq!(socket, PathBuf::from("/run/shardc/vmm-launcher.sock"));
                    assert_eq!(kvm_data_dir, PathBuf::from("/var/lib/shardc-kvm"));
                    assert!(kernel_path.is_none());
                    assert!(rootfs_path.is_none());
                    assert_eq!(firecracker_path, PathBuf::from("/usr/local/bin/firecracker"));
                    assert_eq!(jailer_path, PathBuf::from("/usr/local/bin/jailer"));
                    assert_eq!(mkfs_ext4_path, PathBuf::from("/usr/sbin/mkfs.ext4"));
                    assert_eq!(worker_uid, 999);
                    assert_eq!(worker_gid, 998);
                    assert_eq!(vm_uid_base, crate::config::DEFAULT_VM_UID_BASE);
                    assert_eq!(vm_uid_count, crate::config::DEFAULT_VM_UID_COUNT);
                    assert_eq!(parent_cgroup, crate::config::DEFAULT_VMM_PARENT_CGROUP);
                    assert!(
                        (vmm_memory_max_fraction - crate::config::DEFAULT_VMM_MEMORY_MAX_FRACTION)
                            .abs()
                            < f64::EPSILON
                    );
                    assert_eq!(vmm_overhead_mib, crate::config::DEFAULT_VMM_OVERHEAD_MIB);
                }
                other => panic!("expected Command::VmmLauncher, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let launcher_override_inv = parse_invocation(
            &args(&[
                "shardc",
                "vmm-launcher",
                "--socket",
                "/tmp/vmm.sock",
                "--kvm-data-dir",
                "/srv/kvm",
                "--kernel-path",
                "/srv/kvm/base/vmlinux",
                "--rootfs-path",
                "/srv/kvm/base/rootfs.erofs",
                "--firecracker-path",
                "/opt/fc/firecracker",
                "--jailer-path",
                "/opt/fc/jailer",
                "--mkfs-ext4-path",
                "/sbin/mkfs.ext4",
                "--worker-uid",
                "1001",
                "--worker-gid",
                "1002",
                "--vm-uid-base",
                "400000",
                "--vm-uid-count",
                "256",
                "--parent-cgroup",
                "custom-vmm",
                "--vmm-memory-max-fraction",
                "0.75",
                "--vmm-overhead-mib",
                "512",
            ]),
            false,
        )
        .unwrap();
        match launcher_override_inv {
            Invocation::Command(cli) => match cli.command {
                Command::VmmLauncher {
                    kernel_path,
                    rootfs_path,
                    firecracker_path,
                    jailer_path,
                    mkfs_ext4_path,
                    worker_uid,
                    worker_gid,
                    vm_uid_base,
                    vm_uid_count,
                    parent_cgroup,
                    vmm_memory_max_fraction,
                    vmm_overhead_mib,
                    ..
                } => {
                    assert_eq!(kernel_path, Some(PathBuf::from("/srv/kvm/base/vmlinux")));
                    assert_eq!(rootfs_path, Some(PathBuf::from("/srv/kvm/base/rootfs.erofs")));
                    assert_eq!(firecracker_path, PathBuf::from("/opt/fc/firecracker"));
                    assert_eq!(jailer_path, PathBuf::from("/opt/fc/jailer"));
                    assert_eq!(mkfs_ext4_path, PathBuf::from("/sbin/mkfs.ext4"));
                    assert_eq!(worker_uid, 1001);
                    assert_eq!(worker_gid, 1002);
                    assert_eq!(vm_uid_base, 400_000);
                    assert_eq!(vm_uid_count, 256);
                    assert_eq!(parent_cgroup, "custom-vmm");
                    assert!((vmm_memory_max_fraction - 0.75).abs() < f64::EPSILON);
                    assert_eq!(vmm_overhead_mib, 512);
                }
                other => panic!("expected Command::VmmLauncher, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let worker_kvm_inv = parse_invocation(
            &args(&[
                "shardc",
                "worker",
                "--kvm-launcher-socket",
                "/run/shardc/vmm-launcher.sock",
                "--kvm-kernel-path",
                "/var/lib/shardc-kvm/base/vmlinux-x86_64",
                "--kvm-rootfs-path",
                "/var/lib/shardc-kvm/base/rootfs-x86_64.erofs",
                "--firecracker-path",
                "/usr/local/bin/firecracker",
                "--jailer-path",
                "/usr/local/bin/jailer",
                "--vm-max-vcpus",
                "16",
                "--vm-max-mem-mib",
                "4096",
                "--vm-scratch-size-mib",
                "8192",
                "--max-warm-vms",
                "24",
                "--vm-idle-ttl-secs",
                "180",
                "--vm-drop-caches-grace-secs",
                "12",
                "--vm-pressure-evict-grace-secs",
                "7",
                "--vm-free-ram-watermark-fraction",
                "0.25",
                "--vm-max-lifetime-secs",
                "7200",
                "--vm-max-jobs",
                "2500",
            ]),
            false,
        )
        .unwrap();
        match worker_kvm_inv {
            Invocation::Command(cli) => match cli.command {
                Command::Worker {
                    kvm_launcher_socket,
                    kvm_kernel_path,
                    kvm_rootfs_path,
                    firecracker_path,
                    jailer_path,
                    vm_max_vcpus,
                    vm_max_mem_mib,
                    vm_scratch_size_mib,
                    max_warm_vms,
                    vm_idle_ttl_secs,
                    vm_drop_caches_grace_secs,
                    vm_pressure_evict_grace_secs,
                    vm_free_ram_watermark_fraction,
                    vm_max_lifetime_secs,
                    vm_max_jobs,
                    ..
                } => {
                    assert_eq!(
                        kvm_launcher_socket,
                        Some(PathBuf::from("/run/shardc/vmm-launcher.sock"))
                    );
                    assert_eq!(
                        kvm_kernel_path,
                        Some(PathBuf::from("/var/lib/shardc-kvm/base/vmlinux-x86_64"))
                    );
                    assert_eq!(
                        kvm_rootfs_path,
                        Some(PathBuf::from("/var/lib/shardc-kvm/base/rootfs-x86_64.erofs"))
                    );
                    assert_eq!(
                        firecracker_path,
                        Some(PathBuf::from("/usr/local/bin/firecracker"))
                    );
                    assert_eq!(jailer_path, Some(PathBuf::from("/usr/local/bin/jailer")));
                    assert_eq!(vm_max_vcpus, Some(16));
                    assert_eq!(vm_max_mem_mib, Some(4096));
                    assert_eq!(vm_scratch_size_mib, Some(8192));
                    assert_eq!(max_warm_vms, Some(24));
                    assert_eq!(vm_idle_ttl_secs, Some(180));
                    assert_eq!(vm_drop_caches_grace_secs, Some(12));
                    assert_eq!(vm_pressure_evict_grace_secs, Some(7));
                    assert!(
                        (vm_free_ram_watermark_fraction.unwrap() - 0.25).abs() < f64::EPSILON
                    );
                    assert_eq!(vm_max_lifetime_secs, Some(7200));
                    assert_eq!(vm_max_jobs, Some(2500));
                }
                other => panic!("expected Command::Worker, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn parses_mcp_subcommand_and_known_subcommands_prevents_wrapper_hijack() {
        assert!(KNOWN_SUBCOMMANDS.contains(&"mcp"));

        let inv = parse_invocation(&args(&["shardc", "mcp"]), false).unwrap();
        match inv {
            Invocation::Command(cli) => match cli.command {
                Command::Mcp {
                    default_cwd,
                    default_timeout_secs,
                } => {
                    assert_eq!(default_cwd, None);
                    assert_eq!(default_timeout_secs, 300);
                }
                other => panic!("expected Command::Mcp, got {other:?}"),
            },
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let inv_opts = parse_invocation(
            &args(&[
                "shardc",
                "--config",
                "/tmp/a.toml",
                "mcp",
                "--default-cwd",
                "/tmp/ws",
                "--default-timeout-secs",
                "120",
            ]),
            false,
        )
        .unwrap();
        match inv_opts {
            Invocation::Command(cli) => {
                assert_eq!(cli.config, Some(PathBuf::from("/tmp/a.toml")));
                match cli.command {
                    Command::Mcp {
                        default_cwd,
                        default_timeout_secs,
                    } => {
                        assert_eq!(default_cwd, Some(PathBuf::from("/tmp/ws")));
                        assert_eq!(default_timeout_secs, 120);
                    }
                    other => panic!("expected Command::Mcp, got {other:?}"),
                }
            }
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn parse_invocation_dispatches_shardc_cargo_locate() {
        let inv = parse_invocation(
            &args(&[
                "/__shardc__/bin/shardc-cargo-locate",
                "locate-project",
                "--workspace",
                "--message-format=plain",
            ]),
            true,
        )
        .unwrap();
        match inv {
            Invocation::CargoLocate { args } => {
                assert_eq!(
                    args,
                    vec!["locate-project", "--workspace", "--message-format=plain"]
                );
            }
            other => panic!("expected Invocation::CargoLocate, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_no_config_flag_and_rejects_conflict_with_config() {
        let inv = parse_invocation(&args(&["shardc", "--no-config", "status"]), false).unwrap();
        match inv {
            Invocation::Command(cli) => {
                assert!(cli.no_config);
                assert_eq!(cli.config, None);
            }
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let err = parse_invocation(
            &args(&["shardc", "--no-config", "--config", "/tmp/a.toml", "status"]),
            false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn parse_invocation_handles_windows_exe_argv0_and_driver_names() {
        let inv_cargo = parse_invocation(
            &args(&[r"C:\Users\u\.shardc\shims\CARGO.EXE", "build", "--release"]),
            false,
        )
        .unwrap();
        match inv_cargo {
            Invocation::CargoShim { args } => {
                assert_eq!(args, vec!["build", "--release"]);
            }
            other => panic!("expected CargoShim, got {other:?}"),
        }

        let inv_rustc = parse_invocation(
            &args(&["shardc.exe", r"C:\rust\bin\rustc.exe", "--version"]),
            false,
        )
        .unwrap();
        match inv_rustc {
            Invocation::Wrapper { rustc_path, args } => {
                assert_eq!(rustc_path, PathBuf::from(r"C:\rust\bin\rustc.exe"));
                assert_eq!(args, vec!["--version"]);
            }
            other => panic!("expected Wrapper, got {other:?}"),
        }

        let inv_rustdoc =
            parse_invocation(&args(&[r"C:\shardc\bin\shardc-rustdoc.exe", "--version"]), false)
                .unwrap();
        match inv_rustdoc {
            Invocation::Rustdoc { args } => {
                assert_eq!(args, vec!["--version"]);
            }
            other => panic!("expected Rustdoc, got {other:?}"),
        }

        let inv_cc =
            parse_invocation(&args(&[r"C:\shardc\bin\cc-wrap\shardc-cc.exe", "-c", "a.c"]), false)
                .unwrap();
        match inv_cc {
            Invocation::CcWrapper {
                is_cxx,
                is_msvc,
                args,
            } => {
                assert!(!is_cxx);
                assert!(!is_msvc);
                assert_eq!(args, vec!["-c", "a.c"]);
            }
            other => panic!("expected CcWrapper, got {other:?}"),
        }
    }

    #[test]
    fn internal_dtlto_distributor_takes_precedence_over_lld_driver_argv0() {
        let inv_lld_argv0 = parse_invocation(
            &args(&[
                "shardc-lld-driver",
                INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND,
                "foo.json",
            ]),
            true,
        )
        .unwrap();
        match inv_lld_argv0 {
            Invocation::InternalDtltoDistributor { args } => {
                assert_eq!(args, vec!["foo.json"]);
            }
            other => panic!("expected InternalDtltoDistributor, got {other:?}"),
        }

        let inv_canonical_argv0 = parse_invocation(
            &args(&[
                "/__shardc__/bin/shardc",
                INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND,
                "foo.json",
            ]),
            false,
        )
        .unwrap();
        match inv_canonical_argv0 {
            Invocation::InternalDtltoDistributor { args } => {
                assert_eq!(args, vec!["foo.json"]);
            }
            other => panic!("expected InternalDtltoDistributor, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_thinlto_scope_and_crates_before_cargo_preserving_passthrough() {
        let inv = parse_invocation(
            &args(&[
                "shardc",
                "--thinlto-scope",
                "workspace",
                "--thinlto-crate",
                "arrow-arith",
                "--thinlto-crate",
                "tonic,hyper",
                "cargo",
                "build",
                "--release",
                "--help",
            ]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Command(cli) => {
                assert_eq!(
                    cli.thinlto_scope,
                    Some(crate::config::ThinLtoScope::Workspace)
                );
                assert_eq!(
                    cli.thinlto_crates,
                    vec!["arrow-arith".to_string(), "tonic,hyper".to_string()]
                );
                match cli.command {
                    Command::Cargo { args } => {
                        assert_eq!(args, vec!["build", "--release", "--help"]);
                    }
                    other => panic!("expected Command::Cargo, got {other:?}"),
                }
            }
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        for (flag, expected_scope) in [
            ("full-libs", crate::config::ThinLtoScope::FullLibs),
            ("full_libs", crate::config::ThinLtoScope::FullLibs),
            ("full", crate::config::ThinLtoScope::Full),
            ("workspace-libs", crate::config::ThinLtoScope::WorkspaceLibs),
            ("workspace_libs", crate::config::ThinLtoScope::WorkspaceLibs),
            ("allowlist", crate::config::ThinLtoScope::Allowlist),
        ] {
            let inv = parse_invocation(
                &args(&[
                    "shardc",
                    "--thinlto-scope",
                    flag,
                    "cargo",
                    "build",
                    "--release",
                ]),
                false,
            )
            .unwrap();
            match inv {
                Invocation::Command(cli) => {
                    assert_eq!(cli.thinlto_scope, Some(expected_scope));
                    match cli.command {
                        Command::Cargo { args } => {
                            assert_eq!(args, vec!["build", "--release"]);
                        }
                        other => panic!("expected Command::Cargo, got {other:?}"),
                    }
                }
                other => panic!("expected Invocation::Command, got {other:?}"),
            }
        }
    }

    #[test]
    fn cli_parses_thinlto_leader_before_cargo_preserving_passthrough() {
        let inv = parse_invocation(
            &args(&[
                "shardc",
                "--thinlto-leader",
                "auto",
                "cargo",
                "build",
                "--",
                "--release",
            ]),
            false,
        )
        .unwrap();
        match inv {
            Invocation::Command(cli) => {
                assert_eq!(
                    cli.thinlto_leader,
                    Some(crate::config::ThinLtoLeaderMode::Auto)
                );
                match cli.command {
                    Command::Cargo { args } => {
                        assert_eq!(args, vec!["build", "--", "--release"]);
                    }
                    other => panic!("expected Command::Cargo, got {other:?}"),
                }
            }
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_thinlto_codegen_units_and_rejects_out_of_range() {
        for (raw, expected) in [
            ("auto", crate::config::ThinLtoCodegenUnits::Auto),
            ("off", crate::config::ThinLtoCodegenUnits::Off),
            ("none", crate::config::ThinLtoCodegenUnits::Off),
            ("0", crate::config::ThinLtoCodegenUnits::Off),
            ("64", crate::config::ThinLtoCodegenUnits::Fixed(64)),
        ] {
            let inv = parse_invocation(
                &args(&[
                    "shardc",
                    "--thinlto-codegen-units",
                    raw,
                    "cargo",
                    "build",
                    "--release",
                ]),
                false,
            )
            .unwrap();
            match inv {
                Invocation::Command(cli) => {
                    assert_eq!(cli.thinlto_codegen_units, Some(expected));
                    match cli.command {
                        Command::Cargo { args } => {
                            assert_eq!(args, vec!["build", "--release"]);
                        }
                        other => panic!("expected Command::Cargo, got {other:?}"),
                    }
                }
                other => panic!("expected Invocation::Command, got {other:?}"),
            }
        }

        for bad in ["1", "257", "bogus"] {
            assert!(
                parse_invocation(
                    &args(&[
                        "shardc",
                        "--thinlto-codegen-units",
                        bad,
                        "cargo",
                        "build",
                        "--release",
                    ]),
                    false,
                )
                .is_err(),
                "expected --thinlto-codegen-units {bad} to fail"
            );
        }
    }

    #[test]
    fn parse_invocation_recognizes_local_dtlto_cc_and_ld_shims() {
        let inv_cc = parse_invocation(
            &args(&[
                "/tmp/s-dtlto/shim/shardc-local-dtlto-cc",
                "-m64",
                "main.o",
                "-o",
                "app",
            ]),
            false,
        )
        .unwrap();
        match inv_cc {
            Invocation::LocalDtltoCc { args } => {
                assert_eq!(args, vec!["-m64", "main.o", "-o", "app"]);
            }
            other => panic!("expected LocalDtltoCc, got {other:?}"),
        }

        let inv_ld = parse_invocation(
            &args(&["/tmp/s-dtlto/shim/ld.lld", "-flavor", "gnu", "main.o"]),
            true,
        )
        .unwrap();
        match inv_ld {
            Invocation::LocalDtltoLd { args } => {
                assert_eq!(args, vec!["-flavor", "gnu", "main.o"]);
            }
            other => panic!("expected LocalDtltoLd, got {other:?}"),
        }

        // `__internal-dtlto-distributor` subcommand still takes precedence over `ld.lld` argv[0].
        let inv_dist = parse_invocation(
            &args(&[
                "/tmp/s-dtlto/shim/ld.lld",
                INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND,
                "dist-file.json",
            ]),
            false,
        )
        .unwrap();
        match inv_dist {
            Invocation::InternalDtltoDistributor { args } => {
                assert_eq!(args, vec!["dist-file.json"]);
            }
            other => panic!("expected InternalDtltoDistributor, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_split_debuginfo_before_cargo_preserving_passthrough() {
        let inv_default =
            parse_invocation(&args(&["shardc", "cargo", "build"]), false).unwrap();
        match inv_default {
            Invocation::Command(cli) => {
                assert_eq!(cli.split_debuginfo, None);
            }
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let inv_off = parse_invocation(
            &args(&["shardc", "--split-debuginfo=off", "cargo", "build"]),
            false,
        )
        .unwrap();
        match inv_off {
            Invocation::Command(cli) => {
                assert_eq!(
                    cli.split_debuginfo,
                    Some(crate::config::SplitDebuginfoMode::Off)
                );
                match cli.command {
                    Command::Cargo { args } => assert_eq!(args, vec!["build"]),
                    other => panic!("expected Command::Cargo, got {other:?}"),
                }
            }
            other => panic!("expected Invocation::Command, got {other:?}"),
        }

        let inv_unpacked = parse_invocation(
            &args(&["shardc", "--split-debuginfo", "unpacked", "cargo", "build"]),
            false,
        )
        .unwrap();
        match inv_unpacked {
            Invocation::Command(cli) => {
                assert_eq!(
                    cli.split_debuginfo,
                    Some(crate::config::SplitDebuginfoMode::Unpacked)
                );
                match cli.command {
                    Command::Cargo { args } => assert_eq!(args, vec!["build"]),
                    other => panic!("expected Command::Cargo, got {other:?}"),
                }
            }
            other => panic!("expected Invocation::Command, got {other:?}"),
        }
    }
}
