use std::path::Path;
use std::process::ExitCode;

use shardc::cli::{
    Cli, ColorChoice, Command, DaemonCommand, Invocation, PrewarmCommand, parse_invocation,
};
use shardc::client::cargo_cmd::run_cargo;
use shardc::client::daemon::run_daemon;
use shardc::client::daemon_cli::{run_daemon_restart, run_daemon_status, run_daemon_stop};
use shardc::client::doctor::render::ColorMode;
use shardc::client::doctor::{DoctorOptions, run_doctor};
use shardc::client::hydrate::{run_hydrate, run_rustdoc_wrapper};
use shardc::client::onboard::{
    EnableOptions, InitOptions, LoginOptions, run_disable, run_enable, run_init, run_login,
};
use shardc::client::wrap::{StatusOptions, run_status_with_options, run_wrap};
use shardc::config::{Config, normalize_crate_name_list};
#[cfg(unix)]
use shardc::coordinator::run_coordinator;
#[cfg(unix)]
use shardc::worker::run_worker;
use tracing_subscriber::EnvFilter;

fn is_rustdoc_wrapper_no_config(candidate: &Path, self_exe: &Path) -> bool {
    if candidate.as_os_str().is_empty() {
        return false;
    }
    if candidate
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| {
            shardc::platform::strip_exe_suffix(n).eq_ignore_ascii_case("shardc-rustdoc")
        })
    {
        return true;
    }
    if candidate == self_exe {
        return true;
    }
    if shardc::platform::files_match_by_identity_or_hash(candidate, self_exe) {
        return true;
    }
    if let Ok(canon_candidate) = shardc::platform::canonicalize_clean(candidate) {
        if canon_candidate
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                shardc::platform::strip_exe_suffix(n).eq_ignore_ascii_case("shardc-rustdoc")
            })
        {
            return true;
        }
        if let Ok(canon_self) = shardc::platform::canonicalize_clean(self_exe)
            && canon_candidate == canon_self
        {
            return true;
        }
    }
    false
}

fn resolve_real_rustdoc_no_config_with_env(
    cwd: &Path,
    real_rustdoc_env: Option<&std::ffi::OsStr>,
    path_env: Option<&std::ffi::OsStr>,
    self_exe: &Path,
) -> anyhow::Result<std::path::PathBuf> {
    if let Some(raw_val) = real_rustdoc_env.filter(|s| !s.is_empty()) {
        let raw_str = raw_val.to_string_lossy();
        if raw_str.contains('/') || raw_str.contains('\\') {
            let candidate = shardc::client::classify::lexical_normalize(&cwd.join(Path::new(raw_val)));
            if !is_rustdoc_wrapper_no_config(&candidate, self_exe)
                && !shardc::client::cargo_cmd::is_competing_wrapper_path(&candidate)
            {
                return Ok(candidate);
            }
        } else if let Some(path_val) = path_env.filter(|s| !s.is_empty()) {
            for dir in std::env::split_paths(path_val) {
                let base = if dir.as_os_str().is_empty() {
                    cwd.to_path_buf()
                } else if dir.is_relative() {
                    cwd.join(&dir)
                } else {
                    dir
                };
                let candidate = shardc::client::classify::lexical_normalize(&base.join(raw_val));
                if shardc::platform::is_executable_file(&candidate)
                    && !is_rustdoc_wrapper_no_config(&candidate, self_exe)
                    && !shardc::client::cargo_cmd::is_competing_wrapper_path(&candidate)
                {
                    return Ok(candidate);
                }
            }
        }
    }

    if let Some(path_val) = path_env.filter(|s| !s.is_empty()) {
        for dir in std::env::split_paths(path_val) {
            let base = if dir.as_os_str().is_empty() {
                cwd.to_path_buf()
            } else if dir.is_relative() {
                cwd.join(&dir)
            } else {
                dir
            };
            let candidate = shardc::client::classify::lexical_normalize(
                &base.join(shardc::platform::exe_name("rustdoc")),
            );
            if shardc::platform::is_executable_file(&candidate)
                && !is_rustdoc_wrapper_no_config(&candidate, self_exe)
                && !shardc::client::cargo_cmd::is_competing_wrapper_path(&candidate)
            {
                return Ok(candidate);
            }
        }
    }

    anyhow::bail!("could not locate a non-wrapper rustdoc executable in PATH")
}

fn resolve_real_rustdoc_no_config(cwd: &Path) -> anyhow::Result<std::path::PathBuf> {
    let real_rustdoc_env = std::env::var_os("SHARDC_REAL_RUSTDOC");
    let path_env = std::env::var_os("PATH");
    let self_exe = std::env::current_exe().unwrap_or_default();
    resolve_real_rustdoc_no_config_with_env(
        cwd,
        real_rustdoc_env.as_deref(),
        path_env.as_deref(),
        &self_exe,
    )
}

fn init_tracing(default_level: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}

fn run() -> anyhow::Result<i32> {
    let raw_os_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let invoked_exec_stub = raw_os_args.first().is_some_and(|a| {
        let lossy = a.to_string_lossy();
        lossy
            .trim_end_matches(['/', '\\'])
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .is_some_and(|name| {
                shardc::platform::strip_exe_suffix(name)
                    .eq_ignore_ascii_case(shardc::client::cargo_cmd::EXEC_STUB_BIN_NAME)
            })
    });
    if invoked_exec_stub {
        return shardc::client::exec_stub::run_exec_stub_cli(&raw_os_args);
    }
    #[cfg(windows)]
    if raw_os_args
        .get(1)
        .is_some_and(|a| a == std::ffi::OsStr::new(shardc::stub::PE_EXEC_STUB_INTERNAL_SUBCOMMAND))
    {
        return shardc::client::exec_stub::run_exec_stub_cli(&raw_os_args[1..]);
    }
    #[cfg(unix)]
    if raw_os_args.get(1).is_some_and(|a| {
        a == std::ffi::OsStr::new(shardc::worker::rlib_unpack::INTERNAL_UNIQUIFY_BC_SUBCOMMAND)
    }) {
        return shardc::worker::rlib_unpack::run_internal_uniquify_bc_cli(&raw_os_args);
    }
    #[cfg(unix)]
    if raw_os_args.get(1).is_some_and(|a| {
        a == std::ffi::OsStr::new(
            shardc::client::build_script_speculative::INTERNAL_RUN_OBSERVED_SUBCOMMAND,
        )
    }) {
        return shardc::client::build_script_speculative::run_internal_run_observed_cli(
            &raw_os_args,
        );
    }

    let raw_args: Vec<String> = std::env::args().collect();
    let wrapper_mode_env = std::env::var("SHARDC_WRAPPER_MODE").ok().as_deref() == Some("1");

    let invocation = match parse_invocation(&raw_args, wrapper_mode_env) {
        Ok(inv) => inv,
        Err(e) => e.exit(),
    };

    #[cfg(windows)]
    if !matches!(
        invocation,
        Invocation::Wrapper { .. } | Invocation::Rustdoc { .. } | Invocation::CcWrapper { .. }
    ) && let Ok(exe) = std::env::current_exe()
        && let (Some(dir), Some(name)) = (exe.parent(), exe.file_name().and_then(|n| n.to_str()))
    {
        shardc::platform::cleanup_stale_old_files(dir, name);
    }

    #[cfg(unix)]
    if let Invocation::LldDriver { args } = invocation {
        return Ok(shardc::worker::lld_driver::run_lld_driver_from_env(&args));
    }
    #[cfg(not(unix))]
    if let Invocation::LldDriver { .. } = invocation {
        anyhow::bail!("shardc-lld-driver is only supported on Unix/Linux");
    }

    #[cfg(unix)]
    if let Invocation::DoctestCapture { args } = invocation {
        return Ok(shardc::worker::doctest_capture::run_doctest_capture_from_env(&args));
    }
    #[cfg(not(unix))]
    if let Invocation::DoctestCapture { .. } = invocation {
        anyhow::bail!("shardc-doctest-capture is only supported on Unix/Linux");
    }

    #[cfg(unix)]
    if let Invocation::CargoLocate { args } = invocation {
        return Ok(shardc::worker::cargo_locate::run_cargo_locate_from_args(
            &args,
        ));
    }
    #[cfg(not(unix))]
    if let Invocation::CargoLocate { .. } = invocation {
        anyhow::bail!("shardc-cargo-locate is only supported on Unix/Linux");
    }

    #[cfg(unix)]
    if let Invocation::InternalBitcodeCompile { args } = invocation {
        return match shardc::worker::bitcode::run_internal_bitcode_compile_cli(&args) {
            Ok(()) => Ok(0),
            Err(err) => {
                eprintln!("shardc __internal-bitcode-compile failed: {err:#}");
                Ok(1)
            }
        };
    }
    #[cfg(not(unix))]
    if let Invocation::InternalBitcodeCompile { .. } = invocation {
        anyhow::bail!("__internal-bitcode-compile is only supported on Unix/Linux");
    }

    #[cfg(unix)]
    if let Invocation::InternalDtltoDistributor { args } = invocation {
        return Ok(shardc::worker::lld_driver::run_dtlto_distributor_from_args(&args));
    }
    #[cfg(not(unix))]
    if let Invocation::InternalDtltoDistributor { .. } = invocation {
        anyhow::bail!("__internal-dtlto-distributor is only supported on Unix/Linux");
    }

    #[cfg(unix)]
    if let Invocation::LocalDtltoCc { args } = invocation {
        return Ok(shardc::client::local_dtlto::run_local_dtlto_cc_from_env(
            &args,
        ));
    }
    #[cfg(not(unix))]
    if let Invocation::LocalDtltoCc { .. } = invocation {
        anyhow::bail!("shardc-local-dtlto-cc is only supported on Unix/Linux");
    }

    #[cfg(unix)]
    if let Invocation::LocalDtltoLd { args } = invocation {
        return Ok(shardc::client::local_dtlto::run_local_dtlto_ld_from_env(
            &args,
        ));
    }
    #[cfg(not(unix))]
    if let Invocation::LocalDtltoLd { .. } = invocation {
        anyhow::bail!("local-dtlto ld.lld shim is only supported on Unix/Linux");
    }

    #[cfg(unix)]
    if let Invocation::GuestInit { args } = invocation {
        return match shardc::guest::run_guest_init_cli(&args) {
            Ok(()) => Ok(0),
            Err(err) => {
                eprintln!("shardc-guest-init failed: {err:#}");
                Ok(1)
            }
        };
    }
    #[cfg(not(unix))]
    if let Invocation::GuestInit { .. } = invocation {
        anyhow::bail!("shardc-guest-init is only supported on Unix/Linux");
    }

    #[cfg(unix)]
    if let Invocation::InternalGuestWorker { args } = invocation {
        return match shardc::guest::run_internal_guest_worker_cli(&args) {
            Ok(()) => Ok(0),
            Err(err) => {
                eprintln!("shardc __internal-guest-worker failed: {err:#}");
                Ok(1)
            }
        };
    }
    #[cfg(not(unix))]
    if let Invocation::InternalGuestWorker { .. } = invocation {
        anyhow::bail!("__internal-guest-worker is only supported on Unix/Linux");
    }

    if let Invocation::CargoShim { ref args } = invocation {
        let decision = shardc::client::cargo_cmd::decide_cargo_shim_with_env(
            args,
            &|k| std::env::var(k).ok(),
        );
        if decision == shardc::client::cargo_cmd::CargoShimDecision::Passthrough {
            let cwd = std::env::current_dir()?;
            return shardc::client::cargo_cmd::exec_real_cargo_passthrough(args, &cwd);
        }
    }

    if std::env::var_os(shardc::client::build_script_observer::ENV_IN_BUILD_SCRIPT_OBSERVER)
        .as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        match &invocation {
            Invocation::Wrapper { rustc_path, args } => {
                let status = std::process::Command::new(rustc_path)
                    .args(args)
                    .env_remove("SHARDC_AUTH_TOKEN")
                    .status()?;
                return Ok(shardc::platform::exit_code_from_status(&status));
            }
            Invocation::Rustdoc { args } => {
                let cwd = std::env::current_dir()?;
                let rustdoc_bin = match resolve_real_rustdoc_no_config(&cwd) {
                    Ok(path) => path,
                    Err(err) => {
                        eprintln!("Error: {err:#}");
                        return Ok(127);
                    }
                };
                let status = std::process::Command::new(&rustdoc_bin)
                    .args(args)
                    .env_remove("SHARDC_AUTH_TOKEN")
                    .status()?;
                return Ok(shardc::platform::exit_code_from_status(&status));
            }
            _ => {}
        }
    }

    if let Invocation::CcWrapper {
        is_cxx,
        is_msvc,
        ref args,
    } = invocation
    {
        let cwd = std::env::current_dir()?;
        let invoked_arg0 = raw_args.first().map(Path::new);
        if let Some(res) = shardc::client::cc_wrap::try_sync_cc_passthrough_fast_path(
            is_cxx,
            is_msvc,
            invoked_arg0,
            args,
            &cwd,
        ) {
            return res;
        }
    }

    let is_wrapper = matches!(
        invocation,
        Invocation::Wrapper { .. }
            | Invocation::Rustdoc { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::CargoShim { .. }
            | Invocation::Command(Cli {
                command:
                    Command::Wrap { .. }
                    | Command::Cargo { .. }
                    | Command::Login { .. }
                    | Command::Init { .. }
                    | Command::Doctor { .. }
                    | Command::Enable { .. }
                    | Command::Disable { .. }
                    | Command::Update { .. }
                    | Command::Uninstall { .. }
                    | Command::Mcp { .. }
                    | Command::Usage { .. }
                    | Command::Whoami { .. }
                    | Command::Token { .. }
                    | Command::Tenant { .. }
                    | Command::Prewarm {
                        action: PrewarmCommand::Stats { .. } | PrewarmCommand::GenerateSeed { .. },
                    }
                    | Command::Daemon {
                        action: Some(_), ..
                    },
                ..
            })
    );
    let default_log_level = if matches!(
        invocation,
        Invocation::Command(Cli {
            command: Command::Doctor { .. },
            ..
        })
    ) {
        "error"
    } else if is_wrapper {
        "warn"
    } else {
        "info"
    };
    init_tracing(default_log_level);

    #[cfg(unix)]
    if let Invocation::Command(Cli {
        command:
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
            },
        ..
    }) = invocation
    {
        let kernel_path = match shardc::config::normalize_optional_path(kernel_path) {
            Some(p) => p,
            None => kvm_data_dir.join("base").join(
                shardc::config::default_kvm_kernel_filename_for_arch(std::env::consts::ARCH)?,
            ),
        };
        let rootfs_path = match shardc::config::normalize_optional_path(rootfs_path) {
            Some(p) => p,
            None => kvm_data_dir.join("base").join(
                shardc::config::default_kvm_rootfs_filename_for_arch(std::env::consts::ARCH)?,
            ),
        };
        let launcher_cfg = shardc::vmm_launcher::VmmLauncherConfig {
            socket_path: socket,
            kvm_data_dir,
            kernel_path,
            rootfs_path,
            firecracker_path,
            jailer_path,
            mkfs_ext4_path,
            allowed_worker_uid: worker_uid,
            allowed_worker_gid: worker_gid,
            allow_root_worker: false,
            vm_uid_base,
            vm_uid_count,
            parent_cgroup_rel: parent_cgroup,
            vmm_memory_max_fraction,
            vmm_overhead_mib,
            api_sock_ready_timeout: shardc::vmm_launcher::DEFAULT_API_SOCK_READY_TIMEOUT,
        };
        shardc::vmm_launcher::run_vmm_launcher_cli(launcher_cfg)?;
        return Ok(0);
    }
    #[cfg(not(unix))]
    if let Invocation::Command(Cli {
        command: Command::VmmLauncher { .. },
        ..
    }) = invocation
    {
        anyhow::bail!("vmm-launcher is only supported on Unix/Linux");
    }

    let cwd = std::env::current_dir()?;
    if let Invocation::CcWrapper {
        is_cxx,
        is_msvc,
        args,
    } = invocation
    {
        let config = Config::load(None)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        return rt.block_on(shardc::client::cc_wrap::run_cc_wrapper_with_mode(
            &config, is_cxx, is_msvc, &args, &cwd,
        ));
    }
    if matches!(
        invocation,
        Invocation::Wrapper { .. } | Invocation::Rustdoc { .. }
    ) {
        let config = Config::load(None)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        return match invocation {
            Invocation::Wrapper { rustc_path, args } => {
                rt.block_on(run_wrap(&config, &rustc_path, &args, &cwd))
            }
            Invocation::Rustdoc { args } => {
                rt.block_on(run_rustdoc_wrapper(&config, &args, &cwd))
            }
            _ => unreachable!(),
        };
    }
    let worker_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .max(4);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()?;

    match invocation {
        Invocation::Wrapper { .. } => {
            unreachable!("handled above with 2-thread Tokio runtime")
        }
        Invocation::Rustdoc { .. } => {
            unreachable!("handled above with 2-thread Tokio runtime")
        }
        Invocation::CcWrapper { .. } => {
            unreachable!("handled above with single-threaded Tokio runtime")
        }
        Invocation::LldDriver { .. } => unreachable!("handled synchronously before Tokio runtime"),
        Invocation::DoctestCapture { .. } => {
            unreachable!("handled synchronously before Tokio runtime")
        }
        Invocation::CargoLocate { .. } => {
            unreachable!("handled synchronously before Tokio runtime")
        }
        Invocation::InternalBitcodeCompile { .. } => {
            unreachable!("handled synchronously before Tokio runtime")
        }
        Invocation::InternalDtltoDistributor { .. } => {
            unreachable!("handled synchronously before Tokio runtime")
        }
        Invocation::LocalDtltoCc { .. } | Invocation::LocalDtltoLd { .. } => {
            unreachable!("handled synchronously before Tokio runtime")
        }
        Invocation::GuestInit { .. } => {
            unreachable!("handled synchronously before Tokio runtime")
        }
        Invocation::InternalGuestWorker { .. } => {
            unreachable!("handled synchronously before Tokio runtime")
        }
        Invocation::CargoShim { args } => {
            let config = Config::load(None)?;
            rt.block_on(run_cargo(&config, None, false, &args, &cwd))
        }
        Invocation::Command(cli) => {
            if matches!(
                cli.command,
                Command::Login { .. }
                    | Command::Init { .. }
                    | Command::Doctor { .. }
                    | Command::Enable { .. }
                    | Command::Disable { .. }
                    | Command::Update { .. }
                    | Command::Uninstall { .. }
                    | Command::Mcp { .. }
                    | Command::Daemon {
                        action: Some(_), ..
                    }
            ) {
                return match cli.command {
                    Command::Login {
                        coordinator,
                        tls_ca_cert,
                        allow_insecure_http_token,
                        token_stdin,
                        token_file_in,
                        token_file_out,
                        json,
                    } => {
                        rt.block_on(run_login(
                            cli.config.as_deref(),
                            LoginOptions {
                                coordinator_url: coordinator,
                                tls_ca_cert: tls_ca_cert.or(cli.tls_ca_cert),
                                allow_insecure_http_token,
                                token_stdin,
                                token_file_in: token_file_in.or(cli.auth_token_file),
                                token_file_out,
                                json,
                            },
                        ))?;
                        Ok(0)
                    }
                    Command::Init {
                        dir,
                        write_cargo_config,
                        force,
                        json,
                    } => {
                        rt.block_on(run_init(
                            cli.config.as_deref(),
                            InitOptions {
                                dir,
                                write_cargo_config,
                                force,
                                json,
                            },
                        ))?;
                        Ok(0)
                    }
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
                        let dir_is_explicit = dir.is_some();
                        let color = match color {
                            ColorChoice::Auto => ColorMode::Auto,
                            ColorChoice::Always => ColorMode::Always,
                            ColorChoice::Never => ColorMode::Never,
                        };
                        rt.block_on(run_doctor(
                            cli.config.as_deref(),
                            DoctorOptions {
                                coordinator_override: coordinator,
                                tls_ca_cert_override: tls_ca_cert.or(cli.tls_ca_cert),
                                auth_token_file_override: auth_token_file.or(cli.auth_token_file),
                                json,
                                dir,
                                dir_is_explicit,
                                fix,
                                verbose,
                                color,
                            },
                        ))
                    }
                    Command::Enable {
                        shim_dir,
                        no_symlink,
                        json,
                    } => {
                        run_enable(
                            cli.config.as_deref(),
                            EnableOptions {
                                shim_dir,
                                no_symlink,
                                json,
                            },
                        )?;
                        Ok(0)
                    }
                    Command::Disable { json } => {
                        run_disable(cli.config.as_deref(), json)?;
                        Ok(0)
                    }
                    Command::Update {
                        version,
                        check,
                        force,
                        json,
                    } => {
                        rt.block_on(shardc::client::update::run_update(
                            cli.config.as_deref(),
                            shardc::client::update::UpdateOptions {
                                version,
                                check,
                                force,
                                json,
                            },
                        ))?;
                        Ok(0)
                    }
                    Command::Uninstall {
                        purge,
                        yes,
                        dry_run,
                        json,
                    } => {
                        rt.block_on(shardc::client::uninstall::run_uninstall(
                            cli.config.as_deref(),
                            shardc::client::uninstall::UninstallOptions {
                                purge,
                                yes,
                                dry_run,
                                json,
                            },
                        ))?;
                        Ok(0)
                    }
                    Command::Mcp {
                        default_cwd,
                        default_timeout_secs,
                    } => {
                        rt.block_on(shardc::client::mcp::run_mcp_stdio(
                            cli.config.as_deref(),
                            shardc::client::mcp::McpServerOptions {
                                default_cwd,
                                default_timeout_secs,
                                tls_ca_cert: cli.tls_ca_cert,
                                auth_token_file: cli.auth_token_file,
                                startup_cwd: cwd.clone(),
                            },
                        ))?;
                        Ok(0)
                    }
                    Command::Daemon {
                        socket,
                        idle_timeout: top_idle_timeout,
                        action: Some(action),
                    } => match action {
                        DaemonCommand::Status {
                            json,
                            tls_ca_cert,
                            auth_token_file,
                        } => {
                            if top_idle_timeout.is_some() {
                                anyhow::bail!(
                                    "--idle-timeout is only valid for `shardc daemon` or `shardc daemon restart`"
                                );
                            }
                            rt.block_on(run_daemon_status(
                                cli.config.as_deref(),
                                socket.as_deref(),
                                tls_ca_cert.or(cli.tls_ca_cert),
                                auth_token_file.or(cli.auth_token_file),
                                json,
                            ))
                        }
                        DaemonCommand::Stop {
                            force,
                            tls_ca_cert,
                            auth_token_file,
                        } => {
                            if top_idle_timeout.is_some() {
                                anyhow::bail!(
                                    "--idle-timeout is only valid for `shardc daemon` or `shardc daemon restart`"
                                );
                            }
                            rt.block_on(run_daemon_stop(
                                cli.config.as_deref(),
                                socket.as_deref(),
                                tls_ca_cert.or(cli.tls_ca_cert),
                                auth_token_file.or(cli.auth_token_file),
                                force,
                            ))
                        }
                        DaemonCommand::Restart {
                            force,
                            idle_timeout,
                            tls_ca_cert,
                            auth_token_file,
                        } => rt.block_on(run_daemon_restart(
                            cli.config.as_deref(),
                            socket.as_deref(),
                            idle_timeout.or(top_idle_timeout),
                            tls_ca_cert.or(cli.tls_ca_cert),
                            auth_token_file.or(cli.auth_token_file),
                            force,
                        )),
                    }
                    _ => unreachable!(),
                };
            }
            let mut config = if cli.no_config {
                Config::load_without_file()?
            } else {
                Config::load(cli.config.as_deref())?
            };
            if cli.no_cache {
                config.client.no_cache = true;
            }
            if cli.thin_target {
                config.client.thin_target = Some(true);
            } else if cli.no_thin_target {
                config.client.thin_target = Some(false);
            }
            if let Some(scope) = cli.thinlto_scope {
                config.client.thinlto_scope = scope;
            }
            if let Some(leader) = cli.thinlto_leader {
                config.client.thinlto_leader = leader;
            }
            if !cli.thinlto_crates.is_empty() {
                let mut crates = normalize_crate_name_list(
                    cli.thinlto_crates.iter().flat_map(|s| s.split(',')),
                );
                crates.sort();
                crates.dedup();
                config.client.thinlto_crates = crates;
            }
            if let Some(cgu) = cli.thinlto_codegen_units {
                config.client.thinlto_codegen_units = cgu;
            }
            if let Some(mode) = cli.split_debuginfo {
                config.client.split_debuginfo = mode;
            }
            if let Some(ca_cert) = cli.tls_ca_cert {
                config.client.tls_ca_cert = Some(ca_cert.clone());
                config.worker.tls_ca_cert = Some(ca_cert);
            }
            if let Some(token_file) = cli.auth_token_file {
                config.client.auth_token_file = Some(token_file.clone());
                config.client.auth_token_env = None;
                config.worker.auth_token_file = Some(token_file.clone());
                config.worker.auth_token_env = None;
                config.coordinator.auth_token_file = Some(token_file);
            }
            match cli.command {
                #[cfg(unix)]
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
                    if let Some(l) = listen {
                        config.coordinator.listen_addr = l;
                    }
                    if let Some(d) = data_dir {
                        config.data_dir = Some(d);
                    }
                    if let Some(cert) = tls_cert {
                        config.coordinator.tls_cert = Some(cert);
                    }
                    if let Some(key) = tls_key {
                        config.coordinator.tls_key = Some(key);
                    }
                    if let Some(tf) = auth_token_file {
                        config.coordinator.auth_token_file = Some(tf);
                    }
                    if multi_tenant {
                        config.coordinator.multi_tenant = true;
                    }
                    if let Some(db) = auth_db {
                        config.coordinator.auth_db_path = if db.as_os_str().is_empty() {
                            None
                        } else {
                            Some(db)
                        };
                    }
                    if let Some(val) = require_sandboxed_workers {
                        config.coordinator.require_sandboxed_workers = Some(val);
                    }
                    if let Some(val) = require_microvm_workers {
                        config.coordinator.require_microvm_workers = val;
                    }
                    if let Some(addr) = metrics_listen {
                        let trimmed = addr.trim();
                        if trimmed.is_empty() {
                            config.coordinator.metrics_listen_addr = None;
                        } else {
                            trimmed.parse::<std::net::SocketAddr>().map_err(|e| {
                                anyhow::anyhow!("invalid --metrics-listen {trimmed:?}: {e}")
                            })?;
                            config.coordinator.metrics_listen_addr = Some(trimmed.to_string());
                        }
                    }
                    if let Some(cores) = advertised_burst_cores {
                        config.coordinator.advertised_burst_cores = cores;
                    }
                    if let Some(bucket) = s3_bucket {
                        config.coordinator.s3_bucket = Some(bucket);
                    }
                    if let Some(region) = s3_region {
                        config.coordinator.s3_region = region;
                    }
                    if let Some(ep) = s3_endpoint_url {
                        config.coordinator.s3_endpoint_url = Some(ep);
                    }
                    if let Some(prefix) = s3_prefix {
                        config.coordinator.s3_prefix = prefix;
                    }
                    if let Some(threshold) = s3_tier_threshold_bytes {
                        config.coordinator.s3_tier_threshold_bytes = threshold;
                    }
                    if let Some(ttl) = s3_presign_ttl_secs {
                        config.coordinator.s3_presign_ttl_secs = ttl;
                    }
                    if let Some(limit) = tenant_auto_install_max_per_day {
                        config.coordinator.tenant_auto_install_max_per_day = limit;
                    }
                    if let Some(ver) = latest_client_version {
                        config.coordinator.latest_client_version =
                            shardc::config::normalize_optional_version_setting(
                                "--latest-client-version",
                                Some(&ver),
                            )?;
                    }
                    if let Some(ver) = min_client_version {
                        config.coordinator.min_client_version =
                            shardc::config::normalize_optional_version_setting(
                                "--min-client-version",
                                Some(&ver),
                            )?;
                    }
                    shardc::config::validate_and_normalize_coordinator_s3_config(
                        &mut config.coordinator,
                    )?;
                    anyhow::ensure!(
                        !(config.coordinator.multi_tenant
                            && config.coordinator.auth_token_file.is_some()),
                        "coordinator.auth_token_file cannot be combined with coordinator.multi_tenant = true; use the Coordinator token registry instead"
                    );
                    rt.block_on(run_coordinator(&config))?;
                    Ok(0)
                }
                #[cfg(not(unix))]
                Command::Coordinator { .. } => {
                    anyhow::bail!("coordinator is only supported on Unix/Linux");
                }
                #[cfg(unix)]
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
                    if let Some(c) = coordinator {
                        config.worker.coordinator_url = c;
                    }
                    if let Some(d) = data_dir {
                        config.data_dir = Some(d);
                    }
                    if let Some(w) = work_dir {
                        config.worker.work_dir = Some(w);
                    }
                    if let Some(m) = max_jobs {
                        config.worker.max_concurrent_jobs = m;
                    }
                    if let Some(id) = worker_id.filter(|s| !s.is_empty()) {
                        config.worker.worker_id = Some(id);
                    }
                    if allow_root {
                        config.worker.allow_root = true;
                    }
                    if auto_install_toolchains {
                        config.worker.auto_install_toolchains = true;
                    }
                    if let Some(limit) = max_auto_installed_toolchains {
                        config.worker.max_auto_installed_toolchains = limit;
                    }
                    if let Some(listen) = cas_listen {
                        config.worker.cas_listen = Some(listen);
                    }
                    if let Some(advertise) = cas_advertise {
                        config.worker.cas_advertise = Some(advertise);
                    }
                    if let Some(ca) = tls_ca_cert {
                        config.worker.tls_ca_cert = Some(ca);
                    }
                    if let Some(tf) = auth_token_file {
                        config.worker.auth_token_file = Some(tf);
                        config.worker.auth_token_env = None;
                    }
                    if let Some(param) = auth_token_ssm_param {
                        let trimmed = param.trim().to_string();
                        if trimmed.is_empty() {
                            config.worker.auth_token_ssm_param = None;
                        } else {
                            config.worker.auth_token_ssm_param = Some(trimmed);
                            config.worker.auth_token_env = None;
                        }
                    }
                    if let Some(pool) = tenant_pool {
                        let trimmed = pool.trim().to_string();
                        if !trimmed.is_empty() {
                            shardc::config::validate_pool_name(&trimmed)?;
                        }
                        config.worker.tenant_pool = trimmed;
                    }
                    if let Some(mode) = sandbox_mode {
                        config.worker.sandbox_mode =
                            shardc::config::normalize_and_validate_sandbox_mode(&mode)?;
                    }
                    if let Some(path) = bwrap_path {
                        config.worker.bwrap_path = if path.as_os_str().is_empty() {
                            None
                        } else {
                            Some(path)
                        };
                    }
                    if let Some(mode) = seccomp_mode {
                        config.worker.seccomp_mode =
                            shardc::config::normalize_and_validate_seccomp_mode(&mode)?;
                    }
                    if let Some(mode) = cgroup_cpu_mode {
                        config.worker.cgroup_cpu_mode =
                            shardc::config::normalize_and_validate_cgroup_cpu_mode(&mode)?;
                    }
                    if let Some(root) = cgroup_root {
                        config.worker.cgroup_root = if root.as_os_str().is_empty() {
                            None
                        } else {
                            Some(root)
                        };
                    }
                    if let Some(secs) = drain_timeout_secs {
                        anyhow::ensure!(
                            (shardc::config::MIN_WORKER_DRAIN_TIMEOUT_SECS
                                ..=shardc::config::MAX_WORKER_DRAIN_TIMEOUT_SECS)
                                .contains(&secs),
                            "worker.drain_timeout_secs must be in {}..={}, got {}",
                            shardc::config::MIN_WORKER_DRAIN_TIMEOUT_SECS,
                            shardc::config::MAX_WORKER_DRAIN_TIMEOUT_SECS,
                            secs
                        );
                        config.worker.drain_timeout_secs = secs;
                    }
                    if imds_spot_monitor {
                        config.worker.imds_spot_monitor = true;
                    }
                    if let Some(path) = discovery_cache_file {
                        config.worker.discovery_cache_file = if path.as_os_str().is_empty() {
                            None
                        } else {
                            Some(path)
                        };
                    }
                    if let Some(dir) = kvm_data_dir {
                        config.worker.kvm_data_dir = if dir.as_os_str().is_empty() {
                            None
                        } else {
                            Some(dir)
                        };
                    }
                    if let Some(path) = mkfs_erofs_path {
                        config.worker.mkfs_erofs_path = if path.as_os_str().is_empty() {
                            None
                        } else {
                            Some(path)
                        };
                    }
                    if let Some(path) = kvm_launcher_socket {
                        config.worker.kvm_launcher_socket =
                            shardc::config::normalize_optional_path(Some(path));
                    }
                    if let Some(path) = kvm_kernel_path {
                        config.worker.kvm_kernel_path =
                            shardc::config::normalize_optional_path(Some(path));
                    }
                    if let Some(path) = kvm_rootfs_path {
                        config.worker.kvm_rootfs_path =
                            shardc::config::normalize_optional_path(Some(path));
                    }
                    if let Some(path) = firecracker_path {
                        config.worker.firecracker_path =
                            shardc::config::normalize_optional_path(Some(path));
                    }
                    if let Some(path) = jailer_path {
                        config.worker.jailer_path =
                            shardc::config::normalize_optional_path(Some(path));
                    }
                    if let Some(vcpus) = vm_max_vcpus {
                        config.worker.vm_max_vcpus = vcpus;
                    }
                    if let Some(mem) = vm_max_mem_mib {
                        config.worker.vm_max_mem_mib = mem;
                    }
                    if let Some(scratch) = vm_scratch_size_mib {
                        config.worker.vm_scratch_size_mib = scratch;
                    }
                    if let Some(max_warm) = max_warm_vms {
                        config.worker.max_warm_vms = max_warm;
                    }
                    if let Some(ttl) = vm_idle_ttl_secs {
                        config.worker.vm_idle_ttl_secs = ttl;
                    }
                    if let Some(grace) = vm_drop_caches_grace_secs {
                        config.worker.vm_drop_caches_grace_secs = grace;
                    }
                    if let Some(grace) = vm_pressure_evict_grace_secs {
                        config.worker.vm_pressure_evict_grace_secs = grace;
                    }
                    if let Some(frac) = vm_free_ram_watermark_fraction {
                        config.worker.vm_free_ram_watermark_fraction = frac;
                    }
                    if let Some(lifetime) = vm_max_lifetime_secs {
                        config.worker.vm_max_lifetime_secs = lifetime;
                    }
                    if let Some(jobs) = vm_max_jobs {
                        config.worker.vm_max_jobs = jobs;
                    }
                    shardc::config::validate_worker_kvm_config(&config.worker)?;
                    if warm_discovery_cache || prepack_erofs_toolchains {
                        let cache_path = config.worker_discovery_cache_path();
                        let res = shardc::worker::discovery_cache::discover_worker_capabilities_cached(
                            Some(&cache_path),
                            config.worker.clang_path.as_deref(),
                            config.worker.dsymutil_path.as_deref(),
                            config.worker.llvm_ar_path.as_deref(),
                            warm_discovery_cache,
                            warm_discovery_cache,
                        )?;
                        if warm_discovery_cache {
                            let clang_ver = res
                                .clang
                                .as_ref()
                                .map(|c| c.info.clang_version.as_str())
                                .unwrap_or("none");
                            let dsymutil_str = res
                                .dsymutil_bin
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "none".to_string());
                            let llvm_ar_str = res
                                .llvm_ar_bin
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "none".to_string());
                            let dtlto_majors: Vec<u32> = res
                                .dtlto_clang_backends
                                .iter()
                                .map(|b| b.info.llvm_major)
                                .collect();
                            println!(
                                "Wrote worker discovery cache to {}: {} toolchains, clang={clang_ver}, dtlto_clangs={} ({dtlto_majors:?}), dsymutil={dsymutil_str}, llvm-ar={llvm_ar_str}",
                                cache_path.display(),
                                res.toolchains.len(),
                                res.dtlto_clang_backends.len(),
                            );
                        }
                        if prepack_erofs_toolchains {
                            let store = shardc::worker::erofs_store::ErofsToolchainStore::open(
                                config.worker_erofs_toolchains_dir(),
                                config.worker.mkfs_erofs_path.as_deref(),
                            )?;
                            let report = store.reconcile_discovered_toolchains(&res.toolchains)?;
                            let stub_path = store.ensure_stub_erofs()?;
                            println!(
                                "Pre-packed EROFS toolchains in {}: {} packed, {} reused, {} orphans removed, stub={}",
                                store.toolchains_dir().display(),
                                report.packed_count,
                                report.reused_count,
                                report.unlinked_orphans,
                                stub_path.display(),
                            );
                        }
                        return Ok(0);
                    }
                    shardc::direct_fetch::validate_worker_direct_cas_config(
                        &config.worker.cas_listen,
                        &config.worker.cas_advertise,
                    )?;
                    anyhow::ensure!(
                        !(config.worker.auth_token_ssm_param.is_some()
                            && (config.worker.auth_token_file.is_some()
                                || config.worker.auth_token_env.is_some())),
                        "worker --auth-token-ssm-param cannot be combined with --auth-token-file or SHARDC_AUTH_TOKEN"
                    );
                    rt.block_on(run_worker(&config))?;
                    Ok(0)
                }
                #[cfg(not(unix))]
                Command::Worker { .. } => {
                    anyhow::bail!("worker is only supported on Unix/Linux");
                }
                Command::Wrap { args } => {
                    let Some((rustc, rest)) = args.split_first() else {
                        anyhow::bail!("wrap requires a compiler path");
                    };
                    rt.block_on(run_wrap(&config, Path::new(rustc), rest, &cwd))
                }
                Command::Status {
                    coordinator,
                    tls_ca_cert,
                    auth_token_file,
                    verbose,
                    json,
                } => {
                    if let Some(c) = coordinator {
                        config.client.coordinator_url = c;
                    }
                    if let Some(ca) = tls_ca_cert {
                        config.client.tls_ca_cert = Some(ca);
                    }
                    if let Some(tf) = auth_token_file {
                        config.client.auth_token_file = Some(tf);
                        config.client.auth_token_env = None;
                    }
                    rt.block_on(run_status_with_options(
                        &config,
                        &cwd,
                        StatusOptions { verbose, json },
                    ))?;
                    Ok(0)
                }
                Command::Cargo { args } => {
                    rt.block_on(run_cargo(&config, cli.config.as_deref(), cli.no_cache, &args, &cwd))
                }
                Command::Daemon {
                    socket,
                    idle_timeout,
                    action: None,
                } => {
                    rt.block_on(run_daemon(&config, socket.as_deref(), idle_timeout))?;
                    Ok(0)
                }
                Command::Hydrate { path, why, json } => {
                    rt.block_on(run_hydrate(&config, path.as_deref(), why, json, &cwd))
                }
                Command::Whoami {
                    coordinator,
                    tls_ca_cert,
                    auth_token_file,
                } => {
                    if let Some(c) = coordinator {
                        config.client.coordinator_url = c;
                    }
                    if let Some(ca) = tls_ca_cert {
                        config.client.tls_ca_cert = Some(ca);
                    }
                    if let Some(tf) = auth_token_file {
                        config.client.auth_token_file = Some(tf);
                        config.client.auth_token_env = None;
                    }
                    rt.block_on(shardc::coordinator::admin_cli::run_whoami(&config))?;
                    Ok(0)
                }
                Command::Usage {
                    coordinator,
                    tls_ca_cert,
                    auth_token_file,
                    tenant_id,
                    days,
                    json,
                } => {
                    if let Some(c) = coordinator {
                        config.client.coordinator_url = c;
                    }
                    if let Some(ca) = tls_ca_cert {
                        config.client.tls_ca_cert = Some(ca);
                    }
                    if let Some(tf) = auth_token_file {
                        config.client.auth_token_file = Some(tf);
                        config.client.auth_token_env = None;
                    }
                    rt.block_on(shardc::coordinator::admin_cli::run_usage(
                        &config, tenant_id, days, json,
                    ))?;
                    Ok(0)
                }
                Command::Token { action } => {
                    rt.block_on(shardc::coordinator::admin_cli::run_token_command(
                        &config, action,
                    ))?;
                    Ok(0)
                }
                Command::Tenant { action } => {
                    rt.block_on(shardc::coordinator::admin_cli::run_tenant_command(
                        &config, action,
                    ))?;
                    Ok(0)
                }
                Command::Prewarm { action } => match action {
                    PrewarmCommand::GenerateSeed {
                        dump,
                        out,
                        limit,
                        max_deps,
                        versions_per_crate,
                    } => {
                        shardc::prewarm::generate_seed_from_dump(
                            &dump,
                            &out,
                            limit,
                            max_deps,
                            versions_per_crate,
                        )?;
                        Ok(0)
                    }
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
                    } => {
                        if let Some(c) = coordinator {
                            config.client.coordinator_url = c;
                        }
                        if let Some(ca) = tls_ca_cert {
                            config.client.tls_ca_cert = Some(ca);
                        }
                        if let Some(tf) = auth_token_file {
                            config.client.auth_token_file = Some(tf);
                            config.client.auth_token_env = None;
                        }
                        rt.block_on(shardc::prewarm::run_seed(
                            &config.client,
                            &manifest,
                            &profiles,
                            toolchain.as_deref(),
                            target.as_deref(),
                            batch_size,
                            dry_run,
                        ))?;
                        Ok(0)
                    }
                    PrewarmCommand::Stats {
                        coordinator,
                        tls_ca_cert,
                        auth_token_file,
                        json,
                    } => {
                        if let Some(c) = coordinator {
                            config.client.coordinator_url = c;
                        }
                        if let Some(ca) = tls_ca_cert {
                            config.client.tls_ca_cert = Some(ca);
                        }
                        if let Some(tf) = auth_token_file {
                            config.client.auth_token_file = Some(tf);
                            config.client.auth_token_env = None;
                        }
                        rt.block_on(shardc::prewarm::run_prewarm_stats(&config.client, json))?;
                        Ok(0)
                    }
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
                    } => {
                        if let Some(c) = coordinator {
                            config.client.coordinator_url = c;
                        }
                        if let Some(ca) = tls_ca_cert {
                            config.client.tls_ca_cert = Some(ca);
                        }
                        if let Some(tf) = auth_token_file {
                            config.client.auth_token_file = Some(tf);
                            config.client.auth_token_env = None;
                        }
                        rt.block_on(shardc::prewarm::run_prewarm_daemon(
                            &config.client,
                            worker_id,
                            poll_interval_secs,
                            batch_size,
                            lease_secs,
                            rustc_releases,
                            target_triples,
                            once,
                        ))?;
                        Ok(0)
                    }
                },
                Command::VmmLauncher { .. } => {
                    unreachable!("handled before main Tokio runtime")
                }
                Command::Login { .. }
                | Command::Init { .. }
                | Command::Doctor { .. }
                | Command::Enable { .. }
                | Command::Disable { .. }
                | Command::Update { .. }
                | Command::Uninstall { .. }
                | Command::Mcp { .. }
                | Command::Daemon {
                    action: Some(_), ..
                } => {
                    unreachable!("handled before Config::load")
                }
            }
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => {
            let byte = u8::try_from(code).unwrap_or(1);
            ExitCode::from(if byte == 0 { 1 } else { byte })
        }
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;
    use tempfile::TempDir;

    fn make_exec(path: &Path, contents: &[u8]) {
        fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn resolve_real_rustdoc_no_config_honors_explicit_and_bare_env_and_skips_wrappers() {
        let tmp = TempDir::new().unwrap();
        let self_exe = tmp.path().join("shardc");
        make_exec(&self_exe, b"self-shardc-binary");

        let explicit_dir = tmp.path().join("explicit");
        let path_a = tmp.path().join("path_a");
        let path_b = tmp.path().join("path_b");
        fs::create_dir_all(&explicit_dir).unwrap();
        fs::create_dir_all(&path_a).unwrap();
        fs::create_dir_all(&path_b).unwrap();

        let custom_rustdoc = explicit_dir.join(shardc::platform::exe_name("custom-rustdoc"));
        make_exec(&custom_rustdoc, b"real-custom-rustdoc");

        // Explicit path works.
        let resolved = resolve_real_rustdoc_no_config_with_env(
            tmp.path(),
            Some(custom_rustdoc.as_os_str()),
            None,
            &self_exe,
        )
        .unwrap();
        assert_eq!(resolved, custom_rustdoc);

        // Explicit wrapper path (`shardc-rustdoc` or competing wrapper) is skipped.
        let bad_wrapper = explicit_dir.join(shardc::platform::exe_name("shardc-rustdoc"));
        make_exec(&bad_wrapper, b"wrapper");
        let fallback_rustdoc = path_b.join(shardc::platform::exe_name("rustdoc"));
        make_exec(&fallback_rustdoc, b"real-rustdoc");
        let path_joined = std::env::join_paths([&path_a, &path_b]).unwrap();
        let resolved_fallback = resolve_real_rustdoc_no_config_with_env(
            tmp.path(),
            Some(bad_wrapper.as_os_str()),
            Some(&path_joined),
            &self_exe,
        )
        .unwrap();
        assert_eq!(resolved_fallback, fallback_rustdoc);

        // Bare filename in SHARDC_REAL_RUSTDOC scans PATH (never returning unresolved bare name),
        // skipping copies of self_exe and selecting real executable in path_b.
        let bare_name = shardc::platform::exe_name("my-rustdoc");
        make_exec(&path_a.join(&bare_name), b"self-shardc-binary");
        let real_bare = path_b.join(&bare_name);
        make_exec(&real_bare, b"real-my-rustdoc");
        let resolved_bare = resolve_real_rustdoc_no_config_with_env(
            tmp.path(),
            Some(OsStr::new(&bare_name)),
            Some(&path_joined),
            &self_exe,
        )
        .unwrap();
        assert_eq!(resolved_bare, real_bare);

        // Bare filename matching only competing wrapper (`sccache`) fails to resolve it and falls back or errors.
        let sccache_name = shardc::platform::exe_name("sccache");
        make_exec(&path_a.join(&sccache_name), b"competing");
        let resolved_competing = resolve_real_rustdoc_no_config_with_env(
            tmp.path(),
            Some(OsStr::new(&sccache_name)),
            Some(path_a.as_os_str()),
            &self_exe,
        );
        assert!(resolved_competing.is_err());
    }

    #[test]
    fn resolve_real_rustdoc_no_config_skips_hardlink_copy_and_competing_wrappers_in_path() {
        let tmp = TempDir::new().unwrap();
        let self_exe = tmp.path().join("shardc");
        make_exec(&self_exe, b"self-shardc-binary-unique");

        let dir_copy = tmp.path().join("dir_copy");
        let dir_hardlink = tmp.path().join("dir_hardlink");
        let dir_sccache = tmp.path().join("dir_sccache");
        let dir_real = tmp.path().join("dir_real");
        for d in [&dir_copy, &dir_hardlink, &dir_sccache, &dir_real] {
            fs::create_dir_all(d).unwrap();
        }

        let rustdoc_name = shardc::platform::exe_name("rustdoc");
        // Byte copy of self_exe named `rustdoc`
        make_exec(&dir_copy.join(&rustdoc_name), b"self-shardc-binary-unique");
        // Hardlink to self_exe named `rustdoc`
        fs::hard_link(&self_exe, dir_hardlink.join(&rustdoc_name)).unwrap();
        // Competing wrapper directory (`.../kache/shims/rustdoc`) and symlink to `sccache`
        let kache_shims = dir_sccache.join("kache").join("shims");
        fs::create_dir_all(&kache_shims).unwrap();
        make_exec(&kache_shims.join(&rustdoc_name), b"competing-kache");
        #[cfg(unix)]
        let sccache_link_dir = {
            let d = dir_sccache.join("sccache_links");
            fs::create_dir_all(&d).unwrap();
            let target = d.join("sccache");
            make_exec(&target, b"competing-sccache");
            std::os::unix::fs::symlink(&target, d.join(&rustdoc_name)).unwrap();
            d
        };
        #[cfg(unix)]
        let shardc_rustdoc_link_dir = {
            let d = dir_sccache.join("shardc_rustdoc_links");
            fs::create_dir_all(&d).unwrap();
            let target = d.join("shardc-rustdoc");
            make_exec(&target, b"wrapper-different-bytes");
            std::os::unix::fs::symlink(&target, d.join(&rustdoc_name)).unwrap();
            d
        };
        // Real rustdoc
        let real_rustdoc = dir_real.join(&rustdoc_name);
        make_exec(&real_rustdoc, b"real-rustdoc-binary");

        #[cfg(unix)]
        let path_joined = std::env::join_paths([
            &dir_copy,
            &dir_hardlink,
            &kache_shims,
            &sccache_link_dir,
            &shardc_rustdoc_link_dir,
            &dir_real,
        ])
        .unwrap();
        #[cfg(not(unix))]
        let path_joined =
            std::env::join_paths([&dir_copy, &dir_hardlink, &kache_shims, &dir_real]).unwrap();
        let resolved =
            resolve_real_rustdoc_no_config_with_env(tmp.path(), None, Some(&path_joined), &self_exe)
                .unwrap();
        assert_eq!(resolved, real_rustdoc);
    }

    #[test]
    fn resolve_real_rustdoc_no_config_errors_when_no_real_rustdoc_exists() {
        let tmp = TempDir::new().unwrap();
        let self_exe = tmp.path().join("shardc");
        make_exec(&self_exe, b"self-shardc-binary");

        let only_copy_dir = tmp.path().join("only_copy");
        fs::create_dir_all(&only_copy_dir).unwrap();
        make_exec(
            &only_copy_dir.join(shardc::platform::exe_name("rustdoc")),
            b"self-shardc-binary",
        );

        let err = resolve_real_rustdoc_no_config_with_env(
            tmp.path(),
            None,
            Some(only_copy_dir.as_os_str()),
            &self_exe,
        )
        .unwrap_err();
        assert!(err.to_string().contains("non-wrapper rustdoc"));

        let err_empty =
            resolve_real_rustdoc_no_config_with_env(tmp.path(), None, None, &self_exe).unwrap_err();
        assert!(err_empty.to_string().contains("non-wrapper rustdoc"));
    }
}
