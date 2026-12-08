use std::path::Path;
use std::process::ExitCode;

use many_rusts::cli::{Cli, Command, Invocation, parse_invocation};
use many_rusts::client::cargo_cmd::run_cargo;
use many_rusts::client::daemon::run_daemon;
use many_rusts::client::hydrate::{run_hydrate, run_rustdoc_wrapper};
use many_rusts::client::wrap::{run_status, run_wrap};
use many_rusts::config::Config;
use many_rusts::coordinator::run_coordinator;
use many_rusts::worker::run_worker;
use tracing_subscriber::EnvFilter;

fn init_tracing(is_wrapper: bool) {
    let default_level = if is_wrapper { "warn" } else { "info" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}

fn run() -> anyhow::Result<i32> {
    let raw_args: Vec<String> = std::env::args().collect();
    let wrapper_mode_env = std::env::var("MANY_RUSTS_WRAPPER_MODE").ok().as_deref() == Some("1");

    let invocation = match parse_invocation(&raw_args, wrapper_mode_env) {
        Ok(inv) => inv,
        Err(e) => e.exit(),
    };

    if let Invocation::LldDriver { args } = invocation {
        return Ok(many_rusts::worker::lld_driver::run_lld_driver_from_env(&args));
    }

    let is_wrapper = matches!(
        invocation,
        Invocation::Wrapper { .. }
            | Invocation::Rustdoc { .. }
            | Invocation::CcWrapper { .. }
            | Invocation::Command(Cli {
                command: Command::Wrap { .. } | Command::Cargo { .. },
                ..
            })
    );
    init_tracing(is_wrapper);

    let cwd = std::env::current_dir()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    match invocation {
        Invocation::Wrapper { rustc_path, args } => {
            let config = Config::load(None)?;
            rt.block_on(run_wrap(&config, &rustc_path, &args, &cwd))
        }
        Invocation::Rustdoc { args } => {
            let config = Config::load(None)?;
            rt.block_on(run_rustdoc_wrapper(&config, &args, &cwd))
        }
        Invocation::CcWrapper { is_cxx, args } => {
            let config = Config::load(None)?;
            rt.block_on(many_rusts::client::cc_wrap::run_cc_wrapper(
                &config, is_cxx, &args, &cwd,
            ))
        }
        Invocation::LldDriver { .. } => unreachable!("handled synchronously before Tokio runtime"),
        Invocation::Command(cli) => {
            let mut config = Config::load(cli.config.as_deref())?;
            if cli.no_cache {
                config.client.no_cache = true;
            }
            if cli.bwob {
                config.client.bwob = Some(true);
            } else if cli.no_bwob {
                config.client.bwob = Some(false);
            }
            match cli.command {
                Command::Coordinator { listen, data_dir } => {
                    if let Some(l) = listen {
                        config.coordinator.listen_addr = l;
                    }
                    if let Some(d) = data_dir {
                        config.data_dir = Some(d);
                    }
                    rt.block_on(run_coordinator(&config))?;
                    Ok(0)
                }
                Command::Worker {
                    coordinator,
                    data_dir,
                    work_dir,
                    max_jobs,
                    worker_id,
                    allow_root,
                    auto_install_toolchains,
                    cas_listen,
                    cas_advertise,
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
                    if let Some(listen) = cas_listen {
                        config.worker.cas_listen = Some(listen);
                    }
                    if let Some(advertise) = cas_advertise {
                        config.worker.cas_advertise = Some(advertise);
                    }
                    many_rusts::direct_fetch::validate_worker_direct_cas_config(
                        &config.worker.cas_listen,
                        &config.worker.cas_advertise,
                    )?;
                    rt.block_on(run_worker(&config))?;
                    Ok(0)
                }
                Command::Wrap { args } => {
                    let Some((rustc, rest)) = args.split_first() else {
                        anyhow::bail!("wrap requires a compiler path");
                    };
                    rt.block_on(run_wrap(&config, Path::new(rustc), rest, &cwd))
                }
                Command::Status { coordinator } => {
                    if let Some(c) = coordinator {
                        config.client.coordinator_url = c;
                    }
                    rt.block_on(run_status(&config))?;
                    Ok(0)
                }
                Command::Cargo { args } => {
                    rt.block_on(run_cargo(&config, cli.config.as_deref(), cli.no_cache, &args, &cwd))
                }
                Command::Daemon {
                    socket,
                    idle_timeout,
                } => {
                    rt.block_on(run_daemon(&config, socket.as_deref(), idle_timeout))?;
                    Ok(0)
                }
                Command::Hydrate { path } => {
                    rt.block_on(run_hydrate(&config, path.as_deref(), &cwd))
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
