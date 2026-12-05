use many_rusts::cli::{Command, Invocation, parse_invocation};
use many_rusts::config::Config;
use tracing_subscriber::EnvFilter;

fn init_tracing(is_wrapper: bool) {
    let default_level = if is_wrapper { "warn" } else { "info" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

fn main() -> anyhow::Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();
    let wrapper_mode_env = std::env::var("MANY_RUSTS_WRAPPER_MODE").ok().as_deref() == Some("1");

    let invocation = match parse_invocation(&raw_args, wrapper_mode_env) {
        Ok(inv) => inv,
        Err(e) => e.exit(),
    };

    let is_wrapper = matches!(
        invocation,
        Invocation::Wrapper { .. }
            | Invocation::Command(many_rusts::cli::Cli {
                command: Command::Wrap { .. },
                ..
            })
    );
    init_tracing(is_wrapper);

    match invocation {
        Invocation::Wrapper { rustc_path, args } => {
            let _config = Config::load(None)?;
            anyhow::bail!(
                "wrapper mode ({}, {} args) not yet wired (Phase 5)",
                rustc_path.display(),
                args.len()
            );
        }
        Invocation::Command(cli) => {
            let mut config = Config::load(cli.config.as_deref())?;
            if cli.no_cache {
                config.client.no_cache = true;
            }
            let _ = config;
            match cli.command {
                Command::Coordinator { .. } => {
                    anyhow::bail!("coordinator subcommand not yet wired (Phase 5)")
                }
                Command::Worker { .. } => {
                    anyhow::bail!("worker subcommand not yet wired (Phase 5)")
                }
                Command::Wrap { .. } => {
                    anyhow::bail!("wrap subcommand not yet wired (Phase 5)")
                }
                Command::Status { .. } => {
                    anyhow::bail!("status subcommand not yet wired (Phase 5)")
                }
                Command::Cargo { .. } | Command::Daemon => {
                    anyhow::bail!("cargo/daemon subcommands are deferred to Milestone 2b")
                }
            }
        }
    }
}
