use std::collections::HashMap;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::Context;

use crate::client::classify::lexical_normalize;
use crate::client::daemon::DaemonClient;
use crate::config::Config;

const CLUSTER_STATUS_TIMEOUT: Duration = Duration::from_millis(300);

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1))
}

/// Returns `true` when `args` (before `--`) explicitly specify `-j` / `--jobs`.
pub fn cargo_args_specify_jobs(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "-j"
            || arg == "--jobs"
            || arg.starts_with("--jobs=")
            || (arg.starts_with("-j") && arg.len() > 2)
        {
            return true;
        }
    }
    false
}

/// Computes the amplified `CARGO_BUILD_JOBS` value from live cluster cores and
/// local machine cores, respecting `colocated_worker` and `max_cargo_jobs`.
pub fn compute_cargo_build_jobs(
    cluster_cores: u32,
    local_cores: u32,
    max_cargo_jobs: u32,
    colocated_worker: bool,
) -> Option<u32> {
    if colocated_worker {
        if cluster_cores > local_cores {
            Some(cluster_cores.max(local_cores).min(max_cargo_jobs).max(1))
        } else {
            None
        }
    } else if cluster_cores > 0 {
        Some(
            cluster_cores
                .saturating_add(local_cores)
                .min(max_cargo_jobs)
                .max(1),
        )
    } else {
        None
    }
}

/// Launches `cargo <cargo_args...>` with `RUSTC_WRAPPER`, propagated CLI flags,
/// and cluster-amplified `CARGO_BUILD_JOBS`.
pub async fn run_cargo(
    config: &Config,
    cli_config_path: Option<&Path>,
    cli_no_cache: bool,
    cargo_args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    if config.client.disable {
        let status = tokio::process::Command::new("cargo")
            .args(cargo_args)
            .current_dir(cwd)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .await
            .context("failed to execute cargo")?;
        return Ok(exit_code_from_status(status));
    }

    let mut cmd = tokio::process::Command::new("cargo");
    cmd.args(cargo_args)
        .current_dir(cwd)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let exe = std::env::current_exe().context("failed to locate current executable")?;
    cmd.env("RUSTC_WRAPPER", exe);

    if let Some(p) = cli_config_path {
        let resolved = lexical_normalize(&cwd.join(p));
        cmd.env("MANY_RUSTS_CONFIG", resolved);
    } else if let Some(env_p) = std::env::var_os("MANY_RUSTS_CONFIG").filter(|s| !s.is_empty()) {
        let p = Path::new(&env_p);
        if p.is_relative() {
            let resolved = lexical_normalize(&cwd.join(p));
            cmd.env("MANY_RUSTS_CONFIG", resolved);
        }
    }
    if cli_no_cache {
        cmd.env("MANY_RUSTS_NO_CACHE", "1");
    }

    if !cargo_args_specify_jobs(cargo_args) && std::env::var_os("CARGO_BUILD_JOBS").is_none() {
        let rustc_bin = std::env::var("RUSTC")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "rustc".to_string());
        let client_env: HashMap<String, String> = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect();

        if let Ok(dc) = DaemonClient::connect_or_spawn(config).await
            && let Ok((Some(tc), _)) = dc
                .probe_driver(Path::new(&rustc_bin), cwd, &client_env)
                .await
            && let Ok(Some(status)) = dc
                .get_cluster_status(
                    &config.client.coordinator_url,
                    Some(tc.host_triple),
                    CLUSTER_STATUS_TIMEOUT,
                )
                .await
        {
            let local_cores = u32::try_from(
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
            )
            .unwrap_or(u32::MAX);

            if let Some(jobs) = compute_cargo_build_jobs(
                status.cluster_cores,
                local_cores,
                config.client.max_cargo_jobs,
                config.client.colocated_worker,
            ) {
                cmd.env("CARGO_BUILD_JOBS", jobs.to_string());
            }
        }
    }

    let status = cmd
        .status()
        .await
        .context("failed to execute cargo")?;
    Ok(exit_code_from_status(status))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cargo_args_specify_jobs_stops_at_double_dash() {
        assert!(cargo_args_specify_jobs(&vec_args(&["build", "-j", "4"])));
        assert!(cargo_args_specify_jobs(&vec_args(&["build", "-j4"])));
        assert!(cargo_args_specify_jobs(&vec_args(&["build", "--jobs=8"])));
        assert!(cargo_args_specify_jobs(&vec_args(&["build", "--jobs", "8"])));
        assert!(!cargo_args_specify_jobs(&vec_args(&[
            "test", "--", "-j", "1"
        ])));
        assert!(!cargo_args_specify_jobs(&vec_args(&[
            "build", "--release"
        ])));
    }

    #[test]
    fn compute_cargo_build_jobs_pooling_and_colocated_formulas() {
        assert_eq!(compute_cargo_build_jobs(0, 16, 64, false), None);
        assert_eq!(compute_cargo_build_jobs(0, 16, 64, true), None);
        assert_eq!(compute_cargo_build_jobs(16, 16, 64, false), Some(32));
        assert_eq!(compute_cargo_build_jobs(16, 16, 64, true), None);
        assert_eq!(compute_cargo_build_jobs(32, 16, 64, true), Some(32));
        assert_eq!(compute_cargo_build_jobs(64, 16, 40, false), Some(40));
        assert_eq!(compute_cargo_build_jobs(64, 16, 40, true), Some(40));
    }
}
