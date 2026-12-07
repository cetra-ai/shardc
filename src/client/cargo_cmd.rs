use std::collections::HashMap;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::Context;

use crate::client::classify::lexical_normalize;
use crate::client::daemon::DaemonClient;
use crate::config::Config;
use crate::proto::ClusterStatus;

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

/// Extracts the effective `--target` triple from `cargo` CLI arguments before `--`,
/// returning the last non-empty `--target <triple>` or `--target=<triple>` value.
pub fn extract_cargo_target(args: &[String]) -> Option<String> {
    let mut target = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--target" {
            match args.get(i + 1).map(String::as_str) {
                Some("--") | None => break,
                Some(val) => {
                    if !val.is_empty() {
                        target = Some(val.to_string());
                    }
                    i += 2;
                    continue;
                }
            }
        }
        if let Some(val) = arg.strip_prefix("--target=")
            && !val.is_empty()
        {
            target = Some(val.to_string());
        }
        i += 1;
    }
    target
}

/// Sums `max_concurrent_jobs` across workers whose reported toolchains support `target_triple`.
pub fn matching_cluster_cores(status: &ClusterStatus, target_triple: &str) -> u32 {
    status
        .workers
        .iter()
        .filter(|w| {
            w.toolchains
                .iter()
                .any(|tc| tc.target_triples.iter().any(|t| t == target_triple))
        })
        .fold(0u32, |acc, w| acc.saturating_add(w.max_concurrent_jobs))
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
    if std::env::var_os("CARGO_INCREMENTAL").is_none()
        && std::env::var_os("CARGO_BUILD_INCREMENTAL").is_none()
    {
        cmd.env("CARGO_INCREMENTAL", "0");
    }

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

    let rustc_bin = std::env::var("RUSTC")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rustc".to_string());
    let client_env: HashMap<String, String> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    let should_amplify_jobs =
        !cargo_args_specify_jobs(cargo_args) && std::env::var_os("CARGO_BUILD_JOBS").is_none();

    if let Ok(dc) = DaemonClient::connect_or_spawn(config).await {
        if should_amplify_jobs {
            let (probe_res, status_res) = tokio::join!(
                dc.probe_driver(Path::new(&rustc_bin), cwd, &client_env),
                dc.get_cluster_status(
                    &config.client.coordinator_url,
                    None,
                    CLUSTER_STATUS_TIMEOUT,
                ),
            );
            if let Ok((Some(tc), _)) = probe_res
                && let Ok(Some(status)) = status_res
            {
                let effective_target = extract_cargo_target(cargo_args)
                    .or_else(|| {
                        client_env
                            .get("CARGO_BUILD_TARGET")
                            .filter(|s| !s.is_empty())
                            .cloned()
                    })
                    .unwrap_or_else(|| tc.host_triple.clone());
                let cluster_cores = matching_cluster_cores(&status, &effective_target);
                let local_cores = u32::try_from(
                    std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(1),
                )
                .unwrap_or(u32::MAX);

                if let Some(jobs) = compute_cargo_build_jobs(
                    cluster_cores,
                    local_cores,
                    config.client.max_cargo_jobs,
                    config.client.colocated_worker,
                ) {
                    cmd.env("CARGO_BUILD_JOBS", jobs.to_string());
                }
            }
        } else {
            let _ = tokio::time::timeout(
                CLUSTER_STATUS_TIMEOUT,
                dc.probe_driver(Path::new(&rustc_bin), cwd, &client_env),
            )
            .await;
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

    #[test]
    fn matching_cluster_cores_filters_by_host_triple() {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        let tc = |host: &str| ToolchainInfo {
            rustc_release: "1.85.0".to_string(),
            commit_hash: "abc".to_string(),
            commit_date: "2025-02-17".to_string(),
            host_triple: host.to_string(),
            llvm_version: "19.1".to_string(),
            target_triples: vec![host.to_string()],
            cgu_sharding_supported: false,
        };
        let worker = |id: &str, max_jobs: u32, hosts: &[&str]| WorkerSummary {
            worker_id: id.to_string(),
            cpu_cores: max_jobs,
            max_concurrent_jobs: max_jobs,
            active_jobs: 0,
            toolchains: hosts.iter().map(|h| tc(h)).collect(),
            glibc_version: None,
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: false,
        };

        let status = ClusterStatus {
            workers: vec![
                worker("w1", 8, &["x86_64-unknown-linux-gnu"]),
                worker("w2", 16, &["aarch64-unknown-linux-gnu"]),
                worker(
                    "w3",
                    12,
                    &["aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"],
                ),
            ],
            cluster_cores: 36,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: false,
        };

        assert_eq!(
            matching_cluster_cores(&status, "x86_64-unknown-linux-gnu"),
            20
        );
        assert_eq!(
            matching_cluster_cores(&status, "aarch64-unknown-linux-gnu"),
            28
        );
        assert_eq!(
            matching_cluster_cores(&status, "x86_64-apple-darwin"),
            0
        );
    }

    #[test]
    fn cargo_cmd_extracts_target_and_counts_cross_target_workers() {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        assert_eq!(
            extract_cargo_target(&vec_args(&["build", "--target", "aarch64-apple-darwin"])),
            Some("aarch64-apple-darwin".to_string())
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&["check", "--target=aarch64-apple-darwin"])),
            Some("aarch64-apple-darwin".to_string())
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&[
                "build",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--target=aarch64-apple-darwin",
            ])),
            Some("aarch64-apple-darwin".to_string())
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&[
                "run",
                "--",
                "--target",
                "aarch64-apple-darwin",
            ])),
            None
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&[
                "run",
                "--target",
                "--",
                "--target",
                "aarch64-apple-darwin",
            ])),
            None
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&["build", "--target"])),
            None
        );

        let linux_cross_worker = WorkerSummary {
            worker_id: "w-linux-cross".to_string(),
            cpu_cores: 16,
            max_concurrent_jobs: 16,
            active_jobs: 0,
            toolchains: vec![ToolchainInfo {
                rustc_release: "1.90.0".to_string(),
                commit_hash: "abc".to_string(),
                commit_date: "2025-10-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "21.1".to_string(),
                target_triples: vec![
                    "x86_64-unknown-linux-gnu".to_string(),
                    "aarch64-apple-darwin".to_string(),
                ],
                cgu_sharding_supported: false,
            }],
            glibc_version: None,
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: false,
        };
        let linux_only_worker = WorkerSummary {
            worker_id: "w-linux-only".to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            active_jobs: 0,
            toolchains: vec![ToolchainInfo {
                rustc_release: "1.90.0".to_string(),
                commit_hash: "abc".to_string(),
                commit_date: "2025-10-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "21.1".to_string(),
                target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                cgu_sharding_supported: false,
            }],
            glibc_version: None,
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: false,
        };
        let status = ClusterStatus {
            workers: vec![linux_cross_worker, linux_only_worker],
            cluster_cores: 24,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: false,
        };

        assert_eq!(
            matching_cluster_cores(&status, "aarch64-apple-darwin"),
            16
        );
        assert_eq!(
            matching_cluster_cores(&status, "x86_64-unknown-linux-gnu"),
            24
        );
    }
}
