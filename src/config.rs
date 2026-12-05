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

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct ClientConfig {
    pub coordinator_url: String,
    pub no_cache: bool,
    pub disable: bool,
    pub colocated_worker: bool,
    pub max_source_bytes: u64,
    pub max_cargo_jobs: u32,
    pub max_local_jobs: Option<u32>,
    pub daemon_idle_timeout_secs: u64,
    pub exclude_crates: Vec<String>,
    pub forward_env: Vec<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            coordinator_url: "http://127.0.0.1:9876".to_string(),
            no_cache: false,
            disable: false,
            colocated_worker: false,
            max_source_bytes: 64 * 1024 * 1024,
            max_cargo_jobs: 64,
            max_local_jobs: None,
            daemon_idle_timeout_secs: 600,
            exclude_crates: Vec::new(),
            forward_env: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct CoordinatorConfig {
    pub listen_addr: String,
    pub cas_max_bytes: u64,
    pub action_cache_max_entries: u64,
    pub action_cache_max_bytes: u64,
    pub heartbeat_interval_secs: u64,
    pub lease_ttl_secs: u64,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:9876".to_string(),
            cas_max_bytes: 50 * 1024 * 1024 * 1024,
            action_cache_max_entries: 100_000,
            action_cache_max_bytes: 1024 * 1024 * 1024,
            heartbeat_interval_secs: 3,
            lease_ttl_secs: 10,
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct WorkerConfig {
    pub coordinator_url: String,
    pub work_dir: Option<PathBuf>,
    pub cas_max_bytes: u64,
    pub max_concurrent_jobs: u32,
    pub job_timeout_secs: u64,
    pub allow_root: bool,
    pub auto_install_toolchains: bool,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            coordinator_url: "http://127.0.0.1:9876".to_string(),
            work_dir: None,
            cas_max_bytes: 20 * 1024 * 1024 * 1024,
            max_concurrent_jobs: 1,
            job_timeout_secs: 300,
            allow_root: false,
            auto_install_toolchains: false,
        }
    }
}

impl Config {
    pub fn load(cli_config_path: Option<&Path>) -> anyhow::Result<Self> {
        Self::load_with_env(cli_config_path, &|k| std::env::var(k).ok())
    }

    pub fn load_with_env(
        cli_config_path: Option<&Path>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        let mut config = if let Some(path) = cli_config_path {
            let contents = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            toml::from_str(&contents)
                .with_context(|| format!("failed to parse config file {}", path.display()))?
        } else if let Some(env_path) = env("MANY_RUSTS_CONFIG").filter(|s| !s.is_empty()) {
            let path = Path::new(&env_path);
            let contents = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            toml::from_str(&contents)
                .with_context(|| format!("failed to parse config file {}", path.display()))?
        } else if let Some(default_path) =
            dirs::config_dir().map(|d| d.join("many-rusts").join("config.toml"))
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

        if let Some(coord) = env("MANY_RUSTS_COORDINATOR").filter(|s| !s.is_empty()) {
            config.client.coordinator_url = coord.clone();
            config.worker.coordinator_url = coord;
        }
        if let Some(data_dir) = env("MANY_RUSTS_DATA_DIR").filter(|s| !s.is_empty()) {
            config.data_dir = Some(PathBuf::from(data_dir));
        }
        if let Some(work_dir) = env("MANY_RUSTS_WORK_DIR").filter(|s| !s.is_empty()) {
            config.worker.work_dir = Some(PathBuf::from(work_dir));
        }
        if let Some(val) = env("MANY_RUSTS_DISABLE") {
            config.client.disable = parse_env_bool("MANY_RUSTS_DISABLE", &val)?;
        }
        if let Some(val) = env("MANY_RUSTS_NO_CACHE") {
            config.client.no_cache = parse_env_bool("MANY_RUSTS_NO_CACHE", &val)?;
        }
        if let Some(val) = env("MANY_RUSTS_COLOCATED_WORKER") {
            config.client.colocated_worker = parse_env_bool("MANY_RUSTS_COLOCATED_WORKER", &val)?;
        }
        if let Some(val) = env("MANY_RUSTS_COORDINATOR_CAS_MAX_BYTES") {
            config.coordinator.cas_max_bytes =
                parse_env_int("MANY_RUSTS_COORDINATOR_CAS_MAX_BYTES", &val)?;
        }
        if let Some(val) = env("MANY_RUSTS_WORKER_CAS_MAX_BYTES") {
            config.worker.cas_max_bytes = parse_env_int("MANY_RUSTS_WORKER_CAS_MAX_BYTES", &val)?;
        }
        if let Some(val) = env("MANY_RUSTS_MAX_LOCAL_JOBS") {
            config.client.max_local_jobs = Some(parse_env_int("MANY_RUSTS_MAX_LOCAL_JOBS", &val)?);
        }
        if let Some(val) = env("MANY_RUSTS_MAX_CARGO_JOBS") {
            config.client.max_cargo_jobs = parse_env_int("MANY_RUSTS_MAX_CARGO_JOBS", &val)?;
        }

        Ok(config)
    }

    pub fn resolved_data_dir(&self) -> PathBuf {
        self.data_dir.clone().unwrap_or_else(|| {
            dirs::cache_dir()
                .unwrap_or_else(|| PathBuf::from("/tmp"))
                .join("many-rusts")
        })
    }

    pub fn coordinator_cas_dir(&self) -> PathBuf {
        self.resolved_data_dir().join("coordinator").join("cas")
    }

    pub fn coordinator_action_cache_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("coordinator")
            .join("action-cache.db")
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

    pub fn client_dag_dir(&self) -> PathBuf {
        self.resolved_data_dir().join("client").join("dag")
    }
}

fn parse_env_bool(name: &str, val: &str) -> anyhow::Result<bool> {
    match val.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" | "" => Ok(false),
        _ => anyhow::bail!("invalid boolean value for {name}: {val:?}"),
    }
}

fn parse_env_int<T>(name: &str, val: &str) -> anyhow::Result<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    val.parse::<T>()
        .map_err(|e| anyhow::anyhow!("invalid integer value for {name} ({val:?}): {e}"))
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
        assert_eq!(cfg.worker.coordinator_url, "http://127.0.0.1:9876");
        assert_eq!(cfg.coordinator.listen_addr, "0.0.0.0:9876");
        assert_eq!(cfg.coordinator.cas_max_bytes, 50 * 1024 * 1024 * 1024);
        assert_eq!(cfg.worker.cas_max_bytes, 20 * 1024 * 1024 * 1024);
        assert_eq!(cfg.worker.max_concurrent_jobs, 1);

        cfg.data_dir = Some(PathBuf::from("/var/lib/many-rusts"));
        assert_eq!(
            cfg.coordinator_cas_dir(),
            PathBuf::from("/var/lib/many-rusts/coordinator/cas")
        );
        assert_eq!(
            cfg.coordinator_action_cache_path(),
            PathBuf::from("/var/lib/many-rusts/coordinator/action-cache.db")
        );
        assert_eq!(
            cfg.worker_cas_dir(),
            PathBuf::from("/var/lib/many-rusts/worker/cas")
        );
        assert_eq!(
            cfg.worker_work_dir(),
            PathBuf::from("/var/lib/many-rusts/worker/work")
        );
        assert_eq!(
            cfg.client_dag_dir(),
            PathBuf::from("/var/lib/many-rusts/client/dag")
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

[worker]
coordinator_url = "http://toml-worker-coord:9876"
cas_max_bytes = 1000
"#
        )
        .unwrap();

        let mut vars = HashMap::new();
        vars.insert("MANY_RUSTS_COORDINATOR", "http://env-coord:9999");
        vars.insert("MANY_RUSTS_NO_CACHE", "YES");
        vars.insert("MANY_RUSTS_DISABLE", "0");
        vars.insert("MANY_RUSTS_COLOCATED_WORKER", "True");
        vars.insert("MANY_RUSTS_COORDINATOR_CAS_MAX_BYTES", "123456");
        vars.insert("MANY_RUSTS_WORKER_CAS_MAX_BYTES", "654321");
        vars.insert("MANY_RUSTS_MAX_LOCAL_JOBS", "8");
        vars.insert("MANY_RUSTS_MAX_CARGO_JOBS", "32");
        vars.insert("MANY_RUSTS_WORK_DIR", "/env/work");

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
        assert_eq!(cfg.worker.cas_max_bytes, 654_321);
        assert_eq!(cfg.client.max_local_jobs, Some(8));
        assert_eq!(cfg.client.max_cargo_jobs, 32);
        assert_eq!(cfg.worker_work_dir(), PathBuf::from("/env/work"));

        let mut bad_bool = HashMap::new();
        bad_bool.insert("MANY_RUSTS_DISABLE", "maybe");
        assert!(
            Config::load_with_env(Some(tmp.path()), &|k| {
                bad_bool.get(k).map(|v| (*v).to_string())
            })
            .is_err()
        );

        let mut bad_int = HashMap::new();
        bad_int.insert("MANY_RUSTS_MAX_CARGO_JOBS", "not-an-int");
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
                if k == "MANY_RUSTS_CONFIG" {
                    Some(missing_str.clone())
                } else {
                    None
                }
            })
            .is_err()
        );
    }
}
