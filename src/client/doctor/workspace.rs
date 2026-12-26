use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use walkdir::WalkDir;

use super::format_bytes_compact;
use super::model::{CheckStatus, DoctorCheckV2, DoctorSection};
use super::remediate::{FIX_WORKSPACE_CARGO_CONFIG, RemediationCollector, RemediationContext};
use crate::client::cargo_cmd::{CARGO_SHIM_ACTIVE_ENV, resolve_real_cargo};
use crate::client::classify::lexical_normalize;
use crate::client::onboard::rustflags_mentions_custom_linker;
use crate::proto::ClusterStatus;
use crate::stub::{STUB_FILE_LEN, read_stub_file};
use crate::toolchain::parse_rustc_vv;

pub const WORKSPACE_METADATA_TIMEOUT: Duration = Duration::from_secs(3);
pub const WORKSPACE_RUSTC_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
pub const TARGET_SCAN_TIME_BUDGET: Duration = Duration::from_millis(250);
pub const TARGET_SCAN_ENTRY_BUDGET: usize = 50_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetDirScanStats {
    pub scanned_path: PathBuf,
    pub is_thin_target_dir: bool,
    pub exists: bool,
    pub local_bytes: u64,
    pub stub_count: usize,
    pub stub_on_disk_bytes: u64,
    pub offloaded_bytes: u64,
    pub saved_bytes: u64,
    pub entries_visited: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceToolchainProbe {
    pub toolchain_file: Option<PathBuf>,
    pub toolchain_channel: Option<String>,
    pub rustc_release: Option<String>,
    pub commit_hash: Option<String>,
    pub host_triple: Option<String>,
    pub timed_out: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDiscovery {
    pub workspace_root: PathBuf,
    pub workspace_name: String,
    pub is_workspace: bool,
    pub crate_count: usize,
    pub edition: Option<String>,
    pub target_directory: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalToolchainSummary {
    pub rustc_release: String,
    pub commit_hash: String,
    pub host_triple: String,
}

pub(crate) struct WorkspaceLocalInspection {
    pub dir: PathBuf,
    pub dir_is_explicit: bool,
    pub discovery: Result<Option<WorkspaceDiscovery>, String>,
    pub toolchain: Option<WorkspaceToolchainProbe>,
    pub target_scan: Option<TargetDirScanStats>,
    pub cargo_config: Option<(DoctorCheckV2, Option<PathBuf>)>,
}

fn manifest_has_workspace_table(manifest_path: &Path) -> bool {
    let Ok(contents) = std::fs::read_to_string(manifest_path) else {
        return false;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&contents) else {
        return false;
    };
    val.get("workspace").is_some()
}

pub(crate) async fn discover_cargo_workspace(
    dir: &Path,
) -> Result<Option<WorkspaceDiscovery>, String> {
    if !dir.is_dir() {
        return Err(format!(
            "directory does not exist or is not a directory: {}",
            dir.display()
        ));
    }

    let abs_dir = lexical_normalize(&if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|c| c.join(dir))
            .unwrap_or_else(|_| dir.to_path_buf())
    });

    // Fast pre-check so non-Cargo directories never spawn `cargo`.
    if !abs_dir.ancestors().any(|p| p.join("Cargo.toml").is_file()) {
        return Ok(None);
    }

    let cargo_bin = resolve_real_cargo(&abs_dir).unwrap_or_else(|_| PathBuf::from("cargo"));
    let mut cmd = tokio::process::Command::new(&cargo_bin);
    cmd.args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(&abs_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env(CARGO_SHIM_ACTIVE_ENV, "1")
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "")
        .env_remove("SHARDC_AUTH_TOKEN");

    let output = match tokio::time::timeout(WORKSPACE_METADATA_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return Err(format!("failed to execute cargo metadata: {e}")),
        Err(_) => {
            return Err(format!(
                "cargo metadata timed out after {}s",
                WORKSPACE_METADATA_TIMEOUT.as_secs()
            ));
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("could not find `Cargo.toml`") {
            return Ok(None);
        }
        let trimmed = stderr.trim();
        return Err(if trimmed.is_empty() {
            format!("cargo metadata failed with exit status {}", output.status)
        } else {
            format!("cargo metadata failed: {trimmed}")
        });
    }

    let meta_json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("failed to parse cargo metadata JSON: {e}"))?;

    let workspace_root = meta_json
        .get("workspace_root")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "cargo metadata output missing workspace_root".to_string())?;

    let target_directory = meta_json
        .get("target_directory")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"));

    let workspace_members: HashSet<String> = meta_json
        .get("workspace_members")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let packages = meta_json
        .get("packages")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let member_pkgs: Vec<&serde_json::Value> = if workspace_members.is_empty() {
        packages.iter().collect()
    } else {
        packages
            .iter()
            .filter(|pkg| {
                pkg.get("id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|id| workspace_members.contains(id))
            })
            .collect()
    };

    let crate_count = if workspace_members.is_empty() {
        member_pkgs.len()
    } else {
        workspace_members.len()
    };

    let root_manifest_norm = lexical_normalize(&workspace_root.join("Cargo.toml"));
    let is_workspace = crate_count > 1 || manifest_has_workspace_table(&root_manifest_norm);

    let root_pkg_name = member_pkgs
        .iter()
        .find(|pkg| {
            pkg.get("manifest_path")
                .and_then(|v| v.as_str())
                .is_some_and(|mp| lexical_normalize(Path::new(mp)) == root_manifest_norm)
        })
        .and_then(|pkg| pkg.get("name").and_then(|v| v.as_str()))
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let workspace_name = root_pkg_name
        .or_else(|| {
            if !is_workspace && member_pkgs.len() == 1 {
                member_pkgs[0]
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            } else {
                None
            }
        })
        .or_else(|| {
            workspace_root
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "workspace".to_string());

    let mut edition_counts: HashMap<&str, usize> = HashMap::new();
    for pkg in &member_pkgs {
        if let Some(ed) = pkg
            .get("edition")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            *edition_counts.entry(ed).or_insert(0) += 1;
        }
    }
    let edition = edition_counts
        .into_iter()
        .max_by(|(ed_a, cnt_a), (ed_b, cnt_b)| cnt_a.cmp(cnt_b).then_with(|| ed_a.cmp(ed_b)))
        .map(|(ed, _)| ed.to_string());

    Ok(Some(WorkspaceDiscovery {
        workspace_root,
        workspace_name,
        is_workspace,
        crate_count,
        edition,
        target_directory,
    }))
}

pub(crate) fn find_nearest_toolchain_file_path(dir: &Path) -> Option<PathBuf> {
    for ancestor in dir.ancestors() {
        for name in ["rust-toolchain.toml", "rust-toolchain"] {
            let candidate = ancestor.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub(crate) fn parse_toolchain_channel(path: &Path) -> Option<String> {
    let contents = std::fs::read_to_string(path).ok()?;
    if let Ok(val) = toml::from_str::<toml::Value>(&contents)
        && let Some(ch) = val
            .get("toolchain")
            .and_then(|t| t.get("channel"))
            .and_then(|c| c.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return Some(ch.to_string());
    }

    if path.file_name() == Some(OsStr::new("rust-toolchain")) {
        let line = contents
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))?;
        if !line.contains('=') && !line.starts_with('[') {
            return Some(line.to_string());
        }
    }
    None
}

pub(crate) async fn probe_rustc_vv_bounded(dir: Option<&Path>) -> WorkspaceToolchainProbe {
    let rustc_bin = std::env::var_os("RUSTC")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("rustc"));

    let effective_dir = dir.filter(|d| d.is_dir());
    let toolchain_file = effective_dir.and_then(find_nearest_toolchain_file_path);
    let toolchain_channel = toolchain_file
        .as_deref()
        .and_then(parse_toolchain_channel);

    let mut cmd = tokio::process::Command::new(&rustc_bin);
    cmd.arg("-vV")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(d) = effective_dir {
        cmd.current_dir(d);
    }

    let output = match tokio::time::timeout(WORKSPACE_RUSTC_PROBE_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => {
            return WorkspaceToolchainProbe {
                toolchain_file,
                toolchain_channel,
                rustc_release: None,
                commit_hash: None,
                host_triple: None,
                timed_out: false,
                error: Some(format!("failed to execute {} -vV: {e}", rustc_bin.display())),
            };
        }
        Err(_) => {
            return WorkspaceToolchainProbe {
                toolchain_file,
                toolchain_channel,
                rustc_release: None,
                commit_hash: None,
                host_triple: None,
                timed_out: true,
                error: Some(format!(
                    "{} -vV timed out after {}s",
                    rustc_bin.display(),
                    WORKSPACE_RUSTC_PROBE_TIMEOUT.as_secs()
                )),
            };
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let trimmed = stderr.trim();
        let err_msg = if trimmed.is_empty() {
            format!("{} -vV exited with {}", rustc_bin.display(), output.status)
        } else {
            trimmed.to_string()
        };
        return WorkspaceToolchainProbe {
            toolchain_file,
            toolchain_channel,
            rustc_release: None,
            commit_hash: None,
            host_triple: None,
            timed_out: false,
            error: Some(err_msg),
        };
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    match parse_rustc_vv(&stdout) {
        Some((release, commit_hash, _commit_date, host_triple, _llvm_version)) => {
            WorkspaceToolchainProbe {
                toolchain_file,
                toolchain_channel,
                rustc_release: Some(release),
                commit_hash: Some(commit_hash),
                host_triple: Some(host_triple),
                timed_out: false,
                error: None,
            }
        }
        None => WorkspaceToolchainProbe {
            toolchain_file,
            toolchain_channel,
            rustc_release: None,
            commit_hash: None,
            host_triple: None,
            timed_out: false,
            error: Some("failed to parse rustc -vV output".to_string()),
        },
    }
}

pub fn resolve_scan_target_dir(
    target_directory: &Path,
    cargo_target_dir_env: Option<&OsStr>,
) -> (PathBuf, bool) {
    if cargo_target_dir_env.is_some_and(|v| !v.is_empty()) {
        return (target_directory.to_path_buf(), false);
    }
    if target_directory.file_name() == Some(OsStr::new("shardc")) {
        return (target_directory.to_path_buf(), true);
    }
    let thin_target_dir = target_directory.join("shardc");
    if thin_target_dir.is_dir() {
        return (thin_target_dir, true);
    }
    (target_directory.to_path_buf(), false)
}

pub fn scan_target_dir_bounded(
    scan_root: &Path,
    is_thin_target_dir: bool,
    time_budget: Duration,
    entry_budget: usize,
) -> TargetDirScanStats {
    if !scan_root.exists() {
        return TargetDirScanStats {
            scanned_path: scan_root.to_path_buf(),
            is_thin_target_dir,
            exists: false,
            local_bytes: 0,
            stub_count: 0,
            stub_on_disk_bytes: 0,
            offloaded_bytes: 0,
            saved_bytes: 0,
            entries_visited: 0,
            truncated: false,
        };
    }

    if entry_budget == 0 {
        return TargetDirScanStats {
            scanned_path: scan_root.to_path_buf(),
            is_thin_target_dir,
            exists: true,
            local_bytes: 0,
            stub_count: 0,
            stub_on_disk_bytes: 0,
            offloaded_bytes: 0,
            saved_bytes: 0,
            entries_visited: 0,
            truncated: true,
        };
    }

    let walk_root = if std::fs::symlink_metadata(scan_root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(scan_root).unwrap_or_else(|_| scan_root.to_path_buf())
    } else {
        scan_root.to_path_buf()
    };

    let started = Instant::now();
    let mut local_bytes = 0u64;
    let mut stub_count = 0usize;
    let mut stub_on_disk_bytes = 0u64;
    let mut offloaded_bytes = 0u64;
    let mut entries_visited = 0usize;
    let mut truncated = false;

    for entry_res in WalkDir::new(&walk_root).follow_links(false) {
        if entries_visited >= entry_budget
            || (entries_visited > 0
                && entries_visited.is_multiple_of(256)
                && started.elapsed() >= time_budget)
        {
            truncated = true;
            break;
        }
        entries_visited += 1;
        if let Ok(entry) = entry_res
            && entry.file_type().is_file()
            && let Ok(meta) = entry.metadata()
        {
            let len = meta.len();
            local_bytes = local_bytes.saturating_add(len);
            if len == STUB_FILE_LEN as u64
                && let Ok(Some(stub)) = read_stub_file(entry.path())
            {
                stub_count += 1;
                stub_on_disk_bytes = stub_on_disk_bytes.saturating_add(len);
                offloaded_bytes = offloaded_bytes.saturating_add(stub.size_bytes);
            }
        }
    }

    let saved_bytes = offloaded_bytes.saturating_sub(stub_on_disk_bytes);
    TargetDirScanStats {
        scanned_path: scan_root.to_path_buf(),
        is_thin_target_dir,
        exists: true,
        local_bytes,
        stub_count,
        stub_on_disk_bytes,
        offloaded_bytes,
        saved_bytes,
        entries_visited,
        truncated,
    }
}

fn is_shardc_wrapper_value(val: &str) -> bool {
    Path::new(val.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "shardc" || n == "shardc.exe")
}

pub(crate) fn inspect_workspace_cargo_config(
    workspace_root: &Path,
    cargo_shim_active: bool,
) -> (DoctorCheckV2, Option<PathBuf>) {
    let cargo_dir = workspace_root.join(".cargo");
    let config_toml_path = cargo_dir.join("config.toml");
    let legacy_config_path = cargo_dir.join("config");

    let (cfg_path, file_name) = if config_toml_path.exists() {
        (config_toml_path, ".cargo/config.toml")
    } else if legacy_config_path.exists() {
        (legacy_config_path, ".cargo/config")
    } else {
        return (
            DoctorCheckV2 {
                id: "workspace.cargo_config".to_string(),
                label: "Cargo config".to_string(),
                status: CheckStatus::Pass,
                primary: "clean".to_string(),
                meta: Some("no conflicting wrappers".to_string()),
                detail: None,
                fix_id: None,
            },
            None,
        );
    };

    let raw = match std::fs::read_to_string(&cfg_path) {
        Ok(s) => s,
        Err(e) => {
            return (
                DoctorCheckV2 {
                    id: "workspace.cargo_config".to_string(),
                    label: "Cargo config".to_string(),
                    status: CheckStatus::Warn,
                    primary: format!("invalid {file_name}"),
                    meta: None,
                    detail: Some(format!("failed to read {}: {e}", cfg_path.display())),
                    fix_id: Some(FIX_WORKSPACE_CARGO_CONFIG.to_string()),
                },
                Some(cfg_path),
            );
        }
    };

    let val: toml::Value = match toml::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return (
                DoctorCheckV2 {
                    id: "workspace.cargo_config".to_string(),
                    label: "Cargo config".to_string(),
                    status: CheckStatus::Warn,
                    primary: format!("invalid {file_name}"),
                    meta: None,
                    detail: Some(format!("failed to parse {}: {e}", cfg_path.display())),
                    fix_id: Some(FIX_WORKSPACE_CARGO_CONFIG.to_string()),
                },
                Some(cfg_path),
            );
        }
    };

    let build_tbl = val.get("build").and_then(|v| v.as_table());
    let mut wrappers: Vec<(&str, &str)> = Vec::new();
    if let Some(build) = build_tbl {
        for key in ["rustc-wrapper", "rustc-workspace-wrapper"] {
            if let Some(v) = build
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                wrappers.push((key, v));
            }
        }
    }

    // 1. Third-party wrapper conflict takes highest precedence.
    if let Some((_key, v)) = wrappers.iter().find(|(_, v)| !is_shardc_wrapper_value(v)) {
        return (
            DoctorCheckV2 {
                id: "workspace.cargo_config".to_string(),
                label: "Cargo config".to_string(),
                status: CheckStatus::Warn,
                primary: format!("conflicting wrapper `{v}` in {file_name}"),
                meta: None,
                detail: Some(format!(
                    "{} sets wrapper `{v}`; shardc cannot wrap builds cleanly while another wrapper is active",
                    cfg_path.display()
                )),
                fix_id: Some(FIX_WORKSPACE_CARGO_CONFIG.to_string()),
            },
            Some(cfg_path),
        );
    }

    // 2. shardc wrapper configured in workspace config.
    if let Some((key, v)) = wrappers.iter().find(|(_, v)| is_shardc_wrapper_value(v)) {
        let check = if cargo_shim_active {
            DoctorCheckV2 {
                id: "workspace.cargo_config".to_string(),
                label: "Cargo config".to_string(),
                status: CheckStatus::Warn,
                primary: format!("redundant {key} = \"{v}\" in {file_name}"),
                meta: Some("cargo shim already wraps cargo automatically".to_string()),
                detail: None,
                fix_id: Some(FIX_WORKSPACE_CARGO_CONFIG.to_string()),
            }
        } else {
            DoctorCheckV2 {
                id: "workspace.cargo_config".to_string(),
                label: "Cargo config".to_string(),
                status: CheckStatus::Pass,
                primary: format!("{key} = \"{v}\" in {file_name}"),
                meta: Some("cargo shim unlocks auto -j, C/C++, and rustdoc".to_string()),
                detail: None,
                fix_id: None,
            }
        };
        return (check, Some(cfg_path));
    }

    // 3. Custom linker in [build].rustflags or [target.*].{linker,rustflags}.
    let has_build_custom_linker = build_tbl
        .and_then(|b| b.get("rustflags"))
        .is_some_and(rustflags_mentions_custom_linker);
    let has_target_custom_linker = val
        .get("target")
        .and_then(|v| v.as_table())
        .is_some_and(|targets| {
            targets.values().any(|target_val| {
                target_val.as_table().is_some_and(|tbl| {
                    tbl.get("linker")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.trim().is_empty())
                        || tbl
                            .get("rustflags")
                            .is_some_and(rustflags_mentions_custom_linker)
                })
            })
        });

    if has_build_custom_linker || has_target_custom_linker {
        return (
            DoctorCheckV2 {
                id: "workspace.cargo_config".to_string(),
                label: "Cargo config".to_string(),
                status: CheckStatus::Pass,
                primary: "custom linker configured".to_string(),
                meta: Some(file_name.to_string()),
                detail: None,
                fix_id: None,
            },
            Some(cfg_path),
        );
    }

    // 4. Clean.
    (
        DoctorCheckV2 {
            id: "workspace.cargo_config".to_string(),
            label: "Cargo config".to_string(),
            status: CheckStatus::Pass,
            primary: "clean".to_string(),
            meta: Some("no conflicting wrappers".to_string()),
            detail: None,
            fix_id: None,
        },
        Some(cfg_path),
    )
}

fn same_dir(a: &Path, b: &Path) -> bool {
    if a == b || lexical_normalize(a) == lexical_normalize(b) {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub(crate) async fn collect_workspace_local_inspection(
    dir: PathBuf,
    dir_is_explicit: bool,
    cargo_shim_active: bool,
    initial_probe: Option<(&Path, &WorkspaceToolchainProbe)>,
) -> WorkspaceLocalInspection {
    let discovery = discover_cargo_workspace(&dir).await;
    let Ok(Some(ref ws)) = discovery else {
        return WorkspaceLocalInspection {
            dir,
            dir_is_explicit,
            discovery,
            toolchain: None,
            target_scan: None,
            cargo_config: None,
        };
    };

    let target_directory = ws.target_directory.clone();
    let reusable_probe = initial_probe
        .filter(|(probed_dir, _)| same_dir(probed_dir, &dir))
        .map(|(_, probe)| probe.clone());

    let tc_fut = async {
        match reusable_probe {
            Some(probe) => probe,
            None => probe_rustc_vv_bounded(Some(&dir)).await,
        }
    };

    let cargo_target_dir_env = std::env::var_os("CARGO_TARGET_DIR");
    let (scan_root, is_thin_target_dir) =
        resolve_scan_target_dir(&target_directory, cargo_target_dir_env.as_deref());
    let scan_fut = tokio::task::spawn_blocking(move || {
        scan_target_dir_bounded(
            &scan_root,
            is_thin_target_dir,
            TARGET_SCAN_TIME_BUDGET,
            TARGET_SCAN_ENTRY_BUDGET,
        )
    });

    let ws_root_for_cfg = ws.workspace_root.clone();
    let cfg_fut = tokio::task::spawn_blocking(move || {
        inspect_workspace_cargo_config(&ws_root_for_cfg, cargo_shim_active)
    });

    let (toolchain, scan_res, cfg_res) = tokio::join!(tc_fut, scan_fut, cfg_fut);

    let target_scan = scan_res.unwrap_or(TargetDirScanStats {
        scanned_path: target_directory,
        is_thin_target_dir: false,
        exists: false,
        local_bytes: 0,
        stub_count: 0,
        stub_on_disk_bytes: 0,
        offloaded_bytes: 0,
        saved_bytes: 0,
        entries_visited: 0,
        truncated: false,
    });

    let cargo_config = cfg_res.ok();

    WorkspaceLocalInspection {
        dir,
        dir_is_explicit,
        discovery,
        toolchain: Some(toolchain),
        target_scan: Some(target_scan),
        cargo_config,
    }
}

pub(crate) fn finalize_workspace_section(
    local: WorkspaceLocalInspection,
    cluster_status: Option<&ClusterStatus>,
    remediations: &mut RemediationCollector,
    rem_ctx: &mut RemediationContext,
) -> DoctorSection {
    let ws = match local.discovery {
        Ok(None) => {
            let check = if local.dir_is_explicit {
                DoctorCheckV2 {
                    id: "workspace.project".to_string(),
                    label: "Project".to_string(),
                    status: CheckStatus::Fail,
                    primary: format!("not a Cargo workspace: {}", local.dir.display()),
                    meta: None,
                    detail: None,
                    fix_id: None,
                }
            } else {
                DoctorCheckV2 {
                    id: "workspace.project".to_string(),
                    label: "Project".to_string(),
                    status: CheckStatus::Skip,
                    primary: "Not in a Cargo workspace".to_string(),
                    meta: None,
                    detail: None,
                    fix_id: None,
                }
            };
            return DoctorSection::new("workspace", "Workspace", None, vec![check], None);
        }
        Err(e) => {
            let (status, primary) = if local.dir_is_explicit {
                (
                    CheckStatus::Fail,
                    format!("failed to inspect workspace: {}", local.dir.display()),
                )
            } else {
                (
                    CheckStatus::Warn,
                    "failed to inspect Cargo workspace".to_string(),
                )
            };
            let check = DoctorCheckV2 {
                id: "workspace.project".to_string(),
                label: "Project".to_string(),
                status,
                primary,
                meta: None,
                detail: Some(e),
                fix_id: None,
            };
            return DoctorSection::new("workspace", "Workspace", None, vec![check], None);
        }
        Ok(Some(ws)) => ws,
    };

    let mut checks = Vec::with_capacity(4);

    // 1. workspace.project
    let kind = if ws.is_workspace {
        "Cargo workspace"
    } else {
        "Cargo package"
    };
    let mut project_meta = format!("{} crate(s)", ws.crate_count);
    if let Some(ref ed) = ws.edition {
        project_meta.push_str(&format!(" · edition {ed}"));
    }
    checks.push(DoctorCheckV2 {
        id: "workspace.project".to_string(),
        label: "Project".to_string(),
        status: CheckStatus::Pass,
        primary: format!("{} ({kind})", ws.workspace_name),
        meta: Some(project_meta),
        detail: Some(ws.workspace_root.display().to_string()),
        fix_id: None,
    });

    // 2. workspace.toolchain
    if let Some(probe) = local.toolchain {
        let tc_check = if probe.timed_out {
            let primary = match &probe.toolchain_channel {
                Some(ch) => format!("{ch} (probe timed out)"),
                None => "rustc -vV probe timed out".to_string(),
            };
            DoctorCheckV2 {
                id: "workspace.toolchain".to_string(),
                label: "Toolchain".to_string(),
                status: CheckStatus::Warn,
                primary,
                meta: Some("toolchain may not be installed locally".to_string()),
                detail: probe.error,
                fix_id: None,
            }
        } else if let (Some(release), Some(commit_hash), Some(host_triple)) = (
            &probe.rustc_release,
            &probe.commit_hash,
            &probe.host_triple,
        ) {
            let primary_tc = match &probe.toolchain_channel {
                Some(ch) => format!("{ch} (rustc {release})"),
                None => format!("rustc {release}"),
            };
            match cluster_status {
                None => DoctorCheckV2 {
                    id: "workspace.toolchain".to_string(),
                    label: "Toolchain".to_string(),
                    status: CheckStatus::Pass,
                    primary: primary_tc,
                    meta: Some("cluster not connected".to_string()),
                    detail: None,
                    fix_id: None,
                },
                Some(status) => {
                    let matching_workers = status
                        .workers
                        .iter()
                        .filter(|w| {
                            w.toolchains.iter().any(|wt| {
                                wt.commit_hash == *commit_hash
                                    && wt.target_triples.iter().any(|t| t == host_triple)
                            })
                        })
                        .count();
                    let auto_install = status.supports_auto_install
                        || status.workers.iter().any(|w| w.auto_install_toolchains);
                    if matching_workers > 0 {
                        DoctorCheckV2 {
                            id: "workspace.toolchain".to_string(),
                            label: "Toolchain".to_string(),
                            status: CheckStatus::Pass,
                            primary: primary_tc,
                            meta: Some(format!(
                                "warm on {matching_workers}/{} worker(s)",
                                status.workers.len()
                            )),
                            detail: None,
                            fix_id: None,
                        }
                    } else if auto_install {
                        DoctorCheckV2 {
                            id: "workspace.toolchain".to_string(),
                            label: "Toolchain".to_string(),
                            status: CheckStatus::Pass,
                            primary: primary_tc,
                            meta: Some("auto-install ready on cluster".to_string()),
                            detail: None,
                            fix_id: None,
                        }
                    } else {
                        DoctorCheckV2 {
                            id: "workspace.toolchain".to_string(),
                            label: "Toolchain".to_string(),
                            status: CheckStatus::Warn,
                            primary: format!("{primary_tc} not installed on cluster"),
                            meta: Some("0 matching workers; auto-install disabled".to_string()),
                            detail: None,
                            fix_id: None,
                        }
                    }
                }
            }
        } else {
            DoctorCheckV2 {
                id: "workspace.toolchain".to_string(),
                label: "Toolchain".to_string(),
                status: CheckStatus::Warn,
                primary: "failed to probe workspace rustc".to_string(),
                meta: None,
                detail: probe.error,
                fix_id: None,
            }
        };
        checks.push(tc_check);
    }

    // 3. workspace.target
    if let Some(scan) = local.target_scan {
        let display_path = if let Ok(rel) = scan.scanned_path.strip_prefix(&ws.workspace_root) {
            format!("./{}", rel.display())
        } else {
            scan.scanned_path.display().to_string()
        };
        let suffix = if scan.truncated { " · scan capped" } else { "" };
        let target_check = if !scan.exists {
            DoctorCheckV2 {
                id: "workspace.target".to_string(),
                label: "Target dir".to_string(),
                status: CheckStatus::Pass,
                primary: "no target directory yet".to_string(),
                meta: Some("created on first build".to_string()),
                detail: None,
                fix_id: None,
            }
        } else if scan.stub_count > 0 {
            DoctorCheckV2 {
                id: "workspace.target".to_string(),
                label: "Target dir".to_string(),
                status: CheckStatus::Pass,
                primary: format!("{} thin {display_path}", format_bytes_compact(scan.local_bytes)),
                meta: Some(format!(
                    "{} saved in CAS ({} stubs){suffix}",
                    format_bytes_compact(scan.saved_bytes),
                    scan.stub_count
                )),
                detail: None,
                fix_id: None,
            }
        } else {
            DoctorCheckV2 {
                id: "workspace.target".to_string(),
                label: "Target dir".to_string(),
                status: CheckStatus::Pass,
                primary: format!("{} local target", format_bytes_compact(scan.local_bytes)),
                meta: Some(format!("{display_path}{suffix}")),
                detail: None,
                fix_id: None,
            }
        };
        checks.push(target_check);
    }

    // 4. workspace.cargo_config
    if let Some((cfg_check, cfg_path)) = local.cargo_config {
        if cfg_check.fix_id.is_some() {
            if let Some(path) = cfg_path {
                rem_ctx.workspace_cargo_config_path = Some(path);
            }
            remediations.register_check(&cfg_check, rem_ctx);
        }
        checks.push(cfg_check);
    }

    DoctorSection::new(
        "workspace",
        "Workspace",
        Some(ws.workspace_name),
        checks,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{EMPTY_BLAKE3_HEX, ToolchainInfo, WorkerSummary};
    use crate::stub::{StubArtifactKind, StubMetadata, encode_stub};

    #[test]
    fn scan_target_dir_bounded_computes_exact_stub_savings_and_enforces_entry_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let thin_target = tmp.path().join("target").join("shardc");
        let deps = thin_target.join("debug").join("deps");
        std::fs::create_dir_all(&deps).unwrap();

        let stub_meta = StubMetadata {
            digest: EMPTY_BLAKE3_HEX.to_string(),
            size_bytes: 50_000_000,
            is_executable: false,
            artifact_kind: StubArtifactKind::Rlib,
            linked_glibc: None,
        };
        let stub_bytes = encode_stub(&stub_meta).unwrap();
        assert_eq!(stub_bytes.len(), STUB_FILE_LEN);

        std::fs::write(deps.join("libfoo.rlib"), stub_bytes).unwrap();
        std::fs::write(deps.join("libbar.rlib"), stub_bytes).unwrap();
        let regular_payload = vec![b'x'; 2048];
        std::fs::write(deps.join("liblocal.a"), &regular_payload).unwrap();
        // A non-stub file of length != STUB_FILE_LEN and a fake 108-byte file with invalid magic
        let mut fake_108 = [0u8; STUB_FILE_LEN];
        fake_108[0..8].copy_from_slice(b"NOTASTUB");
        std::fs::write(deps.join("fake108.bin"), fake_108).unwrap();

        let stats = scan_target_dir_bounded(&thin_target, true, Duration::from_secs(5), 10_000);
        assert!(stats.exists);
        assert!(stats.is_thin_target_dir);
        assert!(!stats.truncated);
        assert_eq!(stats.stub_count, 2);
        assert_eq!(stats.stub_on_disk_bytes, (STUB_FILE_LEN * 2) as u64);
        assert_eq!(stats.offloaded_bytes, 100_000_000);
        assert_eq!(
            stats.saved_bytes,
            100_000_000 - (STUB_FILE_LEN * 2) as u64
        );
        assert_eq!(
            stats.local_bytes,
            (STUB_FILE_LEN * 3) as u64 + regular_payload.len() as u64
        );

        let capped = scan_target_dir_bounded(&thin_target, true, Duration::from_secs(5), 2);
        assert!(capped.exists);
        assert!(capped.truncated);
        assert_eq!(capped.entries_visited, 2);

        // Exact entry_budget == total entries -> truncated == false; entry_budget + 1 entries -> truncated == true.
        let exact = scan_target_dir_bounded(&thin_target, true, Duration::from_secs(5), stats.entries_visited);
        assert!(exact.exists);
        assert!(!exact.truncated);
        assert_eq!(exact.entries_visited, stats.entries_visited);

        let one_over =
            scan_target_dir_bounded(&thin_target, true, Duration::from_secs(5), stats.entries_visited - 1);
        assert!(one_over.exists);
        assert!(one_over.truncated);
        assert_eq!(one_over.entries_visited, stats.entries_visited - 1);
    }

    #[test]
    fn resolve_scan_target_dir_prefers_thin_target_unless_cargo_target_dir_set() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir_all(&target).unwrap();

        // 1. No CARGO_TARGET_DIR and no target/shardc -> fallback to target
        let (path1, thin1) = resolve_scan_target_dir(&target, None);
        assert_eq!(path1, target);
        assert!(!thin1);

        // 2. target/shardc exists -> prefers target/shardc
        let thin_target_dir = target.join("shardc");
        std::fs::create_dir_all(&thin_target_dir).unwrap();
        let (path2, thin2) = resolve_scan_target_dir(&target, None);
        assert_eq!(path2, thin_target_dir);
        assert!(thin2);

        // 2b. target_directory already ends with shardc -> uses as-is
        let (path2b, thin2b) = resolve_scan_target_dir(&thin_target_dir, Some(OsStr::new("")));
        assert_eq!(path2b, thin_target_dir);
        assert!(thin2b);

        // 3. Non-empty CARGO_TARGET_DIR set -> uses target_directory directly (not shardc)
        let custom = tmp.path().join("custom-target");
        let (path3, thin3) = resolve_scan_target_dir(&custom, Some(OsStr::new("/tmp/custom")));
        assert_eq!(path3, custom);
        assert!(!thin3);
    }

    #[test]
    fn inspect_workspace_cargo_config_detects_third_party_and_redundant_shardc_wrapper() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path();

        // 1. Clean (no .cargo/config*)
        let (chk, path) = inspect_workspace_cargo_config(ws, true);
        assert_eq!(chk.status, CheckStatus::Pass);
        assert_eq!(chk.primary, "clean");
        assert!(path.is_none());

        std::fs::create_dir_all(ws.join(".cargo")).unwrap();
        let cfg_toml = ws.join(".cargo").join("config.toml");

        // 2. Third-party wrapper sccache -> Warn + fix_id
        std::fs::write(&cfg_toml, "[build]\nrustc-wrapper = \"sccache\"\n").unwrap();
        let (chk, path) = inspect_workspace_cargo_config(ws, true);
        assert_eq!(chk.status, CheckStatus::Warn);
        assert!(chk.primary.contains("sccache"));
        assert_eq!(chk.fix_id.as_deref(), Some(FIX_WORKSPACE_CARGO_CONFIG));
        assert_eq!(path.as_deref(), Some(cfg_toml.as_path()));

        // 3. /usr/local/bin/shardc with shim active -> Warn + fix_id
        std::fs::write(&cfg_toml, "[build]\nrustc-wrapper = \"/usr/local/bin/shardc\"\n").unwrap();
        let (chk, _) = inspect_workspace_cargo_config(ws, true);
        assert_eq!(chk.status, CheckStatus::Warn);
        assert!(chk.primary.contains("redundant"));
        assert_eq!(chk.fix_id.as_deref(), Some(FIX_WORKSPACE_CARGO_CONFIG));

        // 4. shardc with shim inactive -> Pass
        std::fs::write(&cfg_toml, "[build]\nrustc-wrapper = \"shardc\"\n").unwrap();
        let (chk, _) = inspect_workspace_cargo_config(ws, false);
        assert_eq!(chk.status, CheckStatus::Pass);
        assert!(chk.primary.contains("rustc-wrapper = \"shardc\""));
        assert!(chk.fix_id.is_none());

        // 5. Invalid TOML -> Warn + fix_id
        std::fs::write(&cfg_toml, "this is = [broken\n").unwrap();
        let (chk, _) = inspect_workspace_cargo_config(ws, true);
        assert_eq!(chk.status, CheckStatus::Warn);
        assert_eq!(chk.primary, "invalid .cargo/config.toml");
        assert_eq!(chk.fix_id.as_deref(), Some(FIX_WORKSPACE_CARGO_CONFIG));

        // 6. Clean config (no wrapper, no custom linker) -> Pass
        std::fs::write(&cfg_toml, "[build]\njobs = 4\n").unwrap();
        let (chk, _) = inspect_workspace_cargo_config(ws, true);
        assert_eq!(chk.status, CheckStatus::Pass);
        assert_eq!(chk.primary, "clean");
    }

    #[test]
    fn parse_toolchain_channel_handles_toml_and_legacy_file() {
        let tmp = tempfile::tempdir().unwrap();

        let toml_path = tmp.path().join("rust-toolchain.toml");
        std::fs::write(
            &toml_path,
            "[toolchain]\nchannel = \"nightly-2026-11-02\"\ncomponents = [\"clippy\"]\n",
        )
        .unwrap();
        assert_eq!(
            parse_toolchain_channel(&toml_path).as_deref(),
            Some("nightly-2026-11-02")
        );

        let legacy_plain = tmp.path().join("rust-toolchain");
        std::fs::write(&legacy_plain, "# comment\n1.85.0\n").unwrap();
        assert_eq!(
            parse_toolchain_channel(&legacy_plain).as_deref(),
            Some("1.85.0")
        );

        let legacy_toml = tmp.path().join("rust-toolchain");
        std::fs::write(&legacy_toml, "[toolchain]\nchannel = \"stable\"\n").unwrap();
        assert_eq!(
            parse_toolchain_channel(&legacy_toml).as_deref(),
            Some("stable")
        );
    }

    #[test]
    fn finalize_workspace_section_handles_non_cargo_and_cluster_toolchain_matching() {
        let mut rems = RemediationCollector::new();
        let mut rem_ctx = RemediationContext::default();

        // 1. Implicit non-Cargo -> Skip
        let skip_sec = finalize_workspace_section(
            WorkspaceLocalInspection {
                dir: PathBuf::from("/tmp/empty"),
                dir_is_explicit: false,
                discovery: Ok(None),
                toolchain: None,
                target_scan: None,
                cargo_config: None,
            },
            None,
            &mut rems,
            &mut rem_ctx,
        );
        assert_eq!(skip_sec.status, CheckStatus::Skip);
        assert_eq!(skip_sec.checks[0].id, "workspace.project");
        assert_eq!(skip_sec.checks[0].primary, "Not in a Cargo workspace");

        // 2. Explicit non-Cargo -> Fail
        let fail_sec = finalize_workspace_section(
            WorkspaceLocalInspection {
                dir: PathBuf::from("/tmp/empty"),
                dir_is_explicit: true,
                discovery: Ok(None),
                toolchain: None,
                target_scan: None,
                cargo_config: None,
            },
            None,
            &mut rems,
            &mut rem_ctx,
        );
        assert_eq!(fail_sec.status, CheckStatus::Fail);
        assert_eq!(fail_sec.checks[0].id, "workspace.project");

        // 3. Cross-compile match via target_triples (macOS host on Linux worker) + external target path
        let status = ClusterStatus {
            workers: vec![WorkerSummary {
                worker_id: "w-linux".to_string(),
                cpu_cores: 8,
                max_concurrent_jobs: 8,
                active_jobs: 0,
                toolchains: vec![ToolchainInfo {
                    rustc_release: "1.99.1".to_string(),
                    commit_hash: "abc12345".to_string(),
                    commit_date: "2026-10-01".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    llvm_version: "21.1.8".to_string(),
                    target_triples: vec![
                        "x86_64-unknown-linux-gnu".to_string(),
                        "aarch64-apple-darwin".to_string(),
                    ],
                    cgu_sharding_supported: true,
                    supports_sysroot_lld_linking: true,
                    bitcode_sharding_supported: true,
                    llvm_targets: vec!["aarch64".to_string()],
                    parallel_frontend_supported: false,
                    cranelift_supported: false,
                    supports_darwin_lld_linking: true,
                    supports_msvc_lld_linking: false,
                    clippy_supported: true,
                    rustdoc_supported: true,
                    supports_bundled_rust_lld: false,
                    supports_dtlto_leader: false,
                    supports_fast_rmeta: false,
                }],
                glibc_version: None,
                speed_score: 1.0,
                auto_install_toolchains: false,
                last_heartbeat_ms_ago: 10,
                rtt_ms: 1.0,
                supports_tree_bundles: true,
                supports_native_linking: true,
                supports_manifest_dir_mount: true,
                supports_out_dir_mount: true,
                supports_workspace_layout: true,
                supports_ws_manifest: false,
                supports_real_ws_manifest: false,
                supports_self_contained_linking: false,
                supports_ws_extra_files: false,
                clang: None,
                supports_darwin_dsymutil: true,
                supports_darwin_llvm_ar: true,
                sandbox_mode: String::new(),
                dtlto_clang_backends: Vec::new(),
                supports_binary_delta: false,
            }],
            ..Default::default()
        };

        let sec = finalize_workspace_section(
            WorkspaceLocalInspection {
                dir: PathBuf::from("/tmp/my-app"),
                dir_is_explicit: true,
                discovery: Ok(Some(WorkspaceDiscovery {
                    workspace_root: PathBuf::from("/tmp/my-app"),
                    workspace_name: "my-app".to_string(),
                    is_workspace: false,
                    crate_count: 1,
                    edition: Some("2024".to_string()),
                    target_directory: PathBuf::from("/tmp/external-target"),
                })),
                toolchain: Some(WorkspaceToolchainProbe {
                    toolchain_file: None,
                    toolchain_channel: None,
                    rustc_release: Some("1.99.1".to_string()),
                    commit_hash: Some("abc12345".to_string()),
                    host_triple: Some("aarch64-apple-darwin".to_string()),
                    timed_out: false,
                    error: None,
                }),
                target_scan: Some(TargetDirScanStats {
                    scanned_path: PathBuf::from("/tmp/external-target"),
                    is_thin_target_dir: false,
                    exists: true,
                    local_bytes: 1024 * 1024,
                    stub_count: 0,
                    stub_on_disk_bytes: 0,
                    offloaded_bytes: 0,
                    saved_bytes: 0,
                    entries_visited: 10,
                    truncated: false,
                }),
                cargo_config: None,
            },
            Some(&status),
            &mut rems,
            &mut rem_ctx,
        );
        assert_eq!(sec.status, CheckStatus::Pass);
        let tc_chk = sec
            .checks
            .iter()
            .find(|c| c.id == "workspace.toolchain")
            .unwrap();
        assert_eq!(tc_chk.status, CheckStatus::Pass);
        assert_eq!(tc_chk.meta.as_deref(), Some("warm on 1/1 worker(s)"));
        let tgt_chk = sec
            .checks
            .iter()
            .find(|c| c.id == "workspace.target")
            .unwrap();
        assert_eq!(tgt_chk.meta.as_deref(), Some("/tmp/external-target"));
    }

    #[tokio::test]
    async fn probe_rustc_vv_bounded_and_workspace_inspection_preserve_subcrate_toolchain() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_root = tmp.path().join("ws");
        let subcrate = ws_root.join("subcrate");
        std::fs::create_dir_all(subcrate.join("src")).unwrap();

        std::fs::write(
            ws_root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"subcrate\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            subcrate.join("Cargo.toml"),
            "[package]\nname = \"subcrate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(subcrate.join("src").join("lib.rs"), "").unwrap();

        // Pick a channel matching the currently active rustc so rustup never attempts a download.
        let base_probe = probe_rustc_vv_bounded(None).await;
        let active_channel = base_probe
            .rustc_release
            .as_deref()
            .map(|r| {
                if r.contains("nightly") {
                    "nightly"
                } else if r.contains("beta") {
                    "beta"
                } else {
                    "stable"
                }
            })
            .unwrap_or("stable");

        let sub_tc_path = subcrate.join("rust-toolchain.toml");
        std::fs::write(
            &sub_tc_path,
            format!("[toolchain]\nchannel = \"{active_channel}\"\n"),
        )
        .unwrap();

        let probe = probe_rustc_vv_bounded(Some(&subcrate)).await;
        assert_eq!(probe.toolchain_file.as_deref(), Some(sub_tc_path.as_path()));
        assert_eq!(probe.toolchain_channel.as_deref(), Some(active_channel));

        // Ensure collect_workspace_local_inspection reuses initial_probe when probed_dir == dir,
        // even when dir is a subcrate (distinct from ws_root).
        let mut expected_probe = probe.clone();
        expected_probe.toolchain_channel = Some("reused-subcrate-channel".to_string());
        let inspection = collect_workspace_local_inspection(
            subcrate.clone(),
            true,
            false,
            Some((&subcrate, &expected_probe)),
        )
        .await;
        assert_eq!(
            inspection
                .toolchain
                .as_ref()
                .and_then(|t| t.toolchain_channel.as_deref()),
            Some("reused-subcrate-channel")
        );

        // And without initial_probe, collect_workspace_local_inspection probes &dir (not &ws_root),
        // picking up subcrate/rust-toolchain.toml.
        let fallback_inspection =
            collect_workspace_local_inspection(subcrate.clone(), true, false, None).await;
        assert_eq!(
            fallback_inspection
                .toolchain
                .as_ref()
                .and_then(|t| t.toolchain_channel.as_deref()),
            Some(active_channel)
        );
    }
}
