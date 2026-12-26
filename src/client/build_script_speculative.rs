use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::Context;
use tokio::sync::watch;

use crate::client::build_script_hints::{
    BuildScriptHintRecord, DirectiveParseOutcome, canonicalize_cargo_directives,
    directives_match_verbatim, out_dir_contains_rs_files, parse_cargo_directives,
};
use crate::client::build_script_observer::{ObservedCommand, ObserverConfig, run_observed};
use crate::client::classify::lexical_normalize;
use crate::client::local_ac::LocalActionCache;
use crate::platform::canonicalize_clean;

/// Internal `shardc` subcommand used by `SpeculativeBuildScriptManager` to run
/// `build_script_observer::run_observed` inside an isolated process group.
pub const INTERNAL_RUN_OBSERVED_SUBCOMMAND: &str = "__internal-run-observed";

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Optional build-script cache publish context attached to [`InternalRunObservedRequest`]
/// so `shardc __internal-run-observed` can publish on `exit_code == 0`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InternalRunObservedPublishContext {
    pub cache_epoch: String,
    pub tier1_key: Option<String>,
    pub tier2_key: Option<String>,
    pub meta: crate::stub::BuildScriptStubMetadata,
    pub self_exe: PathBuf,
    pub data_dir: PathBuf,
    pub coordinator_url: String,
    pub staging_dir: PathBuf,
    pub async_publish: bool,
    #[serde(default = "default_true")]
    pub local_ac_enabled: bool,
}

fn default_true() -> bool {
    true
}

/// Serialized request passed to `shardc __internal-run-observed <req_json_path> <resp_json_path>`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InternalRunObservedRequest {
    pub manifest_dir: PathBuf,
    pub out_dir: PathBuf,
    pub private_tmp_parent: PathBuf,
    pub real_binary_path: PathBuf,
    pub rustc_sysroot: Option<PathBuf>,
    pub cargo_host_target_lib_dirs: Vec<PathBuf>,
    pub relocatable_dep_roots: Vec<(String, PathBuf)>,
    pub shardc_readonly_paths: Vec<PathBuf>,
    pub shardc_rw_dirs: Vec<PathBuf>,
    pub shardc_staging_dir: Option<PathBuf>,
    pub daemon_socket_path: Option<PathBuf>,
    pub daemon_socket_parent_dir: Option<PathBuf>,
    pub outer_path_entries: Vec<PathBuf>,
    pub allow_tier2: bool,
    #[serde(default)]
    pub allow_failed_git_probe: bool,
    pub private_jobserver_tokens: usize,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub current_dir: PathBuf,
    pub env: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish: Option<InternalRunObservedPublishContext>,
}

/// Serialized result produced atomically by `shardc __internal-run-observed`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InternalRunObservedResponse {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_ms: u64,
    pub has_rs_files_in_out_dir: bool,
    pub observer_error: Option<String>,
}

/// Terminal outcome of a speculative background `build.rs` execution.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SpeculativeJobOutcome {
    VerifiedOk,
    DirectiveMismatch {
        reason: String,
        real_stderr: Vec<u8>,
    },
    Failed {
        exit_code: i32,
        reason: String,
        real_stderr: Vec<u8>,
    },
    Cancelled,
}

enum JobEvalResult {
    Match {
        resp: InternalRunObservedResponse,
    },
    Mismatch {
        reason: String,
        real_stderr: Vec<u8>,
    },
    Failed {
        exit_code: i32,
        reason: String,
        real_stderr: Vec<u8>,
    },
}

fn write_bytes_atomic(target: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot write {} atomically: path has no parent directory",
            target.display()
        )
    })?;
    let dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".shardc-tmp-{}-{seq}", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("create temp file {}", tmp_path.display()))?;

    let write_res = (|| -> anyhow::Result<()> {
        file.write_all(bytes)
            .with_context(|| format!("write temp file {}", tmp_path.display()))?;
        file.flush()
            .with_context(|| format!("flush temp file {}", tmp_path.display()))?;
        drop(file);
        std::fs::rename(&tmp_path, target).with_context(|| {
            format!("rename {} -> {}", tmp_path.display(), target.display())
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Entrypoint for `shardc __internal-run-observed <req_json_path> <resp_json_path>`.
pub fn run_internal_run_observed_cli(raw_args: &[OsString]) -> anyhow::Result<i32> {
    if raw_args.len() != 4 {
        anyhow::bail!(
            "usage: {} {} <req_json_path> <resp_json_path>",
            raw_args
                .first()
                .map(|s| s.to_string_lossy())
                .unwrap_or_default(),
            INTERNAL_RUN_OBSERVED_SUBCOMMAND
        );
    }
    let req_path = Path::new(&raw_args[2]);
    let resp_path = Path::new(&raw_args[3]);

    let req_bytes = std::fs::read(req_path)
        .with_context(|| format!("read request JSON {}", req_path.display()))?;
    let req: InternalRunObservedRequest = serde_json::from_slice(&req_bytes)
        .with_context(|| format!("parse request JSON {}", req_path.display()))?;

    let cfg = ObserverConfig {
        manifest_dir: req.manifest_dir.clone(),
        out_dir: req.out_dir.clone(),
        private_tmp_parent: req.private_tmp_parent.clone(),
        real_binary_path: req.real_binary_path.clone(),
        rustc_sysroot: req.rustc_sysroot.clone(),
        cargo_host_target_lib_dirs: req.cargo_host_target_lib_dirs.clone(),
        relocatable_dep_roots: req.relocatable_dep_roots.clone(),
        shardc_readonly_paths: req.shardc_readonly_paths.clone(),
        shardc_rw_dirs: req.shardc_rw_dirs.clone(),
        shardc_staging_dir: req.shardc_staging_dir.clone(),
        daemon_socket_path: req.daemon_socket_path.clone(),
        daemon_socket_parent_dir: req.daemon_socket_parent_dir.clone(),
        outer_path_entries: req.outer_path_entries.clone(),
        allow_tier2: req.allow_tier2,
        allow_failed_git_probe: req.allow_failed_git_probe,
        private_jobserver_tokens: Some(req.private_jobserver_tokens.max(1)),
    };
    let cmd = ObservedCommand {
        program: req.program.clone(),
        args: req.args.iter().map(OsString::from).collect(),
        current_dir: req.current_dir.clone(),
        env: req
            .env
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect(),
    };

    let started = Instant::now();
    let run_res = run_observed(&cfg, &cmd);
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let resp = match run_res {
        Ok(run) => {
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            if run.exit_code == 0
                && let Some(pub_ctx) = req.publish.as_ref()
                && let Some(socket_path) = req.daemon_socket_path.as_deref()
            {
                let env_map: HashMap<String, String> = req.env.iter().cloned().collect();
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => {
                        rt.block_on(async {
                            let dc = crate::client::daemon::DaemonClient::for_socket(socket_path)
                                .with_local_ac_enabled(pub_ctx.local_ac_enabled)
                                .with_build_id(env_map.get("SHARDC_BUILD_ID").cloned());
                            let backend =
                                crate::client::build_script_cache::DaemonBuildScriptBackend::new(
                                    &dc,
                                    pub_ctx.coordinator_url.clone(),
                                    pub_ctx.staging_dir.clone(),
                                )
                                .with_async_publish(pub_ctx.async_publish);
                            crate::client::build_script_cache::publish_observed_build_script_run(
                                &backend,
                                &pub_ctx.cache_epoch,
                                pub_ctx.tier1_key.as_deref(),
                                pub_ctx.tier2_key.as_deref(),
                                &req.out_dir,
                                &req.manifest_dir,
                                &run,
                                &env_map,
                                &cmd.env,
                                &pub_ctx.meta,
                                &pub_ctx.self_exe,
                                &pub_ctx.data_dir,
                                started,
                            )
                            .await;
                        });
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "failed to create tokio runtime for speculative build script publish"
                        );
                    }
                }
            }
            let has_rs_files_in_out_dir =
                run.exit_code == 0 && out_dir_contains_rs_files(&req.out_dir);
            InternalRunObservedResponse {
                exit_code: run.exit_code,
                stdout: run.stdout,
                stderr: run.stderr,
                duration_ms,
                has_rs_files_in_out_dir,
                observer_error: None,
            }
        }
        Err(err) => InternalRunObservedResponse {
            exit_code: -1,
            stdout: Vec::new(),
            stderr: Vec::new(),
            duration_ms,
            has_rs_files_in_out_dir: false,
            observer_error: Some(format!("{err:#}")),
        },
    };

    let resp_bytes = serde_json::to_vec(&resp).context("serialize observer response")?;
    write_bytes_atomic(resp_path, &resp_bytes)?;
    Ok(0)
}

/// Best-effort deletes Cargo's build-script fingerprint files (`output`, `root-output`,
/// `invoked.timestamp`) in `<out_dir>/..`.
pub fn invalidate_cargo_build_script_output(out_dir: &Path) {
    let Some(parent) = out_dir.parent() else {
        return;
    };
    for name in ["output", "root-output", "invoked.timestamp"] {
        let path = parent.join(name);
        if let Err(err) = std::fs::remove_file(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(
                path = %path.display(),
                error = %err,
                "failed to remove Cargo build-script fingerprint file"
            );
        }
    }
}

/// Atomically rewrites `<out_dir>/../output` with the real `build.rs` stdout bytes so
/// Cargo retains the complete `rerun-if-*` fingerprint lines after verification succeeds.
pub fn rewrite_cargo_build_script_output_atomic(
    out_dir: &Path,
    real_stdout: &[u8],
) -> anyhow::Result<()> {
    let parent = out_dir.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot rewrite Cargo build-script output: out_dir {} has no parent",
            out_dir.display()
        )
    })?;
    write_bytes_atomic(&parent.join("output"), real_stdout)
}

struct SpeculativeManagerInner {
    jobs: HashMap<PathBuf, Arc<SpeculativeJobEntry>>,
    mismatch_retry_builds: HashSet<String>,
}

struct SpeculativeJobEntry {
    build_id: String,
    canonical_out_dir: PathBuf,
    hint_key: String,
    pgid: AtomicI32,
    cancelled: AtomicBool,
    // Serializes finalization against cancellation so output rewrite and invalidation never race.
    finalize_lock: Mutex<()>,
    outcome_tx: watch::Sender<Option<SpeculativeJobOutcome>>,
}

/// Manages background speculative `build.rs` helper processes indexed by `canonical_out_dir`.
pub struct SpeculativeBuildScriptManager {
    inner: Mutex<SpeculativeManagerInner>,
}

impl Default for SpeculativeBuildScriptManager {
    fn default() -> Self {
        Self::new()
    }
}

async fn await_entry_outcome(
    rx: &mut watch::Receiver<Option<SpeculativeJobOutcome>>,
) -> Option<SpeculativeJobOutcome> {
    loop {
        if let Some(out) = rx.borrow().clone() {
            return Some(out);
        }
        if rx.changed().await.is_err() {
            return rx.borrow().clone();
        }
    }
}

fn normalize_dep_path_with_existing_ancestor(path: &Path) -> PathBuf {
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur: &Path = path;
    loop {
        if !cur.as_os_str().is_empty()
            && let Ok(canon) = canonicalize_clean(cur)
        {
            let mut joined = canon;
            for comp in tail.iter().rev() {
                joined.push(comp);
            }
            return lexical_normalize(&joined);
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_os_string());
                cur = parent;
            }
            _ => break,
        }
    }
    lexical_normalize(path)
}

fn read_helper_response(
    wait_res: std::io::Result<std::process::ExitStatus>,
    resp_path: &Path,
) -> Result<InternalRunObservedResponse, (i32, String, Vec<u8>)> {
    let status = wait_res.map_err(|err| (-1, format!("speculative helper wait failed: {err}"), Vec::new()))?;
    if !status.success() {
        return Err((
            -1,
            format!("speculative helper exited with status {status}"),
            Vec::new(),
        ));
    }
    let resp_bytes = std::fs::read(resp_path).map_err(|err| {
        (
            -1,
            format!("failed to read helper response {}: {err}", resp_path.display()),
            Vec::new(),
        )
    })?;
    let resp: InternalRunObservedResponse = serde_json::from_slice(&resp_bytes).map_err(|err| {
        (
            -1,
            format!("failed to parse helper response {}: {err}", resp_path.display()),
            Vec::new(),
        )
    })?;
    if let Some(err_msg) = resp.observer_error {
        let code = if resp.exit_code != 0 {
            resp.exit_code
        } else {
            -1
        };
        return Err((
            code,
            format!("build.rs observer error: {err_msg}"),
            resp.stderr,
        ));
    }
    if resp.exit_code != 0 {
        return Err((
            resp.exit_code,
            format!("build.rs exited with status {}", resp.exit_code),
            resp.stderr,
        ));
    }
    Ok(resp)
}

fn first_directive_mismatch_reason(predicted: &[String], actual: &[String]) -> String {
    for (idx, (p, a)) in predicted.iter().zip(actual.iter()).enumerate() {
        if p != a {
            return format!(
                "directive mismatch at index {idx}: predicted `{p}`, actual `{a}`"
            );
        }
    }
    format!(
        "directive count mismatch: predicted {}, actual {}",
        predicted.len(),
        actual.len()
    )
}

impl SpeculativeBuildScriptManager {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SpeculativeManagerInner {
                jobs: HashMap::new(),
                mismatch_retry_builds: HashSet::new(),
            }),
        }
    }

    /// Starts a speculative background `build.rs` helper process for `canonical_out_dir`,
    /// cancelling any pre-existing job for the same `OUT_DIR` first.
    #[allow(clippy::too_many_arguments)]
    pub fn start_job(
        self: &Arc<Self>,
        build_id: String,
        canonical_out_dir: PathBuf,
        hint_key: String,
        predicted_canonical_directives: Vec<String>,
        helper_exe: PathBuf,
        req: InternalRunObservedRequest,
        local_ac: Option<Arc<LocalActionCache>>,
    ) -> anyhow::Result<()> {
        let prev = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.jobs.remove(&canonical_out_dir)
        };
        if let Some(prev) = prev {
            Self::cancel_entry(&prev);
        }

        let req_out_dir = req.out_dir.clone();
        let manifest_dir = req.manifest_dir.clone();
        let env: HashMap<String, String> = req.env.iter().cloned().collect();

        std::fs::create_dir_all(&req.private_tmp_parent).with_context(|| {
            format!(
                "create private_tmp_parent {}",
                req.private_tmp_parent.display()
            )
        })?;
        let job_temp_dir = tempfile::Builder::new()
            .prefix("shardc-spec-bs-")
            .tempdir_in(&req.private_tmp_parent)
            .with_context(|| {
                format!(
                    "create speculative helper temp dir in {}",
                    req.private_tmp_parent.display()
                )
            })?;

        let req_path = job_temp_dir.path().join("req.json");
        let resp_path = job_temp_dir.path().join("resp.json");
        let req_bytes = serde_json::to_vec(&req).context("serialize InternalRunObservedRequest")?;
        std::fs::write(&req_path, &req_bytes)
            .with_context(|| format!("write helper request {}", req_path.display()))?;

        let mut cmd = Command::new(&helper_exe);
        cmd.arg(INTERNAL_RUN_OBSERVED_SUBCOMMAND)
            .arg(&req_path)
            .arg(&resp_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "spawn speculative helper {} {}",
                helper_exe.display(),
                INTERNAL_RUN_OBSERVED_SUBCOMMAND
            )
        })?;

        let pgid = i32::try_from(child.id()).unwrap_or(0);
        let (outcome_tx, _rx) = watch::channel(None);
        let entry = Arc::new(SpeculativeJobEntry {
            build_id: build_id.clone(),
            canonical_out_dir: canonical_out_dir.clone(),
            hint_key: hint_key.clone(),
            pgid: AtomicI32::new(pgid),
            cancelled: AtomicBool::new(false),
            finalize_lock: Mutex::new(()),
            outcome_tx,
        });

        let concurrent_prev = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner
                .jobs
                .insert(canonical_out_dir.clone(), Arc::clone(&entry))
        };
        if let Some(prev) = concurrent_prev {
            Self::cancel_entry(&prev);
        }

        let manager = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _temp_dir_guard = job_temp_dir;
            let wait_res = child.wait();
            // Clear pgid immediately after wait() reaps the child so PID reuse can never be killed.
            entry.pgid.store(0, Ordering::Release);

            let eval = match read_helper_response(wait_res, &resp_path) {
                Err((exit_code, reason, real_stderr)) => {
                    if !entry.cancelled.load(Ordering::Acquire)
                        && let Some(ac) = local_ac.as_ref()
                        && let Err(err) = ac.poison_build_script_hint(&hint_key)
                    {
                        tracing::debug!(error = %err, "poison_build_script_hint failed");
                    }
                    JobEvalResult::Failed {
                        exit_code,
                        reason,
                        real_stderr,
                    }
                }
                Ok(resp) => match parse_cargo_directives(&resp.stdout) {
                    DirectiveParseOutcome::Disqualified(disq_reason) => {
                        if !entry.cancelled.load(Ordering::Acquire)
                            && let Some(ac) = local_ac.as_ref()
                            && let Err(err) = ac.poison_build_script_hint(&hint_key)
                        {
                            tracing::debug!(error = %err, "poison_build_script_hint failed");
                        }
                        JobEvalResult::Mismatch {
                            reason: format!("build.rs directives disqualified: {disq_reason}"),
                            real_stderr: resp.stderr,
                        }
                    }
                    DirectiveParseOutcome::Ok(directives) => {
                        let actual_canonical = canonicalize_cargo_directives(
                            &directives,
                            &req_out_dir,
                            &manifest_dir,
                            &env,
                        );
                        if directives_match_verbatim(
                            &predicted_canonical_directives,
                            &actual_canonical,
                        ) {
                            if !entry.cancelled.load(Ordering::Acquire)
                                && let Some(ac) = local_ac.as_ref()
                            {
                                let record = BuildScriptHintRecord {
                                    canonical_directives: actual_canonical,
                                    observed_duration_ms: resp.duration_ms,
                                    has_rs_files_in_out_dir: resp.has_rs_files_in_out_dir,
                                    poisoned: false,
                                };
                                if let Err(err) = ac.put_build_script_hint(&hint_key, &record) {
                                    tracing::debug!(error = %err, "put_build_script_hint failed");
                                }
                            }
                            JobEvalResult::Match { resp }
                        } else {
                            if !entry.cancelled.load(Ordering::Acquire)
                                && let Some(ac) = local_ac.as_ref()
                                && let Err(err) = ac.poison_build_script_hint(&hint_key)
                            {
                                tracing::debug!(error = %err, "poison_build_script_hint failed");
                            }
                            JobEvalResult::Mismatch {
                                reason: first_directive_mismatch_reason(
                                    &predicted_canonical_directives,
                                    &actual_canonical,
                                ),
                                real_stderr: resp.stderr,
                            }
                        }
                    }
                },
            };

            let _finalize_guard = entry
                .finalize_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if entry.outcome_tx.borrow().is_some() || entry.cancelled.load(Ordering::Acquire) {
                return;
            }

            match eval {
                JobEvalResult::Match { resp } => {
                    match rewrite_cargo_build_script_output_atomic(&canonical_out_dir, &resp.stdout)
                    {
                        Ok(()) => {
                            entry
                                .outcome_tx
                                .send_replace(Some(SpeculativeJobOutcome::VerifiedOk));
                        }
                        Err(err) => {
                            invalidate_cargo_build_script_output(&canonical_out_dir);
                            entry.outcome_tx.send_replace(Some(
                                SpeculativeJobOutcome::Failed {
                                    exit_code: -1,
                                    reason: format!(
                                        "failed to rewrite Cargo output file: {err:#}"
                                    ),
                                    real_stderr: resp.stderr,
                                },
                            ));
                        }
                    }
                }
                JobEvalResult::Mismatch {
                    reason,
                    real_stderr,
                } => {
                    invalidate_cargo_build_script_output(&canonical_out_dir);
                    {
                        let mut inner = manager.inner.lock().unwrap_or_else(|e| e.into_inner());
                        inner.mismatch_retry_builds.insert(build_id);
                    }
                    entry.outcome_tx.send_replace(Some(
                        SpeculativeJobOutcome::DirectiveMismatch {
                            reason,
                            real_stderr,
                        },
                    ));
                }
                JobEvalResult::Failed {
                    exit_code,
                    reason,
                    real_stderr,
                } => {
                    invalidate_cargo_build_script_output(&canonical_out_dir);
                    entry
                        .outcome_tx
                        .send_replace(Some(SpeculativeJobOutcome::Failed {
                            exit_code,
                            reason,
                            real_stderr,
                        }));
                }
            }
        });

        Ok(())
    }

    pub fn has_active_job(&self, canonical_out_dir: &Path) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.jobs.contains_key(canonical_out_dir)
    }

    pub fn active_hint_key(&self, canonical_out_dir: &Path) -> Option<String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .jobs
            .get(canonical_out_dir)
            .map(|entry| entry.hint_key.clone())
    }

    /// Awaits the terminal outcome of any speculative job registered at `canonical_out_dir`.
    pub async fn wait_for_out_dir(
        &self,
        canonical_out_dir: &Path,
    ) -> Option<SpeculativeJobOutcome> {
        let mut rx = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner
                .jobs
                .get(canonical_out_dir)
                .map(|entry| entry.outcome_tx.subscribe())
        }?;
        await_entry_outcome(&mut rx).await
    }

    /// Awaits any active speculative job whose `canonical_out_dir` is a prefix of `dep_path`
    /// (canonicalizing the nearest existing ancestor of `dep_path` first).
    pub async fn wait_for_dep_prefix(&self, dep_path: &Path) -> Option<SpeculativeJobOutcome> {
        let normalized_dep = normalize_dep_path_with_existing_ancestor(dep_path);
        let mut rx = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner
                .jobs
                .values()
                .filter(|entry| normalized_dep.starts_with(&entry.canonical_out_dir))
                .max_by_key(|entry| entry.canonical_out_dir.as_os_str().len())
                .map(|entry| entry.outcome_tx.subscribe())
        }?;
        await_entry_outcome(&mut rx).await
    }

    fn kill_entry_pgid(entry: &SpeculativeJobEntry) {
        #[cfg(unix)]
        {
            let pgid = entry.pgid.swap(0, Ordering::AcqRel);
            if pgid > 0 {
                // SAFETY: pgid was established with setpgid(0, 0) in pre_exec and is
                // atomically zeroed before/after wait() to avoid PID-reuse kills.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = entry;
        }
    }

    fn cancel_entry(entry: &SpeculativeJobEntry) {
        let _guard = entry
            .finalize_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if matches!(
            *entry.outcome_tx.borrow(),
            Some(SpeculativeJobOutcome::VerifiedOk)
        ) {
            return;
        }
        entry.cancelled.store(true, Ordering::Release);
        Self::kill_entry_pgid(entry);
        invalidate_cargo_build_script_output(&entry.canonical_out_dir);
        if entry.outcome_tx.borrow().is_none() {
            entry
                .outcome_tx
                .send_replace(Some(SpeculativeJobOutcome::Cancelled));
        }
    }

    /// Cancels and removes all speculative jobs belonging to `build_id`.
    /// Preserves `mismatch_retry_builds` so `FinishBuild` can still read it after lease EOF.
    pub fn cancel_build(&self, build_id: &str) {
        let entries: Vec<Arc<SpeculativeJobEntry>> = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<PathBuf> = inner
                .jobs
                .iter()
                .filter(|(_, entry)| entry.build_id == build_id)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| inner.jobs.remove(&k))
                .collect()
        };
        for entry in entries {
            Self::cancel_entry(&entry);
        }
    }

    /// Cancels and removes all speculative jobs and clears `mismatch_retry_builds`.
    pub fn cancel_all(&self) {
        let entries: Vec<Arc<SpeculativeJobEntry>> = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.mismatch_retry_builds.clear();
            inner.jobs.drain().map(|(_, entry)| entry).collect()
        };
        for entry in entries {
            Self::cancel_entry(&entry);
        }
    }

    pub fn take_mismatch_retry_needed(&self, build_id: &str) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.mismatch_retry_builds.remove(build_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;

        std::fs::write(path, body).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    fn dummy_request(manifest_dir: PathBuf, out_dir: PathBuf, private_tmp_parent: PathBuf) -> InternalRunObservedRequest {
        InternalRunObservedRequest {
            manifest_dir: manifest_dir.clone(),
            out_dir,
            private_tmp_parent,
            real_binary_path: PathBuf::from("/bin/true"),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: 4,
            program: PathBuf::from("/bin/true"),
            args: Vec::new(),
            current_dir: manifest_dir,
            env: Vec::new(),
            publish: None,
        }
    }

    #[test]
    fn cargo_output_atomic_rewrite_and_invalidation_removes_all_three_files() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("target/debug/build/jemalloc-sys-123456");
        let out_dir = pkg_dir.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();

        assert!(rewrite_cargo_build_script_output_atomic(Path::new("/"), b"x").is_err());

        let first = b"cargo:rustc-cfg=prefixed\ncargo:rerun-if-changed=build.rs\n";
        rewrite_cargo_build_script_output_atomic(&out_dir, first).unwrap();
        assert_eq!(std::fs::read(pkg_dir.join("output")).unwrap(), first);

        let second = b"cargo:rustc-cfg=prefixed\ncargo:rerun-if-env-changed=CFLAGS\n";
        rewrite_cargo_build_script_output_atomic(&out_dir, second).unwrap();
        assert_eq!(std::fs::read(pkg_dir.join("output")).unwrap(), second);

        // No leftover temp files in pkg_dir.
        let leftover_temps: Vec<_> = std::fs::read_dir(&pkg_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".shardc-tmp-"))
            .collect();
        assert!(leftover_temps.is_empty());

        std::fs::write(pkg_dir.join("root-output"), out_dir.to_string_lossy().as_bytes()).unwrap();
        std::fs::write(pkg_dir.join("invoked.timestamp"), b"12345").unwrap();
        assert!(pkg_dir.join("output").exists());
        assert!(pkg_dir.join("root-output").exists());
        assert!(pkg_dir.join("invoked.timestamp").exists());

        invalidate_cargo_build_script_output(&out_dir);
        assert!(!pkg_dir.join("output").exists());
        assert!(!pkg_dir.join("root-output").exists());
        assert!(!pkg_dir.join("invoked.timestamp").exists());

        // Idempotent when files are already absent.
        invalidate_cargo_build_script_output(&out_dir);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn speculative_manager_cancel_build_kills_process_group_and_invalidates_output() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("target/debug/build/foo-111");
        let out_dir = pkg_dir.join("out");
        let tmp_parent = dir.path().join("tmp");
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::create_dir_all(&tmp_parent).unwrap();

        std::fs::write(pkg_dir.join("output"), b"cargo:rustc-cfg=speculative\n").unwrap();
        std::fs::write(pkg_dir.join("root-output"), b"/tmp/out").unwrap();
        std::fs::write(pkg_dir.join("invoked.timestamp"), b"1").unwrap();

        let ready_file = dir.path().join("child.ready");
        let pid_file = dir.path().join("sleep.pid");
        let helper = dir.path().join("mock-helper.sh");
        write_executable_script(
            &helper,
            &format!(
                "#!/bin/sh\nsleep 30 &\nchild_pid=$!\necho \"$child_pid\" > \"{}\"\ntouch \"{}\"\nwait \"$child_pid\"\n",
                pid_file.display(),
                ready_file.display(),
            ),
        );

        let canon_out = canonicalize_clean(&out_dir).unwrap();
        let manager = Arc::new(SpeculativeBuildScriptManager::new());
        manager
            .start_job(
                "b-cancel-1".to_string(),
                canon_out.clone(),
                "hk-cancel".to_string(),
                vec!["cargo:rustc-cfg=speculative".to_string()],
                helper,
                dummy_request(dir.path().to_path_buf(), out_dir.clone(), tmp_parent),
                None,
            )
            .unwrap();
        assert!(manager.has_active_job(&canon_out));

        // Wait until the helper script has forked `sleep 30` inside its new process group.
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while !ready_file.exists() {
            assert!(Instant::now() < deadline, "helper script did not start in time");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let sleep_pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        let cancel_started = Instant::now();
        let (r1, r2, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(
                manager.wait_for_out_dir(&canon_out),
                manager.wait_for_out_dir(&canon_out),
                async {
                    tokio::task::yield_now().await;
                    manager.cancel_build("b-cancel-1");
                }
            )
        })
        .await
        .expect("waiters must resolve immediately on SIGKILL cancel");
        assert!(
            cancel_started.elapsed() < std::time::Duration::from_secs(2),
            "cancellation should not wait for sleep 30"
        );
        assert_eq!(r1, Some(SpeculativeJobOutcome::Cancelled));
        assert_eq!(r2, Some(SpeculativeJobOutcome::Cancelled));

        assert!(!manager.has_active_job(&canon_out));
        assert!(!manager.take_mismatch_retry_needed("b-cancel-1"));
        assert!(!pkg_dir.join("output").exists());
        assert!(!pkg_dir.join("root-output").exists());
        assert!(!pkg_dir.join("invoked.timestamp").exists());

        // Verify the grandchild `sleep 30` process in the process group was killed by SIGKILL.
        let kill_deadline = Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let alive = unsafe { libc::kill(sleep_pid, 0) } == 0;
            if !alive {
                break;
            }
            assert!(
                Instant::now() < kill_deadline,
                "grandchild sleep process {sleep_pid} survived SIGKILL"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn speculative_manager_wait_for_dep_prefix_matches_subdirectories_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let real_ws = dir.path().join("real_ws");
        let pkg_dir = real_ws.join("target/debug/build/jemalloc-sys-abc");
        let real_out = pkg_dir.join("out");
        let tmp_parent = dir.path().join("tmp");
        std::fs::create_dir_all(&real_out).unwrap();
        std::fs::create_dir_all(&tmp_parent).unwrap();

        let sym_ws = dir.path().join("sym_ws");
        std::os::unix::fs::symlink(&real_ws, &sym_ws).unwrap();
        let sym_out = sym_ws.join("target/debug/build/jemalloc-sys-abc/out");

        let real_stdout = format!(
            "cargo:rustc-cfg=prefixed\ncargo:rustc-link-search=native={}/build/lib\ncargo:rerun-if-changed=build.rs\n",
            sym_out.display()
        );
        let resp = InternalRunObservedResponse {
            exit_code: 0,
            stdout: real_stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            duration_ms: 2_500,
            has_rs_files_in_out_dir: false,
            observer_error: None,
        };
        let resp_json_path = dir.path().join("canned_resp.json");
        std::fs::write(&resp_json_path, serde_json::to_vec(&resp).unwrap()).unwrap();

        let helper = dir.path().join("mock-ok-helper.sh");
        write_executable_script(
            &helper,
            &format!(
                "#!/bin/sh\nsleep 0.05\ncp \"{}\" \"$3\"\n",
                resp_json_path.display()
            ),
        );

        let canon_out = canonicalize_clean(&real_out).unwrap();
        let db_path = dir.path().join("local_ac.db");
        let local_ac = Arc::new(LocalActionCache::open(&db_path, 64, 1024 * 1024).unwrap());
        let manager = Arc::new(SpeculativeBuildScriptManager::new());

        let predicted = vec![
            "cargo:rustc-cfg=prefixed".to_string(),
            "cargo:rustc-link-search=native=/__shardc__/out/build/lib".to_string(),
        ];
        manager
            .start_job(
                "b-dep-1".to_string(),
                canon_out.clone(),
                "hk-dep-1".to_string(),
                predicted.clone(),
                helper,
                dummy_request(sym_ws.clone(), sym_out.clone(), tmp_parent),
                Some(Arc::clone(&local_ac)),
            )
            .unwrap();

        // Non-existent subdirectory under symlinked OUT_DIR must resolve and match.
        let non_existent_dep_subdir = sym_out.join("build/lib");
        assert!(!non_existent_dep_subdir.exists());
        let first = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            manager.wait_for_dep_prefix(&non_existent_dep_subdir),
        )
        .await
        .expect("first wait_for_dep_prefix timed out");
        assert_eq!(first, Some(SpeculativeJobOutcome::VerifiedOk));

        // Cargo output file must have been rewritten atomically with real stdout (including rerun-if-changed).
        assert_eq!(
            std::fs::read(pkg_dir.join("output")).unwrap(),
            real_stdout.as_bytes()
        );

        // LocalActionCache must have recorded the hint.
        let stored_hint = local_ac.get_build_script_hint("hk-dep-1").unwrap().unwrap();
        assert_eq!(stored_hint.canonical_directives, predicted);
        assert_eq!(stored_hint.observed_duration_ms, 2_500);
        assert!(!stored_hint.has_rs_files_in_out_dir);
        assert!(!stored_hint.poisoned);

        // Second wait_for_dep_prefix and wait_for_out_dir after completion must return immediately.
        let second = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            manager.wait_for_dep_prefix(&non_existent_dep_subdir),
        )
        .await
        .expect("second wait_for_dep_prefix hung after completion");
        assert_eq!(second, Some(SpeculativeJobOutcome::VerifiedOk));

        let by_out = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            manager.wait_for_out_dir(&canon_out),
        )
        .await
        .expect("wait_for_out_dir hung after completion");
        assert_eq!(by_out, Some(SpeculativeJobOutcome::VerifiedOk));

        // Unrelated path returns None immediately.
        assert_eq!(
            manager.wait_for_dep_prefix(&dir.path().join("unrelated/lib")).await,
            None
        );

        // Cancelling a verified build must NOT delete Cargo's output file.
        manager.cancel_build("b-dep-1");
        assert!(pkg_dir.join("output").exists());
        assert!(!manager.has_active_job(&canon_out));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn speculative_manager_directive_mismatch_invalidates_poisons_and_retains_retry_flag() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("target/debug/build/foo-mismatch");
        let out_dir = pkg_dir.join("out");
        let tmp_parent = dir.path().join("tmp");
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::create_dir_all(&tmp_parent).unwrap();
        std::fs::write(pkg_dir.join("output"), b"cargo:rustc-cfg=predicted\n").unwrap();
        std::fs::write(pkg_dir.join("root-output"), b"/tmp/out").unwrap();
        std::fs::write(pkg_dir.join("invoked.timestamp"), b"1").unwrap();

        let resp = InternalRunObservedResponse {
            exit_code: 0,
            stdout: b"cargo:rustc-cfg=actual_different\n".to_vec(),
            stderr: b"real stderr line\n".to_vec(),
            duration_ms: 3_000,
            has_rs_files_in_out_dir: false,
            observer_error: None,
        };
        let resp_json_path = dir.path().join("mismatch_resp.json");
        std::fs::write(&resp_json_path, serde_json::to_vec(&resp).unwrap()).unwrap();

        let helper = dir.path().join("mock-mismatch-helper.sh");
        write_executable_script(
            &helper,
            &format!("#!/bin/sh\ncp \"{}\" \"$3\"\n", resp_json_path.display()),
        );

        let canon_out = canonicalize_clean(&out_dir).unwrap();
        let db_path = dir.path().join("local_ac_mismatch.db");
        let local_ac = Arc::new(LocalActionCache::open(&db_path, 64, 1024 * 1024).unwrap());
        let manager = Arc::new(SpeculativeBuildScriptManager::new());

        manager
            .start_job(
                "b-mismatch-1".to_string(),
                canon_out.clone(),
                "hk-mismatch".to_string(),
                vec!["cargo:rustc-cfg=predicted".to_string()],
                helper,
                dummy_request(dir.path().to_path_buf(), out_dir.clone(), tmp_parent),
                Some(Arc::clone(&local_ac)),
            )
            .unwrap();

        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            manager.wait_for_out_dir(&canon_out),
        )
        .await
        .expect("wait_for_out_dir timed out")
        .unwrap();
        match outcome {
            SpeculativeJobOutcome::DirectiveMismatch {
                reason,
                real_stderr,
            } => {
                assert!(reason.contains("predicted"));
                assert_eq!(real_stderr, b"real stderr line\n");
            }
            other => panic!("expected DirectiveMismatch, got {other:?}"),
        }

        assert!(!pkg_dir.join("output").exists());
        assert!(!pkg_dir.join("root-output").exists());
        assert!(!pkg_dir.join("invoked.timestamp").exists());

        let poisoned_hint = local_ac.get_build_script_hint("hk-mismatch").unwrap().unwrap();
        assert!(poisoned_hint.poisoned);

        // cancel_build (e.g., triggered by HoldBuildLease EOF) must NOT clear mismatch_retry_builds.
        manager.cancel_build("b-mismatch-1");
        assert!(manager.take_mismatch_retry_needed("b-mismatch-1"));
        assert!(!manager.take_mismatch_retry_needed("b-mismatch-1"));
    }

    #[test]
    fn internal_run_observed_request_publish_context_roundtrip_and_default_none() {
        let dir = tempfile::tempdir().unwrap();
        let mut req = dummy_request(
            dir.path().join("manifest"),
            dir.path().join("out"),
            dir.path().join("tmp"),
        );
        req.publish = Some(InternalRunObservedPublishContext {
            cache_epoch: "epoch-42".to_string(),
            tier1_key: Some("t1-key".to_string()),
            tier2_key: Some("t2-key".to_string()),
            meta: crate::stub::BuildScriptStubMetadata {
                barrier_only: false,
                real_sibling_filename: "build_script_build-abc.shardc-real".to_string(),
                original_real_abs_path: "/tmp/build_script_build-abc.shardc-real".to_string(),
                real_binary_digest: "11".repeat(32),
                build_script_compile_digest: "22".repeat(32),
                package_sha256: "33".repeat(32),
                crate_name: "tikv-jemalloc-sys".to_string(),
                crate_version: "0.6.0+5.3.0-patched".to_string(),
                rustc_release: "1.86.0".to_string(),
                rustc_commit_hash: "05f9846f893b09a1be1fc8560e33fc3c815cfecb".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                host_target_profile_dir: "/tmp/target/debug".to_string(),
                rustc_sysroot: Some("/tmp/sysroot".to_string()),
            },
            self_exe: dir.path().join("shardc"),
            data_dir: dir.path().join("data"),
            coordinator_url: "https://coord.example.invalid".to_string(),
            staging_dir: dir.path().join("staging"),
            async_publish: true,
            local_ac_enabled: false,
        });

        let encoded = serde_json::to_vec(&req).unwrap();
        let decoded: InternalRunObservedRequest = serde_json::from_slice(&encoded).unwrap();
        let pub_ctx = decoded.publish.expect("publish context should roundtrip");
        assert_eq!(pub_ctx.cache_epoch, "epoch-42");
        assert_eq!(pub_ctx.tier1_key.as_deref(), Some("t1-key"));
        assert_eq!(pub_ctx.tier2_key.as_deref(), Some("t2-key"));
        assert_eq!(pub_ctx.meta.crate_name, "tikv-jemalloc-sys");
        assert_eq!(pub_ctx.coordinator_url, "https://coord.example.invalid");
        assert!(pub_ctx.async_publish);
        assert!(!pub_ctx.local_ac_enabled);

        // Backward compatibility: JSON without `publish` deserializes with `publish: None`.
        let mut raw_val: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        raw_val.as_object_mut().unwrap().remove("publish");
        let legacy_decoded: InternalRunObservedRequest =
            serde_json::from_value(raw_val).unwrap();
        assert!(legacy_decoded.publish.is_none());

        // Also verify `local_ac_enabled` defaults to `true` when omitted inside `publish`.
        let mut val_with_pub: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        val_with_pub["publish"]
            .as_object_mut()
            .unwrap()
            .remove("local_ac_enabled");
        let default_local_ac: InternalRunObservedRequest =
            serde_json::from_value(val_with_pub).unwrap();
        assert!(default_local_ac.publish.unwrap().local_ac_enabled);
    }
}
