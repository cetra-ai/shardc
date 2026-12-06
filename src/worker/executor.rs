use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use walkdir::WalkDir;

use crate::proto::{
    ActionResult, CANONICAL_PREFIX, EnvVar, InlineBlob, MAX_INLINE_OUTPUT_FILE_BYTES,
    MAX_INLINE_OUTPUT_TOTAL_BYTES, OutputFile,
};
use crate::worker::sandbox::MaterializedSandbox;

const RSP_ARG_THRESHOLD_BYTES: usize = 128 * 1024;

#[async_trait::async_trait]
pub trait OutputUploader: Send + Sync {
    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()>;

    async fn upload_blobs(&self, blobs: Vec<(String, Vec<u8>)>) -> anyhow::Result<()> {
        for (digest, data) in blobs {
            self.upload_blob(&digest, data).await?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum ExecutionOutcome {
    Completed {
        result: ActionResult,
        inline_outputs: Vec<InlineBlob>,
    },
    ExecutionError(String),
}

pub struct ExecutionContext {
    pub job_id: String,
    pub rustc_bin: PathBuf,
    pub sandbox: MaterializedSandbox,
    pub normalized_args: Vec<String>,
    pub normalized_env: Vec<EnvVar>,
    pub timeout: Duration,
    pub jobserver_fifo: Option<PathBuf>,
}

#[async_trait::async_trait]
pub trait Executor: Send + Sync {
    async fn execute(
        &self,
        ctx: ExecutionContext,
        cancel: tokio::sync::oneshot::Receiver<()>,
        cas_uploader: Arc<dyn OutputUploader>,
    ) -> ExecutionOutcome;
}

pub struct LocalProcessExecutor;

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn split_line_and_ending(line: &[u8]) -> (&[u8], &[u8]) {
    if let Some(without_lf) = line.strip_suffix(b"\n") {
        if let Some(without_crlf) = without_lf.strip_suffix(b"\r") {
            (without_crlf, b"\r\n")
        } else {
            (without_lf, b"\n")
        }
    } else {
        (line, b"")
    }
}

fn normalize_json_value(val: &mut serde_json::Value, sandbox_root_str: &str) {
    match val {
        serde_json::Value::String(s) => {
            if s.contains(sandbox_root_str) {
                *s = s.replace(sandbox_root_str, CANONICAL_PREFIX);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                normalize_json_value(item, sandbox_root_str);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                normalize_json_value(v, sandbox_root_str);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

pub(crate) fn normalize_worker_stderr(stderr_raw: &[u8], sandbox_root_str: &str) -> Vec<u8> {
    if sandbox_root_str.is_empty() {
        return stderr_raw.to_vec();
    }

    let mut out = Vec::with_capacity(stderr_raw.len());
    for line in stderr_raw.split_inclusive(|&b| b == b'\n') {
        let (body, ending) = split_line_and_ending(line);
        let trimmed = body.trim_ascii();
        if trimmed.starts_with(b"{")
            && let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(trimmed)
        {
            normalize_json_value(&mut val, sandbox_root_str);
            if let Ok(serialized) = serde_json::to_vec(&val) {
                out.extend_from_slice(&serialized);
                out.extend_from_slice(ending);
                continue;
            }
        }
        let replaced = replace_bytes(
            body,
            sandbox_root_str.as_bytes(),
            CANONICAL_PREFIX.as_bytes(),
        );
        out.extend_from_slice(&replaced);
        out.extend_from_slice(ending);
    }
    out
}

async fn recv_cancel(cancel: tokio::sync::oneshot::Receiver<()>) {
    if cancel.await.is_err() {
        std::future::pending::<()>().await;
    }
}

struct ProcessGroupGuard {
    pid: Option<u32>,
    stdout_abort: Option<tokio::task::AbortHandle>,
    stderr_abort: Option<tokio::task::AbortHandle>,
}

impl ProcessGroupGuard {
    fn new(
        pid: Option<u32>,
        stdout_abort: tokio::task::AbortHandle,
        stderr_abort: tokio::task::AbortHandle,
    ) -> Self {
        Self {
            pid,
            stdout_abort: Some(stdout_abort),
            stderr_abort: Some(stderr_abort),
        }
    }

    fn disarm_process(&mut self) {
        self.pid = None;
    }

    fn disarm_readers(&mut self) {
        self.stdout_abort = None;
        self.stderr_abort = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
        if let Some(h) = self.stdout_abort.take() {
            h.abort();
        }
        if let Some(h) = self.stderr_abort.take() {
            h.abort();
        }
    }
}

#[async_trait::async_trait]
impl Executor for LocalProcessExecutor {
    async fn execute(
        &self,
        ctx: ExecutionContext,
        mut cancel: tokio::sync::oneshot::Receiver<()>,
        cas_uploader: Arc<dyn OutputUploader>,
    ) -> ExecutionOutcome {
        let Some(sandbox_root_str) = ctx.sandbox.job_dir.to_str() else {
            return ExecutionOutcome::ExecutionError(
                "sandbox job_dir is not valid UTF-8".to_string(),
            );
        };

        if matches!(cancel.try_recv(), Ok(())) {
            return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
        }

        let expanded_args: Vec<String> = ctx
            .normalized_args
            .iter()
            .map(|arg| arg.replace(CANONICAL_PREFIX, sandbox_root_str))
            .collect();

        let mut final_args = Vec::with_capacity(expanded_args.len() + 2);
        final_args.push("--remap-path-prefix".to_string());
        final_args.push(format!("{sandbox_root_str}={CANONICAL_PREFIX}"));
        final_args.extend(expanded_args);

        let total_arg_bytes: usize = final_args.iter().map(String::len).sum();
        let spawn_args = if total_arg_bytes > RSP_ARG_THRESHOLD_BYTES
            && final_args
                .iter()
                .all(|arg| !arg.contains('\n') && !arg.contains('\r'))
        {
            let rsp_path = ctx.sandbox.job_dir.join("args.rsp");
            let rsp_body = final_args.join("\n");
            if let Err(e) = tokio::fs::write(&rsp_path, rsp_body).await {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed to write args.rsp {}: {e}",
                    rsp_path.display()
                ));
            }
            vec![format!("@{}", rsp_path.display())]
        } else {
            final_args
        };

        let mut cmd = tokio::process::Command::new(&ctx.rustc_bin);
        cmd.args(&spawn_args)
            .env_clear()
            .current_dir(&ctx.sandbox.src_dir);
        for env in &ctx.normalized_env {
            cmd.env(&env.key, env.value.replace(CANONICAL_PREFIX, sandbox_root_str));
        }
        cmd.env("TMPDIR", &ctx.sandbox.tmp_dir)
            .env("PATH", "/usr/bin:/bin")
            .env_remove("MAKEFLAGS")
            .env_remove("MFLAGS")
            .env_remove("CARGO_MAKEFLAGS");
        if let Some(fifo) = &ctx.jobserver_fifo {
            let mut makeflags = std::ffi::OsString::from("--jobserver-auth=fifo:");
            makeflags.push(fifo);
            cmd.env("CARGO_MAKEFLAGS", makeflags);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed to spawn {}: {e}",
                    ctx.rustc_bin.display()
                ));
            }
        };

        let pid = child.id();
        let mut stdout_pipe = child.stdout.take().expect("stdout piped");
        let mut stderr_pipe = child.stderr.take().expect("stderr piped");

        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            stdout_pipe.read_to_end(&mut buf).await.map(|_| buf)
        });
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            stderr_pipe.read_to_end(&mut buf).await.map(|_| buf)
        });
        let mut pg_guard = ProcessGroupGuard::new(
            pid,
            stdout_task.abort_handle(),
            stderr_task.abort_handle(),
        );

        enum WaitBranch {
            Exited(std::io::Result<std::process::ExitStatus>),
            TimedOut,
            Cancelled,
        }

        let sleep = tokio::time::sleep(ctx.timeout);
        tokio::pin!(sleep);
        let cancel_fut = recv_cancel(cancel);
        tokio::pin!(cancel_fut);

        let wait_branch = tokio::select! {
            biased;
            _ = &mut cancel_fut => WaitBranch::Cancelled,
            _ = &mut sleep => WaitBranch::TimedOut,
            res = child.wait() => WaitBranch::Exited(res),
        };

        let status = match wait_branch {
            WaitBranch::TimedOut => {
                if let Some(pid) = pid {
                    unsafe {
                        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                    }
                }
                let _ = child.wait().await;
                pg_guard.disarm_process();
                return ExecutionOutcome::ExecutionError(format!(
                    "job {} timed out after {:?}",
                    ctx.job_id, ctx.timeout
                ));
            }
            WaitBranch::Cancelled => {
                if let Some(pid) = pid {
                    unsafe {
                        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                    }
                }
                let _ = child.wait().await;
                pg_guard.disarm_process();
                return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
            }
            WaitBranch::Exited(Err(e)) => {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed waiting on child process: {e}"
                ));
            }
            WaitBranch::Exited(Ok(status)) => {
                pg_guard.disarm_process();
                status
            }
        };

        let stdout_res = tokio::select! {
            biased;
            _ = &mut cancel_fut => {
                return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
            }
            _ = &mut sleep => {
                return ExecutionOutcome::ExecutionError(format!(
                    "job {} timed out after {:?}",
                    ctx.job_id, ctx.timeout
                ));
            }
            res = stdout_task => res,
        };
        let stdout = match stdout_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => {
                return ExecutionOutcome::ExecutionError(format!("failed reading stdout: {e}"));
            }
            Err(e) => {
                return ExecutionOutcome::ExecutionError(format!("stdout reader failed: {e}"));
            }
        };

        let stderr_res = tokio::select! {
            biased;
            _ = &mut cancel_fut => {
                return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
            }
            _ = &mut sleep => {
                return ExecutionOutcome::ExecutionError(format!(
                    "job {} timed out after {:?}",
                    ctx.job_id, ctx.timeout
                ));
            }
            res = stderr_task => res,
        };
        pg_guard.disarm_readers();
        let stderr_raw = match stderr_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => {
                return ExecutionOutcome::ExecutionError(format!("failed reading stderr: {e}"));
            }
            Err(e) => {
                return ExecutionOutcome::ExecutionError(format!("stderr reader failed: {e}"));
            }
        };

        let Some(exit_code) = status.code() else {
            return ExecutionOutcome::ExecutionError(
                "child process terminated by signal".to_string(),
            );
        };

        let stderr = normalize_worker_stderr(&stderr_raw, sandbox_root_str);

        if exit_code != 0 {
            return ExecutionOutcome::Completed {
                result: ActionResult {
                    exit_code,
                    stdout,
                    stderr,
                    outputs: Vec::new(),
                },
                inline_outputs: Vec::new(),
            };
        }

        let mut emitted: Vec<(String, PathBuf, bool)> = Vec::new();
        for entry in WalkDir::new(&ctx.sandbox.emit_dir).follow_links(false) {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed walking emit_dir: {e}"
                    ));
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = match entry.path().strip_prefix(&ctx.sandbox.emit_dir) {
                Ok(r) => r,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed computing output rel_path: {e}"
                    ));
                }
            };
            let Some(rel_str) = rel.to_str() else {
                return ExecutionOutcome::ExecutionError(
                    "non-UTF8 output path in emit_dir".to_string(),
                );
            };
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed reading output metadata for {}: {e}",
                        entry.path().display()
                    ));
                }
            };
            let is_executable = (meta.permissions().mode() & 0o111) != 0;
            emitted.push((rel_str.to_string(), entry.path().to_path_buf(), is_executable));
        }
        emitted.sort_by(|a, b| a.0.cmp(&b.0));

        let escaped_sandbox = sandbox_root_str.replace(' ', "\\ ");
        let mut seen_digests = HashSet::new();
        let mut inline_outputs: Vec<InlineBlob> = Vec::new();
        let mut inline_total_bytes = 0usize;
        let mut to_upload: Vec<(String, Vec<u8>)> = Vec::with_capacity(emitted.len());
        let mut outputs = Vec::with_capacity(emitted.len());
        for (rel_path, full_path, is_executable) in emitted {
            let mut data = match tokio::fs::read(&full_path).await {
                Ok(d) => d,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed reading output {}: {e}",
                        full_path.display()
                    ));
                }
            };

            if rel_path.ends_with(".d") {
                data = replace_bytes(
                    &data,
                    escaped_sandbox.as_bytes(),
                    CANONICAL_PREFIX.as_bytes(),
                );
                data = replace_bytes(
                    &data,
                    sandbox_root_str.as_bytes(),
                    CANONICAL_PREFIX.as_bytes(),
                );
            }

            let digest = blake3::hash(&data).to_hex().to_string();
            let size_bytes = data.len() as u64;
            if seen_digests.insert(digest.clone()) {
                if data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES
                    && inline_total_bytes.saturating_add(data.len()) <= MAX_INLINE_OUTPUT_TOTAL_BYTES
                {
                    inline_total_bytes += data.len();
                    inline_outputs.push(InlineBlob {
                        digest: digest.clone(),
                        data,
                    });
                } else {
                    to_upload.push((digest.clone(), data));
                }
            }

            outputs.push(OutputFile {
                rel_path,
                digest,
                size_bytes,
                is_executable,
            });
        }

        if !to_upload.is_empty() {
            let upload_res = tokio::select! {
                biased;
                _ = &mut cancel_fut => {
                    return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                }
                _ = &mut sleep => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "job {} timed out after {:?}",
                        ctx.job_id, ctx.timeout
                    ));
                }
                res = cas_uploader.upload_blobs(to_upload) => res,
            };
            if let Err(e) = upload_res {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed uploading output blobs: {e}"
                ));
            }
        }

        ExecutionOutcome::Completed {
            result: ActionResult {
                exit_code: 0,
                stdout,
                stderr,
                outputs,
            },
            inline_outputs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Instant;
    use tempfile::TempDir;

    use crate::proto::{InputFile, InputKind};
    use crate::worker::sandbox::SandboxManager;
    use crate::worker::toolchain::discover_toolchains;

    #[derive(Default)]
    struct MockUploader {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl OutputUploader for MockUploader {
        async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
            self.blobs
                .lock()
                .unwrap()
                .insert(digest.to_string(), data);
            Ok(())
        }
    }

    #[tokio::test]
    async fn executor_compiles_real_rlib_and_normalizes_paths() {
        let toolchains = discover_toolchains();
        let tc = toolchains
            .into_iter()
            .next()
            .expect("at least one local rustc toolchain required");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        // 1. Successful rlib + dep-info compilation
        let valid_src = b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n";
        let valid_digest = mgr
            .cas
            .put_bytes(None, false, valid_src, Duration::from_secs(30))
            .unwrap();
        let sb_ok = mgr
            .materialize(
                "job_ok",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: valid_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let ok_sandbox_str = sb_ok.job_dir.to_string_lossy().to_string();

        let uploader = Arc::new(MockUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let outcome = LocalProcessExecutor
            .execute(
                ExecutionContext {
                    job_id: "job_ok".to_string(),
                    rustc_bin: tc.rustc_bin.clone(),
                    sandbox: sb_ok,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "demo_lib".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                        "--emit=dep-info,link".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
            } => (result, inline_outputs),
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res.exit_code, 0);
        assert!(
            res.outputs.iter().any(|o| o.rel_path.ends_with(".rlib")),
            "expected .rlib output, got {:?}",
            res.outputs
        );
        let d_out = res
            .outputs
            .iter()
            .find(|o| o.rel_path.ends_with(".d"))
            .expect("expected .d output");
        let d_bytes = inline_outputs
            .iter()
            .find(|b| b.digest == d_out.digest)
            .map(|b| b.data.clone())
            .or_else(|| uploader.blobs.lock().unwrap().get(&d_out.digest).cloned())
            .expect("inlined or uploaded .d bytes");
        let d_text = String::from_utf8(d_bytes).unwrap();
        assert!(
            d_text.contains("/__many_rusts__/src/lib.rs"),
            ".d must contain canonical path, got:\n{d_text}"
        );
        assert!(
            !d_text.contains(&ok_sandbox_str),
            ".d must not leak sandbox root {ok_sandbox_str}, got:\n{d_text}"
        );

        // 2. Compile error returns Completed(exit_code != 0) with empty outputs and normalized stderr
        let bad_src = b"pub fn broken() -> i32 { \"not_an_int\" }\n";
        let bad_digest = mgr
            .cas
            .put_bytes(None, false, bad_src, Duration::from_secs(30))
            .unwrap();
        let sb_err = mgr
            .materialize(
                "job_err",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: bad_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let err_sandbox_str = sb_err.job_dir.to_string_lossy().to_string();

        let err_uploader = Arc::new(MockUploader::default());
        let (_cancel_tx2, cancel_rx2) = tokio::sync::oneshot::channel();
        let err_outcome = LocalProcessExecutor
            .execute(
                ExecutionContext {
                    job_id: "job_err".to_string(),
                    rustc_bin: tc.rustc_bin,
                    sandbox: sb_err,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "broken_lib".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                        "--emit=dep-info,link".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                },
                cancel_rx2,
                err_uploader.clone(),
            )
            .await;

        let (err_res, _) = match err_outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
            } => (result, inline_outputs),
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_ne!(err_res.exit_code, 0);
        assert!(err_res.outputs.is_empty());
        assert!(err_uploader.blobs.lock().unwrap().is_empty());
        let stderr_str = String::from_utf8_lossy(&err_res.stderr);
        assert!(
            stderr_str.contains("/__many_rusts__/src/lib.rs"),
            "stderr must contain canonical path, got:\n{stderr_str}"
        );
        assert!(
            !stderr_str.contains(&err_sandbox_str),
            "stderr must not leak sandbox root, got:\n{stderr_str}"
        );
    }

    #[tokio::test]
    async fn executor_timeout_returns_execution_error_and_kills_process() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("slow.sh");
        std::fs::write(&script_path, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_timeout", &[]).unwrap();
        let uploader = Arc::new(MockUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();

        let started = Instant::now();
        let outcome = LocalProcessExecutor
            .execute(
                ExecutionContext {
                    job_id: "job_timeout".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb,
                    normalized_args: Vec::new(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_millis(150),
                    jobserver_fifo: None,
                },
                cancel_rx,
                uploader,
            )
            .await;

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "timeout kill took too long: {elapsed:?}"
        );
        assert!(
            matches!(outcome, ExecutionOutcome::ExecutionError(ref msg) if msg.contains("timed out")),
            "expected ExecutionError(timed out), got {outcome:?}"
        );
    }

    #[tokio::test]
    async fn executor_injects_jobserver_makeflags() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("print_env.sh");
        std::fs::write(
            &script_path,
            "#!/bin/sh\nprintf 'CARGO_MAKEFLAGS=%s\\nMAKEFLAGS=%s\\nMFLAGS=%s\\n' \"${CARGO_MAKEFLAGS:-unset}\" \"${MAKEFLAGS:-unset}\" \"${MFLAGS:-unset}\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_makeflags", &[]).unwrap();
        let uploader = Arc::new(MockUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let fifo_path = dir.path().join("worker-epoch-0.fifo");

        let outcome = LocalProcessExecutor
            .execute(
                ExecutionContext {
                    job_id: "job_makeflags".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb,
                    normalized_args: Vec::new(),
                    normalized_env: vec![
                        EnvVar {
                            key: "MAKEFLAGS".to_string(),
                            value: "-j99".to_string(),
                        },
                        EnvVar {
                            key: "MFLAGS".to_string(),
                            value: "-j99".to_string(),
                        },
                        EnvVar {
                            key: "CARGO_MAKEFLAGS".to_string(),
                            value: "--jobserver-auth=3,4".to_string(),
                        },
                    ],
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: Some(fifo_path.clone()),
                },
                cancel_rx,
                uploader,
            )
            .await;

        let (res, _) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs: _,
            } => (result, ()),
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res.exit_code, 0);
        let stdout = String::from_utf8(res.stdout).unwrap();
        assert_eq!(
            stdout,
            format!(
                "CARGO_MAKEFLAGS=--jobserver-auth=fifo:{}\nMAKEFLAGS=unset\nMFLAGS=unset\n",
                fifo_path.display()
            )
        );
    }

    #[test]
    fn executor_normalize_worker_stderr_handles_json_and_plain() {
        let sandbox_root = "/var/tmp/many-rusts/work/job-42";
        let json_diag = serde_json::json!({
            "$message_type": "diagnostic",
            "message": format!("error in {sandbox_root}/src/lib.rs"),
            "spans": [
                {"file_name": format!("{sandbox_root}/src/lib.rs"), "line_start": 3}
            ],
            "children": [
                {
                    "message": format!("see {sandbox_root}/out/gen.rs"),
                    "spans": [{"file_name": format!("{sandbox_root}/deps/0/libfoo.rlib")}]
                }
            ],
            "rendered": format!("error: bad\n --> {sandbox_root}/src/lib.rs:3:1\n")
        });

        let mut raw = serde_json::to_vec(&json_diag).unwrap();
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(
            format!("plain note: {sandbox_root}/emit/libdemo.rlib\n").as_bytes(),
        );
        raw.extend_from_slice(format!("tail {sandbox_root}/src/main.rs").as_bytes());

        let normalized = normalize_worker_stderr(&raw, sandbox_root);
        let text = String::from_utf8(normalized).unwrap();
        assert!(!text.contains(sandbox_root));

        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with("\r\n"));
        assert!(lines[1].ends_with('\n') && !lines[1].ends_with("\r\n"));
        assert!(!lines[2].ends_with('\n'));

        let parsed: serde_json::Value = serde_json::from_str(lines[0].trim_end()).unwrap();
        assert_eq!(
            parsed["spans"][0]["file_name"].as_str(),
            Some("/__many_rusts__/src/lib.rs")
        );
        assert_eq!(
            parsed["children"][0]["message"].as_str(),
            Some("see /__many_rusts__/out/gen.rs")
        );
        assert_eq!(
            parsed["children"][0]["spans"][0]["file_name"].as_str(),
            Some("/__many_rusts__/deps/0/libfoo.rlib")
        );
        assert!(
            parsed["rendered"]
                .as_str()
                .unwrap()
                .contains("/__many_rusts__/src/lib.rs:3:1")
        );
        assert_eq!(lines[1], "plain note: /__many_rusts__/emit/libdemo.rlib\n");
        assert_eq!(lines[2], "tail /__many_rusts__/src/main.rs");
    }

    type UploadedBatch = Vec<(String, Vec<u8>)>;

    #[derive(Default)]
    struct BatchTrackingUploader {
        batches: Mutex<Vec<UploadedBatch>>,
    }

    #[async_trait::async_trait]
    impl OutputUploader for BatchTrackingUploader {
        async fn upload_blob(&self, _digest: &str, _data: Vec<u8>) -> anyhow::Result<()> {
            panic!("LocalProcessExecutor should call upload_blobs instead of upload_blob");
        }

        async fn upload_blobs(&self, blobs: Vec<(String, Vec<u8>)>) -> anyhow::Result<()> {
            self.batches.lock().unwrap().push(blobs);
            Ok(())
        }
    }

    #[tokio::test]
    async fn executor_batches_and_deduplicates_output_uploads() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("fake-rustc.sh");
        std::fs::write(
            &script_path,
            "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\ndd if=/dev/zero bs=1024 count=300 of=\"$out_dir/a.rlib\" 2>/dev/null\ndd if=/dev/zero bs=1024 count=300 of=\"$out_dir/b.rlib\" 2>/dev/null\nprintf 'dep: %s/src/lib.rs\\n' \"$(dirname \"$out_dir\")\" > \"$out_dir/c.d\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_batch_dedup", &[]).unwrap();
        let emit_arg = sb.emit_dir.to_string_lossy().into_owned();
        let uploader = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();

        let outcome = LocalProcessExecutor
            .execute(
                ExecutionContext {
                    job_id: "job_batch_dedup".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb,
                    normalized_args: vec![emit_arg],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
            } => (result, inline_outputs),
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.outputs.len(), 3);

        let batches = uploader.batches.lock().unwrap();
        assert_eq!(batches.len(), 1, "expected exactly one batched upload_blobs call");
        assert_eq!(batches[0].len(), 1, "expected deduplicated large blobs (a/b share digest)");

        let expected_dup_digest = blake3::hash(&vec![0u8; 300 * 1024]).to_hex().to_string();
        let expected_d_digest = blake3::hash(b"dep: /__many_rusts__/src/lib.rs\n")
            .to_hex()
            .to_string();
        assert_eq!(batches[0][0].0, expected_dup_digest);
        assert_eq!(inline_outputs.len(), 1);
        assert_eq!(inline_outputs[0].digest, expected_d_digest);
        assert_eq!(inline_outputs[0].data, b"dep: /__many_rusts__/src/lib.rs\n");
    }

    #[tokio::test]
    async fn executor_inlines_small_outputs_and_uploads_large_only() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        // 1. When all outputs fit inline, upload_blobs is NOT called at all.
        let small_script = dir.path().join("small-rustc.sh");
        std::fs::write(
            &small_script,
            "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\nprintf 'small-rlib' > \"$out_dir/lib.rlib\"\nprintf 'small-rmeta' > \"$out_dir/lib.rmeta\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&small_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb_small = mgr.materialize("job_small_only", &[]).unwrap();
        let emit_small = sb_small.emit_dir.to_string_lossy().into_owned();
        let uploader_small = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx1, cancel_rx1) = tokio::sync::oneshot::channel();
        let out_small = LocalProcessExecutor
            .execute(
                ExecutionContext {
                    job_id: "job_small_only".to_string(),
                    rustc_bin: small_script,
                    sandbox: sb_small,
                    normalized_args: vec![emit_small],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                },
                cancel_rx1,
                uploader_small.clone(),
            )
            .await;
        let (res_small, inlines_small) = match out_small {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
            } => (result, inline_outputs),
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res_small.outputs.len(), 2);
        assert_eq!(inlines_small.len(), 2);
        assert!(
            uploader_small.batches.lock().unwrap().is_empty(),
            "upload_blobs must not be called when all outputs fit inline"
        );

        // 2. When total small outputs exceed MAX_INLINE_OUTPUT_TOTAL_BYTES, overflow goes to upload_blobs.
        let mixed_script = dir.path().join("mixed-rustc.sh");
        std::fs::write(
            &mixed_script,
            "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\nfor i in 1 2 3 4 5; do dd if=/dev/zero bs=1024 count=250 of=\"$out_dir/part_$i.rlib\" 2>/dev/null; printf \"$i\" >> \"$out_dir/part_$i.rlib\"; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&mixed_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb_mixed = mgr.materialize("job_mixed", &[]).unwrap();
        let emit_mixed = sb_mixed.emit_dir.to_string_lossy().into_owned();
        let uploader_mixed = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx2, cancel_rx2) = tokio::sync::oneshot::channel();
        let out_mixed = LocalProcessExecutor
            .execute(
                ExecutionContext {
                    job_id: "job_mixed".to_string(),
                    rustc_bin: mixed_script,
                    sandbox: sb_mixed,
                    normalized_args: vec![emit_mixed],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                },
                cancel_rx2,
                uploader_mixed.clone(),
            )
            .await;
        let (res_mixed, inlines_mixed) = match out_mixed {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
            } => (result, inline_outputs),
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res_mixed.outputs.len(), 5);
        // Each file is 250 KiB + 1 byte <= 256 KiB; 4 fit in 1 MiB (1000 KiB + 4 <= 1024 KiB), 5th overflows.
        assert_eq!(inlines_mixed.len(), 4);
        let batches = uploader_mixed.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 1);
    }
}
