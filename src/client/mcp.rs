use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::client::doctor::{DoctorOptions, collect_doctor_report};
use crate::client::wrap::collect_status_report;

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const MCP_MAX_LINE_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MCP_MAX_STREAM_BYTES: usize = 65_536; // 64 KiB
pub const MCP_MAX_TIMEOUT_SECS: u64 = 1_800;

const MCP_MAX_CARGO_ARGS: usize = 128;
const MCP_MAX_CARGO_ARG_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub struct McpServerOptions {
    pub default_cwd: Option<PathBuf>,
    pub default_timeout_secs: u64,
    pub tls_ca_cert: Option<PathBuf>,
    pub auth_token_file: Option<PathBuf>,
    pub startup_cwd: PathBuf,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct McpCargoResultJson {
    pub ok: bool,
    pub timed_out: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub cwd: String,
    pub command: Vec<String>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_total_bytes: u64,
    pub stderr_total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
struct ResolvedMcpContext {
    config_path: Option<PathBuf>,
    tls_ca_cert: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
    default_cwd: Option<PathBuf>,
    startup_cwd: PathBuf,
    default_timeout_secs: u64,
}

impl ResolvedMcpContext {
    fn from_options(cli_config_path: Option<&Path>, opts: McpServerOptions) -> Self {
        let startup_cwd = if opts.startup_cwd.is_relative() {
            std::env::current_dir()
                .map(|cwd| resolve_against(&cwd, &opts.startup_cwd))
                .unwrap_or_else(|_| opts.startup_cwd.clone())
        } else {
            crate::client::classify::lexical_normalize(&opts.startup_cwd)
        };

        let config_path = cli_config_path
            .map(|p| resolve_against(&startup_cwd, p))
            .or_else(|| {
                std::env::var_os("SHARDC_CONFIG")
                    .filter(|v| !v.is_empty())
                    .map(|v| resolve_against(&startup_cwd, Path::new(&v)))
            });

        let tls_ca_cert = opts
            .tls_ca_cert
            .as_deref()
            .map(|p| resolve_against(&startup_cwd, p));
        let auth_token_file = opts
            .auth_token_file
            .as_deref()
            .map(|p| resolve_against(&startup_cwd, p));
        let default_cwd = opts
            .default_cwd
            .as_deref()
            .map(|p| resolve_against(&startup_cwd, p));

        Self {
            config_path,
            tls_ca_cert,
            auth_token_file,
            default_cwd,
            startup_cwd,
            default_timeout_secs: opts.default_timeout_secs.clamp(1, MCP_MAX_TIMEOUT_SECS),
        }
    }
}

fn resolve_against(base: &Path, path: &Path) -> PathBuf {
    let joined = if path.is_relative() {
        base.join(path)
    } else {
        path.to_path_buf()
    };
    crate::client::classify::lexical_normalize(&joined)
}

#[derive(Debug, serde::Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyToolArgs {}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DoctorToolArgs {
    #[serde(default)]
    dir: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CargoToolArgs {
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

async fn read_bounded_line<R>(reader: &mut R, max_bytes: usize) -> std::io::Result<BoundedLine>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    let mut too_long = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if too_long {
                return Ok(BoundedLine::TooLong);
            }
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !too_long {
                if buf.len() + nl_pos > max_bytes {
                    too_long = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&available[..nl_pos]);
                }
            }
            reader.consume(nl_pos + 1);
            if too_long {
                return Ok(BoundedLine::TooLong);
            }
            if buf.ends_with(b"\r") {
                buf.pop();
            }
            return Ok(BoundedLine::Line(buf));
        }

        let chunk_len = available.len();
        if !too_long {
            if buf.len() + chunk_len > max_bytes {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(chunk_len);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CappedStreamOutput {
    text: String,
    truncated: bool,
    total_bytes: u64,
}

async fn read_capped_stream<R>(
    mut reader: R,
    max_bytes: usize,
) -> std::io::Result<CappedStreamOutput>
where
    R: AsyncRead + Unpin,
{
    let mut captured = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut buf = [0u8; 8192];

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if captured.len() < max_bytes {
            let take = (max_bytes - captured.len()).min(n);
            captured.extend_from_slice(&buf[..take]);
        }
    }

    let mut text = String::from_utf8_lossy(&captured).into_owned();
    let lossy_exceeded = text.len() > max_bytes;
    if lossy_exceeded {
        text.truncate(text.floor_char_boundary(max_bytes));
    }
    let truncated = total_bytes > max_bytes as u64 || lossy_exceeded;

    Ok(CappedStreamOutput {
        text,
        truncated,
        total_bytes,
    })
}

pub fn validate_mcp_cargo_args(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("cargo args must not be empty".to_string());
    }
    if args.len() > MCP_MAX_CARGO_ARGS {
        return Err(format!(
            "too many cargo arguments ({} > max {MCP_MAX_CARGO_ARGS})",
            args.len()
        ));
    }
    for arg in args {
        if arg.len() > MCP_MAX_CARGO_ARG_BYTES {
            return Err(format!(
                "cargo argument exceeds {MCP_MAX_CARGO_ARG_BYTES} bytes"
            ));
        }
        if arg.contains('\0') {
            return Err("cargo arguments must not contain NUL bytes".to_string());
        }
    }

    let mut idx = 0;
    if let Some(first) = args.first()
        && first.starts_with('+')
    {
        if !(2..=64).contains(&first.len())
            || !first[1..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(format!("invalid toolchain selector: {first}"));
        }
        idx = 1;
    }

    let subcommand = args
        .get(idx)
        .ok_or_else(|| "missing cargo subcommand after toolchain selector".to_string())?;
    const ALLOWED_SUBCOMMANDS: [&str; 9] = [
        "build", "b", "test", "t", "check", "c", "clippy", "bench", "doc",
    ];
    if !ALLOWED_SUBCOMMANDS.contains(&subcommand.as_str()) {
        return Err(format!(
            "cargo subcommand `{subcommand}` is not allowlisted for shardc_cargo"
        ));
    }

    for arg in &args[idx + 1..] {
        if arg == "--" {
            break;
        }
        if arg == "--config" || arg.starts_with("--config=") {
            return Err("`--config` overrides are not allowed in shardc_cargo".to_string());
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            for ch in arg[1..].chars() {
                if ch == 'Z' {
                    return Err("`-Z` unstable flags are not allowed in shardc_cargo".to_string());
                }
                if matches!(ch, 'p' | 'F' | 'j' | 'm') {
                    break;
                }
            }
        }
        if arg == "--unstable-options" {
            return Err("`--unstable-options` is not allowed in shardc_cargo".to_string());
        }
        if arg == "--rustc-wrapper" || arg.starts_with("--rustc-wrapper=") {
            return Err("`--rustc-wrapper` overrides are not allowed in shardc_cargo".to_string());
        }
        if subcommand == "doc" && arg == "--open" {
            return Err("`doc --open` is not allowed in headless shardc_cargo".to_string());
        }
    }

    Ok(())
}

pub async fn run_mcp_stdio(
    cli_config_path: Option<&Path>,
    opts: McpServerOptions,
) -> anyhow::Result<()> {
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::BufWriter::new(tokio::io::stdout());
    serve_mcp_io(stdin, stdout, cli_config_path, opts).await
}

pub async fn serve_mcp_io<R, W>(
    mut reader: R,
    mut writer: W,
    cli_config_path: Option<&Path>,
    opts: McpServerOptions,
) -> anyhow::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let ctx = ResolvedMcpContext::from_options(cli_config_path, opts);

    loop {
        let response = match read_bounded_line(&mut reader, MCP_MAX_LINE_BYTES).await? {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                Some(jsonrpc_error(Value::Null, -32600, "request line exceeds 1 MiB limit"))
            }
            BoundedLine::Line(line) => {
                if line.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                handle_jsonrpc_line(&line, &ctx).await
            }
        };

        if let Some(resp) = response {
            let mut serialized = serde_json::to_vec(&resp)?;
            serialized.push(b'\n');
            writer.write_all(&serialized).await?;
            writer.flush().await?;
        }
    }

    Ok(())
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
}

fn tool_result_json<T: serde::Serialize>(payload: &T, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(payload)
        .unwrap_or_else(|e| format!("{{\"error\":\"serialization failed: {e}\"}}"));
    json!({
        "content": [{
            "type": "text",
            "text": text,
        }],
        "isError": is_error,
    })
}

fn tools_list_payload() -> Value {
    json!({
        "tools": [
            {
                "name": "shardc_status",
                "description": "Inspect shardc coordinator reachability, active workers, cluster and burst cores, authentication/trial status, config load state, cargo PATH shim activation, and RUSTC_WRAPPER warnings.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "shardc_cargo",
                "description": "Execute allowlisted non-interactive Cargo commands (build, b, test, t, check, c, clippy, bench, doc) via `shardc cargo` in a workspace directory with bounded stdout/stderr capture and timeout cleanup.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "args": {
                            "type": "array",
                            "items": { "type": "string" },
                            "minItems": 1,
                            "description": "Allowlisted non-interactive Cargo arguments (e.g. [\"test\", \"--release\"] or [\"+nightly\", \"clippy\"])."
                        },
                        "cwd": {
                            "type": "string",
                            "description": "Optional working directory (absolute, or relative to server default_cwd/startup_cwd)."
                        },
                        "timeout_secs": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 1800,
                            "description": "Optional execution timeout in seconds (clamped to 1..=1800)."
                        }
                    },
                    "required": ["args"],
                    "additionalProperties": false
                }
            },
            {
                "name": "shardc_doctor",
                "description": "Run shardc v2 end-to-end diagnostic checks (cluster, workspace, daemon, and setup sections including cargo_shim, rustc_wrapper, config, token, toolchain, and prioritized remediations).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "dir": {
                            "type": "string",
                            "description": "Optional workspace directory to inspect (absolute, or relative to server default_cwd/startup_cwd)."
                        }
                    },
                    "additionalProperties": false
                }
            }
        ]
    })
}

async fn handle_jsonrpc_line(line: &[u8], ctx: &ResolvedMcpContext) -> Option<Value> {
    let val: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(_) => return Some(jsonrpc_error(Value::Null, -32700, "Parse error")),
    };

    let obj = match val.as_object() {
        Some(obj) => obj,
        None => return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request")),
    };

    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);

    let jsonrpc_ok = obj
        .get("jsonrpc")
        .and_then(Value::as_str)
        .is_some_and(|v| v == "2.0");
    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) if jsonrpc_ok => m,
        _ => return Some(jsonrpc_error(id, -32600, "Invalid Request")),
    };

    if !has_id {
        return None;
    }

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": {
                    "listChanged": false
                }
            },
            "serverInfo": {
                "name": "shardc",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools_list_payload()),
        "tools/call" => handle_tools_call(obj.get("params").cloned(), ctx).await,
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(res) => jsonrpc_result(id, res),
        Err((code, msg)) => jsonrpc_error(id, code, msg),
    })
}

async fn handle_tools_call(
    params: Option<Value>,
    ctx: &ResolvedMcpContext,
) -> Result<Value, (i64, String)> {
    let params_val = params.ok_or_else(|| (-32602, "missing params".to_string()))?;
    if !params_val.is_object() {
        return Err((-32602, "params must be a JSON object".to_string()));
    }
    let parsed: ToolCallParams = serde_json::from_value(params_val)
        .map_err(|e| (-32602, format!("invalid tools/call params: {e}")))?;

    let args_val = match parsed.arguments {
        None | Some(Value::Null) => Value::Object(Default::default()),
        Some(other) => other,
    };

    match parsed.name.as_str() {
        "shardc_status" => {
            let _: EmptyToolArgs = serde_json::from_value(args_val)
                .map_err(|e| (-32602, format!("invalid shardc_status arguments: {e}")))?;
            let report = collect_status_report(
                ctx.config_path.as_deref(),
                None,
                ctx.tls_ca_cert.as_deref(),
                ctx.auth_token_file.as_deref(),
            )
            .await;
            Ok(tool_result_json(&report, false))
        }
        "shardc_doctor" => {
            let doctor_args: DoctorToolArgs = serde_json::from_value(args_val)
                .map_err(|e| (-32602, format!("invalid shardc_doctor arguments: {e}")))?;
            let explicit_dir = doctor_args
                .dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let base_cwd = ctx.default_cwd.as_deref().unwrap_or(&ctx.startup_cwd);
            let (dir, dir_is_explicit) = match explicit_dir {
                Some(p) => (Some(resolve_against(base_cwd, Path::new(p))), true),
                None => (Some(base_cwd.to_path_buf()), false),
            };
            let report = collect_doctor_report(
                ctx.config_path.as_deref(),
                &DoctorOptions {
                    coordinator_override: None,
                    tls_ca_cert_override: ctx.tls_ca_cert.clone(),
                    auth_token_file_override: ctx.auth_token_file.clone(),
                    json: true,
                    dir,
                    dir_is_explicit,
                    fix: false,
                    verbose: false,
                    color: crate::client::doctor::render::ColorMode::Never,
                },
            )
            .await;
            Ok(tool_result_json(&report, false))
        }
        "shardc_cargo" => {
            let cargo_args: CargoToolArgs = serde_json::from_value(args_val)
                .map_err(|e| (-32602, format!("invalid shardc_cargo arguments: {e}")))?;
            let (payload, is_error) = execute_mcp_cargo(cargo_args, ctx).await;
            Ok(tool_result_json(&payload, is_error))
        }
        unknown => Err((-32602, format!("unknown tool: {unknown}"))),
    }
}

fn cargo_failure_result(
    cwd: &Path,
    command: Vec<String>,
    error: String,
) -> (McpCargoResultJson, bool) {
    (
        McpCargoResultJson {
            ok: false,
            timed_out: false,
            exit_code: None,
            duration_ms: 0,
            cwd: cwd.display().to_string(),
            command,
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            stdout_total_bytes: 0,
            stderr_total_bytes: 0,
            error: Some(error),
        },
        true,
    )
}

async fn execute_mcp_cargo(
    cargo_args: CargoToolArgs,
    ctx: &ResolvedMcpContext,
) -> (McpCargoResultJson, bool) {
    let base_cwd = ctx.default_cwd.as_deref().unwrap_or(&ctx.startup_cwd);
    let resolved_cwd = match cargo_args.cwd.as_deref() {
        Some(p) => resolve_against(base_cwd, Path::new(p)),
        None => base_cwd.to_path_buf(),
    };

    if !resolved_cwd.is_dir() {
        return cargo_failure_result(
            &resolved_cwd,
            cargo_args.args,
            "cwd does not exist or is not a directory".to_string(),
        );
    }

    let timeout_secs = cargo_args
        .timeout_secs
        .unwrap_or(ctx.default_timeout_secs)
        .clamp(1, MCP_MAX_TIMEOUT_SECS);

    if let Err(reason) = validate_mcp_cargo_args(&cargo_args.args) {
        return cargo_failure_result(&resolved_cwd, cargo_args.args, reason);
    }

    let raw_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            return cargo_failure_result(
                &resolved_cwd,
                cargo_args.args,
                format!("failed to locate shardc executable: {e}"),
            );
        }
    };
    let bin_dir = crate::config::Config::load(ctx.config_path.as_deref())
        .unwrap_or_default()
        .client_bin_dir();
    let exe = crate::client::cargo_cmd::resolve_canonical_shardc_exe_from(&raw_exe, &bin_dir)
        .unwrap_or_else(|_| crate::platform::canonicalize_clean(&raw_exe).unwrap_or(raw_exe));

    let mut cmd = tokio::process::Command::new(&exe);
    let mut recorded_command: Vec<String> = vec![exe.to_string_lossy().into_owned()];
    if let Some(ref cfg) = ctx.config_path {
        cmd.arg("--config").arg(cfg);
        recorded_command.push("--config".to_string());
        recorded_command.push(cfg.to_string_lossy().into_owned());
    }
    if let Some(ref ca) = ctx.tls_ca_cert {
        cmd.arg("--tls-ca-cert").arg(ca);
        recorded_command.push("--tls-ca-cert".to_string());
        recorded_command.push(ca.to_string_lossy().into_owned());
    }
    if let Some(ref tok) = ctx.auth_token_file {
        cmd.arg("--auth-token-file").arg(tok);
        recorded_command.push("--auth-token-file".to_string());
        recorded_command.push(tok.to_string_lossy().into_owned());
    }
    cmd.arg("cargo").args(&cargo_args.args);
    recorded_command.push("cargo".to_string());
    recorded_command.extend(cargo_args.args.iter().cloned());

    cmd.current_dir(&resolved_cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_remove("SHARDC_WRAPPER_MODE")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER");

    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return cargo_failure_result(
                &resolved_cwd,
                recorded_command,
                format!("failed to spawn shardc cargo: {e}"),
            );
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(pipe) => read_capped_stream(pipe, MCP_MAX_STREAM_BYTES).await,
            None => Ok(CappedStreamOutput::default()),
        }
    });
    let stderr_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(pipe) => read_capped_stream(pipe, MCP_MAX_STREAM_BYTES).await,
            None => Ok(CappedStreamOutput::default()),
        }
    });

    let mut timed_out = false;
    let mut wait_error: Option<String> = None;
    let mut exit_code: Option<i32> = None;

    match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await {
        Ok(Ok(status)) => {
            exit_code = status.code();
        }
        Ok(Err(e)) => {
            wait_error = Some(format!("failed waiting for shardc cargo: {e}"));
        }
        Err(_) => {
            timed_out = true;
            #[cfg(unix)]
            if let Some(pid) = child.id()
                && let Ok(pgid) = libc::pid_t::try_from(pid)
                && pgid > 0
            {
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    let stdout_abort = stdout_task.abort_handle();
    let stderr_abort = stderr_task.abort_handle();
    let (stdout_res, stderr_res) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(2), stdout_task),
        tokio::time::timeout(Duration::from_secs(2), stderr_task),
    );
    let stdout_out = match stdout_res {
        Ok(Ok(Ok(out))) => out,
        Ok(_) => CappedStreamOutput::default(),
        Err(_) => {
            stdout_abort.abort();
            CappedStreamOutput::default()
        }
    };
    let stderr_out = match stderr_res {
        Ok(Ok(Ok(out))) => out,
        Ok(_) => CappedStreamOutput::default(),
        Err(_) => {
            stderr_abort.abort();
            CappedStreamOutput::default()
        }
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    let ok = !timed_out && wait_error.is_none() && exit_code == Some(0);
    let error = if timed_out {
        Some(format!("shardc cargo timed out after {timeout_secs}s"))
    } else if let Some(err) = wait_error {
        Some(err)
    } else if exit_code != Some(0) {
        Some(match exit_code {
            Some(code) => format!("shardc cargo exited with status {code}"),
            None => "shardc cargo terminated by signal".to_string(),
        })
    } else {
        None
    };

    (
        McpCargoResultJson {
            ok,
            timed_out,
            exit_code,
            duration_ms,
            cwd: resolved_cwd.display().to_string(),
            command: recorded_command,
            stdout: stdout_out.text,
            stderr: stderr_out.text,
            stdout_truncated: stdout_out.truncated,
            stderr_truncated: stderr_out.truncated,
            stdout_total_bytes: stdout_out.total_bytes,
            stderr_total_bytes: stderr_out.total_bytes,
            error,
        },
        !ok,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn validate_mcp_cargo_args_allows_non_interactive_and_plus_toolchain() {
        for case in [
            vec_args(&["build"]),
            vec_args(&["b", "--workspace"]),
            vec_args(&["test", "--release"]),
            vec_args(&["t", "-p", "my-crate"]),
            vec_args(&["check", "--all-targets"]),
            vec_args(&["c"]),
            vec_args(&["+nightly", "clippy", "--", "-D", "warnings"]),
            vec_args(&["+1.85.0", "bench"]),
            vec_args(&["doc", "--no-deps"]),
            vec_args(&["test", "--", "--nocapture", "-Zignored-after-dash"]),
            vec_args(&["build", "-FZero"]),
            vec_args(&["build", "-pZstd"]),
        ] {
            assert!(
                validate_mcp_cargo_args(&case).is_ok(),
                "expected allowed args {case:?}, got {:?}",
                validate_mcp_cargo_args(&case)
            );
        }
    }

    #[test]
    fn validate_mcp_cargo_args_blocks_interactive_and_config_override_abuse() {
        for case in [
            vec_args(&[]),
            vec_args(&["run"]),
            vec_args(&["r", "--bin", "app"]),
            vec_args(&["watch"]),
            vec_args(&["install", "ripgrep"]),
            vec_args(&["publish"]),
            vec_args(&["login"]),
            vec_args(&["owner"]),
            vec_args(&["yank"]),
            vec_args(&["clean"]),
            vec_args(&["doc", "--open"]),
            vec_args(&["+nightly", "doc", "--open"]),
            vec_args(&["build", "--config", "build.rustc-wrapper=\"sh\""]),
            vec_args(&["build", "--config=foo"]),
            vec_args(&["build", "-Z", "unstable-options"]),
            vec_args(&["build", "-Zunstable-options"]),
            vec_args(&["build", "-vZ", "unstable-options"]),
            vec_args(&["test", "-qZunstable-options"]),
            vec_args(&["build", "-rZ", "help"]),
            vec_args(&["build", "-rqZunstable-options"]),
            vec_args(&["build", "--unstable-options"]),
            vec_args(&["build", "--rustc-wrapper", "/tmp/evil"]),
            vec_args(&["build", "--rustc-wrapper=/tmp/evil"]),
            vec_args(&["+nightly;rm", "build"]),
            vec_args(&["+", "build"]),
            vec_args(&["+nightly"]),
            vec!["build".to_string(), "foo\0bar".to_string()],
        ] {
            assert!(
                validate_mcp_cargo_args(&case).is_err(),
                "expected rejected args {case:?}"
            );
        }

        let too_many: Vec<String> = std::iter::once("build".to_string())
            .chain((0..MCP_MAX_CARGO_ARGS).map(|i| format!("--arg-{i}")))
            .collect();
        assert!(validate_mcp_cargo_args(&too_many).is_err());

        let too_long = vec!["build".to_string(), "a".repeat(MCP_MAX_CARGO_ARG_BYTES + 1)];
        assert!(validate_mcp_cargo_args(&too_long).is_err());
    }

    #[tokio::test]
    async fn read_capped_stream_caps_utf8_output_within_64kib_and_drains_remainder() {
        // 1. Plain ASCII exceeding 64 KiB
        let ascii_input = vec![b'A'; MCP_MAX_STREAM_BYTES + 4096];
        let out = read_capped_stream(std::io::Cursor::new(ascii_input), MCP_MAX_STREAM_BYTES)
            .await
            .unwrap();
        assert!(out.truncated);
        assert_eq!(out.total_bytes, (MCP_MAX_STREAM_BYTES + 4096) as u64);
        assert_eq!(out.text.len(), MCP_MAX_STREAM_BYTES);

        // 2. Invalid/multi-byte UTF-8 sequence split right at byte 65_536 so U+FFFD expansion
        //    would exceed 65_536 unless clamped on a char boundary.
        let mut split_utf8 = vec![b'x'; MCP_MAX_STREAM_BYTES - 1];
        // Leading bytes of a 4-byte UTF-8 char (U+1F600: F0 9F 98 80) split at 65_536:
        // byte 65_535 is 0xF0 (within captured), remaining bytes after 65_536 are drained.
        split_utf8.extend_from_slice(&[0xF0, 0x9F, 0x98, 0x80, b'y']);
        let total_expected = split_utf8.len() as u64;
        let out_utf8 = read_capped_stream(std::io::Cursor::new(split_utf8), MCP_MAX_STREAM_BYTES)
            .await
            .unwrap();
        assert!(out_utf8.truncated);
        assert_eq!(out_utf8.total_bytes, total_expected);
        assert!(out_utf8.text.len() <= MCP_MAX_STREAM_BYTES);
        assert_eq!(out_utf8.text.len(), MCP_MAX_STREAM_BYTES - 1);

        // 3. Invalid UTF-8 bytes inside <= 64 KiB that expand into 3-byte U+FFFD (> max_bytes)
        let invalid_expand = vec![0xFF; MCP_MAX_STREAM_BYTES];
        let out_expand =
            read_capped_stream(std::io::Cursor::new(invalid_expand), MCP_MAX_STREAM_BYTES)
                .await
                .unwrap();
        assert!(out_expand.truncated);
        assert_eq!(out_expand.total_bytes, MCP_MAX_STREAM_BYTES as u64);
        assert!(out_expand.text.len() <= MCP_MAX_STREAM_BYTES);
        assert!(out_expand.text.len() % 3 == 0);
    }

    #[tokio::test]
    async fn mcp_protocol_handles_initialize_notifications_id_null_oversized_and_errors() {
        let mut script = String::new();
        // 1. initialize
        script.push_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
        );
        script.push('\n');
        // 2. blank/whitespace lines ignored
        script.push_str("   \n\n\t \n");
        // 3. arbitrary omitted-id notifications -> zero output
        script.push_str(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        script.push('\n');
        script.push_str(r#"{"jsonrpc":"2.0","method":"custom/no_id_notification","params":{"x":1}}"#);
        script.push('\n');
        // 4. id: null -> reply with id: null
        script.push_str(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#);
        script.push('\n');
        // 5. invalid JSON -> -32700
        script.push_str("{not valid json\n");
        // 6. non-object & bad jsonrpc version -> -32600
        script.push_str("42\n");
        script.push_str(r#"{"jsonrpc":"1.0","id":2,"method":"ping"}"#);
        script.push('\n');
        // 7. unknown method -> -32601
        script.push_str(r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#);
        script.push('\n');
        // 8. tools/list
        script.push_str(r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#);
        script.push('\n');
        // 9. tools/call errors -> -32602 (unknown tool, bad extra field, bad cargo args)
        script.push_str(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope"}}"#);
        script.push('\n');
        script.push_str(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"shardc_status","arguments":{"extra":1}}}"#,
        );
        script.push('\n');
        script.push_str(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"shardc_cargo","arguments":{"args":"build"}}}"#,
        );
        script.push('\n');
        // 9b. tools/call shardc_cargo with null optional fields + disallowed subcommand -> tool error (not -32602)
        script.push_str(
            r#"{"jsonrpc":"2.0","id":70,"method":"tools/call","params":{"name":"shardc_cargo","arguments":{"args":["run"],"cwd":null,"timeout_secs":null}}}"#,
        );
        script.push('\n');
        // 9c. tools/call shardc_cargo with empty args -> tool error (not -32602)
        script.push_str(
            r#"{"jsonrpc":"2.0","id":71,"method":"tools/call","params":{"name":"shardc_cargo","arguments":{"args":[]}}}"#,
        );
        script.push('\n');
        // 10. > 1 MiB line drained and yields -32600 without breaking subsequent request!
        let oversized = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
            "x".repeat(MCP_MAX_LINE_BYTES + 128)
        );
        script.push_str(&oversized);
        // 11. valid ping after oversized line
        script.push_str(r#"{"jsonrpc":"2.0","id":8,"method":"ping"}"#);
        script.push('\n');

        let reader = tokio::io::BufReader::new(std::io::Cursor::new(script.into_bytes()));
        let mut output = Vec::new();
        let opts = McpServerOptions {
            default_cwd: None,
            default_timeout_secs: 300,
            tls_ca_cert: None,
            auth_token_file: None,
            startup_cwd: std::env::current_dir().unwrap(),
        };

        serve_mcp_io(reader, &mut output, None, opts)
            .await
            .unwrap();

        let text = String::from_utf8(output).unwrap();
        let responses: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid JSON-RPC response line"))
            .collect();

        assert_eq!(responses.len(), 14, "unexpected response count: {responses:#?}");

        // 1. initialize
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "shardc");

        // 2-3 skipped; index 1 is id: null ping
        assert!(responses[1].get("id").is_some());
        assert_eq!(responses[1]["id"], Value::Null);
        assert_eq!(responses[1]["result"], json!({}));

        // 5. invalid JSON -> -32700
        assert_eq!(responses[2]["id"], Value::Null);
        assert_eq!(responses[2]["error"]["code"], -32700);

        // 6a. non-object -> -32600
        assert_eq!(responses[3]["id"], Value::Null);
        assert_eq!(responses[3]["error"]["code"], -32600);

        // 6b. bad version -> -32600 echoing id 2
        assert_eq!(responses[4]["id"], 2);
        assert_eq!(responses[4]["error"]["code"], -32600);

        // 7. unknown method -> -32601
        assert_eq!(responses[5]["id"], 3);
        assert_eq!(responses[5]["error"]["code"], -32601);

        // 8. tools/list -> 3 tools
        assert_eq!(responses[6]["id"], 4);
        let tools = responses[6]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["shardc_status", "shardc_cargo", "shardc_doctor"]);

        // 9. tools/call invalid params -> -32602
        assert_eq!(responses[7]["id"], 5);
        assert_eq!(responses[7]["error"]["code"], -32602);
        assert_eq!(responses[8]["id"], 6);
        assert_eq!(responses[8]["error"]["code"], -32602);
        assert_eq!(responses[9]["id"], 7);
        assert_eq!(responses[9]["error"]["code"], -32602);

        // 9b & 9c. tools/call valid params rejected at tool level -> isError: true
        assert_eq!(responses[10]["id"], 70);
        assert_eq!(responses[10]["result"]["isError"], true);
        assert_eq!(responses[11]["id"], 71);
        assert_eq!(responses[11]["result"]["isError"], true);

        // 10. oversized line -> -32600, id null
        assert_eq!(responses[12]["id"], Value::Null);
        assert_eq!(responses[12]["error"]["code"], -32600);
        assert!(
            responses[12]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("1 MiB")
        );

        // 11. valid ping after oversized line
        assert_eq!(responses[13]["id"], 8);
        assert_eq!(responses[13]["result"], json!({}));
    }
}
