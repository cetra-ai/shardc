#![cfg(unix)]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use shardc::client::daemon::DaemonClient;
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

const FAKE_CARGO_SCRIPT: &str = r#"#!/bin/sh
subcmd=""
has_spam=0
has_hang=0
skip_next=0
for arg in "$@"; do
  if [ "$skip_next" -eq 1 ]; then
    skip_next=0
    continue
  fi
  case "$arg" in
    --config)
      skip_next=1
      ;;
    --config=*|+*)
      ;;
    -*)
      ;;
    *)
      if [ -z "$subcmd" ]; then
        subcmd="$arg"
      fi
      ;;
  esac
  case "$arg" in
    spam) has_spam=1 ;;
    hang) has_hang=1 ;;
  esac
done

case "$subcmd" in
  metadata)
    printf '%s\n' '{"packages":[],"workspace_members":[],"target_directory":"./target","workspace_root":"."}'
    exit 0
    ;;
  check)
    printf 'FAKE_CARGO_OK %s\n' "$*"
    exit 0
    ;;
  build)
    if [ "$has_spam" -eq 1 ]; then
      head -c 102400 /dev/zero | tr '\0' 'A'
      exit 0
    fi
    printf 'FAKE_CARGO_BUILD %s\n' "$*"
    exit 0
    ;;
  test)
    if [ "$has_hang" -eq 1 ]; then
      printf 'STARTING_HANG\n'
      /bin/sleep 10
      exit 0
    fi
    printf 'FAKE_CARGO_TEST %s\n' "$*"
    exit 0
    ;;
  *)
    printf 'UNEXPECTED_SUBCMD=%s ARGS=%s\n' "$subcmd" "$*" >&2
    exit 2
    ;;
esac
"#;

struct McpTestEnv {
    _root: TempDir,
    home: PathBuf,
    cargo_home: PathBuf,
    xdg_config_home: PathBuf,
    xdg_cache_home: PathBuf,
    xdg_runtime_dir: PathBuf,
    fake_bin: PathBuf,
    work_dir: PathBuf,
}

impl McpTestEnv {
    fn new() -> Self {
        let root = TempDir::new().expect("create temp root");
        let home = root.path().join("home");
        let cargo_home = root.path().join("cargo_home");
        let xdg_config_home = root.path().join("xdg_config");
        let xdg_cache_home = root.path().join("xdg_cache");
        let xdg_runtime_dir = root.path().join("xdg_runtime");
        let fake_bin = root.path().join("fake_bin");
        let work_dir = root.path().join("work");

        for dir in [
            &home,
            &cargo_home,
            &xdg_config_home,
            &xdg_cache_home,
            &xdg_runtime_dir,
            &fake_bin,
            &work_dir,
        ] {
            fs::create_dir_all(dir).expect("create test directory");
        }
        fs::set_permissions(&xdg_runtime_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 xdg_runtime_dir");

        Self {
            _root: root,
            home,
            cargo_home,
            xdg_config_home,
            xdg_cache_home,
            xdg_runtime_dir,
            fake_bin,
            work_dir,
        }
    }

    fn config_path(&self) -> PathBuf {
        self.xdg_config_home.join("shardc").join("config.toml")
    }

    fn write_config(&self, toml_body: &str) -> PathBuf {
        let cfg_path = self.config_path();
        if let Some(parent) = cfg_path.parent() {
            fs::create_dir_all(parent).expect("create config parent dir");
        }
        fs::write(&cfg_path, toml_body).expect("write config.toml");
        cfg_path
    }

    fn install_fake_cargo(&self) {
        let cargo_path = self.fake_bin.join("cargo");
        fs::write(&cargo_path, FAKE_CARGO_SCRIPT).expect("write fake cargo script");
        fs::set_permissions(&cargo_path, fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 fake cargo script");
    }

    fn path_env(&self) -> String {
        format!("{}:/usr/bin:/bin", self.fake_bin.display())
    }

    fn spawn_mcp(&self, pre_args: &[&str], extra_env: &[(&str, &str)]) -> McpClient {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(&self.work_dir)
            .args(pre_args)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        for key in [
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "RUSTDOC",
            "HOST_CC",
            "HOST_CXX",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "RUSTUP_TOOLCHAIN",
            "RUSTC",
            "ZERO_AR_DATE",
            "SOURCE_DATE_EPOCH",
        ] {
            cmd.env_remove(key);
        }
        for (key, _) in std::env::vars_os() {
            if let Some(s) = key.to_str()
                && (s.starts_with("CARGO_") || s.starts_with("SHARDC_"))
            {
                cmd.env_remove(&key);
            }
        }

        cmd.env("HOME", &self.home)
            .env("CARGO_HOME", &self.cargo_home)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("XDG_CACHE_HOME", &self.xdg_cache_home)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime_dir)
            .env("PATH", self.path_env());

        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().expect("spawn shardc mcp");
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        McpClient {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl McpClient {
    async fn send_line(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin still open");
        let mut line = serde_json::to_vec(msg).expect("serialize JSON-RPC message");
        line.push(b'\n');
        stdin.write_all(&line).await.expect("write JSON-RPC line");
        stdin.flush().await.expect("flush JSON-RPC stdin");
    }

    async fn recv_line(&mut self) -> Value {
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(10), self.stdout.read_line(&mut line))
            .await
            .expect("timed out waiting for MCP stdout response")
            .expect("read MCP stdout line");
        assert!(read > 0, "unexpected EOF on MCP stdout");
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("invalid JSON-RPC response line {line:?}: {e}"))
    }

    async fn request(&mut self, id: u64, method: &str, params: Option<Value>) -> Value {
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(p) = params {
            req["params"] = p;
        }
        self.send_line(&req).await;
        let resp = self.recv_line().await;
        assert_eq!(resp["jsonrpc"], json!("2.0"));
        assert_eq!(resp["id"], json!(id));
        resp
    }

    async fn notify(&mut self, method: &str, params: Option<Value>) {
        let mut note = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            note["params"] = p;
        }
        self.send_line(&note).await;
    }

    async fn close_and_wait(mut self) -> ExitStatus {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.shutdown().await;
        }
        tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .expect("timed out waiting for shardc mcp exit")
            .expect("wait for shardc mcp")
    }
}

fn parse_tool_result(resp: &Value) -> (Value, bool) {
    assert!(
        resp.get("error").is_none(),
        "expected tool result, got JSON-RPC error: {resp}"
    );
    let result = &resp["result"];
    let is_error = result["isError"]
        .as_bool()
        .expect("CallToolResult.isError must be boolean");
    let content = result["content"]
        .as_array()
        .expect("CallToolResult.content must be array");
    assert_eq!(content.len(), 1, "expected 1 content item, got {content:?}");
    assert_eq!(content[0]["type"], json!("text"));
    let text = content[0]["text"]
        .as_str()
        .expect("CallToolResult.content[0].text must be string");
    let parsed: Value =
        serde_json::from_str(text).unwrap_or_else(|e| panic!("invalid tool JSON {text:?}: {e}"));
    (parsed, is_error)
}

async fn shutdown_test_daemons(xdg_runtime_dir: &Path) {
    let shardc_runtime = xdg_runtime_dir.join("shardc");
    let Ok(entries) = fs::read_dir(&shardc_runtime) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("sock") {
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                DaemonClient::for_socket(path).shutdown(),
            )
            .await;
        }
    }
}

struct TestCoordinator {
    _owned_dir: TempDir,
    coord_url: String,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl TestCoordinator {
    async fn start() -> Self {
        let dir = TempDir::new().expect("create coordinator temp dir");
        let coord_cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&coord_cfg).expect("open coordinator state");

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind coordinator listener");
        let addr: SocketAddr = listener.local_addr().expect("coordinator local addr");
        let coord_url = format!("http://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            _owned_dir: dir,
            coord_url,
            coord_task: Some(coord_task),
        }
    }
}

#[tokio::test]
async fn e2e_mcp_handshake_tools_list_and_unconfigured_status_and_doctor() {
    let env = McpTestEnv::new();
    let mut client = env.spawn_mcp(&[], &[("RUSTC_WRAPPER", "shardc")]);

    let init_resp = client
        .request(
            1,
            "initialize",
            Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "m5-e2e", "version": "0.1.0" }
            })),
        )
        .await;
    assert_eq!(init_resp["result"]["protocolVersion"], json!("2024-11-05"));
    assert_eq!(init_resp["result"]["serverInfo"]["name"], json!("shardc"));

    client.notify("notifications/initialized", None).await;

    let ping_resp = client.request(2, "ping", None).await;
    assert_eq!(ping_resp["result"], json!({}));

    let list_resp = client.request(3, "tools/list", None).await;
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools/list tools array");
    let tool_names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(
        tool_names,
        vec!["shardc_status", "shardc_cargo", "shardc_doctor"]
    );

    let status_resp = client
        .request(
            4,
            "tools/call",
            Some(json!({
                "name": "shardc_status"
            })),
        )
        .await;
    let (status_json, status_err) = parse_tool_result(&status_resp);
    assert!(!status_err, "shardc_status must return isError=false");
    assert_eq!(status_json["reachable"], json!(false));
    assert_eq!(status_json["config_loaded"], json!(false));
    assert_eq!(status_json["cargo_shim_active"], json!(false));
    assert!(
        status_json["rustc_wrapper_warning"]
            .as_str()
            .is_some_and(|w| w.contains("RUSTC_WRAPPER")),
        "expected rustc_wrapper_warning, got: {status_json}"
    );

    let doctor_resp = client
        .request(
            5,
            "tools/call",
            Some(json!({
                "name": "shardc_doctor"
            })),
        )
        .await;
    let (doctor_json, doctor_err) = parse_tool_result(&doctor_resp);
    assert!(!doctor_err, "shardc_doctor must return isError=false");
    assert_eq!(doctor_json["schema_version"], json!(2));
    let find_check = |id: &str| -> serde_json::Value {
        doctor_json["sections"]
            .as_array()
            .expect("doctor sections array")
            .iter()
            .flat_map(|s| s["checks"].as_array().into_iter().flatten())
            .find(|c| c["id"] == json!(id))
            .unwrap_or_else(|| panic!("missing {id} doctor check in {doctor_json}"))
            .clone()
    };
    let cargo_shim_check = find_check("setup.cargo_shim");
    assert_eq!(cargo_shim_check["status"], json!("warn"));
    let rustc_wrapper_check = find_check("setup.rustc_wrapper");
    assert_eq!(rustc_wrapper_check["status"], json!("warn"));

    let exit_status = client.close_and_wait().await;
    assert!(
        exit_status.success(),
        "expected exit 0, got {exit_status:?}"
    );
}

#[tokio::test]
async fn e2e_mcp_cargo_allowlist_fake_cargo_execution_truncation_and_timeout() {
    let env = McpTestEnv::new();
    env.install_fake_cargo();
    let cfg_path = env.write_config(
        "[client]\ncoordinator_url = \"http://127.0.0.1:9\"\ndaemon_idle_timeout_secs = 2\nthin_target = false\n",
    );
    let cfg_arg = cfg_path.to_string_lossy().into_owned();

    let mut client = env.spawn_mcp(&["--config", &cfg_arg], &[]);

    let init_resp = client
        .request(
            1,
            "initialize",
            Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "m5-e2e", "version": "0.1.0" }
            })),
        )
        .await;
    assert_eq!(init_resp["result"]["protocolVersion"], json!("2024-11-05"));
    client.notify("notifications/initialized", None).await;

    // 1. Blocked interactive subcommand (`run`)
    let run_resp = client
        .request(
            2,
            "tools/call",
            Some(json!({
                "name": "shardc_cargo",
                "arguments": { "args": ["run"] }
            })),
        )
        .await;
    let (run_json, run_err) = parse_tool_result(&run_resp);
    assert!(run_err);
    assert_eq!(run_json["ok"], json!(false));

    // 2. Blocked `--config` override
    let cfg_override_resp = client
        .request(
            3,
            "tools/call",
            Some(json!({
                "name": "shardc_cargo",
                "arguments": { "args": ["build", "--config", "build.rustc-wrapper=\"sh\""] }
            })),
        )
        .await;
    let (cfg_override_json, cfg_override_err) = parse_tool_result(&cfg_override_resp);
    assert!(cfg_override_err);
    assert_eq!(cfg_override_json["ok"], json!(false));

    // 3. Blocked `doc --open`
    let doc_open_resp = client
        .request(
            4,
            "tools/call",
            Some(json!({
                "name": "shardc_cargo",
                "arguments": { "args": ["doc", "--open"] }
            })),
        )
        .await;
    let (doc_open_json, doc_open_err) = parse_tool_result(&doc_open_resp);
    assert!(doc_open_err);
    assert_eq!(doc_open_json["ok"], json!(false));

    // 4. Allowed `check` via fake cargo
    let check_resp = client
        .request(
            5,
            "tools/call",
            Some(json!({
                "name": "shardc_cargo",
                "arguments": { "args": ["check"] }
            })),
        )
        .await;
    let (check_json, check_err) = parse_tool_result(&check_resp);
    assert!(!check_err, "unexpected check error: {check_json}");
    assert_eq!(check_json["ok"], json!(true));
    assert_eq!(check_json["exit_code"], json!(0));
    assert!(
        check_json["stdout"]
            .as_str()
            .is_some_and(|s| s.contains("FAKE_CARGO_OK")),
        "expected FAKE_CARGO_OK in stdout, got: {check_json}"
    );

    // 5. 100 KiB stdout truncation check
    let spam_resp = client
        .request(
            6,
            "tools/call",
            Some(json!({
                "name": "shardc_cargo",
                "arguments": { "args": ["build", "--features", "spam"] }
            })),
        )
        .await;
    let (spam_json, spam_err) = parse_tool_result(&spam_resp);
    assert!(!spam_err, "unexpected spam build error: {spam_json}");
    assert_eq!(spam_json["ok"], json!(true));
    assert_eq!(spam_json["stdout_truncated"], json!(true));
    let total_bytes = spam_json["stdout_total_bytes"]
        .as_u64()
        .expect("stdout_total_bytes");
    assert!(
        total_bytes >= 100_000,
        "expected stdout_total_bytes >= 100000, got {total_bytes}"
    );
    let captured_stdout = spam_json["stdout"].as_str().expect("stdout string");
    assert!(
        captured_stdout.len() <= 65_536,
        "expected captured stdout <= 65536 bytes, got {}",
        captured_stdout.len()
    );

    // 6. Timeout with process-group kill of `/bin/sleep 10` grandchild
    let started = Instant::now();
    let hang_resp = client
        .request(
            7,
            "tools/call",
            Some(json!({
                "name": "shardc_cargo",
                "arguments": {
                    "args": ["test", "--features", "hang"],
                    "timeout_secs": 1
                }
            })),
        )
        .await;
    let elapsed = started.elapsed();
    let (hang_json, hang_err) = parse_tool_result(&hang_resp);
    assert!(hang_err);
    assert_eq!(hang_json["ok"], json!(false));
    assert_eq!(hang_json["timed_out"], json!(true));
    assert!(
        elapsed < Duration::from_secs(4),
        "expected timeout + process-group kill in < 4s, took {elapsed:?}: {hang_json}"
    );

    let exit_status = client.close_and_wait().await;
    assert!(
        exit_status.success(),
        "expected exit 0, got {exit_status:?}"
    );
    shutdown_test_daemons(&env.xdg_runtime_dir).await;
}

#[tokio::test]
async fn e2e_mcp_status_against_live_coordinator() {
    let coordinator = TestCoordinator::start().await;
    let env = McpTestEnv::new();
    let cfg_path = env.write_config(&format!(
        "[client]\ncoordinator_url = \"{}\"\n",
        coordinator.coord_url
    ));
    let cfg_arg = cfg_path.to_string_lossy().into_owned();

    let mut client = env.spawn_mcp(&["--config", &cfg_arg], &[]);

    let init_resp = client
        .request(
            1,
            "initialize",
            Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "m5-e2e", "version": "0.1.0" }
            })),
        )
        .await;
    assert_eq!(init_resp["result"]["protocolVersion"], json!("2024-11-05"));
    client.notify("notifications/initialized", None).await;

    let status_resp = client
        .request(
            2,
            "tools/call",
            Some(json!({
                "name": "shardc_status"
            })),
        )
        .await;
    let (status_json, status_err) = parse_tool_result(&status_resp);
    assert!(!status_err, "unexpected error: {status_json}");
    assert_eq!(status_json["reachable"], json!(true));
    assert_eq!(status_json["config_loaded"], json!(true));
    assert_eq!(status_json["coordinator_url"], json!(coordinator.coord_url));
    assert_eq!(status_json["workers_online"], json!(0));
    assert_eq!(status_json["cas_blob_count"], json!(0));
    assert_eq!(status_json["action_cache_entries"], json!(0));
    assert!(status_json["error"].is_null());

    let exit_status = client.close_and_wait().await;
    assert!(
        exit_status.success(),
        "expected exit 0, got {exit_status:?}"
    );
}

#[tokio::test]
async fn e2e_mcp_doctor_inspects_explicit_dir_and_handles_non_cargo_dir() {
    let env = McpTestEnv::new();
    let ws = env._root.path().join("ws");
    let empty_dir = env._root.path().join("empty_dir");
    fs::create_dir_all(ws.join("src")).expect("create ws/src");
    fs::create_dir_all(&empty_dir).expect("create empty_dir");
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"mcp-doc-ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(ws.join("src").join("lib.rs"), "pub fn ping() -> u32 { 1 }\n")
        .expect("write src/lib.rs");

    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    let rustup_home = std::env::var("RUSTUP_HOME").ok().or_else(|| {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(h).join(".rustup").to_string_lossy().into_owned())
    });
    let mut extra_env: Vec<(&str, &str)> = vec![("PATH", &host_path)];
    if let Some(ref rh) = rustup_home {
        extra_env.push(("RUSTUP_HOME", rh));
    }

    let mut client = env.spawn_mcp(&[], &extra_env);

    let init_resp = client
        .request(
            1,
            "initialize",
            Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "m5-e2e", "version": "0.1.0" }
            })),
        )
        .await;
    assert_eq!(init_resp["result"]["protocolVersion"], json!("2024-11-05"));
    client.notify("notifications/initialized", None).await;

    let find_check = |report: &Value, id: &str| -> Value {
        report["sections"]
            .as_array()
            .expect("doctor sections array")
            .iter()
            .flat_map(|s| s["checks"].as_array().into_iter().flatten())
            .find(|c| c["id"] == json!(id))
            .unwrap_or_else(|| panic!("missing {id} doctor check in {report}"))
            .clone()
    };

    // 1. Omitted `dir` in empty `work_dir` -> workspace.project is "skip".
    let implicit_resp = client
        .request(
            2,
            "tools/call",
            Some(json!({
                "name": "shardc_doctor"
            })),
        )
        .await;
    let (implicit_json, implicit_err) = parse_tool_result(&implicit_resp);
    assert!(!implicit_err, "shardc_doctor must return isError=false");
    let proj_implicit = find_check(&implicit_json, "workspace.project");
    assert_eq!(proj_implicit["status"], json!("skip"));
    assert_eq!(proj_implicit["primary"], json!("Not in a Cargo workspace"));

    // 2. Explicit `dir` pointing to Cargo workspace -> workspace.project is "pass".
    let ws_resp = client
        .request(
            3,
            "tools/call",
            Some(json!({
                "name": "shardc_doctor",
                "arguments": { "dir": ws.to_str().expect("UTF-8 ws") }
            })),
        )
        .await;
    let (ws_json, ws_err) = parse_tool_result(&ws_resp);
    assert!(!ws_err, "shardc_doctor must return isError=false");
    let proj_ws = find_check(&ws_json, "workspace.project");
    assert_eq!(proj_ws["status"], json!("pass"), "proj_ws={proj_ws}");

    // 3. Explicit `dir` pointing to non-Cargo directory -> workspace.project is "fail".
    let empty_resp = client
        .request(
            4,
            "tools/call",
            Some(json!({
                "name": "shardc_doctor",
                "arguments": { "dir": empty_dir.to_str().expect("UTF-8 empty_dir") }
            })),
        )
        .await;
    let (empty_json, empty_err) = parse_tool_result(&empty_resp);
    assert!(!empty_err, "shardc_doctor must return isError=false");
    let proj_empty = find_check(&empty_json, "workspace.project");
    assert_eq!(proj_empty["status"], json!("fail"), "proj_empty={proj_empty}");

    let exit_status = client.close_and_wait().await;
    assert!(
        exit_status.success(),
        "expected exit 0, got {exit_status:?}"
    );
}
