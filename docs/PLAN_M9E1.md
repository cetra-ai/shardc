# Plan M9e-1 — Developer Onboarding CLI (`many-rusts login`, `init`, `doctor`)

## Summary

Milestone M9e-1 delivers the frictionless commercial onboarding CLI: `many-rusts login` (validates credentials against `IdentityService::WhoAmI` BEFORE touching disk, writes the token to a separate `0600` file via atomic rename, comment-preservingly patches `[client]` in `config.toml`, and cleanly shuts down any running stale local daemon via RPC), `many-rusts init` (inspects the Cargo workspace, workspace-scoped local toolchain, `auto_env_discovery`, and `.cargo/config.toml` / `.cargo/config`, recommends `many-rusts cargo build`, and optionally writes `[build] rustc-wrapper = "many-rusts"` idempotently without clobbering existing config), and `many-rusts doctor` (runs 7 structured diagnostics covering config, token permissions, local toolchain, Coordinator TLS/auth/`WhoAmI` RTT, matching cluster workers, read-only CAS access, and read-only local daemon socket hygiene, with `--json` output) — using zero new crate dependencies.

## Prerequisites

- Base: `main` post-M9b-2 (`usage` is delivered independently in M9d).
- Remote build/test hosts (`precision-5770-vm`, `big-server-vm`) — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M9_CLOUD_SERVICE.md` §3.6, §4 (D16), §6 (M9e-1)
- `src/config.rs` (`Config`, `ClientConfig`, `load_with_env` lines 261–295, `resolved_daemon_socket` / `resolved_daemon_socket_with_env` / `ensure_private_dir_0700` lines 805–893)
- `src/transport.rs` (`AuthTokenSecret`, `is_https_url`, `load_auth_token_file`, `CoordinatorClientTransport`, lines 30–55, 266–320, 375–433)
- `src/client/daemon.rs` (`DaemonClient::for_socket`, `DaemonClient::shutdown`, `handle_connection` ShutdownAck)
- `src/coordinator/admin_cli.rs` (`connect_coordinator_channel` lines 85–99, `format_whoami_response` / `run_whoami` lines 555–602)
- `src/coordinator/service.rs` (`FindMissingBlobs` role check lines 750–760, `GetClusterStatus` role check lines 2195–2215)
- `src/worker/toolchain.rs` (`probe_rustc_binary` lines 127–200, `detect_glibc_version`, `probe_native_linker_available` lines 638–665)
- `src/client/cargo_cmd.rs` (`matching_cluster_cores` lines 414–424)
- `src/proto.rs` (`EMPTY_BLAKE3_HEX` lines 14–15)
- `src/cli.rs` (`Cli`, `Command`, `KNOWN_SUBCOMMANDS` lines 223–234, `parse_invocation` lines 242–307)
- `src/main.rs` (lines 1–150, 304 lines total)
- `tests/m9a1_multitenant_auth_e2e.rs` (`SANITIZED_ENV_VARS` lines 44–116)

## What it is, and what it is not

**What works when done:**
- `many-rusts login --coordinator https://...` prompts for the token with terminal echo disabled (or reads `--token-stdin` / `--token-file` in scripts — never accepting raw secrets on CLI argv), verifies TLS + bearer auth via `IdentityService::WhoAmI` BEFORE creating any directories or modifying any files, validates the patched `config.toml` in memory before writing disk, atomically writes the token to a `0600` file, updates `[client]` in `config.toml` while preserving comments/other sections, cleanly stops any stale local daemon via `DaemonRequest::Shutdown` (waiting until its socket stops accepting connections), and never prints the raw token.
- `many-rusts init [--dir <path>] [--write-cargo-config] [--force] [--json]` inspects the Cargo workspace, probes `rustc` inside the workspace directory (honoring `rust-toolchain.toml`), reports `auto_env_discovery` status, inspects `.cargo/config.toml` / legacy `.cargo/config` (`rustc-wrapper`, `rustc-workspace-wrapper`, `[env]`, `rustflags`, custom `linker`), prints ready-to-run build instructions, and when `--write-cargo-config` is passed idempotently configures `[build]` without clobbering existing comments, `[env]`, `[target.*]`, or a conflicting `rustc-wrapper` (unless `--force`).
- `many-rusts doctor [--json]` diagnoses broken config, world-readable token files, local toolchain/linker readiness, Coordinator TLS/auth/`WhoAmI` + RTT, matching remote worker availability/cores, read-only CAS access, and read-only local daemon socket state in one pass without creating directories or mutating state (exit `0` healthy, `1` if any check fails).

**Out of scope:**
- `many-rusts usage` (delivered in M9d).
- GitHub Actions composite action, release tarballs, `scripts/install.sh`, and Dockerfiles (M9e-2).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D16** | `many-rusts login` stores token strictly in a separate `0600` file (never inline in `config.toml`, never passed as CLI arg, never printed), validates `WhoAmI` before writing, writes atomically, and stops any running daemon whose transport/auth changed. |

## Versions

No new dependencies are added in M9e-1 (reuses existing `toml`, `serde`, `serde_json`, `libc`, `dirs`, `tempfile`, `tokio`, `tonic`).

## Phase dependency graph

```
Phase 9e1.1 (src/config.rs, src/worker/toolchain.rs, src/coordinator/admin_cli.rs, src/client/onboard.rs, src/client/mod.rs)
      │
      ▼
Phase 9e1.2 (src/cli.rs, src/main.rs)
      │
      ▼
Phase 9e1.3 (tests/m9e1_onboarding_cli_e2e.rs)
```

---

## Phase 9e1.1 — Config/Toolchain Helpers, Shared Channel Connector & `src/client/onboard.rs` (`login`, `init`, `doctor`)

**Goal:** Add `Config` config/token/read-only-socket helpers, `probe_rustc_binary_in_dir`, expose shared `connect_coordinator_channel`, and implement comment-preserving TOML patching, atomic `0600` token storage, masked TTY prompting, and `run_login` / `run_init` / `run_doctor` in `src/client/onboard.rs`.

**Edit:**
- `src/config.rs`
- `src/worker/toolchain.rs`
- `src/coordinator/admin_cli.rs`
- `src/client/onboard.rs` (new)
- `src/client/mod.rs`

**Contracts:**

1. **`src/config.rs` (all methods inside `impl Config { ... }`):**
   ```rust
   impl Config {
       /// Returns `$XDG_CONFIG_HOME/many-rusts` (when non-empty), else `dirs::config_dir()/many-rusts`.
       pub fn resolved_config_dir_with_env(
           env: &dyn Fn(&str) -> Option<String>,
       ) -> Option<PathBuf>;

       pub fn default_config_path() -> Option<PathBuf>;
       pub fn default_token_path() -> Option<PathBuf>;

       /// Computes the daemon socket path WITHOUT creating any parent directories.
       /// Returns `(socket_path, needs_private_dir_check)` where `needs_private_dir_check`
       /// is `false` when `client.daemon_socket` was explicitly configured, and `true`
       /// when using the default runtime directory (`$XDG_RUNTIME_DIR/many-rusts` or `/tmp/many-rusts-<uid>`).
       pub fn daemon_socket_path_readonly(&self) -> anyhow::Result<(PathBuf, bool)>;
       pub fn daemon_socket_path_readonly_with_env(
           &self,
           xdg_runtime_dir: Option<&Path>,
           tmp_base: &Path,
       ) -> anyhow::Result<(PathBuf, bool)>;

       /// Read-only permission/ownership check for a daemon runtime directory.
       /// Returns `Ok(false)` if `dir` does not exist (`NotFound`), `Ok(true)` if it exists
       /// as a real directory owned by current `euid` with mode `0o700`, or `Err` if unsafe.
       pub fn inspect_private_dir_0700(dir: &Path) -> anyhow::Result<bool>;
   }
   ```
   - `Config::load_with_env` MUST call `Self::resolved_config_dir_with_env(env).map(|d| d.join("config.toml"))` so default config path logic lives in one place.
   - `default_config_path()` calls `Self::resolved_config_dir_with_env(&|k| std::env::var(k).ok()).map(|d| d.join("config.toml"))`.
   - `default_token_path()` calls `Self::resolved_config_dir_with_env(&|k| std::env::var(k).ok()).map(|d| d.join("token"))`.
   - `resolved_daemon_socket_with_env` computes the path via `self.daemon_socket_path_readonly_with_env(xdg_runtime_dir, tmp_base)?` and then creates/validates the parent directory (preserving existing behavior for runtime callers while keeping `daemon_socket_path_readonly*` side-effect-free!).

2. **`src/worker/toolchain.rs`:**
   - Add:
     ```rust
     pub fn probe_rustc_binary_in_dir(
         rustc_bin: &Path,
         dir: Option<&Path>,
     ) -> anyhow::Result<Option<DiscoveredToolchain>>;
     ```
     - Identical to existing `probe_rustc_binary(rustc_bin)`, applying `.current_dir(d)` when `dir` is `Some(d)` on both the `-vV` and `--print sysroot` `Command::new(rustc_bin)` calls so `rustup` honors `rust-toolchain.toml` / directory overrides in `--dir`.
     - Existing `pub fn probe_rustc_binary(rustc_bin: &Path)` becomes a 1-line wrapper calling `probe_rustc_binary_in_dir(rustc_bin, None)`.

3. **`src/coordinator/admin_cli.rs`:**
   - Change `async fn connect_coordinator_channel(client_cfg: &ClientConfig) -> anyhow::Result<CoordinatorChannel>` (`lines 85–99`) to `pub async fn connect_coordinator_channel(...)`.

4. **`src/client/onboard.rs` (exported as `pub mod onboard;` in `src/client/mod.rs`):**

   - **JSON output schemas (in full):**
     ```rust
     #[derive(Debug, Clone, serde::Serialize)]
     pub struct LoginResultJson {
         pub coordinator_url: String,
         pub role: String,
         pub token_id: Option<String>,
         pub tenant_id: Option<String>,
         pub allowed_pools: Vec<String>,
         pub multi_tenant: bool,
         pub rtt_ms: u64,
         pub config_path: PathBuf,
         pub token_file: PathBuf,
         pub daemons_stopped: usize,
     }

     #[derive(Debug, Clone, serde::Serialize)]
     pub struct InitResultJson {
         pub workspace_root: PathBuf,
         pub member_crates: Vec<String>,
         pub rustc_release: Option<String>,
         pub host_triple: Option<String>,
         pub glibc_version: Option<String>,
         pub auto_env_discovery: bool,
         pub cargo_config_path: Option<PathBuf>,
         pub cargo_config_written: bool,
         pub recommended_command: String,
         pub warnings: Vec<String>,
     }

     #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
     #[serde(rename_all = "snake_case")]
     pub enum CheckStatus {
         Pass,
         Warn,
         Fail,
         Skip,
     }

     #[derive(Debug, Clone, serde::Serialize)]
     pub struct DoctorCheck {
         pub name: String,
         pub status: CheckStatus,
         pub detail: String,
     }

     #[derive(Debug, Clone, serde::Serialize)]
     pub struct DoctorResultJson {
         pub ok: bool,
         pub checks: Vec<DoctorCheck>,
     }
     ```
     *(In `LoginResultJson`: `token_id` and `tenant_id` are `None` when empty in `WhoAmIResponse`, `Some(val)` when non-empty; raw token is NEVER included.)*

   - **Comment-preserving TOML section patcher:**
     ```rust
     #[derive(Debug, Clone, PartialEq, Eq)]
     pub enum TomlPatchValue {
         String(String),
         Bool(bool),
         Remove,
     }

     pub fn patch_toml_section_keys(
         existing: &str,
         section: &str,
         updates: &[(&str, TomlPatchValue)],
     ) -> anyhow::Result<String>;
     ```
     Exact scanning & patching rules:
     1. If `!existing.trim().is_empty()`, parse `existing` with `toml::from_str::<toml::Value>(existing)` first (returning error on invalid input TOML).
     2. Split `existing` into lines preserving line text (normalize final output to `\n` line endings).
     3. Maintain a lexer state machine tracking BOTH multiline strings (`None`, `InBasicMulti` for `"""..."""` respecting `\` escapes and 3–5 consecutive closing quotes `"""`/`""""`/`"""""`, `InLiteralMulti` for `'''...'''` with no escapes and 3–5 consecutive closing quotes `'''`/`''''`/`'''''`) AND multiline container depth (`bracket_depth: usize` for `[`/`]`, `brace_depth: usize` for `{`/`}`) across lines. While scanning a line outside multiline strings, skip single-line basic strings (`"..."` with `\` escapes) and single-line literal strings (`'...'`) before treating `#` as a comment delimiter or updating `bracket_depth`/`brace_depth`!
     4. **Detect unsupported top-level dotted keys / inline tables for `section`:** Only when lexer state is `None` AND `bracket_depth == 0 && brace_depth == 0` at line start and outside any `[...]` section (i.e. in the document root), if a key assignment has root key equal to `section` — either an inline table (`<section> = { ... }` / `"<section>" = { ... }`) or a dotted key (`<section>.<subkey> = ...`) — return a clear actionable error (`"config uses inline table or dotted key for [{section}] at line {n}; convert it to a standard [{section}] table header before patching"`), rather than producing duplicate-table TOML.
     5. **Section header matching (only when lexer state is `None` AND `bracket_depth == 0 && brace_depth == 0` at line start):** Strip trailing comment (respecting quotes) and trim whitespace.
        - A header line starts with `[` and ends with `]`.
        - `[[...]]` (array of tables) NEVER matches `[section]` and ALWAYS terminates the active `[section]` scan.
        - For `[ ... ]`, trim interior whitespace: it matches `section` iff the interior equals `section` (or quoted `"{section}"` / `'{section}'`) with no `.` sub-table path. Any other `[...]` header (including `[section.sub]` or `[other]`) terminates the active `[section]` scan!
     6. **Key matching inside `[section]` (only when lexer state is `None` AND `bracket_depth == 0 && brace_depth == 0` at line start):**
        - Parse the LHS before the first unquoted `=` (outside comments): accept bare key (`foo-bar`), basic-quoted key (`"foo-bar"`), or literal-quoted key (`'foo-bar'`). Unquote to compare against keys in `updates`.
        - If a matching key starts a multiline value (multiline string OR multiline array/inline-table where `bracket_depth > 0 || brace_depth > 0` at EOL), record the entire span from the key's start line through the line where multiline state returns to `None` and `bracket_depth == 0 && brace_depth == 0`, so updating or removing the key replaces/deletes the ENTIRE value span (never leaving dangling continuation lines!).
        - Format replacement assignments as:
          - `TomlPatchValue::String(s)` -> `format!("{key} = {}", toml::Value::String(s.clone()))`
          - `TomlPatchValue::Bool(b)` -> `format!("{key} = {b}")`
          - `TomlPatchValue::Remove` -> omit the key's entire line span.
        - Preserve any trailing inline `# comment` on single-line updates if desired, or cleanly replace the assignment line; preserve ALL unrelated lines and comments verbatim.
     7. **Appending missing keys:**
        - Collect all updates whose value is NOT `TomlPatchValue::Remove` and that were not already updated in-place.
        - If `[section]` was found: insert the missing `key = value` lines at the end of `[section]` (right before the next `[...]` header, placing them before any trailing blank lines before the next header, or at EOF).
        - If `[section]` was NOT found:
          - If there are NO non-`Remove` keys to insert (e.g., all updates are `TomlPatchValue::Remove`), return `existing` unchanged (do NOT append an empty `[section]` header!).
          - Otherwise append a blank line (only if `existing` is non-empty), `[<section>]\n`, and the new `key = value\n` lines, guaranteeing a `\n` separator when `existing` had no trailing newline.
     8. Re-parse the resulting string with `toml::from_str::<toml::Value>(&patched)` before returning to guarantee syntactic validity!

   - **Atomic file writer:**
     ```rust
     pub fn atomic_write_file(
         path: &Path,
         contents: &[u8],
         mode: Option<u32>,
     ) -> anyhow::Result<()>;
     ```
     - Determine `parent_dir`: `path.parent().filter(|p| !p.as_os_str().is_empty())`.
     - If `let Some(parent) = parent_dir`:
       - If `!parent.exists()`: create parent directories (`create_dir_all`); on Unix when `mode == Some(0o600)`, apply `set_permissions(parent, Permissions::from_mode(0o700))` on the newly created leaf parent directory!
     - Temp file directory: `parent_dir.unwrap_or_else(|| Path::new("."))`.
     - Create unique temp file `<tmp_dir>/.many-rusts-tmp-<pid>-<counter>` using `OpenOptions::new().write(true).create_new(true)` (and `.mode(m)` on Unix when `mode` is `Some(m)`), write `contents`, call `file.sync_all()`, call `file.set_permissions(Permissions::from_mode(m))` (`fchmod` on the open fd) on Unix when `mode` is `Some(m)`, `drop(file)` to close the fd, then atomically `std::fs::rename(&tmp_path, path)` (removing `tmp_path` on any error before rename).

   - **Masked Unix TTY token reader:**
     - `fn read_token_from_tty() -> anyhow::Result<String>`:
       - Verify `std::io::stdin().is_terminal()`; bail with actionable hint (`"stdin is not a TTY; pass --token-stdin or --token-file"`) if not.
       - Print `"Auth token: "` to stderr and **flush** `std::io::stderr().flush()?`.
       - On Unix (`#[cfg(unix)]`): call `libc::tcgetattr(fd, &mut orig)` checking return `== 0`, set `no_echo.c_lflag &= !libc::ECHO`, call `libc::tcsetattr(fd, libc::TCSANOW, &no_echo)` checking return `== 0`, install an RAII `Drop` guard that ALWAYS restores `orig` via `libc::tcsetattr(fd, libc::TCSANOW, &orig)`.
       - Read one line via `std::io::stdin().read_line(&mut line)?`, always print `eprintln!()` so the cursor moves to the next line.
       - If `bytes_read == 0` (Ctrl-D / EOF), return an error (`"cancelled: no token provided on TTY"`).
       - Trim `\r\n`, ensure non-empty, return token.
     - Always invoke `read_token_from_tty` and `--token-stdin` blocking reads inside `tokio::task::spawn_blocking(...)` so Tokio worker threads are never blocked!

   - **`run_login`:**
     ```rust
     #[derive(Debug, Clone)]
     pub struct LoginOptions {
         pub coordinator_url: Option<String>,
         pub tls_ca_cert: Option<PathBuf>,
         pub allow_insecure_http_token: bool,
         pub token_stdin: bool,
         pub token_file_in: Option<PathBuf>,
         pub token_file_out: Option<PathBuf>,
         pub json: bool,
     }

     pub async fn run_login(
         cli_config_path: Option<&Path>,
         opts: LoginOptions,
     ) -> anyhow::Result<()>;
     ```
     Exact order of operations (zero filesystem writes or dir creation until Step 8!):
     1. Reject mutual-exclusion violation immediately: if `opts.token_stdin && opts.token_file_in.is_some()`, bail (`"--token-stdin and --token-file cannot be used together"`).
     2. Resolve `cwd = std::env::current_dir()?`.
        Resolve `config_path`: `cli_config_path.map(PathBuf::from)`, else `std::env::var("MANY_RUSTS_CONFIG").ok().filter(|s| !s.is_empty()).map(PathBuf::from)`, else `Config::default_config_path().context("could not determine default config path")?`.
        Resolve `token_out_path`: `opts.token_file_out` else `Config::default_token_path().context("could not determine default token path")?`. Absolutize `token_out_path` against `cwd` if relative (`if token_out_path.is_relative() { cwd.join(&token_out_path) } else { token_out_path }`).
     3. Read existing `config_path` raw text in memory (uncontaminated by env var overlays!):
        - If `config_path` exists: read string and parse `file_cfg = Some(toml::from_str::<Config>(&existing_raw)?)` (return error immediately if unreadable or invalid TOML — preventing partial writes where token succeeds and config fails!).
        - If `NotFound`: `existing_raw = String::new()`, `file_cfg = None`.
        - Also compute `env_cfg: Option<Config>` from `Config::load(cli_config_path).ok()` strictly for stale-daemon socket discovery in Step 10 (NEVER use `env_cfg` for `same_url` or TLS/HTTP carry-over!).
        - Do **NOT** create any directories or call `resolved_daemon_socket()` here!
     4. Resolve `coordinator_url` with exact precedence:
        1. `opts.coordinator_url` (trimmed, non-empty)
        2. `std::env::var("MANY_RUSTS_COORDINATOR").ok().filter(|s| !s.is_empty())`
        3. `file_cfg.as_ref().map(|c| c.client.coordinator_url.clone()).filter(|u| *u != ClientConfig::default().coordinator_url)`
        4. If `!opts.token_stdin && std::io::stdin().is_terminal()`: prompt `"Coordinator URL (e.g. https://build.example.com:9876): "` on stderr (flush + `spawn_blocking` `read_line`, bailing on EOF or empty trimmed input); else bail (`"missing coordinator URL; pass --coordinator <url>"`).
        - Validate `coordinator_url.starts_with("https://") || coordinator_url.starts_with("http://")`.
     5. Resolve `effective_tls_ca_cert` and `effective_allow_insecure_http_token` using `file_cfg` (NOT env-overlaid `env_cfg`!) with ONE unified rule for BOTH `WhoAmI` (Step 7) and `config.toml` patching (Step 8):
        - `same_url = file_cfg.as_ref().is_some_and(|c| c.client.coordinator_url == coordinator_url);`
        - `effective_tls_ca_cert`:
          - If `let Some(p) = opts.tls_ca_cert`: `Some(if p.is_relative() { cwd.join(p) } else { p })`
          - Else if `same_url`: `file_cfg.as_ref().and_then(|c| c.client.tls_ca_cert.clone())`
          - Else: `None` (switching Coordinator URL clears stale CA cert via `TomlPatchValue::Remove`!).
        - `effective_allow_insecure_http_token`:
          - If `crate::transport::is_https_url(&coordinator_url)`: `false` (switching to `https://` removes stale `allow_insecure_http_token` via `TomlPatchValue::Remove`!).
          - Else: `opts.allow_insecure_http_token || (same_url && file_cfg.as_ref().is_some_and(|c| c.client.allow_insecure_http_token))`.
        - If `!crate::transport::is_https_url(&coordinator_url) && !effective_allow_insecure_http_token`, bail with a clear TLS-required error (`"refusing to send bearer token over plaintext http://; use https:// or pass --allow-insecure-http-token"`).
     6. Obtain `secret: AuthTokenSecret` (strictly NEVER via CLI arg):
        - If `opts.token_stdin`: read raw string via `spawn_blocking` with `.take(4097)` (rejecting `> 4096` bytes), trim `\r\n`, validate via `AuthTokenSecret::new(raw)?`.
        - Else if `let Some(ref src) = opts.token_file_in`: `crate::transport::load_auth_token_file(src)?` (already returns `AuthTokenSecret`).
        - Else: `let raw = tokio::task::spawn_blocking(read_token_from_tty).await??; AuthTokenSecret::new(raw)?`.
     7. **Verify credentials against Coordinator BEFORE touching disk:**
        - Build `probe_cfg = ClientConfig { coordinator_url: coordinator_url.clone(), tls_ca_cert: effective_tls_ca_cert.clone(), allow_insecure_http_token: effective_allow_insecure_http_token, auth_token_env: Some(secret.clone()), auth_token_file: None, ..ClientConfig::default() }`.
        - Start timer `t0 = Instant::now()`.
        - Connect via `connect_coordinator_channel(&probe_cfg).await?` and call `tokio::time::timeout(Duration::from_secs(10), IdentityServiceClient::new(ch).who_am_i(WhoAmIRequest {})).await??.into_inner()`.
        - Record `rtt_ms = t0.elapsed().as_millis() as u64`.
        - Decode role via `TokenRole::try_from(resp.role).ok().and_then(|r| AuthRole::from_proto(r).ok()).map(AuthRole::as_str).unwrap_or("unknown")` (matching `src/coordinator/admin_cli.rs:558-562`).
        - If connect, TLS, timeout, or auth fails, return `Err` immediately — **zero files or directories created or modified**!
     8. **Prepare & validate patched `config.toml` in memory BEFORE writing token:**
        - Build `updates`:
          - `("coordinator_url", TomlPatchValue::String(coordinator_url.clone()))`
          - `("auth_token_file", TomlPatchValue::String(token_out_path.to_string_lossy().into_owned()))`
          - `("tls_ca_cert", match &effective_tls_ca_cert { Some(p) => TomlPatchValue::String(p.to_string_lossy().into_owned()), None => TomlPatchValue::Remove })`
          - `("allow_insecure_http_token", if effective_allow_insecure_http_token { TomlPatchValue::Bool(true) } else { TomlPatchValue::Remove })`
        - `let patched = patch_toml_section_keys(&existing_raw, "client", &updates)?;`
        - `let new_cfg: Config = toml::from_str(&patched).context("patched config failed validation")?;`
        - Capture pre-login candidate sockets read-only (never creating dirs!):
          - `file_socket = file_cfg.as_ref().and_then(|c| c.daemon_socket_path_readonly().ok()).map(|(p, _)| p);`
          - `env_socket = env_cfg.as_ref().and_then(|c| c.daemon_socket_path_readonly().ok()).map(|(p, _)| p);`
     9. **Atomic disk writes:**
        - Write token file first: `atomic_write_file(&token_out_path, format!("{}\n", secret.as_str()).as_bytes(), Some(0o600))?`.
        - Write patched config: `atomic_write_file(&config_path, patched.as_bytes(), None)?`.
     10. **Cleanly stop stale local daemon(s) via RPC (never spawning, never sending OS signals):**
         - Compute `post_login_socket = new_cfg.daemon_socket_path_readonly().ok().map(|(p, _)| p);`.
         - Deduplicate `[file_socket, env_socket, post_login_socket]`.
         - For each `sock` where `std::fs::symlink_metadata(&sock).is_ok()`:
           - Call `tokio::time::timeout(Duration::from_secs(6), DaemonClient::for_socket(sock.clone()).shutdown()).await` (`6s` accommodates `BG_C_PUT_SHUTDOWN_DRAIN_TIMEOUT = 5s`).
           - If `Ok(Ok(()))`: poll every 25ms up to 2s until `tokio::net::UnixStream::connect(&sock).await.is_err()` (so the daemon finishes draining and unlinking its socket before `login` returns!), then increment `daemons_stopped += 1`.
           - Treat `NotFound` / `ConnectionRefused` / error as no live daemon (do not fail login).
     11. Emit JSON (`serde_json::to_string_pretty(&LoginResultJson { ... })?`) when `opts.json`, else concise human summary (role, tenant_id, token_id, allowed_pools, quota summary `max_concurrent_jobs`/`fair_share_weight` when `resp.quotas.is_some()`, RTT, config path, token path, daemons stopped) — **NEVER** printing the raw token!

   - **`run_init`:**
     ```rust
     #[derive(Debug, Clone)]
     pub struct InitOptions {
         pub dir: Option<PathBuf>,
         pub write_cargo_config: bool,
         pub force: bool,
         pub json: bool,
     }

     pub async fn run_init(
         cli_config_path: Option<&Path>,
         opts: InitOptions,
     ) -> anyhow::Result<()>;
     ```
     Exact steps:
     1. Resolve working dir (`opts.dir` or `std::env::current_dir()?`).
     2. Run `tokio::process::Command::new("cargo").args(["metadata", "--no-deps", "--format-version", "1"]).current_dir(&dir).stdin(Stdio::null()).env("RUSTC_WRAPPER", "").env("RUSTC_WORKSPACE_WRAPPER", "").env_remove("MANY_RUSTS_AUTH_TOKEN")` (explicitly setting empty `RUSTC_WRAPPER`/`RUSTC_WORKSPACE_WRAPPER` so Cargo cannot fall back to a broken/uninstalled wrapper in `.cargo/config.toml` or `~/.cargo/config.toml`!). Parse JSON output: extract `workspace_root: PathBuf`, `workspace_members: HashSet<String>`, and collect `member_crates: Vec<String>` by filtering `packages` where `workspace_members.contains(pkg["id"])` and taking `pkg["name"]` (sorted). Return clear error if not inside a Cargo project.
     3. Probe local `rustc` in `workspace_root` via `spawn_blocking`: `rustc_bin = std::env::var_os("RUSTC").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("rustc"))`, call `crate::worker::toolchain::probe_rustc_binary_in_dir(&rustc_bin, Some(&workspace_root))` and `crate::worker::toolchain::detect_glibc_version()`.
     4. Load user config best-effort (`Config::load(cli_config_path).ok()`): extract `auto_env_discovery = cfg.as_ref().map(|c| c.client.auto_env_discovery).unwrap_or(true)`. If `!auto_env_discovery`, push warning `"client.auto_env_discovery is disabled; crates using env!/option_env! may require explicit client.forward_env entries"`.
     5. Inspect `<workspace_root>/.cargo/config.toml` and legacy `<workspace_root>/.cargo/config`:
        - Determine target file & warnings:
          - Both exist: push warning `"both .cargo/config.toml and legacy .cargo/config exist; Cargo ignores .cargo/config when .cargo/config.toml is present"`; `inspect_path = Some(config_toml_path)`.
          - Only `.cargo/config` exists: push warning `"legacy .cargo/config detected (prefer renaming to .cargo/config.toml)"`; `inspect_path = Some(legacy_config_path)`.
          - Only `.cargo/config.toml` exists: `inspect_path = Some(config_toml_path)`.
          - Neither exists: `inspect_path = None`.
        - If `let Some(ref p) = inspect_path`: read and parse with `toml::from_str::<toml::Value>`:
          - On parse failure: if `opts.write_cargo_config` return error; in read-only mode push warning `"failed to parse {}: {err}"` and continue.
          - On parse success: inspect:
            - `[build].rustc-wrapper` (record existing value)
            - `[build].rustc-workspace-wrapper` (warn if set to something other than `"many-rusts"`)
            - `[env]` table (note detected env keys count in warnings/info if present)
            - `rustflags` (handling BOTH TOML string and array-of-strings!) under `[build]` and every `[target.<k>]` table — warn if any flag mentions `linker=` or `-fuse-ld` (custom local linkers affect remote linking compatibility)
            - `[target.<k>].linker` — warn if custom linker is configured.
     6. If `opts.write_cargo_config`:
        - Determine `target_path`:
          - If legacy `.cargo/config` exists and `.cargo/config.toml` does NOT exist:
            - If `!opts.force`: return clear error `"legacy .cargo/config exists; pass --force to patch .cargo/config in place (or rename it to .cargo/config.toml first)"`.
            - If `opts.force`: `target_path = legacy_config_path` (patches `.cargo/config` in place rather than silently shadowing it!).
          - Otherwise: `target_path = config_toml_path`.
        - If existing `[build].rustc-wrapper` is `Some(other)` where `other != "many-rusts"` and `!opts.force`: return clear error `"existing [build].rustc-wrapper = {:?} found in {}; pass --force to overwrite"`.
        - Read `existing_raw` (`""` if `target_path` does not exist), patch `[build]` with `[("rustc-wrapper", TomlPatchValue::String("many-rusts".to_string())), ("incremental", TomlPatchValue::Bool(false))]` via `patch_toml_section_keys`, write via `atomic_write_file(&target_path, patched.as_bytes(), None)?`, and set `cargo_config_path = Some(target_path)` and `cargo_config_written = true` in `InitResultJson`.
     7. Print JSON (`InitResultJson`) or concise human summary (workspace root, member count, rustc/host/glibc, `auto_env_discovery`, recommended `many-rusts cargo build` command, any warnings, whether cargo config was written).

   - **`run_doctor` (all 7 checks specified in full):**
     ```rust
     #[derive(Debug, Clone)]
     pub struct DoctorOptions {
         pub coordinator_override: Option<String>,
         pub tls_ca_cert_override: Option<PathBuf>,
         pub auth_token_file_override: Option<PathBuf>,
         pub json: bool,
     }

     /// Runs all 7 diagnostic checks and returns exit code `0` (zero `Fail`) or `1` (any `Fail`).
     pub async fn run_doctor(
         cli_config_path: Option<&Path>,
         opts: DoctorOptions,
     ) -> anyhow::Result<i32>;
     ```
     Runs all 7 checks in exact order without aborting early, NEVER creating directories or writing files:
     1. **`config`:**
        - Determine whether an explicit config file was specified (`cli_config_path.is_some()` or non-empty `MANY_RUSTS_CONFIG`), or whether the default config path exists on disk (`Config::default_config_path().is_some_and(|p| p.exists())`).
        - Call `Config::load(cli_config_path)`:
          - On `Err(e)`: record `Fail` (`"failed to load config: {e:#}"`), set `loaded_cfg = None`.
          - On `Ok(mut cfg)`:
            - Apply overrides:
              - If `let Some(url) = opts.coordinator_override`: `cfg.client.coordinator_url = url;`
              - If `let Some(ca) = opts.tls_ca_cert_override`: `cfg.client.tls_ca_cert = Some(ca);`
              - If `let Some(tf) = opts.auth_token_file_override`: `cfg.client.auth_token_file = Some(tf); cfg.client.auth_token_env = None;` *(matching `src/main.rs:97-103`!)*
            - If explicit config OR default config file exists: record `Pass` (detail includes path & `coordinator_url`).
            - Else (no `config.toml` found, using defaults): record `Warn` (`"no config.toml found (using defaults; run `many-rusts login` to configure)"`).
            - Set `loaded_cfg = Some(cfg)`.
     2. **`token_file`:**
        - If `loaded_cfg.is_none()`: record `Skip` (`"skipped because config failed to load"`).
        - Else inspect `cfg.client`:
          - If `cfg.client.auth_token_env.is_some()`: record `Pass` (`"using token from MANY_RUSTS_AUTH_TOKEN env"`).
          - Else if `let Some(ref path) = cfg.client.auth_token_file`:
            - Inspect `std::fs::metadata(path)` and validate via `crate::transport::load_auth_token_file(path)`:
              - On `Err(e)`: record `Fail` (`"token file {} invalid/unreadable: {e:#}"`).
              - On `Ok(_)`: on Unix mask `let perm = meta.permissions().mode() & 0o7777;` and check `perm & 0o077 != 0` -> if group/world-readable, record `Warn` (`"token file {} has permissive mode {:04o}; run `chmod 600 {}`"`); else record `Pass` (`"token file {} readable (mode {:04o})"`).
          - Else (both `None`): record `Pass` (`"no auth token configured (unauthenticated LAN mode)"`).
     3. **`local_toolchain` (ALWAYS runs, even if `config` failed!):**
        - Probe `rustc_bin` (`$RUSTC` if non-empty else `"rustc"`) via `spawn_blocking` calling `probe_rustc_binary(&rustc_bin)`:
          - On `Err(e)` or `Ok(None)`: record `Fail` (`"failed to probe local rustc"`), set `local_tc = None`.
          - On `Ok(Some(tc))`: also call `detect_glibc_version()` and `probe_native_linker_available()` as **informational detail** (NEVER failing on `probe_native_linker_available() == false`, because non-Linux/macOS and musl return `false` by design!). Record `Pass` (detail: `rustc_release`, `host_triple`, `commit_hash` prefix, optional `glibc`, `native_cc_linker`). Set `local_tc = Some(tc)`.
     4. **`coordinator_auth`:**
        - If `loaded_cfg.is_none()` or `token_file` was `Fail`: record `Skip`.
        - Else connect via `connect_coordinator_channel(&cfg.client).await` and call `tokio::time::timeout(Duration::from_secs(10), IdentityServiceClient::new(ch).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).who_am_i(WhoAmIRequest {})).await` measuring RTT:
          - On error/timeout: record `Fail` (`"coordinator auth/TLS check failed: ..."`), set `channel_and_whoami = None`.
          - On `Ok(Ok(resp))`: decode role via `TokenRole::try_from(resp.role).map_err(|_| ...).and_then(AuthRole::from_proto)` (mirroring `src/coordinator/admin_cli.rs:558-560`; if invalid role enum, record `Fail`), record `Pass` (detail: role, tenant_id, multi_tenant, RTT ms), store `(channel, role, resp)` for checks 5 & 6.
     5. **`cluster_workers`:**
        - If `channel_and_whoami.is_none()`: record `Skip`.
        - Else if `role == AuthRole::Worker`: record `Skip` (`"skipped for worker role (GetClusterStatus requires client/admin role)"`).
        - Else call `tokio::time::timeout(Duration::from_secs(10), ExecutionServiceClient::new(ch.clone()).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).get_cluster_status(GetClusterStatusRequest { host_triple: local_tc.as_ref().map(|t| t.info.host_triple.clone()) })).await`:
          - On error/timeout: record `Fail` (`"GetClusterStatus failed: ..."`).
          - On `Ok(Ok(status))`:
            - Total workers = `status.workers.len()`.
            - If `let Some(ref tc) = local_tc`: compute `matching_cores = crate::client::cargo_cmd::matching_cluster_cores(&status, &tc.info.host_triple)` and `exact_commit_match = status.workers.iter().any(|w| w.toolchains.iter().any(|wt| wt.commit_hash == tc.info.commit_hash && wt.target_triples.iter().any(|t| t == &tc.info.host_triple)))`.
              - If `total == 0` or `matching_cores == 0`: record `Warn` (detail explains 0 matching workers for `host_triple`).
              - Else if `!exact_commit_match`: record `Warn` (`"{total} worker(s) ({matching_cores} cores) online for {}, but none advertise exact rustc commit {}"`).
              - Else: record `Pass` (`"{total} worker(s), {matching_cores} matching core(s) for {} (rustc {} matched)"`).
            - Else (if `local_tc` failed): `Pass` if `total > 0` else `Warn` (`"0 workers connected"`).
     6. **`cas_access`:**
        - If `channel_and_whoami.is_none()`: record `Skip`.
        - Else if `matches!(role, AuthRole::Worker | AuthRole::Admin)`: record `Skip` (`"skipped for {} role (FindMissingBlobs requires tenant/prewarmer/legacy role)"`).
        - Else call `tokio::time::timeout(Duration::from_secs(10), CasServiceClient::new(ch.clone()).find_missing_blobs(FindMissingBlobsRequest { digests: vec![crate::proto::EMPTY_BLAKE3_HEX.to_string()], crates_io_hints: vec![], session_id: String::new() })).await`:
          - On `Ok(Ok(_))`: record `Pass` (`"read-only CAS probe succeeded"` — `Ok` is ALWAYS `Pass`, even when `EMPTY_BLAKE3_HEX` appears in `missing_digests` on an empty CAS!).
          - On error/timeout: record `Fail` (`"CAS FindMissingBlobs failed: ..."`).
     7. **`local_daemon` (strictly read-only — never creates dirs or spawns daemon!):**
        - If `loaded_cfg.is_none()`: record `Skip`.
        - Else compute `cfg.daemon_socket_path_readonly()`:
          - On `Err(e)`: record `Skip` (`"cannot compute daemon socket path: {e:#}"`, e.g., when token file was unreadable).
          - On `Ok((sock_path, needs_private_dir_check))`:
            - If `needs_private_dir_check`, call `Config::inspect_private_dir_0700(sock_path.parent().unwrap())`:
              - On `Err(e)`: record `Fail` (`"unsafe daemon socket directory: {e:#}"`), done.
              - On `Ok(false)` (dir doesn't exist yet): record `Pass` (`"no local daemon running (starts automatically on first build)"`), done.
            - Check `std::fs::symlink_metadata(&sock_path)`:
              - `Err(e)` if `e.kind() == ErrorKind::NotFound`: record `Pass` (`"no local daemon running (starts automatically on first build)"`).
              - `Err(e)` (other error, e.g. `PermissionDenied`): record `Warn` (`"cannot inspect daemon socket {}: {e}"`).
              - `Ok(_)`: try `tokio::time::timeout(Duration::from_secs(1), tokio::net::UnixStream::connect(&sock_path)).await`:
                - `Ok(Ok(_))`: record `Pass` (`"local daemon reachable at {}"`).
                - `Ok(Err(e))` where `e.kind() == ErrorKind::ConnectionRefused`: record `Warn` (`"stale daemon socket at {} (will be cleaned up on next build)"`).
                - Other error / timeout: record `Warn` (`"daemon socket {} unresponsive: ..."`).
     - `let ok = checks.iter().all(|c| c.status != CheckStatus::Fail);`
     - Emit JSON (`serde_json::to_string_pretty(&DoctorResultJson { ok, checks })?`) when `opts.json`, else formatted `[PASS]` / `[WARN]` / `[FAIL]` / `[SKIP]` checklist.
     - Return `Ok(if ok { 0 } else { 1 })`.

**Steps:**
1. Add `resolved_config_dir_with_env`, `default_config_path`, `default_token_path`, `daemon_socket_path_readonly`, `daemon_socket_path_readonly_with_env`, and `inspect_private_dir_0700` inside `impl Config` in `src/config.rs`, refactoring `load_with_env` and `resolved_daemon_socket_with_env` to reuse them.
2. Add `probe_rustc_binary_in_dir` in `src/worker/toolchain.rs`.
3. Make `connect_coordinator_channel` `pub` in `src/coordinator/admin_cli.rs`.
4. Create `src/client/onboard.rs` and export `pub mod onboard;` in `src/client/mod.rs`.
5. Add unit tests in `src/config.rs` and `src/client/onboard.rs`.

**Tests:**
- `config::tests::resolved_config_dir_with_env_precedence` (non-empty `XDG_CONFIG_HOME`, empty `XDG_CONFIG_HOME`, unset `XDG_CONFIG_HOME`)
- `config::tests::daemon_socket_path_readonly_does_not_create_dirs`
- `client::onboard::tests::patch_toml_section_keys_preserves_comments_and_other_sections_idempotently`
- `client::onboard::tests::patch_toml_section_keys_handles_spaced_headers_subtables_quoted_keys_and_hash_in_strings`
- `client::onboard::tests::patch_toml_section_keys_handles_multiline_strings_arrays_4_5_quotes_eof_newline_and_noop_remove`
- `client::onboard::tests::patch_toml_section_keys_rejects_inline_table_and_dotted_root_keys`
- `client::onboard::tests::atomic_write_file_enforces_0600_parent_0700_and_bare_relative_filename`

**Done when:**
- `cargo test --lib config::tests` passes.
- `cargo test --lib client::onboard::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes.

**Commit:** `m9e1: add config/toolchain helpers and onboarding logic for login, init, and doctor`

---

## Phase 9e1.2 — Wire `login`, `init`, `doctor` Subcommands in `src/cli.rs` & `src/main.rs`

**Goal:** Register `login`, `init`, and `doctor` in `Command` and `KNOWN_SUBCOMMANDS`, enforce `--token-stdin`/`--token-file` mutual exclusion, handle deferred config loading for `login`/`init`/`doctor`, set quiet default tracing for CLI commands, and add CLI unit tests.

**Edit:**
- `src/cli.rs`
- `src/main.rs`

**Contracts:**

1. **`src/cli.rs`:**
   - Add `"login"`, `"init"`, `"doctor"` to `KNOWN_SUBCOMMANDS` (`lines 223–234`).
   - Add `Command` variants:
     ```rust
     /// Authenticate with a Coordinator, store token in a 0600 file, and update client config.
     Login {
         #[arg(long)]
         coordinator: Option<String>,
         #[arg(long)]
         tls_ca_cert: Option<PathBuf>,
         #[arg(long)]
         allow_insecure_http_token: bool,
         #[arg(long, conflicts_with = "token_file_in")]
         token_stdin: bool,
         #[arg(long = "token-file")]
         token_file_in: Option<PathBuf>,
         #[arg(long = "token-out")]
         token_file_out: Option<PathBuf>,
         #[arg(long)]
         json: bool,
     },
     /// Inspect a Cargo workspace and optionally configure .cargo/config.toml.
     Init {
         #[arg(long)]
         dir: Option<PathBuf>,
         #[arg(long)]
         write_cargo_config: bool,
         #[arg(long)]
         force: bool,
         #[arg(long)]
         json: bool,
     },
     /// Run end-to-end diagnostics for config, auth, local toolchain, cluster, and CAS.
     Doctor {
         #[arg(long)]
         coordinator: Option<String>,
         #[arg(long)]
         tls_ca_cert: Option<PathBuf>,
         #[arg(long)]
         auth_token_file: Option<PathBuf>,
         #[arg(long)]
         json: bool,
     },
     ```
     *(Notice: NO `--token <raw>` flag exists on `Login` — D16 strictly forbids secrets on CLI argv!)*

2. **`src/main.rs`:**
   - Use `"warn"` default tracing filter for `Command::Wrap { .. } | Command::Cargo { .. } | Command::Login { .. } | Command::Init { .. } | Command::Doctor { .. } | Command::Whoami { .. } | Command::Token { .. }` (and `Command::Usage { .. }` once M9d is merged) so human and `--json` outputs stay clean without `INFO` log lines.
   - Dispatch `Command::Login { .. }`, `Command::Init { .. }`, and `Command::Doctor { .. }` **BEFORE** `Config::load(cli.config.as_deref())?` at `src/main.rs:84` by matching `cli.command` early (returning early `Ok(code)` so the remaining arms fall through to `Config::load` with `unreachable!()` for `Login`/`Init`/`Doctor` in the second `match` — avoiding partial moves of `cli`!).
   - Exact top-level flag fallback mapping:
     - On `Command::Login`:
       - `tls_ca_cert`: `tls_ca_cert.or(cli.tls_ca_cert)`
       - `token_file_in`: `token_file_in.or(cli.auth_token_file)` (and note `run_login` rejects `token_stdin && token_file_in.is_some()` so top-level `--auth-token-file` + `--token-stdin` fails cleanly!)
     - On `Command::Doctor`:
       - `tls_ca_cert_override`: `tls_ca_cert.or(cli.tls_ca_cert)`
       - `auth_token_file_override`: `auth_token_file.or(cli.auth_token_file)`
     - On `Command::Init`: passes `cli.config.as_deref()` into `run_init` so `auto_env_discovery` checks the active config file.

**Steps:**
1. Update `src/cli.rs` (`Command`, `KNOWN_SUBCOMMANDS`, unit tests).
2. Update `src/main.rs` (tracing level, early dispatch for `Login`/`Init`/`Doctor`, top-level flag fallbacks).

**Tests:**
- `cli::tests::cli_parses_login_init_and_doctor_and_blocks_raw_token_arg` (also verifies `--token-stdin` + `--token-file` fails clap parsing!)

**Done when:**
- `cargo test --lib cli::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9e1: wire login, init, and doctor CLI subcommands`

---

## Phase 9e1.3 — End-to-End Onboarding CLI Tests (`login`, `init`, `doctor`)

**Goal:** Prove end-to-end with the real `many-rusts` binary against a live HTTPS multi-tenant Coordinator + worker that `login`, `init`, and `doctor` work cleanly across happy paths and failure cases.

**Edit:**
- `tests/m9e1_onboarding_cli_e2e.rs` (new)

**Steps:**
1. Create `tests/m9e1_onboarding_cli_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` running `env!("CARGO_BIN_EXE_many-rusts")`.
2. Add a helper that sanitizes inherited environment variables (`MANY_RUSTS_*`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_*`, mirroring `SANITIZED_ENV_VARS` in `tests/m9a1_multitenant_auth_e2e.rs:44-116`) AND sets an isolated `XDG_RUNTIME_DIR` inside each test's `TempDir` on every child `many-rusts` command so host env and `/tmp/many-rusts-<uid>` never leak into tests.
3. Implement **3 concrete E2E tests:**
   - **`m9e1_e2e_login_validates_writes_0600_token_patches_config_and_stops_stale_daemon`:**
     - Start HTTPS multi-tenant Coordinator (`require_sandboxed_workers: Some(false)`).
     - Pre-populate an isolated `XDG_CONFIG_HOME/many-rusts/config.toml` with comments and an unrelated `[client]` setting (`bwob = true`).
     - Run `many-rusts login --coordinator <url> --tls-ca-cert <ca> --token-stdin` with an **invalid** token → assert non-zero exit AND original `config.toml` untouched, no token file written, AND `!runtime_dir.join("many-rusts").exists()`!
     - Spawn a live local daemon on an explicit `--socket` configured in `config.toml`, then run `many-rusts login --coordinator <url> --tls-ca-cert <ca> --token-stdin --json` with a valid Tenant token → assert exit `0`, JSON parses cleanly (`tenant_id == Some("acme")`, `daemons_stopped == 1`), stdout+stderr NEVER contain the raw token string, token file has Unix mode `0o600`, `config.toml` preserves comments & `bwob = true` while updating `coordinator_url` + `auth_token_file` + `tls_ca_cert`, and connecting to the daemon socket immediately returns an error (daemon finished stopping)!
   - **`m9e1_e2e_init_detects_workspace_and_patches_cargo_config_idempotently`:**
     - Create a temp Cargo workspace; run `many-rusts init --dir <ws> --json` (read-only) → assert exit `0`, detects `workspace_root`, `member_crates`, `rustc_release`, `auto_env_discovery == true`, and does not create `.cargo/config.toml`.
     - Run `many-rusts init --dir <ws> --write-cargo-config` on a workspace with an existing `.cargo/config.toml` containing comments and `[env] FOO = "bar"` → assert comments & `[env]` preserved, `[build] rustc-wrapper = "many-rusts"` & `incremental = false` added, and re-running is idempotent!
     - Set `[build] rustc-wrapper = "sccache"` → assert `--write-cargo-config` fails without `--force` and succeeds with `--force`!
   - **`m9e1_e2e_doctor_json_reports_all_checks_healthy_and_diagnoses_failures`:**
     - Using the logged-in config against a live HTTPS multi-tenant Coordinator (`require_sandboxed_workers: Some(false)`) + unsandboxed test worker, run `many-rusts doctor --json` → assert exit `0`, `ok == true`, and all 7 checks (`config`, `token_file`, `local_toolchain`, `coordinator_auth`, `cluster_workers`, `cas_access`, `local_daemon`) report `"pass"`!
     - Revoke the token and re-run `many-rusts doctor --json` → assert exit `1`, `ok == false`, and `coordinator_auth` reports `"fail"`!
     - Corrupt `config.toml` and re-run `many-rusts doctor --json` → assert exit `1`, `ok == false`, `config` reports `"fail"`, and `local_toolchain` still ran (`"pass"`)!

**Tests:**
- All 3 tests in `tests/m9e1_onboarding_cli_e2e.rs`.

**Done when:**
- `cargo test --test m9e1_onboarding_cli_e2e` passes (3/3) on `precision-5770-vm`.
- `cargo test --lib` + `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `m9e1: add E2E tests for login, init, and doctor onboarding CLI`
