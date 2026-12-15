---
name: shardc
description: Build, test, check, and clippy Rust workspaces faster using shardc distributed compilation and shared action caching, or inspect cluster status and diagnostics via the shardc CLI or native `shardc mcp` server.
---

# shardc: Distributed Rust Compilation for AI Coding Agents

Use `shardc` to accelerate `cargo build`, `cargo test`, `cargo check`, `cargo clippy`, `cargo bench`, and `cargo doc` across remote worker pools and shared BLAKE3 Content-Addressed Storage / Action Cache.

## When to Use `shardc`

- **Rust builds, tests, checks, and clippy** in single-repo workspaces or **parallel git worktrees** (all worktrees share the coordinator's CAS and Action Cache, avoiding redundant cold compiles).
- **CI runners and agent sandboxes** with limited local CPU cores.
- **Checking cluster health or troubleshooting compilation behavior** before running a large workspace build.

## Setup & Authentication

Install the `shardc` binary (if not already on `PATH`):

```bash
curl -fsSL https://shardc.dev/install.sh | sh
```

Authenticate and configure your client (`~/.config/shardc/config.toml` and `~/.shardc/shims/cargo`):

```bash
shardc login
shardc status
shardc doctor
```

## Preferred Invocation (`shardc cargo` vs. `RUSTC_WRAPPER`)

- **Always prefer `shardc cargo <args...>`** (or plain `cargo <args...>` when `~/.shardc/shims/cargo` is first on `PATH` and `shardc` is configured):
  ```bash
  shardc cargo check --workspace
  shardc cargo test -p my-crate
  shardc cargo clippy --all-targets -- -D warnings
  ```
  `shardc cargo` automatically:
  1. Scales `CARGO_BUILD_JOBS` to `cluster_cores + local_cores`
  2. Enables Thin `./target` (`--thin-target`) lazy artifact hydration for fast `check` / `test`
  3. Injects C/C++ caching wrappers (`HOST_CC` / `HOST_CXX` / `CC_<triple>`)
  4. Wraps `rustdoc` hydration and records build telemetry

- **Do NOT set bare `RUSTC_WRAPPER=shardc` directly.** Setting `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`, or `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER` bypasses `-j` scaling, Thin `./target`, C/C++ caching, and `rustdoc` wrapping. If you use `shardc mcp`, `shardc_cargo` automatically strips those variables before invoking `shardc cargo`.

## Using the Native MCP Server (`shardc mcp`)

`shardc` includes a zero-dependency local `stdio` MCP server (`shardc mcp`, JSON-RPC 2.0 protocol `"2024-11-05"`). Add it to your agent configuration (**Claude Code**, **Codex**, **Cursor**, or **Antigravity**):

```json
{
  "mcpServers": {
    "shardc": {
      "command": "shardc",
      "args": ["mcp"]
    }
  }
}
```

Optional flags: `--default-cwd <DIR>` (default working directory for `shardc_cargo`) and `--default-timeout-secs <SECS>` (default `300`, max `1800`). Global flags such as `--config <PATH>` must precede `mcp` (e.g. `["--config", "/path/to/config.toml", "mcp"]`).

### Exposed MCP Tools

1. **`shardc_status`** (no arguments)
   - Returns structured JSON with coordinator reachability, URL, online workers (`worker_id`, `cpu_cores`, `max_concurrent_jobs`, `active_jobs`, `toolchains`, `sandbox_mode`, `last_heartbeat_ms_ago`), cluster/burst cores, auth/whoami role & trial status, config load state, `cargo` PATH shim status, and any `RUSTC_WRAPPER` env warning.
2. **`shardc_cargo`** (`{ "args": ["..."], "cwd"?: "...", "timeout_secs"?: 300 }`)
   - Executes allowlisted non-interactive Cargo commands (`build`, `b`, `test`, `t`, `check`, `c`, `clippy`, `bench`, `doc`, with optional leading `+toolchain`) via `shardc cargo`.
   - Rejects interactive or unsafe overrides (`run`, `watch`, `publish`, `doc --open`, `--config`, `-Z`, `--unstable-options`, `--rustc-wrapper`).
   - Enforces timeout with Unix process-group cleanup and caps captured `stdout`/`stderr` at 64 KiB each (reporting `*_total_bytes` and `*_truncated`).
3. **`shardc_doctor`** (no arguments)
   - Runs all `shardc doctor` diagnostic checks plus two agent checks: `cargo_shim` (symlink + `PATH` precedence + config activation) and `rustc_wrapper` (detecting raw `RUSTC_WRAPPER` env overrides).

## Troubleshooting

- **Local fallback / coordinator unreachable**: `shardc` transparently falls back to local `rustc` execution if the coordinator is offline or unreachable (`SHARDC_DISABLE=1` or `client.disable = true` also forces local execution, whereas `shardc --no-cache cargo ...` or `SHARDC_NO_CACHE=1` bypasses remote Action Cache hits while still compiling remotely). Run `shardc doctor` (or `shardc_doctor`) to inspect connectivity, auth token validity, and daemon status.
- **Thin `./target` stubs**: With `--thin-target` enabled, unreferenced `.rlib`/`.rmeta` artifacts in `target/shardc/` may remain lightweight stubs until needed by linking, `rustdoc`, or `test`. To inspect why stubs were or were not hydrated in a target directory, run:
  ```bash
  shardc hydrate --why
  ```
- **Offline / air-gapped builds**: Pass `SHARDC_DISABLE=1` or `--offline` to Cargo; if the `cargo` PATH shim is installed without a `config.toml`, it acts as a transparent passthrough to real `cargo`.
