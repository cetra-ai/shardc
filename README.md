# shardc

A Fair Source ([FSL-1.1-ALv2](LICENSE.md)), self-hostable distributed compilation system for Cargo/Rust projects.

Run `shardc cargo build` (or plain `cargo build` when installed via `install.sh`'s passive `cargo` shim) on your workstation, and eligible `rustc` and C/C++ invocations are transparently distributed across a pool of Linux worker machines — backed by a BLAKE3 Content-Addressed Storage (CAS) layer and SQLite Action Cache.

---

## Architecture

A single `shardc` binary implements all three roles (**Client**, **Coordinator**, and **Worker**). All network connections are **outbound toward the Coordinator's single plaintext HTTP/2 gRPC port** — workers and clients require zero inbound firewall ports.

```text
┌──────────────────────────────────────────────────────────┐
│ Developer Machine (Linux) — Client Role                  │
│                                                          │
│  shardc cargo <args...>  (or passive cargo shim)         │
│        │                                                 │
│        ▼                                                 │
│  Wrapper Shim (per rustc call; local fallback runs here) │
│        │ Unix domain socket                              │
│        ▼                                                 │
│  Local Client Daemon (auto-spawned, lockfile-guarded)    │
│   • Persistent gRPC channel pool                         │
│   • File hash, rustc -vV, & glibc probe caches           │
│   • Path-independent transitive DAG tracker              │
│   • Epoch-based local FIFO jobserver                     │
└────────────────────────────┬─────────────────────────────┘
                             │ Outbound gRPC (HTTP/2 + zstd)
                             ▼
┌──────────────────────────────────────────────────────────┐
│ Coordinator (Linux host, single gRPC port :9876)         │
│   • Worker Registry & Heartbeat Leases                   │
│   • Speed-Weighted Scheduler, TryLocal & Failover        │
│   • Shared Uncompressed Disk CAS (BLAKE3, pinned LRU)    │
│   • Persistent SQLite (WAL) Action Cache                 │
└──────────────▲───────────────────────────▲───────────────┘
               │ Outbound bidi gRPC stream │ Outbound bidi gRPC stream
               │ + CAS blob RPCs           │ + CAS blob RPCs
┌──────────────┴────────────┐ ┌────────────┴──────────────┐
│ Worker 1 (Linux)          │ │ Worker N (Linux)          │
│  • rustup toolchain index │ │  • rustup toolchain index │
│  • Local CAS + hardlinks  │ │  • Local CAS + hardlinks  │
│  • Epoch FIFO jobserver   │ │  • Epoch FIFO jobserver   │
│  • Sandboxed rustc exec   │ │  • Sandboxed rustc exec   │
└───────────────────────────┘ └───────────────────────────┘
```

See [docs/DESIGN.md](docs/DESIGN.md) for the full design specification and protocol contracts.

---

## Prerequisites

- Linux (x86_64 or aarch64) with `rustup` and Rust toolchains installed
- Build dependencies (for building `shardc` from source): Rust toolchain (`cargo`) and `protoc` (Protocol Buffers compiler)

---

## Quickstart

### 1. Build from source

```bash
cargo build --release
# Binary is at ./target/release/shardc
```

Install onto your `$PATH` (for example `/usr/local/bin/shardc` or `~/.cargo/bin/shardc`) on the Coordinator, Worker machines, and Developer machine.

### 2. Start the Coordinator

On an always-on Linux machine on your LAN/Tailscale network:

```bash
shardc coordinator --listen 0.0.0.0:9876
```

### 3. Connect Linux Workers

On each worker machine (replacing `192.168.1.10` with your Coordinator's LAN/Tailscale IP):

```bash
shardc worker \
  --coordinator http://192.168.1.10:9876 \
  --worker-id "$(hostname)"
```

Workers automatically discover installed `rustup` toolchains, detect host glibc, calibrate an initial CPU speed score, and default `--max-jobs` to their CPU core count (coordinating LLVM threads across concurrent `rustc` jobs via an epoch-based FIFO jobserver).

Optional flags:
- `--max-jobs <N>`: cap concurrent `rustc` jobs on this worker
- `--auto-install-toolchains`: opt-in asynchronous background `rustup` installation when clients request a missing toolchain

### 4. Check cluster status

```bash
shardc status --coordinator http://192.168.1.10:9876
```

### 5. Build a Rust project using the cluster

Using `shardc cargo` (recommended — automatically configures `RUSTC_WRAPPER`, scales `CARGO_BUILD_JOBS` to `cluster_cores + local_cores`, injects C/C++ caching wrappers, wraps `rustdoc` hydration, and records build waterfalls):

```bash
export SHARDC_COORDINATOR=http://192.168.1.10:9876
shardc cargo build --release
```

*(If installed via `install.sh`'s passive `~/.shardc/shims/cargo` shim, running plain `cargo build --release` invokes the exact same `shardc cargo` path automatically. Advanced/low-level usage can still pass `RUSTC_WRAPPER=shardc` directly, though it skips automatic `-j` scaling, C/C++ caching, and `rustdoc` hydration.)*

---

## CLI Commands & Flags

Global flags (must appear before the subcommand):
- `--config <PATH>`: override config file path
- `--no-cache`: bypass Action Cache reads and writes

Subcommands:
- `shardc coordinator [--listen <ADDR>] [--data-dir <DIR>]`
  - Default listen address: `0.0.0.0:9876`
- `shardc worker [--coordinator <URL>] [--data-dir <DIR>] [--work-dir <DIR>] [--max-jobs <N>] [--worker-id <ID>] [--allow-root] [--auto-install-toolchains]`
  - Note: `--work-dir` and `worker/cas/` must reside on the same executable filesystem (for hardlinks unless `--allow-root` is used).
- `shardc cargo <CARGO_ARGS...>`
  - Runs `cargo` with `RUSTC_WRAPPER` and bounded cluster-sized `CARGO_BUILD_JOBS`.
- `shardc wrap <RUSTC> <ARGS...>`
  - Explicit wrapper mode (also auto-detected when invoked by Cargo as `RUSTC_WRAPPER`).
- `shardc status [--coordinator <URL>]`
  - Prints online workers, speed scores, glibc versions, auto-install state, heartbeat ages, installed toolchains, CAS usage, and Action Cache hit rate.
- `shardc daemon [--socket <PATH>] [--idle-timeout <SECS>]`
  - Starts the local client daemon explicitly (normally auto-spawned on demand with a 600s idle timeout).
- `shardc mcp [--default-cwd <DIR>] [--default-timeout-secs <SECS>]`
  - Starts a local `stdio` JSON-RPC 2.0 MCP server (`2024-11-05`) for AI coding agents.

---

## AI Coding Agents (Skill & MCP Server)

`shardc` includes a built-in `stdio` MCP server (`shardc mcp`) with zero extra runtime dependencies and a portable Agent Skill at [`skills/shardc/SKILL.md`](skills/shardc/SKILL.md) for **Claude Code**, **Codex**, **Cursor**, and **Antigravity**.

Add `shardc` to your agent's MCP configuration:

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

Global flags such as `--config <PATH>` must appear before `mcp` (for example `["--config", "/path/to/config.toml", "mcp"]`).

Exposed MCP tools:
- `shardc_status`: returns structured JSON with coordinator reachability, online workers, cluster/burst cores, auth/trial status, config load state, `cargo` PATH shim status, and `RUSTC_WRAPPER` warnings.
- `shardc_cargo`: runs allowlisted non-interactive Cargo subcommands (`build`, `b`, `test`, `t`, `check`, `c`, `clippy`, `bench`, `doc`, with optional leading `+toolchain`) via `shardc cargo` with configurable timeouts (`1..=1800s`, Unix process-group cleanup) and 64 KiB bounded `stdout`/`stderr` capture.
- `shardc_doctor`: runs all `shardc doctor` checks plus `cargo_shim` and `rustc_wrapper` agent environment checks.

---

## Configuration

`shardc` reads `$XDG_CONFIG_HOME/shardc/config.toml` (default `~/.config/shardc/config.toml`). Precedence order: **CLI flags > environment variables > config file > built-in defaults**.

Example `~/.config/shardc/config.toml`:

```toml
# Optional unified base directory (partitioned into coordinator/, worker/, client/)
# data_dir = "/var/cache/shardc"

[client]
coordinator_url = "http://192.168.1.10:9876"
no_cache = false
disable = false
# Set true if a Worker runs on the same machine as the Client using all local cores
colocated_worker = false
max_source_bytes = 67108864 # 64 MiB
max_cargo_jobs = 64
# max_local_jobs = 8
daemon_idle_timeout_secs = 600
# Crates whose build/macro behavior requires host filesystem access
exclude_crates = ["sqlx-macros"]
# Extra environment variables to forward into remote rustc invocations
forward_env = ["MY_CUSTOM_BUILD_VAR"]

[coordinator]
listen_addr = "0.0.0.0:9876"
cas_max_bytes = 53687091200 # 50 GiB
action_cache_max_entries = 100000
action_cache_max_bytes = 1073741824 # 1 GiB
heartbeat_interval_secs = 3
lease_ttl_secs = 10
queue_wait_ms = 2000

[worker]
coordinator_url = "http://192.168.1.10:9876"
# worker_id = "build-box-01"
# work_dir = "/nvme/shardc-work"
cas_max_bytes = 21474836480 # 20 GiB
# max_concurrent_jobs defaults to worker CPU core count
# max_concurrent_jobs = 16
job_timeout_secs = 300
allow_root = false
auto_install_toolchains = false
```

### Environment Variables

| Variable | Effect |
|---|---|
| `SHARDC_CONFIG` | Path to TOML config file |
| `SHARDC_COORDINATOR` | Coordinator gRPC URL (client & worker) |
| `SHARDC_DATA_DIR` | Unified base data directory (`coordinator/`, `worker/`, `client/`) |
| `SHARDC_WORK_DIR` | Override worker sandbox directory |
| `SHARDC_DISABLE` | `1`/`true` passes `cargo`/`rustc` straight through locally |
| `SHARDC_NO_CACHE` | `1`/`true` bypasses Action Cache reads and writes |
| `SHARDC_COLOCATED_WORKER` | `1`/`true` avoids double-subscribing local CPUs when a worker runs locally |
| `SHARDC_DAEMON_SOCKET` | Override local client daemon Unix socket path |
| `SHARDC_MAX_LOCAL_JOBS` | Override local fallback CPU budget |
| `SHARDC_MAX_CARGO_JOBS` | Cap auto-computed `CARGO_BUILD_JOBS` |
| `SHARDC_COORDINATOR_CAS_MAX_BYTES` | Override Coordinator CAS byte limit |
| `SHARDC_COORDINATOR_QUEUE_WAIT_MS` | Override scheduler queue wait timeout (ms) |
| `SHARDC_WORKER_CAS_MAX_BYTES` | Override Worker CAS byte limit |
| `SHARDC_WORKER_MAX_JOBS` | Override Worker `max_concurrent_jobs` |
| `SHARDC_WORKER_ID` | Override Worker ID |
| `SHARDC_WORKER_AUTO_INSTALL` | `1`/`true` enables background `rustup` auto-install |

---

## Running Benchmarks

`scripts/benchmark.sh` generates a deterministic multi-crate Cargo workspace (`K` compute-heavy leaf crates + aggregator + binary) and measures **local baseline**, **distributed cold build**, and **distributed warm Action Cache build**, verifying binary output checksums across all three runs.

### Simulated multi-worker cluster on one machine (`--local`)

```bash
./scripts/benchmark.sh --local --workers 2 --cores-per-worker 4 --crates 16
```

This spins up an isolated Coordinator + 2 Workers (`4` cores each) + Client daemon in a temporary directory, compares `2 × 4` distributed cores against a `4`-core baseline, prints cluster status, and tears down all processes cleanly on exit.

### Live multi-machine LAN cluster (`--coordinator`)

```bash
./scripts/benchmark.sh --coordinator http://192.168.1.10:9876 --crates 16
```

---

## Scope & Roadmap

### Current Scope (Stage 1)
- Linux ↔ Linux distributed `rustc` compilation for stable Rust (`{lib, rlib}` builds and metadata-only `cargo check` invocations)
- Incremental builds (`-C incremental=...`), `build.rs`, `proc-macro` crates, linking (`bin`/`dylib`/`cdylib`/`staticlib`), `--test`, and `-Z` flags run locally transparently (preserving fast local incremental dev loops)
- Speed-weighted multi-worker scheduling, heartbeat lease eviction, `TryLocal` backpressure, single-retry worker failover, opt-in background toolchain auto-install, and epoch-based FIFO jobservers

### Planned Future Stages (see [docs/DESIGN.md](docs/DESIGN.md))
- **Stage 2a (Milestone 4):** Cargo `.rmeta` pipelining (`PipelinedMetadata` streaming) and MacBook → Linux pure-Rust `.rlib` cross-compilation
- **Stage 2b (Milestone 5):** Experimental nightly intra-crate CGU sharding (`-Z codegen-backend`)
- **Stage 3 (Milestone 6):** TLS, authentication & quotas, Firecracker microVM `Executor`, and hosted cloud worker pools

---

## License

`shardc` is licensed under the **Functional Source License, Version 1.1, Apache 2.0 Future License (`FSL-1.1-ALv2`)** — see [LICENSE.md](LICENSE.md).

You are free to read, modify, and self-host `shardc` for your own personal or company builds forever, and every release automatically converts to **Apache-2.0** two years after its release date. The only restriction is offering `shardc` as a competing commercial hosted service.
