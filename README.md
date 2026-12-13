<div align="center">

<a href="https://shardc.dev">
  <img src="docs/assets/banner.png" alt="shardc: Distributed Rust compilation, intra-crate LLVM sharding, and thin ./target" width="100%" />
</a>

<br />

**Distributed Rust compilation, intra-crate LLVM sharding, and ~90 MB `./target` directories for stock `cargo`.**

[![shardc Cloud](https://img.shields.io/badge/Cloud-shardc.dev-f97316?style=flat-square&labelColor=18181b)](https://shardc.dev)
[![Isolation](https://img.shields.io/badge/Isolation-KVM_microVMs-5ef2c2?style=flat-square&labelColor=18181b)](https://shardc.dev/#how-it-works)
[![Platforms](https://img.shields.io/badge/Platforms-Linux_%26_macOS_Silicon-27272a?style=flat-square&labelColor=18181b)](#quickstart)
[![License](https://img.shields.io/badge/License-FSL--1.1--ALv2-27272a?style=flat-square&labelColor=18181b)](LICENSE.md)

[**Self-Host ($0)**](#self-host-on-your-own-servers-0-forever) &nbsp;·&nbsp;
[**shardc Cloud**](https://shardc.dev) &nbsp;·&nbsp;
[**AI Agents (MCP)**](#ai-coding-agents-mcp-server--skill) &nbsp;·&nbsp;
[**Enterprise / BYOC**](https://shardc.dev/enterprise)

</div>

---

## Why Rust engineers switch to `shardc`

- **Up to 10x faster cold & CI builds:** Cache misses fan out across a pool of Linux worker machines instead of pinning your laptop cores or stalling on 4-core CI runners.
- **Intra-crate LLVM CGU sharding:** When one giant binary or workspace crate bottlenecks your build, `shardc` splits its LLVM codegen units across multiple servers simultaneously and links remotely.
- **Thin local `./target` (~90 MB):** Build-without-the-Bytes (BwoB) keeps gigabytes of intermediate `.rlib`, `.rmeta`, and `.o` artifacts in BLAKE3 Content-Addressed Storage (CAS) and writes 108-byte valid stubs locally. Run 5+ parallel Claude Code, Codex, or Cursor worktrees without burning 200+ GB of SSD.
- **100% identical official `rustc` binaries:** Workers run the exact official `rustc` + LLVM pinned in your `rust-toolchain.toml` across Linux (`x86_64`, `aarch64`) and macOS Apple Silicon (`aarch64-apple-darwin`), including proc-macros and C/C++ `-sys` crates, with zero `Cargo.toml` changes.
- **Hardware-virtualized KVM microVMs:** Remote compiles execute inside fresh, zero-network KVM/Firecracker microVMs with a dedicated Linux kernel per job, wiped immediately after completion.
- **Zero-risk acceleration:** Offline, network hiccup, or exotic local flag? `shardc` transparently falls back to local `rustc`. Worst case is always your normal local compile speed, never a failed build or broken CI.

---

## How `shardc` compares

| Capability | `shardc` | `kache` | `sccache` | `NativeLink` |
|---|---|---|---|---|
| Drop-in stock `cargo` (zero Bazel rewrite) | **Yes** | Yes | Yes | No (Bazel / Buck2) |
| Compiles cache misses on remote CPUs | **Up to 512 CPUs** | Local CPU only | Local CPU only | Yes (REAPI) |
| Intra-crate LLVM CGU sharding | **Multi-server** | Single machine | Single machine | 1 crate / worker |
| Thin local `./target` (~90 MB BwoB) | **108-byte stubs** | Local reflinks | Full `./target` | Bazel BwoB |
| Hardware KVM microVM isolation | **Built-in** | Local host | DIY namespaces | DIY |
| Built-in AI agent MCP server (`shardc mcp`) | **Built-in** | No | No | No |
| Self-hostable for $0 | **Yes (`FSL-1.1-ALv2`)** | Yes | Yes (`Apache-2.0`) | Yes (`Apache-2.0`) |

Detailed breakdowns: [shardc vs sccache](https://shardc.dev/vs/sccache) · [shardc vs kache](https://shardc.dev/vs/kache) · [shardc vs NativeLink](https://shardc.dev/vs/nativelink) · [shardc for GitHub Actions](https://shardc.dev/for/github-actions)

---

## Quickstart

### Self-Host on Your Own Servers ($0 forever)

Run the entire distributed build cluster on your own Linux servers, homelab, or Tailscale network. All network connections are outbound to a single Coordinator port (`:9876`), so worker machines and developer laptops need zero inbound firewall ports.

**Prerequisites:** Linux (`x86_64` or `aarch64`) hosts with `rustup` installed (plus `protoc` when building `shardc` from source). Client workstations can run Linux or macOS Apple Silicon.

```bash
# 1. Build from source (or download a prebuilt binary from Releases)
cargo build --release
# Copy ./target/release/shardc onto $PATH on your Coordinator, Workers, and dev machine

# 2. Start the Coordinator on an always-on Linux machine on your LAN / Tailscale
shardc coordinator --listen 0.0.0.0:9876

# 3. Join any number of Linux Workers (auto-discovers rustup toolchains & CPU cores)
shardc worker \
  --coordinator http://192.168.1.10:9876 \
  --worker-id "$(hostname)"

# 4. Verify your cluster and build any Cargo workspace
shardc status --coordinator http://192.168.1.10:9876
export SHARDC_COORDINATOR=http://192.168.1.10:9876
shardc cargo build --release
```

Useful worker flags:
- `--max-jobs <N>`: cap concurrent `rustc` jobs on a worker (defaults to CPU core count, coordinated via an epoch-based FIFO jobserver).
- `--auto-install-toolchains`: automatically install missing `rustup` toolchains in the background when requested by clients.

---

### `shardc Cloud` (60 seconds, zero ops)

Do not want to manage build servers, toolchains, or cache disks? **[shardc Cloud](https://shardc.dev)** gives you instant access to hardware KVM microVMs, managed BLAKE3 CAS, remote linking, and live crate-by-crate build waterfalls:

```bash
# 1. Install CLI + cargo shim (macOS Apple Silicon & Linux)
curl -fsSL https://shardc.dev/install.sh | sh

# 2. Sign in with GitHub (7-day free trial, no credit card required)
shardc login

# 3. Run normal cargo commands across your terminal, AI agents, and worktrees
cargo build --release
```

Flat team pricing with **unlimited seats, agent worktrees, and CI runners**:
- **Starter ($49/mo):** 32 cloud CPUs, 20 GiB shared CAS (7-day free trial)
- **Pro / Team ($199/mo):** 128 cloud CPUs, 100 GiB shared CAS, 4x queue priority
- **Scale ($699/mo):** 512 cloud CPUs, 500 GiB shared CAS, 16x top queue priority
- **Enterprise / BYOC:** Single-tenant dedicated pools or BYOC inside your own VPC (AWS, GCP, Azure, Hetzner, bare-metal) with a [2-week free async pilot](https://shardc.dev/enterprise) (no sales calls required)

---

## AI Coding Agents (MCP Server & Skill)

`shardc` ships a native local `stdio` JSON-RPC 2.0 MCP server (`shardc mcp`) with zero Node.js or runtime dependencies, plus a portable Agent Skill at [`skills/shardc/SKILL.md`](skills/shardc/SKILL.md) for **Claude Code**, **Codex**, **Cursor**, and **Antigravity**.

Add `shardc` to your agent's MCP config:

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
- **`shardc_status`**: Returns structured JSON with coordinator reachability, active workers, cluster/burst cores, auth/trial status, config load state, `cargo` PATH shim status, and `RUSTC_WRAPPER` diagnostics.
- **`shardc_cargo`**: Runs allowlisted non-interactive Cargo subcommands (`build`, `b`, `test`, `t`, `check`, `c`, `clippy`, `bench`, `doc`, with optional leading `+toolchain`) via `shardc cargo` with configurable timeouts (`1..=1800s`, Unix process-group cleanup) and bounded 64 KiB output capture.
- **`shardc_doctor`**: Runs all `shardc doctor` checks plus agent-specific `cargo_shim` and `rustc_wrapper` environment checks.

---

## GitHub Actions CI

Drop 3 lines into your workflow to share the exact same remote cache and cloud CPUs between developer laptops, AI worktrees, and CI runners (ending GitHub Actions' 10 GB cache eviction limit):

```yaml
- uses: actions/checkout@v4
- uses: dtolnay/rust-toolchain@stable
- uses: cetra-ai/shardc/.github/actions/setup-shardc@v1
  with:
    coordinator-url: https://build.shardc.dev:9876
    token: ${{ secrets.SHARDC_TOKEN }}
- run: shardc cargo test --release
```

---

## Running Benchmarks

`scripts/benchmark.sh` generates a deterministic multi-crate Cargo workspace (`K` compute-heavy leaf crates + aggregator + binary) and measures **local baseline**, **distributed cold build**, and **distributed warm Action Cache build**, verifying binary output checksums across all three runs.

```bash
# Simulated multi-worker cluster on one machine (spawns & tears down cleanly)
./scripts/benchmark.sh --local --workers 2 --cores-per-worker 4 --crates 16

# Live multi-machine LAN / Tailscale cluster
./scripts/benchmark.sh --coordinator http://192.168.1.10:9876 --crates 16
```

---

## Reference Documentation

<details>
<summary><strong>Architecture &amp; Protocol Flow</strong></summary>

<br />

A single `shardc` binary implements all cluster roles. All network connections are **outbound toward the Coordinator's single HTTP/2 gRPC port**, so workers and clients require zero inbound firewall ports.

```text
┌──────────────────────────────────────────────────────────┐
│ Developer Machine (Linux / macOS Silicon)                │
│                                                          │
│  shardc cargo <args...>  (or cargo PATH shim)            │
│        │                                                 │
│        ▼                                                 │
│  Wrapper Shim (per rustc / cc call; transparent fallback)│
│        │ Unix domain socket                              │
│        ▼                                                 │
│  Local Client Daemon (auto-spawned, lockfile-guarded)    │
│   • Persistent gRPC channel pool (TLS 1.3 + zstd)        │
│   • BLAKE3 hash, rustc -vV, & target ABI probe caches    │
│   • Transitive DAG tracker & 108-byte BwoB stub hydrator │
└────────────────────────────┬─────────────────────────────┘
                             │ Outbound gRPC (HTTP/2 + zstd)
                             ▼
┌──────────────────────────────────────────────────────────┐
│ Coordinator (Linux host, single gRPC port :9876)         │
│   • Worker Registry & Heartbeat Leases                   │
│   • Speed-Weighted Scheduler, CGU Sharding & Failover    │
│   • Shared BLAKE3 Disk / S3 CAS (pinned LRU)             │
│   • Persistent SQLite (WAL) Action Cache                 │
└──────────────▲───────────────────────────▲───────────────┘
               │ Outbound bidi gRPC stream │ Outbound bidi gRPC stream
               │ + CAS blob RPCs           │ + CAS blob RPCs
┌──────────────┴────────────┐ ┌────────────┴──────────────┐
│ Worker 1 (Linux)          │ │ Worker N (Linux)          │
│  • rustup toolchain index │ │  • rustup toolchain index │
│  • Local CAS + hardlinks  │ │  • Local CAS + hardlinks  │
│  • Epoch FIFO jobserver   │ │  • Epoch FIFO jobserver   │
│  • KVM microVM / sandbox  │ │  • KVM microVM / sandbox  │
└───────────────────────────┘ └───────────────────────────┘
```

See [docs/DESIGN.md](docs/DESIGN.md) for the full design specification and protocol contracts.

</details>

<details>
<summary><strong>CLI Commands &amp; Flags</strong></summary>

<br />

Global flags (must appear before the subcommand):
- `--config <PATH>`: override config file path
- `--no-cache`: bypass Action Cache reads and writes

Subcommands:
- `shardc coordinator [--listen <ADDR>] [--data-dir <DIR>]` (default listen: `0.0.0.0:9876`)
- `shardc worker [--coordinator <URL>] [--data-dir <DIR>] [--work-dir <DIR>] [--max-jobs <N>] [--worker-id <ID>] [--allow-root] [--auto-install-toolchains]`
  - Note: `--work-dir` and `worker/cas/` must reside on the same executable filesystem (for hardlinks unless `--allow-root` is used).
- `shardc cargo <CARGO_ARGS...>`: runs `cargo` with `RUSTC_WRAPPER`, cluster-scaled `CARGO_BUILD_JOBS`, C/C++ caching wrappers, `rustdoc` hydration, and build waterfalls.
- `shardc wrap <RUSTC> <ARGS...>`: explicit wrapper mode (also auto-detected when invoked by Cargo as `RUSTC_WRAPPER`).
- `shardc login`: authenticate with a Coordinator / `shardc Cloud` and write `0600` credentials.
- `shardc status [--coordinator <URL>]`: prints online workers, speed scores, toolchains, CAS usage, and Action Cache hit rate.
- `shardc doctor [--json]`: checks coordinator reachability, auth, toolchains, and local setup health.
- `shardc hydrate [--why]`: hydrates BwoB stubs on demand or explains why a local tool triggered hydration.
- `shardc daemon [--socket <PATH>] [--idle-timeout <SECS>]`: starts the local client daemon explicitly (normally auto-spawned on demand with a 600s idle timeout).
- `shardc mcp [--default-cwd <DIR>] [--default-timeout-secs <SECS>]`: starts the local `stdio` JSON-RPC 2.0 MCP server (`2024-11-05`) for AI coding agents.

</details>

<details>
<summary><strong>Configuration (<code>config.toml</code>) &amp; Environment Variables</strong></summary>

<br />

`shardc` reads `$XDG_CONFIG_HOME/shardc/config.toml` (default `~/.config/shardc/config.toml`). Precedence order: **CLI flags > environment variables > config file > built-in defaults**.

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

</details>

---

## License

`shardc` is **Source-Available** under the **Functional Source License, Version 1.1, Apache 2.0 Future License (`FSL-1.1-ALv2`)**. See [LICENSE.md](LICENSE.md).

You are free to read, modify, and self-host `shardc` for your own personal or company builds forever, and every release automatically converts to **Apache-2.0** two years after its release date. The only restriction is offering `shardc` as a competing commercial hosted service.
