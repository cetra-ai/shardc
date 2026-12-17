<div align="center">

<a href="https://shardc.dev">
  <img src="docs/assets/banner.png" alt="shardc: Distributed Rust compilation · Shared cloud cache · Official rustc + LLVM" width="100%" />
</a>

[![shardc Cloud](https://img.shields.io/badge/Cloud-Start_7--Day_Free_Trial-f97316?style=flat-square&labelColor=18181b)](https://shardc.dev/#pricing)
[![Platforms](https://img.shields.io/badge/Platforms-Linux_%26_macOS_Silicon-27272a?style=flat-square&labelColor=18181b)](#start-in-60-seconds)
[![License](https://img.shields.io/badge/License-FSL--1.1--ALv2-27272a?style=flat-square&labelColor=18181b)](LICENSE.md)

[**Start 7-Day Free Cloud Trial**](https://shardc.dev/#pricing) &nbsp;·&nbsp;
[**Benchmarks**](#real-world-benchmarks-484-cores-verified-0-hit-cold) &nbsp;·&nbsp;
[**GitHub Actions (3 lines)**](#github-actions-ci-3-lines) &nbsp;·&nbsp;
[**Pricing**](#pricing) &nbsp;·&nbsp;
[**AI Agents (MCP)**](#ai-coding-agents-mcp-server--skill) &nbsp;·&nbsp;
[**Self-Host ($0)**](#self-host-on-your-own-servers-0-forever)

<br />

**Cut Rust CI &amp; clean rebuilds by up to 46x — and shrink `./target` by up to 88%.**<br />
Burst up to **512 cloud CPUs** with intra-crate LLVM CGU sharding, remote linking, and one shared cache across GitHub Actions, dev laptops, and parallel AI worktrees. Stock `rustc` + LLVM. Zero `Cargo.toml` changes.

</div>

---

## Real-World Benchmarks (484 Cores, Verified 0-Hit Cold)

<p align="center">
  <a href="https://shardc.dev/#pricing">
    <img src="docs/assets/benchmarks.png" alt="shardc Rust compilation benchmarks: 4-core CI vs 484-core shardc Cloud on datafusion, typst, rust-analyzer, and oxc" width="100%" />
  </a>
</p>

Measured from an `ovh-us` client (`4c / 8t` local) against `shardc` on 484 cores. Every cold run is verified via trace assertions to have **0 remote cache hits**:

| Project & command | 4c CI (stock) | 8t Local (stock) | `shardc` Cold (0 hits, 484c) | `shardc` Warm (`rm -rf target`) | Local `./target` (Stock → `shardc`) |
|---|---:|---:|---:|---:|---:|
| `typst` (`--profile dev-fast --bin typst`) | `7m 10s` | `5m 41s` | **`1m 50s`** (**3.9x** vs 4c / **3.1x** vs 8t) | **`12.0s`** (**36x**) | `8.0 GB` → **`1.1 GB`** *(763 MB bin)* |
| `datafusion` (`--profile release-nonlto --bin datafusion-cli`) | `9m 50s` | `7m 38s` | **`3m 16s`** (**3.0x** vs 4c / **2.3x** vs 8t) | **`15.6s*`** (**38x**) | `2.1 GB` → **`636 MB`** *(267 MB bin)* |
| `rust-analyzer` (`--release --bin rust-analyzer`) | `3m 12s` | `2m 29s` | **`1m 37s`** (**2.0x** vs 4c / **1.5x** vs 8t) | **`4.2s`** (**46x**, beats local `kache` `6.5s`) | `734 MB` → **`102 MB`** *(74 MB bin)* |
| `oxc` (`--bin oxlint`, dev + `cdylib` remote link) | `1m 25s` | `1m 21s` | **`50.6s`** (**1.7x** vs 4c / **1.6x** vs 8t) | **`4.9s`** (**17x**) | `2.4 GB` → **`277 MB`** (**-88%**) |

<sub>*`datafusion` warm: `15.6s` with `SOURCE_DATE_EPOCH=0` (deterministic `libmimalloc-sys`); `38.5s` without.</sub>

**Highlights from the 484c 0-hit traces:**
- **`typst` (`1m 50s`):** `129` CGU-sharded crates; `typst_library` compiled in **`33.0s`**; final `763 MB` binary linked remotely and downloaded in **`2.3s`**.
- **`datafusion` (`3m 16s`):** `103` CGU-sharded crates; saves **`6m 34s`** vs 4c CI on a 100% cold build; `267 MB` binary downloaded in **`0.71s`**.
- **`rust-analyzer` (`1m 37s`):** `44` CGU-sharded crates; `hir_ty` finished in **`18.0s`**, `rust_analyzer` in **`13.5s`**.
- **`oxc` (`50.6s`):** Linux `cdylib` remote linking compiled and remotely linked `oxlint`'s `131 MB` `cdylib,lib` in **`4.7s`**.

---

## Start in 60 Seconds

### `shardc Cloud` (7-day free trial, no card required)

Skip managing build servers, toolchains, and cache disks. **[shardc Cloud](https://shardc.dev)** gives your whole team instant access to **up to 512 cloud CPUs**, a shared cloud cache (CAS), remote linking, and live crate-by-crate build waterfalls in 60 seconds:

```bash
# 1. Install CLI + cargo shim (macOS Apple Silicon & Linux)
curl -fsSL https://shardc.dev/install.sh | sh

# 2. Sign in and verify setup (7-day free trial, no credit card required)
shardc login && shardc doctor

# 3. Run normal cargo commands across your terminal, AI agents, and worktrees
cargo build --release

# 4. Wipe local ./target and watch the shared cloud cache rebuild in seconds
cargo clean && cargo build --release
```

### GitHub Actions CI (3 lines)

Drop 3 lines into your workflow to end GitHub Actions' **10 GB `actions/cache` eviction cliff** and share the exact same remote cache and cloud CPUs between CI runners, developer laptops, and AI worktrees:

```yaml
- uses: actions/checkout@v4
- uses: dtolnay/rust-toolchain@stable
- uses: cetra-ai/shardc/.github/actions/setup-shardc@v1
  with:
    token: ${{ secrets.SHARDC_TOKEN }}
- run: cargo test --release
```

---

## Pricing

Flat team pricing with **unlimited seats, AI agent worktrees, and CI runners** — stop paying **$1,500+/mo** in metered GitHub Actions minutes and idle engineer wait time.

> [!IMPORTANT]
> **Founding Teams Offer (First 10 Teams):** Lock in **50% off Pro or Scale for 6 months**, a free 2-week CI migration pilot on your real repo, and a direct Slack channel with the founder. [Claim a Founding Team spot →](https://shardc.dev/#pricing)

| Plan | Price | Cloud CPUs | Shared CAS | Highlights |
|---|---:|---:|---:|---|
| **Starter** | **$49/mo** | 32 CPUs | 20 GiB | 7-day free trial, unlimited seats & worktrees |
| **Pro / Team** | **$199/mo** | 128 CPUs | 100 GiB | 4x queue priority, unlimited CI runners & seats |
| **Scale** | **$699/mo** | 512 CPUs | 500 GiB | 16x top queue priority, maximum cold-build burst |
| **Enterprise / BYOC** | Custom | Dedicated | Dedicated | Single-tenant or BYOC in your VPC (AWS, GCP, Azure, Hetzner, bare-metal) · [2-week free async pilot](https://shardc.dev/enterprise) |

No vendor lock-in: `shardc` is source-available (`FSL-1.1-ALv2`) and [self-hostable for $0 forever](#self-host-on-your-own-servers-0-forever).

---

## Why Teams Switch to `shardc`

- **Up to 3.9x faster true cold builds, 36x–46x faster clean rebuilds**<br />
  `shardc` fans out independent crates across workers, splits giant single crates (`typst_library`, `hir_ty`) across servers via **LLVM CGU sharding**, and links remotely.

- **One shared cache across CI, laptops, and 5+ parallel AI worktrees**<br />
  Intermediate `.rlib` and `.rmeta` artifacts stay in the remote CAS while the client writes **108-byte stubs** locally — cutting `./target` by up to **88%** so you can run 5+ Claude Code / Codex / Cursor worktrees without burning **200+ GB** of SSD or melting your laptop fans.

- **Zero risk, zero `Cargo.toml` changes**<br />
  Workers run the exact official `rustc` + LLVM inside hardware-isolated **KVM microVMs** for Linux and macOS Silicon. `build.rs` stays local, and offline or unsupported flags automatically fall back to local `rustc` — never breaking a build.

- **No vendor lock-in**<br />
  Start on `shardc Cloud` in 60 seconds; move to BYOC or self-host on your own Linux servers for **$0** anytime.

See the **[interactive architecture diagram](https://shardc.dev/#how-it-works)** for how crate fan-out, LLVM CGU sharding, KVM microVMs, and thin `./target` work end to end.

---

## How `shardc` compares

| Capability | `shardc` | `kache` | `sccache` | `actions/cache` |
|---|---|---|---|---|
| Compiles misses on remote CPUs | ✅ **Remote (512+ CPUs)** | ❌ Local CPU | ❌ Local CPU | ❌ 4-core runner |
| Splits giant crates across servers | ✅ **Multi-server CGU** | ❌ Single machine | ❌ Single machine | ❌ Single runner |
| Thin local `./target` (up to -88%) | ✅ **108-byte stubs** | ⚠️ Local reflinks | ❌ Full `./target` | ❌ Full tar download |
| Shared cache: Laptop ↔ Worktrees ↔ CI | ✅ **Built-in** | ⚠️ DIY S3 / GCS | ⚠️ DIY S3 / Redis | ❌ CI only (10 GB) |
| Caches proc-macros & C/C++ deps | ✅ **Automatic** | ✅ Supported | ⚠️ Misses macros | ⚠️ Manual & fragile |
| Hardware KVM microVM isolation | ✅ **Built-in** | ❌ Local host | ⚠️ DIY namespaces | ⚠️ CI VM only |
| Self-hostable for $0 | ✅ **FSL-1.1-ALv2** | ✅ Yes | ✅ Apache-2.0 | ❌ GitHub only |

Detailed breakdowns: [shardc vs sccache](https://shardc.dev/vs/sccache) · [shardc vs kache](https://shardc.dev/vs/kache) · [shardc vs NativeLink](https://shardc.dev/vs/nativelink) · [shardc for GitHub Actions](https://shardc.dev/for/github-actions)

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

## Self-Host on Your Own Servers ($0 forever)

Run the entire distributed build cluster on your own Linux servers, homelab, or Tailscale network.

```bash
# 1. Install shardc on your Coordinator, Workers, and dev machine
curl -fsSL https://shardc.dev/install.sh | sh

# 2. Start the Coordinator on an always-on Linux machine on your LAN / Tailscale
shardc coordinator --listen 0.0.0.0:9876

# 3. Join any number of Linux Workers (auto-discovers rustup toolchains & CPU cores)
shardc worker \
  --coordinator http://192.168.1.10:9876 \
  --worker-id "$(hostname)"

# 4. Verify your cluster and build any Cargo workspace
export SHARDC_COORDINATOR=http://192.168.1.10:9876
shardc doctor
cargo build --release

# 5. Wipe local ./target and watch the shared cache rebuild in seconds
cargo clean && cargo build --release
```

---

## Reference Documentation

See the **[interactive architecture diagram](https://shardc.dev/#how-it-works)** for how the client, coordinator, shared cache, and KVM microVM workers fit together.

<details>
<summary><strong>CLI Commands &amp; Flags</strong></summary>

<br />

```text
# Global flags (must appear before the subcommand)
--config <PATH>              Override config file path
--no-cache                   Bypass Action Cache reads and writes
--thin-target                Force thin local ./target stubs on
--no-thin-target             Force full local ./target materialization
--tls-ca-cert <PATH>         Custom TLS CA certificate for Coordinator
--auth-token-file <PATH>     Override auth token file path

# Developer & AI Agent
shardc login                 Authenticate and store 0600 credentials (--token-stdin, --json)
shardc doctor                Verify config, auth, toolchain, cluster, and cache (--fix, --json, -v)
shardc status                Show cluster readiness, burst CPUs, and cache hit rate (-v, --json)
shardc cargo <ARGS...>       Run cargo with remote compilation, C/C++ caching, and waterfalls
shardc wrap <RUSTC> <ARGS>   Explicit RUSTC_WRAPPER mode (auto-detected when invoked by Cargo)
shardc enable | disable      Toggle the passive cargo PATH shim (~/.shardc/shims/cargo)
shardc hydrate [PATH]        Hydrate thin-target stubs on demand (--why, --json)
shardc daemon [CMD]          Manage local daemon: status | stop | restart (--socket, --idle-timeout)
shardc mcp                   Start local stdio JSON-RPC 2.0 MCP server for AI coding agents
shardc init                  Inspect a Cargo workspace and optionally configure .cargo/config.toml
shardc whoami | usage        Show active account/tenant or CPU and cache quota usage
shardc update | uninstall    Self-update to latest GitHub release or cleanly remove binary & shim

# Self-Host & Cluster Operations
shardc coordinator           Run Coordinator (--listen, --data-dir, --tls-cert/key, --s3-bucket)
shardc worker                Run Linux Worker (--coordinator, --max-jobs, --auto-install-toolchains, --sandbox-mode)
shardc vmm-launcher          Privileged host daemon managing jailed Firecracker microVMs
shardc tenant | token        Manage multi-tenant accounts and scoped API tokens
shardc prewarm               Seed and manage the shared public crates.io cache
```

Run `shardc <command> --help` for the complete flag reference.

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
max_cargo_jobs = 512
# max_local_jobs = 8
daemon_idle_timeout_secs = 600
cgu_sharding = true
# thin_target = true # defaults to true for remote clusters
remote_clippy = true
remote_rustdoc_tests = true
cache_c_compiles = true
remote_c_compiles = true
upload_build_telemetry = true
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
job_timeout_secs = 600
allow_root = false
auto_install_toolchains = false
# Isolation mode: "none", "linux-ns", or "kvm-microvm"
sandbox_mode = "none"
```

| Variable | Effect |
|---|---|
| `SHARDC_CONFIG` | Path to TOML config file |
| `SHARDC_COORDINATOR` | Coordinator gRPC URL (client & worker) |
| `SHARDC_AUTH_TOKEN` | Bearer token for CI / headless auth (alternative to `shardc login`) |
| `SHARDC_AUTH_TOKEN_FILE` | Path to `0600` auth token file |
| `SHARDC_TLS_CA_CERT` | Custom TLS CA certificate path |
| `SHARDC_DISABLE` | `1`/`true` passes `cargo`/`rustc` straight through locally |
| `SHARDC_CARGO_SHIM` | `0`/`false` disables the passive `cargo` PATH shim for one command |
| `SHARDC_NO_CACHE` | `1`/`true` bypasses Action Cache reads and writes |
| `SHARDC_THIN_TARGET` | `1`/`true` or `0`/`false` toggles thin local `./target` stubs |
| `SHARDC_KEEP_INCREMENTAL` | `1`/`true` keeps Cargo's default `-C incremental` (forces local compile) |
| `SHARDC_CGU_SHARDING` | `0`/`false` disables multi-server LLVM CGU sharding |
| `SHARDC_COLOCATED_WORKER` | `1`/`true` avoids double-subscribing local CPUs when a worker runs locally |
| `SHARDC_DATA_DIR` | Unified base data directory (`coordinator/`, `worker/`, `client/`) |
| `SHARDC_WORK_DIR` | Override worker sandbox directory |
| `SHARDC_DAEMON_SOCKET` | Override local client daemon Unix socket path |
| `SHARDC_MAX_LOCAL_JOBS` | Override local fallback CPU budget |
| `SHARDC_MAX_CARGO_JOBS` | Cap auto-computed `CARGO_BUILD_JOBS` |
| `SHARDC_TELEMETRY` | `0`/`false` disables build waterfall telemetry upload |
| `SHARDC_NO_UPDATE_CHECK` | `1`/`true` suppresses CLI update check notices |
| `SHARDC_COORDINATOR_CAS_MAX_BYTES` | Override Coordinator CAS byte limit |
| `SHARDC_COORDINATOR_QUEUE_WAIT_MS` | Override scheduler queue wait timeout (ms) |
| `SHARDC_WORKER_CAS_MAX_BYTES` | Override Worker CAS byte limit |
| `SHARDC_WORKER_MAX_JOBS` | Override Worker `max_concurrent_jobs` |
| `SHARDC_WORKER_ID` | Override Worker ID |
| `SHARDC_WORKER_AUTO_INSTALL` | `1`/`true` enables automatic `rustup` toolchain installation |
| `SHARDC_WORKER_SANDBOX_MODE` | Override Worker isolation mode (`none`, `linux-ns`, `kvm-microvm`) |

</details>

---

## License

`shardc` is **Source-Available** under the **Functional Source License, Version 1.1, Apache 2.0 Future License (`FSL-1.1-ALv2`)**. See [LICENSE.md](LICENSE.md).

You are free to read, modify, and self-host `shardc` for your own personal or company builds forever, and every release automatically converts to **Apache-2.0** two years after its release date. The only restriction is offering `shardc` as a competing commercial hosted service.
