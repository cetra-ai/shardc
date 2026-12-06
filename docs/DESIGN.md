# many-rusts — Design Document

## 1. Overview

`many-rusts` is an open-source, self-hostable distributed compilation system for Cargo/Rust projects. A developer runs `cargo build` (or `many-rusts cargo build`) on their local machine as usual, and eligible `rustc` crate compilations are transparently distributed across a pool of Linux worker machines connected over a trusted local network (1 Gbps LAN / Tailscale) — backed by a shared Content-Addressed Storage (CAS) layer and Action Cache to eliminate redundant transfers and duplicate builds.

The system ships as a single binary (`many-rusts`) and is structured so that the same client, protocol, and coordinator model can later extend to Cargo pipelining, MacBook-to-Linux pure-Rust `.rlib` cross-compilation, experimental nightly intra-crate CGU sharding, and a hosted multi-tenant cloud CPU pool.

---

## 2. Goals and Non-Goals

### Goals (Stage 1)
1. **Maximize multi-machine CPU usage on Linux:** Pool CPU cores across multiple Linux machines (servers, desktops, laptops) on a trusted LAN / Tailscale network to accelerate cold builds, clean rebuilds, feature-flag changes, `--release` builds, and multi-crate workspaces.
2. **Zero-friction Cargo UX on stable Rust:** Support both `many-rusts cargo <args...>` (automatically setting `RUSTC_WRAPPER` and bounded cluster-sized `CARGO_BUILD_JOBS`) and direct `RUSTC_WRAPPER=many-rusts` with unmodified `Cargo.toml` projects on stable `rustc`.
3. **Preserve local incremental dev loops:** Keep `-C incremental=...` workspace builds (including incremental `cargo check`) local rather than forcing `CARGO_INCREMENTAL=0` globally.
4. **Minimize network overhead:** Use BLAKE3 Content-Addressed Storage (CAS) with chunked on-demand `zstd` blob transfer and an Action Cache so dependency `.rlib`/`.rmeta` artifacts are transferred at most once and reused directly across workers and machines.
5. **Zero manual toolchain packaging:** Match `rustc` versions across machines automatically via `rustup` toolchain discovery rather than requiring custom toolchain tarballs.
6. **Graceful degradation:** Worker crashes, disconnects, OOM/timeouts, ABI/environment mismatches, busy clusters, or unsupported invocations fall back transparently to local `rustc` — builds must never fail due to cluster issues.
7. **Clean extension boundaries:** Keep transport, authentication, streaming execution responses, and worker execution behind clean interfaces so Stage 2 (pipelining, cross-OS `.rlib`, CGU sharding) and Stage 3 (TLS, auth/quotas, Firecracker microVM isolation, hosted cloud) plug in without rewriting the core protocol.

### Non-Goals (Stage 1)
- **Linking and host-bound artifacts:** Distributing compiled `bin`, `dylib`, `cdylib`, `staticlib`, `--test`, `build.rs` build scripts, `proc-macro` compilation itself, or any incremental (`-C incremental=...`) invocation. *(Non-incremental metadata-only checks such as `cargo check` on registry deps or CI still run remotely even for `--crate-type bin`.)*
- **TLS, authentication, and multi-tenant sandboxing:** Plaintext HTTP/2 gRPC on a trusted LAN is the Stage 1 target. TLS, tenant auth/billing, and Firecracker/microVM sandboxing belong to Stage 3.
- **Intra-crate CGU splitting (nightly):** Splitting a single crate's codegen units across machines is deferred to Stage 2.
- **macOS / Windows support in Stage 1:** Initial milestones target Linux ↔ Linux (matching host/target triple). MacBook → Linux pure-Rust `.rlib` cross-compilation is deferred to Stage 2.
- **Replacing Cargo:** We do not maintain a parallel build graph or replace `Cargo.toml` (unlike Bazel/Buck2).

---

## 3. Architecture

### 3.1 System Topology

A single `many-rusts` binary implements three operational roles (**Client** — CLI entrypoints + local daemon, **Coordinator**, and **Worker**). **All network connections are outbound toward the Coordinator's single gRPC port** (zero inbound ports required on Workers or Clients, ensuring clean operation across NAT, firewalls, Tailscale, and future autoscaling cloud workers):

```
┌──────────────────────────────────────────────────────────┐
│ Developer Machine (Linux) — Client Role                  │
│                                                          │
│  many-rusts cargo <args...>   (or RUSTC_WRAPPER=...)     │
│        │                                                 │
│        ▼                                                 │
│  Wrapper Shim (invoked per rustc call)                   │
│   • Runs local/fallback rustc directly (preserves TTY,   │
│     Ctrl-C, and epoch-based bounded local jobserver)     │
│        │ Unix domain socket                              │
│        ▼                                                 │
│  Local Client Daemon (auto-spawned, lockfile-guarded)    │
│   • Persistent gRPC channel pool (keyed by coord URL)    │
│   • Local file hash cache + rustc/glibc probe cache      │
│   • Persistent path-independent transitive DAG tracker   │
│   • Local CPU semaphore + epoch-based local FIFO jobserv │
└────────────────────────────┬─────────────────────────────┘
                             │ Outbound gRPC (HTTP/2 + zstd)
                             ▼
┌──────────────────────────────────────────────────────────┐
│ Coordinator (1 always-on Linux machine, single gRPC port)│
│   • Worker Registry & Health Leases                      │
│   • Speed-Weighted Job Scheduler & Backpressure          │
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
│  • Executor (sandbox dir) │ │  • Executor (sandbox dir) │
└───────────────────────────┘ └───────────────────────────┘
```

The machine running the Coordinator may also run a Worker and/or act as a Developer Machine; on-disk storage under `data_dir` is partitioned by role (`coordinator/`, `worker/`, `client/`) so co-located roles never collide.

---

### 3.2 Components and Public Contracts

#### A. Client CLI Entrypoints
Six subcommands on the single `many-rusts` binary cover all roles: `cargo`, `wrap`, `status`, `daemon` (client role), `coordinator`, and `worker`. Global CLI flags (`--config <path>`, `--no-cache`) precede the subcommand so all trailing tokens after `cargo` or `wrap` pass through verbatim.
- **`RUSTC_WRAPPER` auto-detection:** Cargo invokes `RUSTC_WRAPPER` as `<wrapper> <rustc_path> <rustc_args...>` without allowing extra subcommand tokens. If `MANY_RUSTS_WRAPPER_MODE=1` is set, wrapper mode is entered unconditionally. Otherwise, normal CLI parsing handles known subcommands and flags (`-h`, `--help`, `-V`, `--version`, `--config`, `--no-cache`); wrapper mode is entered only when `argv[1]` does not start with `-`, is not a known subcommand, and either its basename is a known Rust driver (`rustc`, `clippy-driver`, `miri`) or `argv[1]` resolves as a filesystem path (not a `$PATH` search) to an existing executable file. Unknown non-executable tokens print standard CLI usage errors.
- **Parallelism amplification & config propagation (`many-rusts cargo`):** If `MANY_RUSTS_DISABLE=1`, execs `cargo` directly without modifying `RUSTC_WRAPPER` or `CARGO_BUILD_JOBS`. Otherwise propagates `--config <path>` → `MANY_RUSTS_CONFIG` and `--no-cache` → `MANY_RUSTS_NO_CACHE=1` into the spawned `cargo` environment so Cargo-spawned `RUSTC_WRAPPER` shims inherit them. Scans `cargo` args up to `--` for `-j`/`--jobs`; if neither user `-j` nor `CARGO_BUILD_JOBS` is set, probes the active `${RUSTC:-rustc} -vV` (cached by the daemon) for the client's `host_triple` and queries `GetClusterStatus(Some(host_triple))` (300 ms timeout), where `cluster_cores` is the sum of `max_concurrent_jobs` across online workers advertising at least one toolchain for that `host_triple`. Pooling contract: by default the client machine uses its local cores via `TryLocal` + local jobs (no co-located Worker required) and sets `CARGO_BUILD_JOBS = min(cluster_cores + local_cores, max_cargo_jobs)` whenever `cluster_cores > 0` (leaving `CARGO_BUILD_JOBS` unset if unreachable or `cluster_cores == 0`). When a co-located Worker owns the client's local CPUs (`[client].colocated_worker = true`, or `MANY_RUSTS_COLOCATED_WORKER=1`), `cluster_cores` already includes local cores, so `many-rusts cargo` sets `CARGO_BUILD_JOBS = min(max(cluster_cores, local_cores), max_cargo_jobs)` (only when `cluster_cores > local_cores`) and sends `local_idle_slots = 0` so `TryLocal` does not double-subscribe local CPUs.

#### B. Wrapper Shim & Local Client Daemon
The daemon is auto-started on demand via a lockfile + atomic Unix domain socket bind (preventing spawn races when `N` Cargo shims start simultaneously) and shuts down after an idle timeout. The daemon pools persistent gRPC channels keyed by Coordinator URL and accepts per-request config/env overrides (`MANY_RUSTS_CONFIG`, `MANY_RUSTS_COORDINATOR`, `MANY_RUSTS_NO_CACHE`, `exclude_crates`, `forward_env`, `--config`, `--no-cache`) over UDS.
- **Local Execution, Epoch-Based Bounded Jobserver & Cancellation Contract:**
  - Fast compiler probes (`-vV`, `-Vv`, `-V`, `--version`, `--print`, `--explain`, `-h`, `--help`, `-C help`, `-W help`, `-Z help`, stdin `-`) bypass the local CPU semaphore completely and exec local `rustc` immediately. *(Bare `-v`/`--verbose` performs a full compilation and is NOT a probe.)*
  - All other local-only and fallback `rustc` invocations run directly as a child process of the **wrapper shim** (preserving TTY/stdio and `Ctrl-C` signal delivery) while holding a permit lease over UDS from the daemon's local CPU budget (`max_local_jobs`). Closing the UDS automatically releases the lease if the shim dies; normal releases also report whether the child exited normally or was terminated by a signal.
  - **Shared epoch-based FIFO jobserver (bounded concurrency, zero permanent token leak, zero stalling):** Under GNU Make jobserver semantics, every spawned `rustc` child implicitly owns 1 token. The daemon manages a shared named FIFO passed via `CARGO_MAKEFLAGS=--jobserver-auth=fifo:<path>` (never as a CLI flag) for the current epoch with a unified budget of `N = max_local_jobs` tokens (zero steady-state oversubscription): acquiring a permit **blocking-reads 1 token byte** from the active epoch FIFO before spawning (so the FIFO holds `N - active_children` free tokens and never oversubscribes even while children hold borrowed tokens) and strips any outer `MAKEFLAGS`, `CARGO_MAKEFLAGS`, and `MFLAGS` jobserver flags on *every* daemon-managed local `rustc` run. On normal exit, the daemon writes 1 token byte back. On **either** UDS disconnect **or** signal-terminated child (`ExitStatus::signal().is_some()`) belonging to the **current active epoch**, the daemon marks that epoch draining and immediately opens a new epoch FIFO seeded with `N - total_draining_children` tokens (waiting only while `total_draining_children >= N`). When any already-draining child exits (normally or by signal), it does *not* trigger another rotation — it simply decrements `total_draining_children` and writes `+1` token byte into the *current* active epoch FIFO so `current_epoch_budget + total_draining_children == N` always holds (bounded transient `< 2N` overlap only while surviving draining children finish, then returning cleanly to `N`).
  - **End-to-end cancellation:** `Ctrl-C` kills the wrapper shim → UDS disconnects → daemon cancels the in-flight gRPC RPC → Coordinator sends `CancelJob` on the worker stream → Worker kills the `rustc` process group and removes the job directory.
- **Local Caches & Path-Independent Transitive DAG Tracker:**
  - **File hash cache:** Keyed on `(dev, inode, ctime_nsec, mtime_nsec, size)` with a 1-second racy-mtime guard.
  - **Probe cache:** `rustc -vV` probe results are keyed on `(rustc_path, dev, inode, mtime_nsec, size, RUSTUP_TOOLCHAIN, RUSTUP_HOME, cwd)` and revalidated against the resolved real `<sysroot>/bin/rustc` stat, `$RUSTUP_HOME/settings.toml` stat, and nearest ancestor `rust-toolchain[.toml]` stat (plus a 3-second TTL), ensuring `rustup update`, `rustup override`, or `rust-toolchain.toml` edits never serve stale toolchains. Client runtime glibc (`getconf GNU_LIBC_VERSION` / `ldd --version`) is cached once per daemon.
  - **Multi-process-safe, path-independent Transitive DAG tracker:** Because every `rustc` invocation in Cargo (local or remote, incremental or non-incremental, `proc-macro` or `rlib`) passes through `RUSTC_WRAPPER` in topological order, the client records structured edge lists for emitted output artifacts (`.rmeta`, `.rlib`, `.so`):
    - Stored as **atomic content-addressed per-digest JSON files** (`<data_dir>/client/dag/<ab>/<cd>/<digest>.json`, written via temp-file + atomic rename) — lock-free and safe under `N` concurrent wrapper processes even in Milestone 2a before the daemon exists. The client daemon periodically prunes expired DAG files (default 30-day TTL) to prevent unbounded growth.
    - Each record is strictly **path-independent**: `output_digest → Vec<DepEntry { filename, digest, artifact_kind }>`, storing no checkout-specific paths or `-L` indices. For **`proc-macro` `.so` outputs**, record an empty edge list `[]` (proc-macros statically link their Rust build deps; `rustc` only `dlopen`s the `.so` and never reads build-time `.rlib`s), while continuing to record `.so` edges *into* `.rmeta`/`.rlib` outputs so re-exported proc-macros remain transitive dependencies.
    - During traversal for a compilation, each transitive `filename` is resolved against the **current invocation's** `-L` directories and verified against `digest` via the local hash cache, locating the live file and its exact indexed sandbox dir across worktrees, `cargo clean`, and varying `-L` orders. If any transitive `DepEntry`'s `filename` is missing from the current `-L` dirs or fails digest verification, fall back cleanly to local `rustc`.
    - **Cargo pipelining race prevention (local & remote):**
      - When local `rustc` runs with `--json=...` containing `artifacts` (Cargo passes comma-separated values like `--json=diagnostic-rendered-ansi,artifacts,future-incompat`, piping `stderr` rather than attaching a TTY), the wrapper shim intercepts `stderr` lines and writes the DAG entry for every `"$message_type":"artifact"` notification (both `"metadata"` and `"link"`) **before** forwarding that JSON line to Cargo.
      - For remote results, the client writes DAG entries for all materialized output artifacts **before** flushing `stderr` / exiting to Cargo.
    - Handles sysroot bare `--extern` crates (`std`, `core`, `alloc`, `proc_macro`, `test`) and `--extern` modifiers (`noprelude:`, `priv:`, `force:`). Non-sysroot bare `--extern <name>` (without `=path`) or any pre-existing `--extern` artifact missing from the DAG cache cleanly falls back to local `rustc`.
- **Invocation Classification Contract (strict precedence):**
  1. **Driver & response-file pre-pass:**
     - Only actual `rustc` invocations are remote-eligible, verified by requiring **all three**: (a) `argv[1]`'s basename is `rustc`, (b) its symlink-resolved executable basename is `rustc`, `rustup`, or a versioned `rustc-*` / `rustup*` binary (supporting modern `rustup` 1.27+ where `~/.cargo/bin/rustc` is a symlink to `rustup`, while still rejecting `clippy-driver`, `miri`, `rustdoc`, and arbitrary `RUSTC_WORKSPACE_WRAPPER` wrappers), and (c) cached `<driver> -V` starts with `rustc ` (note: `clippy-driver -vV` delegates to `rustc_driver` and prints `rustc ...`, whereas `-V` prints `clippy ...`; `-vV` is still used to extract `(release, commit_hash, commit_date, host, llvm_version)`). Other drivers pass through locally.
     - Recursively expand `@<file>` response files **before** Step 2 using `rustc`'s literal newline-separated format (not shell quoting), normalizing flag spellings (`-C` / `--codegen` underscore/hyphen equivalents like `target_cpu`/`target-cpu`, attached forms like `-Cincremental=...` and `-o<path>`, comma-separated `--crate-type`). If expanded args exceed 128 KiB and any arg contains a literal newline `\n`, fall back locally.
  2. **Hard local-only overrides (checked before emit/crate-type):**
     - Probe/help flags (`-vV`, `-Vv`, `-V`, `--version`, `--print`, `--explain`, `-h`, `--help`, `-C help`, `-W help`, `-Z help`) or stdin input (`-`).
     - Build scripts (`--crate-name build_script_*`).
     - Incremental builds (`-C incremental=...`).
     - `--test`, `-C target-cpu=native`, `-C save-temps`, `-C split-debuginfo` modes other than `off` (`packed` or `unpacked` are allowed on `*-apple-*` targets and metadata-only builds; invalid modes and non-Apple compiled `packed`/`unpacked` builds stay local), custom `--sysroot`, custom target spec JSON (`--target <path.json>`), `-C profile-use=...`, `-C profile-sample-use=...`, or any `--remap-path-scope` other than `all`.
     - Any `-Z` flag (Stage 1 targets stable Rust; path-bearing/host-dependent `-Z` flags run locally).
     - Any explicit output path flag (`-o <path>` or `--emit=<kind>=<path>`).
     - Root `.rs` input resolving outside `CARGO_MANIFEST_DIR`.
     - Any external `-L <dir>`, `-L all=<dir>`, or `-L crate=<dir>` pointing outside the derived target root (`--out-dir`'s direct parent `<profile_dir>`, or `CARGO_TARGET_DIR`) and `OUT_DIR`. *(`-L dependency=<dir>` is always exempt because only DAG-verified transitive files are collected, never directory-scanned — which is required for explicit `--target` builds whose host proc-macro `-L dependency=` dir lies outside `<target>/<triple>/<profile>`. External `-L native=<dir>` is handled selectively below so `pkg-config`/`*-sys` transitive flags do not force entire dependency subtrees local, and non-empty `-L framework=<dir>` is stripped on `lib`/`rlib`/metadata builds since macOS frameworks are resolved during final local linking.)*
     - Any bundling `-l static` flag (parsing `-l [<KIND>[:<MODIFIERS>]=]<NAME>[:<RENAME>]`: ignoring `-bundle`, stripping `:<RENAME>`, and honoring `+verbatim` for literal filename lookup instead of `lib<NAME>.a`) whose archive is not found inside the collected in-target `-L native=`/`-L` directories.
     - Missing transitive DAG closure or digest mismatch for any `--extern`, non-sysroot bare `--extern`, source bundle (`CARGO_MANIFEST_DIR` + `OUT_DIR`, excluding CAS-deduplicated transitive deps) exceeding `max_source_bytes` (default 64 MiB), `client_glibc == None` when inputs contain `.so` files, or crate listed in `exclude_crates` (e.g., impure proc-macro consumers like `sqlx::query!` or `git-version`).
  3. **Emit & crate-type rules:**
     - Parse all `--emit=...` comma-separated kinds and all `--crate-type` values (omitted `--crate-type` defaults to `bin`).
     - **Metadata-only fast path:** If `--emit` contains *only* `metadata` and/or `dep-info` (no `link`, `obj`, `asm`, `llvm-ir`, `llvm-bc`) — e.g., non-incremental `cargo check` even on `--crate-type bin` — the invocation is **remote-eligible**.
     - **Compiled library path:** Otherwise, if `--emit` is omitted or contains only standard Cargo emits (`dep-info`, `metadata`, `link`), the invocation is remote-eligible **if and only if** at least one `--crate-type` is specified and *every* specified `--crate-type` is in `{lib, rlib}`.
- **Input Collection & Environment Contract:**
  - **Relative path resolution & standalone `--out-dir`:** Resolve all relative CLI paths against client `cwd` before mapping into the sandbox. When `--out-dir` is omitted (e.g., standalone M1 `wrap`), the client defaults output materialization to client `cwd` and **injects `--out-dir /__many_rusts__/emit`** into `normalized_args` before `ActionKey` computation so workers always collect outputs cleanly from `<sandbox_root>/emit/`.
  - **Crate sources:** When `CARGO_MANIFEST_DIR` is set, walk `CARGO_MANIFEST_DIR` skipping non-regular/non-symlink entries (FIFOs, sockets, devices), `.git/`, `target/`, the derived target root, `OUT_DIR`, and symlinks escaping the root (resolved lexically so dangling internal symlinks never abort collection); when `CARGO_MANIFEST_DIR` is a Cargo workspace root (`[workspace]` in `Cargo.toml`), parse `[workspace].members`/`exclude` to skip child workspace member directories (plus `node_modules/`, `.venv/`). For standalone `wrap` without `CARGO_MANIFEST_DIR`, collect only the input `.rs` file (never blindly walking shared directories like `/tmp`; handle `EACCES` gracefully by falling back locally). Non-escaping internal symlinks inside `CARGO_MANIFEST_DIR` or `OUT_DIR` (converting any internal absolute target to a canonical relative target) are stored as explicit symlink entries in the input manifest.
  - **Generated sources (`OUT_DIR`):** Collect all regular files and internal relative symlinks under `OUT_DIR` when set.
  - **Dependencies & native archives:** Collect only the exact transitive dependency closure resolved via the DAG tracker into indexed `deps/<idx>/` directories (mapping every `-L dependency=<dir>` cleanly even when outside `<profile_dir>`), and top-level (non-recursive, matching `rustc`) native archives (`.a`, `.o`, `.lib`, plus any file explicitly matched by `-l static:+verbatim=<name>`) from in-target `-L native=`/`-L` directories into indexed `native/<idx>/` directories. Unqualified `-L <dir>` (`-L all=<dir>`) is rewritten into both `-L dependency=/__many_rusts__/deps/<idx>` and `-L native=/__many_rusts__/native/<idx>`. External `-L native=<dir>` flags (e.g., `/usr/lib/x86_64-linux-gnu` propagated by `*-sys` crates) are **stripped** from `normalized_args` (keeping Action Keys host-independent; if in-source `#[link(kind = "static")]` actually needs that external archive, the `could not find native static library` fallback handles it cleanly).
  - **Environment allowlist (reproducible & safe):** Forward only:
    1. Compilation-affecting `rustc` Cargo variables (`CARGO_PKG_*`, `CARGO_CRATE_NAME`, `CARGO_BIN_NAME`, `CARGO_MANIFEST_DIR`, `CARGO_MANIFEST_PATH`, `CARGO_MANIFEST_LINKS`, `CARGO_PRIMARY_PACKAGE`, `CARGO_FEATURE_*`, `CARGO_CFG_*`, `OUT_DIR`, `RUSTC_BOOTSTRAP`), with path-valued variables normalized to canonical `/__many_rusts__/...`.
    2. Custom `cargo:rustc-env=KEY=VAL` / `cargo::rustc-env=KEY=VAL` variables: parse **key names** from `<OUT_DIR>/../output`, read their **live values** from the wrapper's process env (respecting `.cargo/config.toml` `[env]` overrides), and normalize values pointing inside `OUT_DIR` or `CARGO_MANIFEST_DIR` to `/__many_rusts__/out/...` or `/__many_rusts__/src/...` — checking `OUT_DIR` **before** `CARGO_MANIFEST_DIR` because root-manifest packages nest `OUT_DIR` under `CARGO_MANIFEST_DIR`.
    3. User-configured `forward_env` variables. *(Note: `.cargo/config.toml` `[env]` vars not declared by `build.rs` — especially those read via `std::env::var` in proc-macros, which do not emit `# env-dep:` — must be listed in `forward_env` or the crate added to `exclude_crates`.)*
    - Explicitly **never** forward `build.rs`-only vars (`OPT_LEVEL`, `DEBUG`, `PROFILE`, `TARGET`, `HOST`, `DEP_*`), `CARGO_MAKEFLAGS`, `MAKEFLAGS`, `MFLAGS`, `LD_LIBRARY_PATH`, `CARGO`, `RUSTC`, `RUSTDOC`, `CARGO_HOME`, `RUSTUP_HOME`, `CARGO_TARGET_DIR`, `NUM_JOBS`, shell noise, or credentials.
- **Canonical Path Virtualization & Output Materialization Contract:**
  - All client-virtualized paths in `normalized_args` and `normalized_env` — **including the root `.rs` source input** — are rewritten to **canonical absolute paths** under `/__many_rusts__/` (`/__many_rusts__/src/...`, `/__many_rusts__/out/...`, `/__many_rusts__/deps/<idx>/...`, `/__many_rusts__/native/<idx>/...`, `/__many_rusts__/emit/`). Never pass relative `src/lib.rs`.
  - Pre-existing `--remap-path-prefix <from>=<to>`: resolve relative `<from>` against `client_cwd` first. Evaluate overlap independently against **every** collected root (`OUT_DIR` and `CARGO_MANIFEST_DIR`, emitting a translated flag for each match so e.g. `<from> == CARGO_MANIFEST_DIR` when `OUT_DIR` is nested underneath emits translated remaps for both `src` and `out`): if `<from>` is an ancestor of a root, emit `/__many_rusts__/{src,out}=<to>/<rel_root_suffix>`; if `<from>` equals or lies inside a root, emit `/__many_rusts__/{src,out}[/<subpath>]=<to>`; if `<from>` overlaps no collected root, drop it from `normalized_args`.
  - On the **worker**, `/__many_rusts__` in `normalized_args` and `normalized_env` is expanded to the job's per-job **canonicalized** absolute sandbox root `<worker_work_dir>/<job_id>`, with worker `cwd = <sandbox_root>/src/`. If expanded CLI arguments exceed 128 KiB and contain no literal `\n`, the worker writes them as newline-separated lines to `<sandbox_root>/args.rsp` and invokes `rustc @<sandbox_root>/args.rsp` (if any arg contains `\n` above 128 KiB, pass argv directly within `ARG_MAX` or return `JobExecutionError` rather than writing a corrupted response file).
  - The worker prepends `--remap-path-prefix <sandbox_root>=/__many_rusts__` **before** any translated user `--remap-path-prefix` flags so user remaps preserve last-match-wins precedence while all other sandbox paths map to `/__many_rusts__`.
  - Before returning or caching an `ActionResult`, the **worker** normalizes all remaining occurrences of `<sandbox_root>` (including Makefile `\ `-escaped `<sandbox_root>` in `.d` target/dep lines) to `/__many_rusts__` inside emitted `.d` files (including `# env-dep:` lines) and inside `stderr` (plain text and recursively across all string leaves of `--error-format=json` objects). When `rustc` exits with `exit_code != 0`, the worker skips uploading partial files from `<sandbox_root>/emit/` and returns empty `outputs` alongside normalized `stderr`/`stdout`. Cached artifacts and cache keys are **100% user- and machine-independent**.
  - On the **client**, before returning to Cargo:
    1. **Silent `option_env!` guard:** Inspect `# env-dep:` lines in the emitted `.d` file; if any unforwarded environment variable's presence or value differs from the client's actual process environment, discard the remote result and fall back to local `rustc`.
    2. Rewrite `/__many_rusts__/{src,out,deps/<idx>,native/<idx>,emit}` back to the client's exact local paths using **path-boundary-safe (longest-prefix-first)** matching (so `deps/1` never mangles `deps/10`) in emitted `.d` files (respecting Makefile `\ ` space-escaping on target/dep paths and `rustc`'s `\n`/`\r`/`\\` escaping on `# env-dep:` lines) and in `stderr` (recursively across all string leaves in parsed `--error-format=json` lines — covering `file_name`, `artifact`, `rendered`, `message`, `children`, `expansion` — and exact `/__many_rusts__/` prefixes in plain text).
    3. Atomically write (temp file + rename) **all** output artifacts into the output directory and persist DAG entries **before** flushing `stdout`/`stderr` to Cargo, so Cargo's `--json=artifacts` handlers always observe complete files and DAG entries on disk.
  - *Documented trade-off:* Debuginfo and panic paths in shared cached `.rlib`s carry canonical `/__many_rusts__/...` prefixes, and runtime `env!("CARGO_MANIFEST_DIR")` expands to `<sandbox_root>/src`; crates relying on host filesystem paths at runtime should be listed in `exclude_crates`.
- **Fallback Contract:**
  - Local fallback results are **never** uploaded to the Action Cache.
  - Transparent local fallback triggers on: Coordinator unreachable, no matching worker (toolchain/triple/glibc), `TryLocal` backpressure advisory when local cores are idle, transport/execution failure after retry, `DownloadBlob` `NOT_FOUND` after retry, `# env-dep:` mismatch with client env, OR remote non-zero exit matching a worker-environment / missing-input error (checked against parsed diagnostic messages after rewriting `/__many_rusts__/` back to client paths):
    - Loader/ABI errors (`dlopen`, `GLIBC_`, `GLIBCXX_`, `version '...' not found`, `cannot open shared object file`).
    - Missing static library errors (`could not find native static library`).
    - Missing-env-var compile errors (`environment variable X not defined at compile time`) when `X` IS set in the client's process environment.
    - Missing-file compile errors (`include_*!`, `#[path = ...]` / `E0583`, or proc-macro `No such file or directory`) **when** the referenced path (resolved lexically against both `CARGO_MANIFEST_DIR` and `client_cwd`) escapes `CARGO_MANIFEST_DIR` or exists on the client filesystem (avoiding redundant local retries on genuine user typos).
  - Genuine Rust syntax/type/borrow compiler errors are returned directly without re-running locally.

#### C. Coordinator, CAS & Action Cache
- **Transport & Wire Contract:** Plaintext HTTP/2 gRPC (`tonic` + `prost`), raised message size limits (64 MiB for manifests/diagnostics), and chunked blob streaming (**per-chunk independently `zstd`-compressed** up to 1 MiB uncompressed per chunk; 0-byte blobs encoded as a single empty chunk with `total_size = 0` and empty BLAKE3 digest). `stdout` and `stderr` are transmitted as raw `bytes`. Transport and auth layers are isolated for Stage 3 TLS/auth addition.
- **Client ↔ Coordinator RPCs:**
  - `GetClusterStatus(Option<host_triple>) -> ClusterStatus`: Returns online workers, `cluster_cores` (sum of `max_concurrent_jobs` across online workers matching `host_triple` when provided, or all online workers when omitted as in `many-rusts status`), active jobs, and CAS/Action Cache metrics.
  - `GetActionResult(ActionKey) -> Hit(ActionResult) | Miss`: Pre-upload cache probe to avoid uploading inputs on Action Cache hits. (If a subsequent `DownloadBlob` returns `NOT_FOUND` because a pin grace period expired, the client falls through to `Execute` or local fallback.)
  - `FindMissingBlobs(Vec<Digest>) -> Vec<Digest>`, `UploadBlob(stream Chunk)`, `DownloadBlob(Digest) -> stream Chunk`.
  - `Execute(ExecuteRequest) -> stream ExecuteEvent`: **Server-streaming RPC from Milestone 1** so Stage 2 `.rmeta` pipelining adds a `PipelinedMetadata` event without changing the RPC contract. `ExecuteRequest` may also carry a non-keyed optional `rustup_toolchain_hint` (used in M3 for background auto-install). Coordinator **authoritatively recomputes** `ActionKey` from `ExecuteRequest` (never trusting client keys to write the cache). Stage 1 events: `Accepted`, `Completed(ActionResult)`, `MissingBlobs(Vec<Digest>)` (handles CAS eviction races so the client re-uploads and retries), `TryLocal`, and `Unavailable`.
- **CAS Contract:**
  - Coordinator CAS lives under `<data_dir>/coordinator/cas/` (strictly separate from any co-located Worker CAS) and stores **uncompressed** blobs keyed by 32-byte BLAKE3 hex digest. Digests are computed over uncompressed bytes and verified on ingest (`UploadBlob` on Coordinator, `DownloadBlob` on Worker/Client) before atomic temp-file-then-rename commit into sharded directories.
  - Bounded by `[coordinator].cas_max_bytes` with LRU eviction. On startup, Coordinator rebuilds its LRU index by scanning its CAS directory. **Pinning invariants:** pinned blobs are never evicted even if disk usage temporarily exceeds `cas_max_bytes`; `FindMissingBlobs` hits update LRU timestamps; `UploadBlob` applies a short grace pin (60s) to prevent `MissingBlobs` retry thrashing under capacity pressure; active jobs and Action Cache hits hold reference-counted pins + grace period.
- **Action Cache Contract:**
  - Persistent **SQLite (WAL mode)** database (`<data_dir>/coordinator/action-cache.db`), bounded by configurable entry count and metadata size with LRU eviction (`last_accessed_at`).
  - Key computed via **structured, length-prefixed canonical encoding** over: `protocol_version`, `rustc_release`, `rustc_commit_hash`, `host_triple`, `target_triple`, `llvm_version`, canonical `normalized_args`, sorted canonical `normalized_env`, and sorted `input_manifest` (canonical path, regular/symlink entry type, executable mode bit, and BLAKE3 digest or relative symlink target).
  - Caches only `exit_code == 0`. `MANY_RUSTS_NO_CACHE=1` / `--no-cache` bypasses **both Action Cache reads and writes**.
  - On `JobCompleted(ActionResult)` from a Worker, Coordinator **verifies** every output digest exists in CAS and **pins** them (with grace period) **before** committing to SQLite and emitting `Completed` to the Client. Both `GetActionResult` hits and `Execute` Action Cache hits enforce the same verify-and-pin check; if any referenced output blob was evicted from CAS, the Coordinator deletes the stale SQLite row and treats the lookup as a cache miss.
- **Worker Registry, ABI Compatibility & Scheduler Contract:**
  - Workers connect outbound and maintain a persistent bidirectional `WorkerSession` gRPC stream carrying: `worker_id`, `glibc_version` (optional `(major, minor)`), `auto_install_toolchains` capability flag (M3), installed `toolchains` (`[(rustc_release, commit_hash, commit_date, host_triple, llvm_version, target_triples)]` — `host_triple` is tracked **per toolchain** rather than worker-wide, avoiding compile-time triple mismatches on static `musl` binaries), `cpu_cores`, `max_concurrent_jobs`, periodic heartbeats with live `active_jobs` and rolling throughput score, and (in M3) `InstallToolchain` requests / updated toolchain inventory reports.
  - Worker job outcomes distinguish normal **`JobCompleted(ActionResult)`** (compiler exited normally with exit code 0 or non-zero) from **`JobExecutionError`** (signal kill/OOM, `job_timeout`, sandbox I/O failure).
  - Lease expiration or duplicate `worker_id` reconnect immediately replaces/removes the stale session and retries its orphaned in-flight jobs on another eligible worker. Whenever a Worker's `WorkerSession` stream disconnects, the Worker immediately cancels/kills all in-flight jobs bound to that session and cleans their sandboxes so fast reconnects never oversubscribe CPUs.
  - **Eligibility matching:** Exact `(rustc_release, commit_hash, host_triple, target_triple, llvm_version)` match (rejecting `commit_hash == "unknown"`). Whenever a job's input manifest contains **any `.so` file** (proc-macro or Rust `dylib`), require `worker_glibc >= client_glibc` (excluding `musl`/unknown-glibc workers).
  - **Routing & backpressure:**
    1. Check Action Cache first (unless `--no-cache`; always served regardless of worker load).
    2. Select the eligible worker with free capacity weighted by free slots and rolling speed score (preferring fast servers over slow laptops).
    3. If all eligible workers are busy, inspect the client's `local_idle_slots` hint: if local cores are idle and queuing would stall the build, emit `TryLocal` immediately; otherwise queue up to a bounded wait.
    4. **Retry policy:** Transport failures, worker disconnects, or `JobExecutionError` (OOM/signal/timeout/I/O) retry once on a different eligible worker before emitting `Unavailable` (triggering client local fallback).

#### D. Worker & Executor
- **Toolchain Discovery & Optional Auto-Install:** Scans installed `rustup` toolchains (plus `PATH` `rustc`, skipping any with `commit-hash: unknown`), extracting `(release, commit_hash, commit_date, host, llvm_version)` and installed targets, and resolves each toolchain's **direct `<sysroot>/bin/rustc` binary** (never invoking `rustup`'s `rustc` proxy, preventing `rust-toolchain.toml` inside `<sandbox_root>/src/` from hijacking execution). Probes host runtime glibc via `getconf GNU_LIBC_VERSION` / `ldd --version` (works even from static `musl`-linked binaries). With opt-in `--auto-install-toolchains`, missing toolchains are installed **asynchronously in the background** (trying `nightly-<commit_date + 1 day>` then `nightly-<commit_date>` for nightlies, or optional client `RUSTUP_TOOLCHAIN` hint validated against a strict character allowlist — no leading `-`, whitespace, or path separators — plus `rustup target add <triple>`, verifying exact `commit_hash`) while the triggering job falls back locally rather than stalling the build.
- **Local Worker CAS & Sandbox:** Lives under `<data_dir>/worker/cas/` and `<data_dir>/worker/work/` (same executable filesystem, strictly separate from any co-located Coordinator CAS). On startup, the Worker creates and **canonicalizes (`fs::canonicalize`) both `worker_cas_dir` and `worker_work_dir`** before validating same-filesystem hardlinks and constructing `<sandbox_root>` (ensuring symlinked cache/NVMe paths never leak real host paths past `--remap-path-prefix` or `.d`/`stderr` normalization). Stores **uncompressed** blobs keyed by **`(digest, is_executable)`** so `0444` and `0555` files occupy separate inodes and concurrent sandboxes never race `chmod`, bounded by `[worker].cas_max_bytes` with pinned LRU eviction. Startup validates same-filesystem hardlink + `statvfs(ST_NOEXEC)`/`mmap(PROT_EXEC)` exec capability and cleans stale `<work_dir>/*` directories from prior crashes. **UID 0 guard:** if running as `root` (`geteuid() == 0`, where Linux ignores `0444` hardlink protections), refuse startup by default unless `--allow-root` is passed, in which case inputs are copied/reflinked instead of hardlinked. Worker validates that all manifest paths and relative symlink targets stay strictly inside `<sandbox_root>`.
- **Worker Concurrency & Epoch FIFO Jobserver:** Milestones 1–2b run up to `max_concurrent_jobs` via a simple worker semaphore (default `1` in M1 until M3 adds shared LLVM thread control); Milestone 3 introduces the shared epoch-based named-FIFO jobserver (`cpu_cores` tokens, 1 implicit token deducted per active child, non-stalling epoch rotation on cancel/timeout/signal kill) so concurrent `rustc` processes share `cpu_cores` LLVM threads cleanly.
- **Executor Abstraction & Clean Environment:** Job execution sits behind an `Executor` trait:
  - Stage 1: `LocalProcessExecutor` runs `rustc` with `env_clear()`, populating only the expanded `normalized_env`, worker jobserver `CARGO_MAKEFLAGS` (in M3), `TMPDIR=<sandbox_root>/tmp`, and minimal `PATH=/usr/bin:/bin` (preventing host `RUSTFLAGS`/`RUSTC_LOG`/`HOME` leakage), enforcing `job_timeout` and process-group kill on cancellation/drop, and separating normal exits (`JobCompleted`) from signal/timeout/I/O failures (`JobExecutionError`). When using Linux `PR_SET_PDEATHSIG`, child processes are spawned from a persistent runtime thread (never an ephemeral `spawn_blocking` thread whose exit would falsely trigger `PDEATHSIG`).
  - Stage 3 (future): `FirecrackerExecutor` (per-job microVM) with zero protocol changes.

---

### 3.3 Configuration & Discovery Contract

- **Config file:** `$XDG_CONFIG_HOME/many-rusts/config.toml` (default `~/.config/many-rusts/config.toml`), overridable via `--config <path>` before the subcommand or `MANY_RUSTS_CONFIG`. Role-specific sections: `[client]`, `[coordinator]`, `[worker]`.
- **Precedence:** CLI flags > environment variables > config file > built-in defaults.
- **Key environment overrides:** `MANY_RUSTS_CONFIG`, `MANY_RUSTS_COORDINATOR` (e.g., `http://192.168.1.10:9876`), `MANY_RUSTS_DATA_DIR` (unified base dir partitioned into `coordinator/`, `worker/`, `client/`), `MANY_RUSTS_WORK_DIR` (optional explicit worker sandbox override on same filesystem as worker CAS), `MANY_RUSTS_DISABLE=1` (pure local pass-through), `MANY_RUSTS_NO_CACHE=1`, `MANY_RUSTS_COLOCATED_WORKER=1`, `MANY_RUSTS_COORDINATOR_CAS_MAX_BYTES`, `MANY_RUSTS_WORKER_CAS_MAX_BYTES`, `MANY_RUSTS_MAX_LOCAL_JOBS`, `MANY_RUSTS_MAX_CARGO_JOBS`.
- **Defaults:**
  - Coordinator listen address: `0.0.0.0:9876`
  - Client daemon socket: `$XDG_RUNTIME_DIR/many-rusts/daemon.sock` (fallback `/tmp/many-rusts-<uid>/daemon.sock` with verified `uid` ownership and `0700` permissions), idle timeout `10m`
  - Unified `data_dir`: `$XDG_CACHE_HOME/many-rusts`, partitioned into:
    - `coordinator/cas/` (`[coordinator].cas_max_bytes = 50 GiB`) and `coordinator/action-cache.db` (`100,000` entries / `1 GiB` metadata)
    - `worker/cas/` (`[worker].cas_max_bytes = 20 GiB`) and `worker/work/` (same filesystem)
    - `client/dag/`
  - `max_source_bytes`: `64 MiB`; `max_cargo_jobs`: `64`; `max_local_jobs`: `local_cpu_cores`
  - `worker_max_concurrent_jobs`: `worker_cpu_cores` (M3; `1` in M1–M2b); `job_timeout`: `300s`; `heartbeat_interval`: `3s`; `lease_ttl`: `10s`
  - Optional config lists: `exclude_crates = [...]`, `forward_env = [...]`

---

## 4. Key Decisions and Trade-offs

| Decision | Choice | Rejected Alternative & Why |
|---|---|---|
| **Distribution granularity (Stage 1)** | Crate-level (`RUSTC_WRAPPER`) on stable Rust | **Intra-crate CGU sharding (nightly):** Requires unstable `rustc_private` hooks, breaks across nightly bumps, and only wins on single huge release crates. Deferred cleanly to Stage 2. |
| **Network topology** | Dedicated Coordinator + shared CAS; Workers & Clients connect **outbound** | **Coordinator dialing Workers / P2P mesh:** Requires inbound firewall ports on every worker, breaks across NAT/Tailscale, lacks a unified Action Cache, and doesn't map to Stage 3 cloud workers. |
| **Role-partitioned storage** | Separate `coordinator/`, `worker/`, `client/` subdirs under `data_dir` | **Single shared `cas/` directory:** Breaks when Coordinator and Worker run on the same machine due to incompatible `(digest)` vs `(digest, is_executable)` layouts and uncoordinated cross-process LRU eviction. |
| **Transport & Execute RPC** | Plaintext HTTP/2 gRPC (`tonic`) + per-chunk `zstd`; server-streaming `Execute` from M1 | **Custom TCP/QUIC or unary `Execute`:** Unary RPC would force a breaking protocol rewrite in Stage 2 for `.rmeta` pipelining; HTTP/2 gRPC cleanly supports streaming and Stage 3 TLS/LBs. |
| **Transitive dependency closure** | Lock-free, path-independent per-digest DAG tracker (`--extern` edges + local `.rmeta` stderr interception; empty `[]` for `proc-macro` `.so`) | **Hashing all of `-L dependency=target/deps`:** Races concurrent writes, sweeps stale artifacts, and destroys cache hits. **Storing `local_path` or proc-macro `.rlib` edges:** Breaks across worktrees and drags unnecessary host `.rlib`s. |
| **Path virtualization** | Absolute worker sandbox + canonical `/__many_rusts__` args/env + `--remap-path-prefix` | **Relative `OUT_DIR` or relative `src/lib.rs`:** Breaks `include!(concat!(env!("OUT_DIR"), ...))` and bypasses `--remap-path-prefix`. **Client-path remapping:** Destroys cross-user Action Cache sharing. |
| **External `-L native=`** | Strip external `-L native=` for `{lib, rlib}` & metadata checks unless bundling `-l static` requires it | **Forcing all external `-L native=` local:** Breaks remote execution for entire dependency subtrees whenever any `*-sys`/`pkg-config` crate propagates `-L native=/usr/lib/...`. |
| **Environment forwarding** | Strict `rustc` allowlist + `<OUT_DIR>/../output` `cargo:rustc-env` + `# env-dep:` verification | **Shell denylist:** Leaks secrets, forwards broken jobserver FDs, and busts the Action Cache with terminal noise. Skipping `# env-dep:` checks causes silent `option_env!` miscompiles. |
| **Incremental compilation** | Keep all `-C incremental=...` (including incremental `cargo check`) local | **Forcing `CARGO_INCREMENTAL=0` or stripping `-C incremental`:** Destroys fast incremental dev loops on workspace crates. Registry deps and CI builds are already non-incremental. |
| **Proc-macro / `.so` ABI safety** | Match `worker_glibc >= client_glibc` + loader-error local fallback | **Ignoring distro glibc differences:** Causes hard `dlopen` build failures across mixed Linux distros (e.g., Fedora/Arch laptop + Ubuntu LTS server). |
| **Local execution & jobserver** | Wrapper shim runs local `rustc` directly under UDS budget lease + shared epoch-based FIFO jobserver (non-stalling rotation) | **Daemon spawning local `rustc`:** Breaks TTY/signals. **Per-child FIFO proxy:** Impossible on single-buffer POSIX FIFOs. **Non-epoch FIFO:** Permanently leaks tokens when children are killed. |
| **Worker CAS hardlinks** | Uncompressed blobs keyed by `(digest, is_executable)` on executable filesystem + UID 0 guard | **Single inode per digest or `/tmp` workdir:** Causes `chmod` permission races, `EXDEV`, `noexec` failures on `.so` loading, and root write-through corruption. |
| **Toolchain distribution** | Auto-match `rustup` toolchains by `(release, commit_hash, host, llvm_version)` via direct `<sysroot>/bin/rustc` | **Packaging toolchain tarballs (`sccache-dist`):** High setup friction. **Invoking `rustup` proxy:** Gets hijacked by `rust-toolchain.toml` in job sandboxes. |

---

## 5. Milestones

Each milestone delivers one cohesive capability (~3–6 implementation phases) with end-to-end verification.

### Milestone 1: Core Protocol, CAS, Action Cache & Single-Crate Remote Execution
- **Delivers:** The `many-rusts` binary with `coordinator`, `worker`, `wrap`, and role-partitioned config/CLI parsing. Coordinator hosts the uncompressed disk-backed pinned-LRU BLAKE3 CAS (per-chunk `zstd` streaming), persistent SQLite (WAL) Action Cache, `GetClusterStatus`, `GetActionResult`, streaming `Execute` (with authoritative `ActionKey` recomputation), and single-worker outbound `WorkerSession` dispatch (distinguishing `JobCompleted` vs `JobExecutionError`). Worker discovers `rustup` toolchains (direct `<sysroot>/bin/rustc`) + runtime glibc version, verifies same-filesystem hardlink + exec sandbox support and UID 0 guard, materializes `(digest, is_executable)` hardlinked sandboxes, runs `rustc` inside an absolute sandbox via the `Executor` trait (`env_clear()` + `/__many_rusts__` expansion/normalization), and returns outputs. Client `wrap` injects standalone `--out-dir /__many_rusts__/emit` when omitted; a standalone Linux `rlib` compilation executes remotely end-to-end and hits the Action Cache on repeat runs.
- **Depends on:** Nothing (greenfield).
- **Leaves out:** Full Cargo wrapper fidelity (transitive DAG, env allowlist, `.d`/JSON rewriting), persistent local client daemon, `many-rusts cargo`, multi-worker scheduling, retries/failover.

### Milestone 2a: Full Cargo Wrapper Fidelity (`RUSTC_WRAPPER`)
- **Delivers:** Direct `RUSTC_WRAPPER=many-rusts` working reliably on real multi-crate Linux Cargo projects (`cargo build`, `cargo build --release`, `cargo check`, `cargo test` library deps). Includes `@<file>` pre-pass, complete invocation classifier (driver check, metadata-only vs `{lib, rlib}`, `build_script_*`, `-C target-cpu=native`, `-C split-debuginfo`, `--remap-path-scope`, `-Z`, selective `-L native=` stripping, `-l static` parsing), lock-free path-independent persistent transitive DAG tracker (empty edges for `proc-macro` `.so`, local `.rmeta` stderr interception), strict env allowlist + `<OUT_DIR>/../output` `cargo:rustc-env` capture + `# env-dep:` verification, workspace `cwd` + indexed `-L` + canonical `/__many_rusts__` virtualization, multi-root `--remap-path-prefix` + `.d`/`# env-dep:`/recursive JSON `stderr` rewriting, atomic output-before-stderr materialization, glibc-safe `.so` routing, and transparent local fallback.
- **Depends on:** Milestone 1.
- **Leaves out:** Persistent local client daemon (UDS, hash/probe caches, local semaphore, epoch-based local jobserver, `Ctrl-C` cancellation), `many-rusts cargo` parallelism amplification, multi-worker scheduling.

### Milestone 2b: Local Client Daemon, Caches & `many-rusts cargo`
- **Delivers:** Production-fast local client experience: lockfile-guarded auto-spawned UDS daemon with per-URL persistent Coordinator gRPC channel pool and per-request config overrides, racy-mtime `(dev, inode, ctime, mtime, size)` hash cache, revalidated `rustc -vV` & glibc probe cache, UDS-leased local CPU budget + shared epoch-based named-FIFO local jobserver (with non-stalling rotation on disconnect/signal kill), end-to-end `Ctrl-C` job cancellation, and `many-rusts cargo <args...>` injecting bounded cluster-sized `CARGO_BUILD_JOBS`.
- **Depends on:** Milestone 2a.
- **Leaves out:** Multi-worker speed-weighted scheduling, straggler/backpressure handling, worker disconnect retries, status CLI, benchmark suite.

### Milestone 3: Multi-Worker Scheduling, Resilience & LAN Benchmarks
- **Delivers:** Full multi-machine Linux LAN cluster: worker heartbeat leases, speed-weighted scheduler (avoiding slow-laptop stragglers), `TryLocal` backpressure advisory, worker-local epoch-based FIFO jobserver for concurrent `rustc` processes, mid-build worker disconnect & `JobExecutionError` retry + failover, `many-rusts status` live cluster/cache metrics, opt-in background `--auto-install-toolchains`, and a reproducible benchmark suite validating real wall-clock speedups across multiple Linux machines on a 1 Gbps LAN.
- **Depends on:** Milestone 2b.
- **Leaves out:** Stage 2 and Stage 3 capabilities below.

### Future Milestones (Planned Separately After Stage 1)
- **Milestone 4 (Stage 2a): Cargo Pipelining & MacBook → Linux Cross-Compilation** — stream `.rmeta` back early (`PipelinedMetadata` event on `Execute`) so dependent crates start before LLVM finishes `.rlib`; enable Linux workers to cross-compile pure-Rust `aarch64-apple-darwin` `.rlib`s for MacBooks without an Apple SDK.
- **Milestone 5 (Stage 2b): Intra-Crate CGU Sharding (Experimental Nightly)** — replicated-frontend + sharded-CGU backend via `-Z codegen-backend` to accelerate single massive `--release` crates across multiple machines.
- **Milestone 6 (Stage 3): Hosted Commercial Cloud Layer** — TLS, user authentication & CPU quotas, Firecracker microVM `Executor`, and a pre-warmed global `crates.io` CAS cache.

---

## 6. Recorded Decisions (Autonomous Defaults)

The following defaults were adopted for autonomous Stage 1 execution:
1. **CLI binary name:** `many-rusts`.
2. **Worker toolchain auto-install:** Disabled by default; enabled via opt-in `--auto-install-toolchains` flag (installs asynchronously in the background without stalling the triggering build).
3. **Out-of-tree workspace includes (e.g., `include_str!("../../README.md")`):** Automatically fall back to local compilation in Stage 1 rather than sweeping parent workspace roots.
