# Stage 2b-2 Design — Optional Nightly `-Z codegen-backend` Intra-Crate CGU Sharding

## 1. Problem & Motivation

Crate-level distribution (Stage 1 + Stage 2a) scales linearly across wide Cargo dependency graphs, but hits a fundamental Amdahl ceiling whenever a single heavy crate sits on the critical path:
- Large library crates (`syn`, `tokio`, `regex-automata`, `clap_builder`, large workspace monolith libraries) spend 80–90% of their compile time inside LLVM optimization and code generation across 16–256 Codegen Units (CGUs) on a single worker.
- Final linkable crates (`--crate-type bin`, `dylib`, `cdylib`, `--test`, e.g., `many-rusts` itself) currently run entirely on the client machine so they can access the local system linker and native/framework libraries, leaving all remote worker cores idle during the final 10–30 seconds of a build.

Stage 2b-2 adds **optional, nightly-only intra-crate CGU sharding** via a lightweight `-Z codegen-backend` wrapper around stock `rustc_codegen_llvm`, allowing a single heavy crate's LLVM codegen units to be compiled in parallel across `K` machines while **transparently keeping stable Rust users, small crates, and incompatible toolchains on the existing crate-level distributed path**.

---

## 2. Goals & Non-Goals

### Goals
1. **Zero regression for stable Rust and small crates:**
   - Building `many-rusts` itself continues to require only **stable Rust** (single binary, zero extra executables to ship).
   - Stable Rust user projects automatically skip CGU sharding with zero overhead and use the exact existing crate-level pipeline (`.rmeta` pipelining, Action Cache, LPT scheduling, tail hedging, cross-compilation).
   - Small crates below a configurable compile-time threshold (using the existing persisted per-crate EWMA history) skip CGU sharding so replicated frontend overhead never slows down fast crates, and zero Action Cache sharing is lost for unsharded builds.
2. **Embedded, zero-manual-setup plugin lifecycle with graceful degradation (Milestone 5a-1):**
   - The `rustc_private` plugin source is embedded directly inside the `many-rusts` binary and compiled on demand once per `(rustc_commit_hash, host_triple, plugin_source_hash)` when a nightly toolchain has `rustc-dev` installed (auto-installable when `--auto-install-toolchains` is enabled).
   - If `rustc-dev` is absent, or a future nightly changes an internal `rustc_private` API and plugin compilation fails, the node caches `cgu_sharding_supported = false` for that commit and silently falls back to crate-level execution.
3. **Parallelize heavy nightly `rlib` crates across multiple workers (Milestone 5a-2):**
   - Coordinator atomically reserves `K` eligible workers (`2 <= K <= max_shards`), each compiling a deterministic `1/K` slice of the crate's CGUs using stock `rustc_codegen_llvm`, then assembles the genuine `.rlib` + `.rmeta` + `.d` on Shard 0 and stores the result in the Action Cache without fracturing unsharded cache keys.
4. **Parallelize heavy nightly local-linked targets (`bin`, `dylib`, `cdylib`, `--test`) using client-side assembly (Milestone 5b):**
   - Client runs Shard `0/K` locally (preserving access to the local linker, system libraries, macOS frameworks, and local proc-macros) while offloading link-free Shards `1/K .. (K-1)/K` to remote workers, verifies environment/path parity before linking, and imports the remote `.rcgu.o` object files into Shard 0's local `link()` step.
5. **100% build correctness and transparent fault tolerance:**
   - Never produce corrupt, partial, split-brain, or SVH-mismatched artifacts; any shard infrastructure failure, plugin failure, CGU divergence, env-dep mismatch, disconnect, or timeout aborts the sharded attempt cleanly and falls back to non-sharded execution.

### Non-Goals
- **Stable Rust intra-crate CGU sharding:** Stable `rustc` does not expose `-Z codegen-backend`, and `--emit=llvm-bc` runs LLVM optimization before emitting bitcode (and `rustup` does not ship compatible `opt`/`llc`).
- **Cross-CGU LTO across shards (`-C lto=thin`, `-C lto=fat`, `-C linker-plugin-lto`):** Invocations with explicit LTO flags stay unsharded so user LTO semantics are preserved intact.
- **Single-frontend LLVM bitcode fan-out / distributed ThinLTO:** Shipping serialized pre-opt LLVM bitcode + ThinLTO summary graphs couples tightly to private LLVM C++ FFI and `rustc_codegen_llvm` internals; Stage 2b-2 uses the simpler, public-trait replicated-frontend design.
- **Sharding incremental (`-C incremental=...`), `proc-macro`, or `build.rs` crates:** Incremental builds stay local to preserve fast dev loops; `proc-macro` and `build.rs` stay local.
- **Non-Apple `-C split-debuginfo=packed|unpacked` sharding:** On Linux, `split-debuginfo=unpacked` embeds worker-local `.dwo` paths into `.rcgu.o`; non-Apple compiled `packed`/`unpacked` builds stay local as in Stage 2a.
- **Tier-1 local client disk caching:** Orthogonal and out of scope for Stage 2b-2.

---

## 3. Architecture

### 3.1 Embedded `CodegenBackend` Plugin (Replicated-Frontend + Filtered CGUs)

A minimal `rustc_private` dynamic library (`libmany_rusts_codegen.{so,dylib}`), compiled from source embedded inside `many-rusts`, wraps stock `LlvmCodegenBackend`:

- **Passthrough delegation:** All metadata, target configuration, diagnostics, version/pass queries, and linking delegate directly to stock `LlvmCodegenBackend`.
- **Deterministic CGU partitioning hook (`CodegenBackend::provide`):**
  - Wraps the default `collect_and_partition_mono_items` query provider.
  - Invokes the original provider to obtain `rustc`'s exact deterministic `MonoItemPartitions`.
  - Records the full deterministic set of all CGU names (`all_cgu_names`) for integrity verification.
  - Sorts CGUs deterministically by `(descending size_estimate, ascending cgu_name)` (LPT load balancing across shards) and retains only CGUs where `rank % shard_total == shard_index`.
  - Handles the `kept.is_empty()` edge case cleanly when runtime `total_cgus < shard_total` (verified empirically: `rustc` completes `codegen_crate` / `join_codegen` with 0 modules cleanly).
  - Because the frontend and monomorphization partitioning are deterministic across identical inputs and `rustc` commit, every shard `0 .. K-1` computes the exact same partition and compiles strictly disjoint CGU subsets (verified empirically: different plugin filesystem paths across machines produce identical mangled symbol names).
- **Two execution roles controlled by environment variables:**
  1. **`shard` role (Shards `1 .. K-1`):**
     - Compiles only its `1/K` CGU slice through stock `LlvmCodegenBackend::codegen_crate` and `join_codegen`.
     - Exports every produced `CompiledModule`'s object file (`.o`), plus optional `global_asm_object` and `dwarf_object` if present, into a **dedicated shard output directory** (completely separate from `emit_dir` so `.rmeta` / `.d` are never conflated with shard objects), alongside a structured TSV manifest (`VERSION`, `SHARD`, `ALL_CGU`, and per-CGU `MODULE` entries with `cgu_name`, `object`, optional `global_asm_object`, and optional `dwarf_object`). Even when `kept.is_empty()`, the shard still writes a valid manifest with empty entries so `W_0` never stalls.
     - Returns immediately from `CodegenBackend::link` without invoking `ar` or any system linker.
  2. **`assemble` role (Shard `0`):**
     - Compiles its `0/K` CGU slice (plus `allocator_module`, `.rmeta`, and `.d`) through stock `LlvmCodegenBackend`.
     - Inside `join_codegen`, after local CGUs complete, connects to a local Unix domain socket IPC barrier hosted by the runner (worker runner in Milestone 5a-2; client daemon/wrapper in Milestone 5b) and waits for one of two terminal signals:
       - **`READY`:** all `K-1` remote shards' per-CGU artifacts have been materialized into the staging directory. The plugin verifies **exact CGU-name set equality**: the union of local CGU names and all imported remote CGU names must equal `all_cgu_names` with zero duplicates and zero missing CGUs (catching any non-deterministic / impure proc-macro partition divergence). On match, the plugin copies each remote object to `outputs.temp_path_for_cgu(...)`, appends its `CompiledModule` entry into `CompiledModules.modules`, and returns to `rustc`, which calls stock `LlvmCodegenBackend::link` to produce the genuine `.rlib` / binary / `.rmeta` / `.d`.
       - **`ABORT` (or CGU set mismatch / IPC failure):** the plugin writes an explicit machine-readable plugin-failure sentinel file to its control directory, emits a clean fatal diagnostic, and exits non-zero immediately without hanging or writing final outputs.
- **Distinguishing plugin/infrastructure errors from user compile errors:**
  - The runner checks the plugin-failure sentinel file (and `-Z codegen-backend` loader / `dlopen` failures in stderr) on non-zero exit. Any plugin/IPC/CGU-mismatch failure is classified as a retryable **infrastructure execution error** (triggering clean unsharded fallback), whereas a normal non-zero exit without a sentinel is classified as a **real Rust compiler error**.

### 3.2 Plugin Build, Storage & Capability Discovery

- **Role-partitioned per-commit cache:** Consistent with `docs/DESIGN.md`'s strict role storage partitioning (preventing UID/permission collisions on co-located roles), workers cache compiled plugins under `<data_dir>/worker/codegen-plugins/` and clients (Milestone 5b) under `<data_dir>/client/codegen-plugins/`, keyed by `(rustc_commit_hash, host_triple, plugin_source_hash)`.
- **Background compilation & `UpdateToolchains`:**
  - Worker `enable_cgu_sharding` defaults to `true` (opt-out via config/env), because plugin compilation is lazy, backgrounded, non-fatal, and negative-cached per commit.
  - During worker startup discovery, discovered nightly toolchains (`rustc_release.contains("-nightly")`) register immediately (with `cgu_sharding_supported = true` if a cached plugin already exists on disk, or `false` while compiling in the background).
  - If `enable_cgu_sharding` is enabled and the nightly sysroot contains `rustc-dev` libraries without a cached plugin, a background task compiles the embedded plugin (~1.5s) using that toolchain's direct `rustc` binary, guarded by a per-key lockfile and atomic rename, then triggers `UpdateToolchains` to advertise `cgu_sharding_supported = true`.
  - If plugin compilation fails (e.g. an incompatible future nightly API), the failure is cached for that `(commit_hash, plugin_source_hash)` with a single warning, and `cgu_sharding_supported` remains `false`.
- **Auto-install integration (`rustc-dev`):**
  - When both `--auto-install-toolchains` and `enable_cgu_sharding` are enabled:
    - Newly auto-installed nightly toolchains attempt non-fatal `rustup component add rustc-dev --toolchain <spec>` before plugin compilation.
    - On worker startup, pre-existing minimal nightly toolchains missing `rustc-dev` also attempt a background non-fatal `rustup component add rustc-dev` (guarded by the same per-commit deduplication) so existing nightlies gain sharding support automatically without waiting for `InstallToolchain`.
- **Capability advertisement & sysroot selection:**
  - `ToolchainInfo` gains an additive boolean `cgu_sharding_supported` (default `false`), surfaced in `many-rusts status`.
  - When aggregating duplicate sysroots into `ToolchainInfo`, `cgu_sharding_supported` is ORed across sysroots matching the same `(rustc_release, commit_hash, host_triple, llvm_version)`.
  - Worker toolchain selection for sharded jobs requires selecting a sysroot that actually has a ready cached plugin (never picking a non-plugin sysroot for a sharded assignment).

### 3.3 Coordinator-Orchestrated Remote `rlib` Sharding (Milestone 5a-2)

```text
Client ──ExecuteRequest (nightly, allow_cgu_sharding)──▶ Coordinator
                                                            │
                            Dual Action Cache hit?          ├─yes─▶ Return cached .rlib/.rmeta
                            (K_normal, then K_sharded_lto)  │no
                            Eligible & >=2 idle workers     ├─no──▶ Normal single-worker Execute
                            (wait_queue empty)?             │yes (atomic reserve K workers: W0..W_{K-1})
               ┌────────────────────────────────────────────┴──────────────────────────────────────────┐
               ▼                                            ▼                                          ▼
        W0 (Assemble 0/K)                            W1 (Shard 1/K)                            W_{K-1} (Shard K-1/K)
        sync-registers AssembleCoordinator           rustc -Zcodegen-backend                   rustc -Zcodegen-backend
        rustc -Zcodegen-backend                      compiles 1/K CGUs                         compiles 1/K CGUs
        compiles 1/K CGUs                            skips link(), sends .o                    skips link(), sends .o
        waits at UDS IPC barrier                            │                                          │
               ▲                                            └────────ShardCompleted (.o blobs)─────────┘
               │                                                                │
               └─────────────────── Coordinator pins CAS & awaits DeliverShardObjects ─────────────────┘
               │
        W0 verifies exact CGU set, imports remote .o, runs LlvmCodegenBackend::link()
               │
        JobCompleted (.rlib + .rmeta + .d) ──▶ Coordinator (writes K_normal or K_sharded_lto_off) ──▶ Client
```

- **Eligibility rules (all required):**
  1. Client enables CGU sharding (`allow_cgu_sharding = true`) and toolchain is nightly (`rustc_release.contains("-nightly")`).
  2. Invocation is remote-eligible, compiled (`--emit` omitted or includes `link`), crate types are `{lib, rlib}`, and does not request `--emit=asm|llvm-ir|llvm-bc|obj`, `-C codegen-units=1` (`codegen_units=1`), `-C save-temps`, `-C linker-plugin-lto` (unless explicitly disabled via `off|false|no|n`), or explicit `-C lto` (bare `-C lto` or any value other than `off|false|no|n`, normalizing `_`/`-` with last-flag-wins precedence).
  3. Expected compile time `estimated_duration_ms >= coordinator.cgu_shard_min_duration_ms` (default `2000ms`), OR `coordinator.cgu_shard_min_duration_ms == 0` (force mode for testing/benchmarking). Cold crates with no prior `crate_times` (`estimated_duration_ms == 0`) run unsharded on their first build so true single-worker durations are recorded without wasting replicated frontend work on tiny crates.
  4. **Opportunistic saturation guard:** Coordinator's `wait_queue` is empty (when the cluster is already saturated with independent crates, crate-level parallelism gives higher throughput and preserves `.rmeta` pipelining without `(K-1) × T_frontend` CPU overhead).
  5. At least 2 eligible free workers (matching toolchain, target, host-ABI/glibc constraints, `cgu_sharding_supported == true`, and **strictly below the worker's `EpochJobserver` budget** `active_jobs.len() < min(max_concurrent_jobs, cpu_cores)` so `W_0` holding its jobserver token while waiting at the IPC barrier can never ABBA-deadlock with a peer worker configured with `max_concurrent_jobs > cpu_cores`) are available **and** pass the heterogeneous straggler floor below.
- **Atomic `K`-worker selection & heterogeneous straggler floor:**
  - Eligible free workers are sorted in descending `effective_speed` order; the fastest worker becomes `W_0` (Assembler).
  - For a candidate shard count `K` (`2 <= K <= min(eligible_free_workers, coordinator.cgu_max_shards, explicit_codegen_units_if_set)`, where `coordinator.cgu_max_shards` defaults to `4`, configurable `2..=8`), because CGUs are partitioned evenly (`1/K` per shard) and frontend cost is replicated on every shard (modeled via an effective speedup factor `K_eff < K`, e.g., assuming frontend fraction `f ≈ 0.20` so `K_eff = 1 / (f + (1 - f) / K)`, giving `K_eff ≈ 1.67` at `K = 2`, `2.14` at `K = 3`, `2.50` at `K = 4`), shard `W_{K-1}` is only included when **`K_eff * effective_speed(W_{K-1}) > effective_speed(W_0)`** (and `effective_speed(W_{K-1}) > 0`). In particular, at `K = 2` a candidate worker must be strictly faster than `~0.60 × effective_speed(W_0)` (not a flat `0.50`, which would regress wall time on `K = 2`); Coordinator picks the largest `K` maximizing `K_eff * effective_speed(W_{K-1})`.
  - **Local-First (`PreferLocal`) comparison:** When `local_idle_slots > 0`, compare `local_speed_score * LOCAL_FIRST_RATIO` against the estimated aggregate sharded throughput (`K_eff * effective_speed(W_{K-1})`). If sharded throughput meets the threshold, assign sharded; if not, **fall through to normal single-worker selection** (which may still assign `W_0` unsharded if `effective_speed(W_0) >= local_speed_score * LOCAL_FIRST_RATIO`, or return `PreferLocal` otherwise).
  - **Atomic reservation:** Coordinator reserves all `K` distinct workers (`active_jobs` + `in_flight_jobs`, each verified `< min(max_concurrent_jobs, cpu_cores)`) **atomically in a single `CoordinatorState` lock acquisition** — never incrementally across lock releases (eliminating ABBA deadlocks).
- **LTO, SVH, and Two-Key Action Cache Isolation (zero cache fracture):**
  - **LTO rule:** At effective `opt-level >= 1` (`1`, `2`, `3`, `s`, `z`, including `-O`, `-C opt_level=`, `--codegen=`, last-flag-wins) when no explicit `-C lto` was passed, all `K` shards inject `-C lto=off` (empirically required because `ThinLocal` LTO dead-strips cross-shard `pub(crate)` symbols). At `opt-level == 0` or explicit `-C lto=off`, no flag is injected.
  - **SVH & pipelining rule:** Because `-Z codegen-backend` and `-C lto=off` alter `rustc`'s SVH, sharded `AssignJob`s always set `disable_pipelining = true`. Shard 0 emits `.rmeta` and `.rlib` atomically with identical SVH; downstream stock `rustc` crates link cleanly against them.
  - **Two-key Action Cache contract (100% `many-rusts-action-key-v2` compatible):**
    - `K_normal` is the **unchanged** existing `many-rusts-action-key-v2` key.
    - `K_sharded_lto_off` is a secondary key derived only when the invocation is shard-eligible at effective `opt-level >= 1` without explicit `-C lto` (using a distinct domain tag).
    - **Write-what-you-ran:** Coordinator writes to `K_sharded_lto_off` **only** when the job actually ran sharded with injected `-C lto=off`. All unsharded runs (small crates, `< 2` workers, fallback retries) and `opt-level == 0` / explicit `-C lto=off` sharded runs write to `K_normal`.
    - **Dual lookup:** `GetActionResultRequest` gains an additive optional `secondary_action_key`. Clients with `allow_cgu_sharding = true` check `K_normal` first (100% reuse of unsharded / CI `ThinLocal` artifacts) and fall back to `K_sharded_lto_off` in the same 1-RTT lookup (and in `Execute`). Clients with `allow_cgu_sharding = false` query and store **only** `K_normal`.
- **Metrics & hedging hygiene:**
  - `ExecuteEvent::AcceptedJobId` carries an additive `bool is_sharded` flag; when `is_sharded == true`, the client suppresses speculative local hedging so >5s sharded crates never spawn a competing local `rustc` that cancels `K` remote workers.
  - `ExecuteEvent` carries `bool was_sharded` on completion; the client daemon skips overwriting `CrateTimeStore`'s unsharded baseline EWMA on sharded completions (preventing threshold oscillation where a 4s crate sharded to 1.3s drops below the 2s threshold and oscillates), and Coordinator excludes sharded jobs from single-worker `job_ms_ewma` / `throughput_factor` updates so `W_0` is never penalized for waiting on remote shards.
- **Race-free orchestration, pinning & fault tolerance:**
  - **Synchronous `W_0` mailbox registration:** On receiving `AssignJob(role = ASSEMBLE)`, `W_0`'s session loop **synchronously** registers an in-memory per-job `AssembleMailbox` before spawning the async job task, buffering any early `DeliverShardObjects` or `abort` messages that arrive while `W_0` is still acquiring permits, pulling inputs, or materializing its sandbox. Late messages after `W_0` exits are safely ignored.
  - **No dropped shard deliveries:** If sending `AssignJob` fails on shard `j` (`0 <= j < K`), Coordinator immediately cancels and releases shards `0..j` and falls back unsharded. Forwarding `DeliverShardObjects` (both shard objects and `abort = true`) to `W_0` uses awaited channel sends raced against `W_0` termination (never lossy `try_send`), aborting the sharded attempt on channel failure.
  - **Coordinator CAS `PinGuard` lifetime:** Upon receiving `ShardCompleted` with non-inline CAS-stored `.o`/`.dwo` digests, Coordinator verifies and holds `PinGuard`s for every shard blob until `W_0` completes, fails, or aborts so CAS LRU eviction can never delete an object before `W_0` downloads it.
  - **Failure & cancellation semantics:**
    - Client disconnect / cancel: Coordinator sends `CancelJob` to all `K` workers (`W_0` signals `ABORT` on its plugin UDS barrier and kills its process group).
    - Shard `W_s` (`s >= 1`) infrastructure failure (`JobExecutionError` or disconnect) or `W_0` plugin/sentinel failure: Coordinator cancels all remaining shards, sends `DeliverShardObjects(abort = true)` to `W_0`, releases CAS pins, and performs a single clean **unsharded** fallback retry (or returns `UnavailableReason` for local client fallback).
    - Real Rust compile error on `W_0` OR on `W_s` (`s >= 1`, reported via distinct `ShardCompileError` with `exit_code`/`stdout`/`stderr`, e.g. CGU-specific post-mono or inline-`asm!` error): Coordinator immediately aborts all remaining shards and returns the compiler diagnostics directly to the client without a wasted unsharded retry (still allowing existing client `should_fallback_on_compile_error` checks for worker-env issues).

### 3.4 Client-Assembler Sharding for Local-Linked Targets (Milestone 5b)

Extends the same plugin and worker shard protocol to heavy nightly `--crate-type bin`, `dylib`, `cdylib`, and `--test` invocations:

```text
Client (local Shard 0/K, Assemble)             Coordinator                     Remote Workers (W1..W_{K-1})
  │                                                │                                      │
  ├─ ExecuteShardsRequest (inputs, K_max) ────────▶│ (MissingBlobs upload if needed)      │
  │                                                ├─ Atomic reserve M=K-1 idle workers   │
  │◀─ ShardsAccepted { shard_total: K } ───────────┤─ AssignJob (Shard 1/K .. K-1/K) ────▶│
  │                                                │                                      │
  │ NOW spawns local rustc                         │                        compile 1/K CGUs each,
  │ (-Zcodegen-backend, SHARD=0/K, MODE=assemble)  │                        skip link(), send .o +
  │ blocks at local UDS IPC barrier                │                        emitted # env-dep: lines
  │                                                │◀─────── ShardCompleted (.o, env) ────┤
  │◀────────── Stream ShardObjects (.o, env) ──────┤                                      │
  │                                                │                                      │
  │ daemon verifies all remote # env-dep: vs       │                                      │
  │ client_env, writes .o files & signals READY    │                                      │
  │ local rustc verifies CGU set & runs ld / ld64  │                                      │
```

- **Classification & `CrateTimeStore` extension:**
  - Extend `crate_time_key` with a crate-kind bucket (`lib` vs `bin` vs `test`) so `lib` and `bin` targets of the same package (e.g., `many-rusts`) never collide, and record local compile durations for eligible local-linked targets in `CrateTimeStore` (skipping overwrite on sharded Milestone 5b completions to prevent threshold oscillation, matching Milestone 5a-2).
  - Add a `ShardableLocalLink` classification path distinct from hard `LocalOnly` rules:
    - Hard local-only rules that STILL disable Milestone 5b sharding: **all Stage 1 hard local-only overrides** (except `--test` and `{bin, dylib, cdylib}` crate types — specifically retaining `-C incremental=...`, `-C target-cpu=native`, `-C save-temps`, `-C profile-use`, `-C profile-sample-use`, `--sysroot`, `--target <path.json>`, `-o`, `--emit=<kind>=<path>`, `--remap-path-scope` != `all`, external `-L`/`-L all=`/`-L crate=`, non-sysroot bare `--extern`, `-Z` flags, `proc-macro`, `staticlib`, `build_script_*`, root `.rs` outside `CARGO_MANIFEST_DIR`, source bundle exceeding `max_source_bytes`, missing transitive DAG closure, `exclude_crates`, host-ABI/glibc constraints with no matching-host workers, and non-Apple `-C split-debuginfo=packed|unpacked`), PLUS sharding-specific exclusions (`-C codegen-units=1`, `-C linker-plugin-lto`, explicit non-`off` `-C lto`, `--emit=asm|llvm-ir|llvm-bc|obj`).
    - Linker-only flags stripped from remote `MODE=shard` invocations (which never invoke a linker) while preserved verbatim on Local Shard 0: `-l` (static/dylib/framework), external `-L native=`, `-L framework=`, `-C linker=`, `-C link-arg=`, `-C link-args=`. *(Codegen-affecting flags such as `-C link-dead-code` are strictly preserved identically across Shard 0 and Shards `1..K-1` so monomorphization and CGU partitions never diverge.)*
    - **`.d` emission guarantee:** If a Milestone 5b invocation omits `--emit` or omits `dep-info`, remote shards inject `dep-info` into `--emit` so `# env-dep:` verification always runs.
- **Environment & path parity (preventing split-brain binaries):**
  - **Environment verification:** Remote shards `1..K-1` extract every `# env-dep:` line from their emitted `.d` file and include them in `ShardCompleted` / `ShardObjects`. Before signalling `READY` to Local Shard 0, the client daemon verifies every remote `# env-dep:` against `client_env` (identical to Stage 1's `option_env!` check). Any mismatch aborts Local Shard 0 and falls back cleanly to stock local `rustc`.
  - **Path parity (`file!()`, `Location::caller()`, debuginfo):** Because Milestone 5b final binaries are never stored in the shared Action Cache, remote shards match Local Shard 0's exact relative-vs-absolute `file!()` representation: when the client's root `.rs` argument is relative to `client_cwd` (standard Cargo layout, e.g., `src/main.rs`), remote shards run with `cwd` aligned to `<sandbox_src>` and pass the matching relative `.rs` path (so `file!()` evaluates to `"src/main.rs"` on both Local Shard 0 and Remote Shards `1..K-1`), while placing remap overrides (`--remap-path-prefix <sandbox_src>=<client_src_root>` and `<sandbox_out>=<client_out_dir>`) **before** any translated user `--remap-path-prefix` flags so last-match-wins user remaps and DWARF `DW_AT_comp_dir`/absolute paths match Local Shard 0 identically. Crates that embed `env!("CARGO_MANIFEST_DIR")` or `env!("OUT_DIR")` directly as runtime strings (not `include!`) remain protected by `exclude_crates` if exact runtime string parity is required, while `include!`/`include_str!` read the exact collected files inside `<sandbox>/out`.
- **Pre-reservation checks, `K`-negotiation, stdio buffering, permits & failure handling:**
  - **Local plugin readiness before reservation:** The client verifies/builds (with per-commit negative caching when `rustc-dev` is absent) its local client plugin under `<data_dir>/client/codegen-plugins/` **before** calling `ExecuteShards` so missing client `rustc-dev` never reserves and cancels remote workers.
  - **Coordinator selection & guards:** Client sends `ExecuteShardsRequest` (carrying `local_speed_score` and optional `exclude_worker_id` when `[client].colocated_worker = true` so a co-located worker on the client's own machine is never assigned Shard `1/K` alongside Local Shard `0/K`), handling `MissingBlobs` upload if needed. Coordinator checks the same opportunistic `wait_queue.is_empty()` guard, worker `EpochJobserver` budget cap (`active_jobs.len() < min(max_concurrent_jobs, cpu_cores)`), and heterogeneous straggler floor anchored on the **client's** `local_speed_score` (`K_eff * effective_speed(W_{M}) > local_speed_score`), atomically reserves `M = K - 1` workers (`1 <= M <= cgu_max_shards - 1`, clamped by explicit `-C codegen-units=N`), and replies `ShardsAccepted { shard_total: K }` (or `UnavailableReason` → client runs normal unsharded local `rustc`).
  - **Local Shard `0/K` execution:** Only after receiving `ShardsAccepted { shard_total: K }` does the client acquire a permit from its daemon's `EpochJobserver` (releasing normally on clean exit or abnormally on kill/`Ctrl-C`) and spawn Local Shard `0/K` (`MODE=assemble`, injecting `-C lto=off` at `opt-level >= 1` without explicit `-C lto` to match remote shards). Local Shard 0 **buffers `stdout`/`stderr`** (just like speculative local execution) and flushes them to Cargo/TTY (plus records DAG entries for `dylib` outputs) **only** after Local Shard 0 completes without abort — ensuring an `ABORT` + unsharded fallback never leaks partial warnings, Cargo `--json=artifacts` lines, or plugin abort messages into Cargo's output stream.
  - **Compile errors vs infrastructure failures:**
    - If Local Shard 0 exits with a real Rust compiler error (no plugin sentinel), the client cancels the `ExecuteShards` stream (cancelling remote shards) and flushes Local Shard 0's diagnostics directly without re-running unsharded.
    - If a remote shard returns `ShardCompileError` (e.g., CGU-specific post-mono/inline-`asm!` error, or a faster remote shard hitting a frontend error first), the client aborts Local Shard 0, rewrites paths, runs `should_fallback_on_compile_error` (falling back locally on worker-env errors), and returns genuine compiler diagnostics directly rather than redundantly recompiling broken code.
    - If any remote shard fails with an infrastructure error, disconnects, or fails `# env-dep:` / CGU-set verification, the client signals `ABORT` to Local Shard 0, discards its buffered stdio, releases its permit, and cleanly re-runs stock local `rustc` unsharded.
- **Cross-platform macOS benefit:** Because remote shards never invoke a linker, a macOS Apple Silicon client compiling a heavy pure-Rust nightly `--crate-type bin` can offload Shards `1..K-1` to Linux x86_64 workers (emitting Mach-O `.rcgu.o` objects without any Apple SDK) while Apple Silicon runs Shard 0 and links the final Mach-O binary natively with Apple `ld64`.
- **No Action Cache for final linked binaries** (consistent with Stage 1 non-goals).

### 3.5 Protocol Surface (Additive Proto3 Extensions)

All wire changes are strictly additive proto3 fields and RPCs, keeping backward compatibility with older workers/clients:
- `ToolchainInfo`: add `bool cgu_sharding_supported`.
- `GetActionResultRequest`: add `optional string secondary_action_key`.
- `ExecuteRequest`: add `bool allow_cgu_sharding` (not hashed directly into `K_normal`; drives dual lookup and conditional `K_sharded_lto_off` key).
- `ExecuteEvent`: add `bool is_sharded` (on `AcceptedJobId`) and `bool was_sharded` (on `Completed`).
- `AssignJob`: add optional `ShardSpec` (`shard_index`, `shard_total`, `role = SHARD | ASSEMBLE`, `inject_lto_off`, `parent_job_id`, optional remap overrides for Milestone 5b uncached shards).
- Structured `ShardCguArtifact`: `cgu_name`, `OutputFile object`, optional `OutputFile global_asm_object`, optional `OutputFile dwarf_object`.
- `WorkerToCoordinator`: add `ShardCompleted` (`job_id`, `shard_index`, `all_cgu_names`, repeated `ShardCguArtifact`, repeated `InlineBlob`, repeated `env_deps` for Milestone 5b) and `ShardCompileError` (`job_id`, `shard_index`, `exit_code`, `stdout`, `stderr`).
- `CoordinatorToWorker`: add `DeliverShardObjects` (`parent_job_id`, `shard_index`, `all_cgu_names`, repeated `ShardCguArtifact`, repeated `InlineBlob`, `bool abort`, `string abort_reason`).
- Milestone 5b (`ExecutionService`): add `ExecuteShards` server-streaming RPC (`MissingBlobsEvent`, `ShardsAccepted { shard_total }`, `ShardObjects`, `ShardCompileError`, `UnavailableReason`).

---

## 4. Key Decisions & Trade-Offs

| Decision | Chosen Approach | Rejected Alternatives & Why |
|---|---|---|
| **Sharding mechanism** | Embedded `-Z codegen-backend` wrapper hooking `collect_and_partition_mono_items` + `join_codegen` + `link` (replicated frontend, sharded LLVM backend) | **1. `--emit=llvm-bc` + external `opt`/`llc`:** `rustc` optimizes before emitting `.bc`; `rustup`'s `llvm-tools` lacks `opt`/`llc`; distro LLVM versions cannot parse Rust's patched bitcode.<br>**2. Single-frontend pre-opt `.bc` fan-out via `WriteBackendMethods`:** Requires shipping serialized LLVM bitcode + reconstructing `ModuleLlvm`/`TargetMachine`/`CodegenContext` across private `rustc_codegen_llvm` FFI boundaries that break far more frequently across nightlies. |
| **Plugin distribution** | Embed ~150-line plugin source inside the single stable-built `many-rusts` binary; compile once per `(commit_hash, host_triple, source_hash)` into role-partitioned `<data_dir>/{worker,client}/codegen-plugins/` when nightly + `rustc-dev` is present | **Building `many-rusts` itself on nightly / shipping separate prebuilt `.so` per nightly:** Breaks stable-Rust builds of `many-rusts` and creates an unsustainable nightly ABI release matrix. |
| **ThinLocal LTO at `opt-level >= 1`** | Inject `-C lto=off` on sharded opt builds (when user did not pass explicit `-C lto`); skip sharding if explicit `-C lto=thin\|fat\|yes` or `linker-plugin-lto` is set | **Running `ThinLocal` independently per shard:** Empirically proven to fail linking (`undefined hidden symbol`) because each shard dead-strips `pub(crate)` items called from other shards.<br>**Disabling sharding for all `--release` builds:** Would leave the biggest real-world bottleneck (`opt-level=3` LLVM codegen) unaccelerated. |
| **Action Cache isolation** | Two-key lookup (`K_normal` unchanged v2, secondary `K_sharded_lto_off`) + write-what-you-ran | **Hashing `allow_cgu_sharding` unconditionally into v2 `ActionKey`:** Fractures the entire `--release` cache for unsharded small crates (< 2s) and invalidates existing stable cache keys. |
| **`.rmeta` pipelining on sharded `rlib`s** | Set `disable_pipelining = true` on sharded jobs; emit `.rmeta` + `.rlib` atomically from Shard 0 | **Pipelining Shard 0's `.rmeta` immediately:** Empirically proven that `-Z codegen-backend` changes SVH vs stock `rustc`; if a shard fails or a local hedge wins after `.rmeta` was flushed, downstream crates fail with `E0460`. |
| **Worker↔Plugin barrier IPC & ordering** | Local Unix domain socket barrier + synchronous per-job `AssembleMailbox` registration on `AssignJob` receipt + explicit plugin failure sentinel | **Directory polling / lazy mailbox registration:** Risks deadlocking when a fast shard completes before `W_0` finishes input download/materialization, and cannot reliably distinguish plugin errors from user compile errors. |
| **Shard count cap (`K`) & straggler guard** | Default `cgu_max_shards = 4` (configurable `2..=8`), clamped by explicit `-C codegen-units=N`, opportunistic only when `wait_queue` is empty, worker budget-capped (`active_jobs < min(max_concurrent_jobs, cpu_cores)`), and requiring `K_eff * effective_speed(W_{K-1}) > effective_speed(W_0)` (anchored on `local_speed_score` in Milestone 5b) | **Always sharding across all workers regardless of speed, jobserver budget, or queue depth:** Replicating the frontend across slow WAN stragglers or saturated clusters degrades wall time, wastes cluster CPU, and can ABBA-deadlock when `max_concurrent_jobs > cpu_cores`. |
| **CGU assignment policy** | Sort CGUs by `(Reverse(size_estimate), name)` and assign `rank % K == shard_index`, verified by exact `all_cgu_names` set equality on `W_0` | **Unsorted index slicing or count-only checks:** Skewed CGU sizes cause straggler imbalance; count-only checks miss impure proc-macro partition divergence. |

---

## 5. Resolved Design Decisions

1. **Default behavior on nightly (`client.cgu_sharding`):** **Enabled by default** (`client.cgu_sharding = true`) on nightly toolchains whenever `rustc-dev` is present, with opt-out via `MANY_RUSTS_CGU_SHARDING=0` or `cgu_sharding = false` in `config.toml`. Stable Rust toolchains always skip CGU sharding transparently.
2. **Milestone pacing:** Implement all three milestones sequentially (**5a-1 → 5a-2 → 5b**), checking in with the user after each milestone before starting the next.

---

## 6. Milestones

### Milestone 5a-1 — Embedded Nightly Codegen Plugin & Capability Discovery
- **Delivers:**
  - Embedded `rustc_private` `CodegenBackend` plugin (`provide`, `join_codegen`, `link`) supporting `shard` and `assemble` roles, LPT CGU partitioning, `kept.is_empty()` handling, dedicated shard output directory + structured manifest, local UDS IPC barrier (`READY` / `ABORT`), exact `all_cgu_names` set verification, and explicit plugin-failure sentinel reporting.
  - Role-partitioned per-commit plugin builder/cache (`<data_dir>/worker/codegen-plugins/`), background nightly plugin compilation with `UpdateToolchains`, non-fatal `rustc-dev` auto-install (for both new and pre-existing nightlies when `--auto-install-toolchains` + `enable_cgu_sharding` are enabled), graceful `cgu_sharding_supported = false` fallback, `ToolchainInfo.cgu_sharding_supported` advertisement, and `many-rusts status` display.
  - Local correctness & integration test suite proving sharded compilation + linking for `opt-level=0`, `opt-level=3` + `-C lto=off`, cross-CGU `pub(crate)` calls, different plugin paths across shards, empty CGU shards, `ABORT` sentinel handling, and stock `rustc` downstream linking.
- **Depends on:** Current `main` (`947d786`, post-Milestone 4b).
- **Leaves out:** Coordinator multi-worker sharded orchestration and network shard object transfer (Milestone 5a-2); client-assembler sharding for `bin`/`dylib`/`cdylib` (Milestone 5b).

### Milestone 5a-2 — Coordinator-Orchestrated Remote `rlib` CGU Sharding
- **Delivers:**
  - Additive proto extensions (`GetActionResultRequest.secondary_action_key`, `ExecuteRequest.allow_cgu_sharding`, `ExecuteEvent.{is_sharded,was_sharded}`, `AssignJob.shard_spec`, `ShardCompleted`, `ShardCompileError`, `DeliverShardObjects`).
  - Two-key Action Cache isolation (`K_normal` unchanged v2 + `K_sharded_lto_off` write-what-you-ran), `CrateTimeStore` oscillation protection, `is_sharded` hedge suppression, and sharded-job exclusion from single-worker `job_ms_ewma`.
  - Worker synchronous `AssembleMailbox` pre-barrier buffering, dedicated shard output collection, CAS/inline `.o`/`.dwo`/`global_asm_object` transfer, and sentinel-based infrastructure vs compiler error classification.
  - Coordinator atomic `K`-worker reservation (opportunistic when `wait_queue` is empty, heterogeneous straggler speed floor, explicit `-C codegen-units=N` clamping, aggregate `PreferLocal` check), Coordinator CAS `PinGuard` holding for shard blobs, awaited `DeliverShardObjects` forwarding, and clean abort + unsharded fallback retry on any shard failure/disconnect/cancellation.
  - Multi-worker E2E integration tests and live multi-machine nightly benchmark on heavy single library crates.
- **Depends on:** Milestone 5a-1.
- **Leaves out:** Client-assembler sharding for local-linked targets (`bin`, `dylib`, `cdylib`, `--test`) (Milestone 5b).

### Milestone 5b — Client-Assembler CGU Sharding for Local-Linked Targets (`bin`, `dylib`, `cdylib`, `--test`)
- **Delivers:**
  - Client-side plugin builder/cache (`<data_dir>/client/codegen-plugins/`), crate-kind-bucketed `crate_time_key` with local duration recording, `ShardableLocalLink` classification with linker-flag stripping on remote link-free shards, and `ExecutionService::ExecuteShards` streaming RPC (`MissingBlobs`, `ShardsAccepted { shard_total }`, `ShardObjects`, `ShardCompileError`).
  - Client daemon spawns Local Shard `0/K` (`MODE=assemble`) upon `ShardsAccepted`, verifies every remote shard's emitted `# env-dep:` entries against `client_env` before signalling `READY`, applies uncached remote `--remap-path-prefix` for `file!()`/debuginfo path parity, links natively via local `ld`/`ld64`, and cleanly aborts + falls back to unsharded local `rustc` on any shard/env-dep failure (while returning real Local Shard 0 compile errors directly).
  - Works on both homogeneous Linux clusters and cross-host pure-Rust binaries (e.g., macOS Apple Silicon linking Mach-O `.rcgu.o` shards compiled on Linux workers).
  - E2E tests and live nightly benchmark on heavy binary targets (including `many-rusts` itself).
- **Depends on:** Milestone 5a-2.
- **Leaves out:** Cross-CGU ThinLTO/FatLTO sharding, incremental build sharding, Tier-1 local client disk cache.
