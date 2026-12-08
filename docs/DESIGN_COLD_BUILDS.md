# Design Doc: Cold-Build & Cache Performance Optimization (M7)

> **Status:** Approved (user answers recorded in §5)  
> **Baseline:** `main` (`f3db14d`), after BwoB & Virtual Sysroot Remote Linking (`M6a–M6d`) and the cluster-probe control-channel fix.

---

## 1. Motivation & Measured Baseline

Following BwoB completion (`M6a–M6d`) and fixing the cluster-status probe timeout spiral (`f3db14d`), end-to-end release benchmarks from a 20-thread Alder Lake client (`precision-5770-vm`, i7-12800H) over ~3 MB/s WiFi to a 40-core cluster (`ragnarok` 30 threads, Zen 2 Ryzen 9 3950X, `speed=5.94`, `rtt=0.4ms`; `macbook-m4-vm` 10 cores, `aarch64`, `speed=9.37`, `rtt=10–93ms`) showed:

| Project | Profile & Shape | Local (20c) | Cold BwoB (40c) | Warm AC BwoB (empty `target/`) | Client `target/` Disk |
|---|---|---:|---:|---:|---:|
| `ripgrep` | 63 crates, `debug=1`, pure Rust | `9.8s` | `14.9s` (`1.52×` slower) | **`5.7s`** (`1.72×` faster) | `756M → 91M` (`8.3×`) |
| `bat` | 308 crates, `lto=true, cgu=1` | `65.2s` | `67.4s` (`1.03×` slower) | **`40.9s`** (`1.59×` faster) | `1.3G → 152M` (`8.7×`) |
| `many-rusts` | 298 crates, bundled C `sqlite3`+`zstd`, 45k-LOC lib | `33.4s` | `62.2s` (`1.86×` slower) | `42.2s` (`1.26×` slower) | `2.7G → 223M` (`12.4×`) |
| `cetra` | 656 crates, `lto="thin"`, `debug=line-tables-only`, 452M bin | `295.3s` | **`275.0s`** (`1.07×` faster) | **`231.5s`** (`1.28×` faster) | `5.5G → 1.1G` (`5.0×`) |

A follow-up test adding `precision-5770-vm` as a 3rd co-located worker over WiFi made every cold build *slower* (`ripgrep` `17.2s`, `bat` `80.8s`, `many-rusts` `81.5s`) because the co-located worker downloaded `377 MiB` of inputs from `ragnarok` and uploaded outputs back over the same 3 MB/s WiFi link.

Four core bottlenecks remain in scope for M7:

1. **Redundant `OUT_DIR` & native-dir packing causes WiFi upload bloat and Warm AC cascades:** `OUT_DIR` trees are packed with zero exclusions, bundling C/C++ build intermediates (`*.o`, `*.d`, `CMakeFiles/`) *and* duplicating static archives (`*.a`) already collected via native search directories — while native search directory scanning also sweeps up every `*.o` file. On `cetra`, this pushed `libsqlite3-sys` (`66 MiB` = `33 MiB` `.o` + `33 MiB` `libsqlite3.a`) past the `64 MiB` source cap, forcing local compilation (whose unremapped debug paths broke Warm AC across different target dirs for `sqlx → cetra-storage → cetra-server`, costing `+105s`!) and uploading `53 MiB` of redundant bytes for `zstd-sys`. *(Empirically verified on Linux: `cc-rs` static archives `libzstd.a`, `libsqlite3.a`, and `libring_core.a` are already bit-for-bit identical across clean target dirs, whereas macOS/BSD `ar` embeds timestamps unless `ZERO_AR_DATE=1` is set.)*
2. **Speed-blind remote worker ranking ignores worker IPC:** The coordinator ranks remote workers solely by free-slot ratio and ignores worker `speed_score` and `rtt_ms`, so fast `aarch64` workers (`macbook-m4-vm`, `speed=9.37`) are not prioritized over slower workers (`ragnarok`, `speed=5.94`) for eligible crates and shards.
3. **Store-and-forward, full-RAM, single-threaded CAS transfers:** Workers read entire output files into RAM and compress all chunks sequentially before sending chunk 0; the coordinator decompresses to disk, misses its `64 MiB` per-entry hot-chunk cache cap on large binaries (`452 MiB` `cetra`), then re-reads and re-compresses the entire blob synchronously before sending chunk 0 to the client; the client uses a single CAS connection, buffers the entire `452 MiB` blob in RAM on the async runtime, and passes raw output bytes over its local Unix domain socket.
4. **Monolithic serial tails & cross-arch proc-macro exclusion (`cetra-server` `105s`, `many-rusts` lib `~25s`):** Empirically verified on `rustc 1.99.1`, `aarch64` workers cannot run `rustc` frontend on `x86_64` proc-macro consumers (`E0463` on `x86_64` `.so`, `E0460` SVH mismatch on shadow `aarch64` `.so`), idling `macbook-m4-vm` (`speed=9.37`) on ~50% of crates. Existing nightly CGU sharding (M5a/M5b) replicates the full `rustc` frontend on every shard worker (still excluding `aarch64` workers) and disables sharding whenever remote linking is active.

---

## 2. Goals and Non-Goals

### Goals
- **Eliminate `OUT_DIR` & native-dir intermediate upload bloat** so C-sys crates (`zstd-sys`, `libsqlite3-sys`, `ring`, `onig_sys`) stay remote-eligible, avoid double-uploading `.a`/`.o` files, and stop triggering local-fallback Warm AC invalidation cascades; add safe BSD/macOS archive determinism (`ZERO_AR_DATE=1`).
- **Prioritize faster remote workers** via speed-/RTT-weighted predicted-completion ranking across single jobs, wait-queue reservations, and shard selection, paired with unit-speed-normalized crate timing history.
- **Eliminate store-and-forward latency and full-blob RAM spikes** on large artifacts (`50–500 MiB`) via streaming end-to-end CAS transfers, file-backed local IPC, adaptive compression, coordinator cut-through relay, and opt-in authenticated direct LAN worker fetch.
- **Unlock native `aarch64` workers (`macbook-m4-vm`) for `x86_64` proc-macro-heavy monolithic crates** via nightly cross-arch **LLVM bitcode CGU sharding** (gated on a short feasibility spike `M7e-0`), covering `rlib` crates (including `-C embed-bitcode=yes` for downstream ThinLTO) and non-LTO BwoB virtual-sysroot `bin`/`test` links.
- **Preserve all existing invariants:** BwoB stub safety, zero-config local fallback on any error, Action Cache soundness (never serving ABI-mismatched or unverified artifacts), and backward compatibility with older workers/coordinators.

### Non-Goals
- **No speed-aware local scheduling / client bandwidth heuristics (removed per user decision):** Consistent with `DESIGN_BWOB.md` §4, clients do not estimate link bandwidth or override remote execution with local execution when workers have free slots.
- **No emulated `x86_64` host runners / Rosetta-for-Linux (`M7d` removed per user decision):** Cross-arch execution relies on native `aarch64` pure-Rust compilation plus nightly LLVM bitcode CGU sharding (`M7e`).
- **No naive shadow `aarch64` proc-macro `.so` compilation** (`E0460` SVH mismatch) and **no omitting transitive `.so`s from `deps/`** (`E0463` even for private proc-macro uses).
- **No global `SOURCE_DATE_EPOCH`, `ARFLAGS`, or `CFLAGS`/`CXXFLAGS` injection** into user `cargo` invocations (breaks `vergen`/timestamp tests, GNU `make`, BSD `ar`, Autotools default optimization flags, and paths with spaces).
- **No `-C linker-plugin-lto`, distributed cross-module ThinLTO, or fat-LTO (`cgu=1`) sharding** (under `-C linker-plugin-lto`, `rlib` compilation skips machine codegen; under `-C lto=thin` on `bin`/`test` or `cgu=1`, CGUs are not independent `.bc → .o` jobs).
- **No remote execution of arbitrary Cargo `build.rs` scripts**, **no mandatory worker listening ports**, and **no TLS infrastructure in M7** (direct LAN fetch relies on the existing trusted-LAN/VPN threat model).

---

## 3. Architecture & Contracts

The optimization suite spans four orthogonal, independently deliverable subsystems:

```
┌────────────────────────────────────────────────────────────────────────────┐
│ Client (cargo wrapper + daemon + rustc wrapper)                            │
│  [7a] OUT_DIR & native-dir intermediate/dup-archive hygiene + ZERO_AR_DATE │
│  [7b] Unit-normalized crate timing store (wall-ms converted for requests)  │
│  [7c] Multi-channel streaming CAS + file-backed UDS + direct worker fetch  │
└───────────────────┬───────────────────────────────────────┬────────────────┘
                    │ Control + Execute + CAS               │ [7c-3] Optional direct
                    ▼                                       │        LAN gRPC fetch
┌────────────────────────────────────────────────────────┐  │        (HMAC bearer)
│ Coordinator                                            │  │
│  [7b] Speed/RTT predicted-completion remote worker     │  │
│       ranker (single, wait-queue, shards)              │  │
│  [7c] Streaming CAS + Cut-through live upload relay    │  │
│  [7e] Cross-arch bitcode CGU shard orchestrator        │  │
└───────────────────┬────────────────────────────────────┘  │
                    │ AssignJob / BitcodeShard              │
                    ▼                                       ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Workers (x86_64 native, aarch64 native)                                    │
│  [7c] File-backed streaming parallel-zstd upload + optional authenticated    │
│       read-only CAS gRPC listener + short-TTL worker output CAS caching    │
│  [7e] Nightly bitcode sharding (proven in M7e-0 spike): Shard 0 exports    │
│       pre-opt `.bc` & archives/links; Shard 1..K run LLVM `.bc → .o`       │
└────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 `OUT_DIR` & Native-Dir Hygiene + Safe Archive Determinism (M7a)
- **Uniform `OUT_DIR` filtering (bundle & legacy non-bundle paths):** Extend both tree-bundle packing (including its cache-key hash) and non-bundle source walking with an `OUT_DIR` hygiene policy (enabled by default, disableable via client config/env):
  - Exclude C/C++ build-intermediate directories and files (`CMakeFiles/`, `*.o`, `*.obj`, `*.d`, `*.dep`, `*.pdb`) inside `OUT_DIR`, **except** any file explicitly referenced by a normalized `rustc` CLI argument.
  - Deduplicate static archives (`*.a`, `*.lib`) **directly inside** any native search directory equal to or beneath `OUT_DIR` (matching the non-recursive scan of native search dirs, covering both top-level `OUT_DIR` and CMake/autotools subdirectories like `$OUT_DIR/build` or `$OUT_DIR/lib`) so they are collected once under `native/<idx>/` and neither double-counted against `max_source_bytes` nor uploaded twice.
  - Narrow object-file collection in native search directories to only CLI- or verbatim-referenced `.o` files (instead of sweeping every `.o` file left in `OUT_DIR` by `cc-rs`).
  - **Fallback & cache soundness:** If remote compilation fails because a crate's `include_bytes!` expected a filtered intermediate file, existing compile-error fallback retries locally transparently. Enabling hygiene changes the `"out"` bundle digest (one-time Action Cache miss between M7a and pre-M7a clients, zero cache poisoning).
  - **Source budget override:** Expose `MANY_RUSTS_MAX_SOURCE_BYTES` on the client, validated/bounded against the worker's `256 MiB` tree-bundle extraction ceiling so clients cannot silently build bundles that workers will always reject. *(Coordinator's separate `max_source_bytes` default of `64 MiB` only caps Coordinator direct `crates.io` fetches, falling back cleanly to client upload.)*
- **Safe archive determinism:** `many-rusts cargo` sets `ZERO_AR_DATE=1` when unset (disableable via config toggle `deterministic_build_scripts = true`), which makes BSD/Apple `ar` emit deterministic timestamps without affecting `vergen`/timestamp tests, GNU `make`, or Autotools flags.

### 3.2 Speed-Weighted Remote Worker Ranking & Unit-Normalized Crate Timings (M7b)
- **Unit-normalized crate timing history & wire contract:**
  - Add an additive `executed_speed_score` field on `ExecuteEvent` (default `0.0` from legacy coordinators → fall back to `1.0`).
  - Persist crate timings in a **versioned store** (v2 storing `unit_ewma_ms` normalized to `speed_score = 1.0`, cleanly discarding legacy v1 raw-ms entries on load, and raising the per-sample clamp ceiling so heavy crates on fast workers — e.g., `105s × 9.4 ≈ 987,000 unit-ms` — are never clamped).
  - Keep `ExecuteRequest.estimated_duration_ms` and client hedge estimates in **wall-clock milliseconds** (converted from `unit_ewma_ms` via the best eligible worker's `speed_score`, or `1.0` if unknown) so coordinator `cgu_shard_min_duration_ms` (`2000 ms` wall time) and client speculative-hedge timers preserve their exact semantics.
- **Speed- and RTT-weighted remote worker selection (Coordinator):**
  - Replace free-ratio-only remote worker selection with a predicted-completion-time ranking incorporating worker `speed_score`, `rtt_ms`, and a gentle load factor so faster-IPC workers (`macbook-m4-vm` `9.37`) are chosen first for heavy eligible crates and shards while still spreading parallel waves across all workers.
  - Apply the same speed-aware ranking consistently across single-job assignment, wait-queue slot reservation, and shard worker selection.
  - **Strict scope boundary:** Does **not** advise `TryLocalReason` when any eligible remote worker has a free slot; existing busy-overflow behavior (`TryLocalReason` only on `Busy` when `local_idle_slots > 0`) is unchanged.
  - Update existing free-ratio-only scheduler unit/E2E tests to reflect the new remote speed-weighted contract (superseding M4a2's free-ratio-only remote ranking; see Decision D3).

### 3.3 Streaming CAS Pipeline, Cut-Through Relay & Optional Direct LAN Fetch (M7c)
Split cleanly into three sequential, self-contained capabilities:

- **M7c-1 — End-to-End Streaming CAS & Constant-Memory IPC:**
  - *Worker upload:* File-backed output uploader computing BLAKE3 and ELF header checks via streaming file reads, reading `1 MiB` chunks from disk, compressing chunks in parallel on a bounded thread pool with adaptive zstd level (level 3 for blobs <= `8 MiB`, level 1 for blobs > `8 MiB`), and streaming into upload RPC immediately upon chunk 0 completion.
  - *Coordinator download:* On hot-cache miss, stream `1 MiB` chunks directly from the CAS file on disk with pipelined zstd compression instead of buffering the entire blob in RAM before sending chunk 0.
  - *Client download & file-backed UDS handoff:* Open a small CAS gRPC connection pool (default `4`, separate from the dedicated control channel), stream incoming chunks through off-executor blocking decompression directly into a staging temp file while incrementally computing BLAKE3, and return **verified staging file paths** over the local UDS instead of raw output byte buffers.
  - *`EXDEV` & orphan cleanup contract:* The wrapper passes a target-side staging directory (same filesystem as `target/` so `rename(2)` is atomic and `EXDEV`-free, with a streaming copy + unlink fallback if `EXDEV` occurs across bind mounts). The daemon tracks active staging files per UDS connection, unlinks unclaimed files immediately on UDS disconnect/abort (e.g., Ctrl-C `SIGKILL`), and sweeps stale staging files on startup.
- **M7c-2 — Coordinator Cut-Through Live Upload Relay:**
  - Introduce an additive **bidirectional-streaming upload RPC** (`UploadBlobLive(stream BlobChunk) returns (stream UploadBlobLiveAck)`) so the coordinator can send an immediate `registered` ack once chunk 0 is accepted and a final `committed` ack on BLAKE3 commit (falling back transparently to existing client-streaming `UploadBlob` on legacy coordinators).
  - Coordinator maintains an in-flight upload registry keyed by declared `digest`.
  - **Safety & lifecycle invariants:**
    1. *Committed CAS first:* Downloads always check committed, verified CAS before consulting the in-flight upload registry (an active upload can never shadow an existing verified blob).
    2. *No early `NOT_FOUND`:* Overlapped `JobCompleted` is emitted **only after** the worker receives the coordinator's chunk-0 `registered` ack for every output upload.
    3. *Action Cache soundness:* Overlapped completion is restricted strictly to **uncached** outputs (such as `ClientVirtualSysroot` binaries); cached actions never emit `Completed` or write to Action Cache until full CAS commit + BLAKE3 verification succeeds, preserving transparent coordinator retry on mid-stream failure.
    4. *Worker sandbox retention & bounding:* Before sending overlapped `JobCompleted` and releasing the job's compute slot, the worker moves/hardlinks the output files out of the job sandbox into a bounded background-upload staging area (capped by a background-upload concurrency/byte limit so slow uploads cannot exhaust disk or descriptors while the sandbox is deleted).
    5. *Slow-reader backpressure & safe failover:* Each active upload holds a bounded in-memory ring of recent compressed chunks; fast LAN uploaders **never block** on slow WiFi downloaders. A lagging downloader seamlessly fails over to streaming remaining chunks from the coordinator's CAS temp file on disk — handling `ENOENT` if the temp file was already atomically renamed to committed CAS (re-opening committed CAS under a pin) and propagating upload-abort errors rather than treating a truncated temp-file EOF as completion.
    6. *Client verification:* Downloaders always verify incremental BLAKE3 and clean stream termination before persisting any file.
- **M7c-3 — Optional Direct LAN Worker-to-Client Fetch:**
  - Workers may opt in via `--cas-listen <bind_addr>` and `--cas-advertise <url>` (default **off**; outbound-only remains the default).
  - **Registration & HMAC wire contract:** `WorkerRegister` adds optional `cas_advertise_url`; `WorkerRegistered` returns an optional coordinator-generated per-session `direct_fetch_hmac_secret` (rotated on every session registration).
  - **Worker output caching & upload policy:**
    - When `--cas-listen` is enabled, the worker persists/pins large job outputs in its local CAS (probing both executable and non-executable CAS keys on read) with a short grace TTL (e.g., 60s) before deleting the job sandbox, and serves read-only gRPC `CasService::DownloadBlob` authenticated via an HMAC bearer header.
    - *Cached outputs:* Still uploaded to Coordinator CAS (for Action Cache and cluster-wide BwoB durability).
    - *Uncached outputs (`no_cache = true`, e.g., `452 MiB` `ClientVirtualSysroot` binaries):* The worker commits the output to its local CAS, emits overlapped `JobCompleted` immediately (so the client fetches directly from the worker with zero coordinator store-and-forward wait), and runs the Coordinator CAS upload in the background via M7c-2's live-upload relay so Coordinator CAS fallback remains reliable if direct fetch fails.
  - **Protocol & AC cleanliness:** Direct fetch hints (`DirectBlobHint { digest, url, token, expires_at }`) are carried as a **top-level non-cached field on `ExecuteEvent`** (never inside `ActionResult` or `OutputFile`, keeping SQLite Action Cache clean).
  - **Trust model & hardening:** `many-rusts` operates over plaintext HTTP/2 on a trusted private LAN or VPN (HMAC prevents unauthorized unauthenticated access, not active MITM without TLS). Both coordinator and client strictly validate `--cas-advertise` URLs (`http`/`https` scheme + host:port only, rejecting paths/queries/userinfo to prevent SSRF). Tokens are scoped to `HMAC(session_secret, digest || expires_at || worker_id)` with short expiry (e.g., 120s), constant-time verification, and mandatory client BLAKE3 verification. Clients use a tight connect timeout (`200ms`) and fall back transparently to Coordinator CAS on any failure.

### 3.4 Cross-Arch LLVM Bitcode CGU Sharding & BwoB Remote-Link Sharding (M7e)
- **M7e-0 Spike Verdict (Completed — see `docs/SPIKE_M7E0.md`):**
  - Empirically proved that **Refined Candidate A** — calling the standard LLVM C API (`LLVM*`, 1,309 symbols) exported by Rust's bundled `$SYSROOT/lib/libLLVM.so.*` — works on **both stable (`1.99.1+`) AND nightly (`1.102.0-nightly`)** with **zero `rustc-dev`, `rustc_private`, `llvm-tools`, or `clang`**, with all 19 LLVM targets compiled in (including `X86` on `aarch64`).
  - ThinLTO / `-C embed-bitcode=yes` solved via `LLVMRunPasses("default<O3>,embed-bitcode<thinlto>")` + in-memory `.llvm.lto` → `.llvmbc` (`SHT_PROGBITS`, `SHF_EXCLUDE`) rewrite, passing downstream `-C lto=no`, `-C lto=thin`, and `-C lto=fat` cleanly.
  - Shard 0 uses `--emit=llvm-bc -C linker-plugin-lto -C no-prepopulate-passes -C lto=no -C embed-bitcode=yes` (`0 ms` wasted ISel, `3.24×` faster opt-heavy Shard 0, incremental `.rcgu.bc` emission via `inotify`), gated to optimized Linux ELF builds (`opt-level != 0`), with dynamic post-frontend CGU dispatch (zero upfront remote slot reservation) and hybrid `zstd -1` transport (inline `<= 512 KiB` compressed / CAS digest `> 512 KiB`).
- **Target architecture:**
  - **M7e-1 (`rlib` cross-arch bitcode sharding):**
    - Shard 0 (`x86_64` when proc-macros present) runs `rustc` frontend, proc-macro expansion, MIR, and CGU partitioning **once** on **both stable (`1.99.1+`) and nightly**, emitting per-CGU bitcode (`.rcgu.bc`) incrementally via `inotify` + a serialized `BitcodeCodeGenSpec` for remote workers while compiling overflow CGUs locally via `libLLVM.so`.
    - Remote bitcode CGU workers match strictly on `(rustc_commit_hash, llvm_version, target_arch in llvm_targets)` + `bitcode_sharding_supported` (**no** host-ABI / `.so` / glibc / `rustc-dev` requirement!), enabling native `aarch64` workers (`macbook-m4-vm`) to emit `x86_64` ELF `.o` files at full native speed.
    - **LTO & AC regimes:**
      - Standard `rlib`s and `-C embed-bitcode=yes` `rlib`s (e.g., `cetra-server` under `[profile.release] lto = "thin"`): remote `.o` emission preserves ThinLTO summary-equipped `.llvmbc` sections via `embed-bitcode<thinlto>` + `.llvm.lto` → `.llvmbc`, repacks `.rlib` deterministically via `ar rcsD` preserving exact `lib.rmeta-link` member names, and stores outputs strictly under a dedicated secondary Action Cache key (`many-rusts-action-key-v2-bitcode-sharded`).
      - `-C linker-plugin-lto`, `-C opt-level=0`, `-C target-cpu=native`, `-C save-temps`, non-Linux targets, and PGO/coverage/unpacked-debuginfo flags remain **excluded**.
      - Per-CGU remote failure retries once then compiles that CGU locally on Shard 0 via `compile_bc_to_obj`; Shard 0 failure falls back cleanly to standard single-worker execution.
  - **M7e-2 (BwoB `ClientVirtualSysroot` non-LTO `bin`/`test` sharding):**
    - Lifts the existing sharding eligibility guards (`bin`, `--test`, and `LinkMode == None`) for **non-LTO (`lto = "off"` / default)** targets using `LinkMode::ClientVirtualSysroot`: Shard 0 assembles remote `.o`s and links remotely via `ld.lld` + client virtual sysroot, staying 100% BwoB with zero local `.rlib` hydration while preserving `no_cache = true` for linked binaries.
    - Cross-module `bin`/`test` ThinLTO (`-C lto=thin`, such as `cetra`'s final binary) and fat-LTO (`cgu=1`) remain explicitly single-worker links.

---

## 4. Decisions & Trade-Offs

| ID | Decision | Alternatives Rejected & Why |
|---|---|---|
| **D1** | **Uniformly exclude C intermediates (`*.o`, `*.d`, `CMakeFiles/`) from `OUT_DIR`, narrow `native/` `.o` collection to CLI-referenced files, and deduplicate archives directly inside any native dir at/beneath `OUT_DIR`** | *Raising `max_source_bytes` only:* still wastes 53–66 MiB of WiFi upload per C-sys crate. *Bundle-only filtering:* leaves legacy non-bundle fallback and `native/<idx>/` `.o` re-collection unfiltered. *Remote `build.rs`:* breaks host-probing/pkg-config crates. |
| **D2** | **Inject only `ZERO_AR_DATE=1` (opt-out toggle) for BSD/macOS archive determinism; rely on M7a `OUT_DIR` hygiene to keep Linux C-sys crates remote** | *Injecting `SOURCE_DATE_EPOCH=1`, `ARFLAGS`, or `CFLAGS`/`CXXFLAGS` globally:* empirically unnecessary on Linux (`libzstd.a`/`libsqlite3.a`/`libring_core.a` are already bit-for-bit deterministic), and actively breaks `vergen`/date tests, GNU `make`, BSD `ar`, Autotools default `-O2`, and paths with spaces. |
| **D3** | **Use speed-/RTT-weighted predicted-completion ranking among remote workers only; do NOT add speed-aware local routing or client bandwidth heuristics** | *Co-located remote worker on WiFi client (empirically tested):* 15–31% slower due to triple-transferring over WiFi. *Speed-aware local routing / EWMA client bandwidth heuristics (Option 2b):* rejected per user decision and `DESIGN_BWOB.md` §4 (avoids oscillation, complexity, and BwoB hydration/re-upload traps). |
| **D4** | **Split CAS improvements into streaming + file-backed UDS (`M7c-1`), coordinator cut-through relay via bidi `UploadBlobLive` (`M7c-2`), and opt-in HMAC-authenticated direct LAN gRPC fetch (`M7c-3`) with `DirectBlobHint` on `ExecuteEvent`** | *Storing `DirectBlobHint` inside `ActionResult`:* pollutes SQLite Action Cache with expired tokens/URLs. *Chunk-0 ack on client-streaming `UploadBlob`:* impossible in gRPC/tonic. *Synchronous Coordinator upload before `DirectBlobHint`:* fails to eliminate the store-and-forward stall. *Mandatory P2P:* breaks NAT/firewalls. |
| **D5** | **Unlock `aarch64` workers for `x86_64` proc-macro graphs via nightly cross-arch LLVM bitcode CGU sharding (`M7e`), dropping emulated `x86_64` host runners (`M7d`)** | *Shadow `aarch64` proc-macro `.so`s:* empirically fails with `E0460` (SVH mismatch). *Omitting transitive `.so`s:* empirically fails with `E0463` even for private proc-macro uses. *Rosetta/emulated `x86_64` runners (`M7d`):* declined per user decision ("no rosetta"). |
| **D6** | **Gate M7e behind a time-boxed feasibility spike (`M7e-0`) to select between `LLVMRust*` FFI vs `--emit=llvm-bc` + `llvm-tools`/`clang`**, rather than assuming private `rustc_codegen_llvm` internals are callable | *Assuming `rustc_codegen_llvm::back` / `ModuleLlvm::parse` are public:* verified impossible on nightly `rustc-src` (`E0603`). |

---

## 5. User Decisions (Resolved Open Questions)

1. **Speed-aware local routing (`2b`):** **Removed.** Keep scheduling strictly remote-first (no client bandwidth EWMA or speed-aware local `TryLocal` override); keep only remote worker speed-/RTT-weighted ranking in `M7b`.
2. **CAS pipeline order (`M7c-1 → M7c-2 → M7c-3`) & direct LAN trust model:** **Approved (`yes`).**
3. **Emulated `x86_64` runner / Rosetta (`M7d`):** **Removed (`no rosetta`).** Rely on native `aarch64` pure-Rust compilation + `M7e` cross-arch LLVM bitcode sharding.
4. **Nightly bitcode sharding spike (`M7e-0`) & ThinLTO scope (`M7e-1`/`M7e-2`):** **Approved (`yes`).**

---

## 6. Milestones

Each milestone is sized to one cohesive 3–6 phase plan, ordered by value delivered and dependency order:

### Milestone 7a — `OUT_DIR` & Native-Dir Hygiene + Safe Archive Determinism
- **Delivers:** Uniform `OUT_DIR` intermediate filtering (`*.o`, `*.obj`, `*.d`, `CMakeFiles/`) across bundle and legacy paths, archive deduplication directly inside any native search dir at/beneath `OUT_DIR`, CLI-scoped `.o` collection in native dirs, bounded `MANY_RUSTS_MAX_SOURCE_BYTES` client override, and opt-out `ZERO_AR_DATE=1` injection in `many-rusts cargo`.
- **Depends on:** Current `main` (`f3db14d`).
- **Leaves out:** Scheduling changes, CAS streaming refactors, CGU sharding.

### Milestone 7b — Speed-Weighted Remote Worker Ranking & Unit-Normalized Crate Timings
- **Delivers:** `ExecuteEvent.executed_speed_score` + versioned unit-speed-normalized crate timing store (converting back to wall-clock ms for `estimated_duration_ms` and hedge timers), and coordinator speed-/RTT-weighted predicted-completion ranking across single jobs, wait-queue reservations, and shard selection (superseding free-ratio-only remote ranking, with zero local-routing override).
- **Depends on:** Current `main`.
- **Leaves out:** Local-vs-remote speed routing, CAS streaming refactors, CGU sharding.

### Milestone 7c-1a — Worker & Coordinator Streaming CAS Pipeline
- **Delivers:** Adaptive zstd chunk compression (`level 3` for `<= 8 MiB`, `level 1` for `> 8 MiB`), lock-free `pread` bounded-parallel streaming file-to-`BlobChunk` encoding, streaming file BLAKE3 hashing, file-backed ELF `DT_NEEDED` validation (`src/elf.rs`), file-backed streaming worker output upload (`GrpcOutputUploader` + `LocalProcessExecutor` across main outputs, large pipelined `.rmeta`, and shard artifacts), and coordinator streaming disk-read CAS downloads on hot-cache miss across `DownloadBlob` and `BatchDownloadBlobs`.
- **Depends on:** Current `main` (independent of M7a/M7b).
- **Leaves out:** Client daemon CAS channel pool, off-executor client decompression, target-side file-backed UDS staging/rename, streaming BwoB stub hydration (`M7c-1b`), coordinator cut-through relay (`M7c-2`), direct LAN worker fetch (`M7c-3`).

### Milestone 7c-1b — Client Daemon CAS Pool, Off-Executor Streaming Decompression & File-Backed UDS Handoff
- **Delivers:** Dedicated round-robin client CAS gRPC connection pool (`cas_pool_size`, default `4`, env `MANY_RUSTS_CLIENT_CAS_POOL_SIZE`), streaming client input uploads, off-executor `spawn_blocking` streaming CAS decompression + incremental BLAKE3 directly into target-side staging files, file-path handoff over client UDS with `EXDEV` fallback and duplicate-digest safe copying, immediate per-connection orphan cleanup + startup dead-PID sweep, file-backed streaming BwoB stub hydration, and end-to-end streaming CAS E2E tests (completing the `452 MiB` full-blob RAM elimination end-to-end).
- **Depends on:** M7c-1a.
- **Leaves out:** Coordinator cut-through relay (`M7c-2`), direct LAN worker fetch (`M7c-3`).

### Milestone 7c-2a — Coordinator Cut-Through Live Upload Relay (Proto, Coordinator & Worker)
- **Delivers:** Additive bidirectional `UploadBlobLive` RPC for chunk-0 registration acks (with legacy `UploadBlob` fallback), bounded worker background-upload staging post-`JobCompleted`, and coordinator in-flight upload registry teeing live compressed chunks to awaiting downloaders (committed CAS checked first, Action Cache written only on verified commit, overlapped completion restricted to uncached non-BwoB outputs, and lagging slow-WiFi readers failing over safely to disk/committed CAS without blocking fast uploaders).
- **Depends on:** M7c-1b.
- **Leaves out:** Multi-process E2E live-relay integration suite (`M7c-2b`), direct worker-to-client LAN fetch (`M7c-3`).

### Milestone 7c-2b — Coordinator Cut-Through Live Upload Relay E2E Suite
- **Delivers:** Multi-process end-to-end integration test suite (`tests/m7c2_live_upload_relay_e2e.rs`) covering overlapped cut-through streaming before commit, slow-reader incompressible ring overflow + disk failover, mid-stream abort returning sanitized `Status::data_loss` while preserving the client's CAS pool, cached/BwoB overlap exclusion, and legacy `Code::Unimplemented` fallback.
- **Depends on:** M7c-2a.
- **Leaves out:** Direct worker-to-client LAN fetch (`M7c-3`).

### Milestone 7c-3 — Opt-In Direct LAN Worker-to-Client Fetch
- **Delivers:** Opt-in worker read-only gRPC CAS listener (`--cas-listen` / `--cas-advertise`), `WorkerRegister`/`WorkerRegistered` URL + per-session HMAC secret negotiation, short-TTL worker output CAS persistence/pinning (supporting both executable and non-executable CAS keys) with overlapped background coordinator upload for uncached binaries, strict SSRF URL validation, non-cached `DirectBlobHint` on `ExecuteEvent`, and fast-timeout client direct fetch with transparent coordinator fallback.
- **Depends on:** M7c-1b, M7c-2.
- **Leaves out:** TLS / mTLS transport encryption.

### Milestone 7e-0 — Cross-Arch LLVM Bitcode Sharding Feasibility Spike
- **Delivers:** Time-boxed standalone prototype & verification report settling (a) `LLVMRust*` FFI vs. `--emit=llvm-bc` + `llvm-tools`/`clang` for ABI-identical `x86_64` `.o` output (including embedded `.llvmbc` under `-C embed-bitcode=yes`) on an `aarch64` host targeting `x86_64`, (b) incremental vs. batch `.bc` emission cadence, (c) `.bc` transport, and (d) coexistence with M5a-2 source-replicated sharding.
- **Depends on:** Current `main`.
- **Leaves out:** Production coordinator/worker protocol wiring.

### Milestone 7e-1a — Cross-Arch Bitcode Engine, Proto Contracts, Toolchain Probing & Action-Key Analysis
- **Delivers:** Standalone `src/worker/bitcode.rs` engine (`$SYSROOT/lib/libLLVM.so.*` standard LLVM C API `dlopen` runtime supporting stable `1.99.1+` and nightly with zero `rustc-dev`, ThinLTO `embed-bitcode<thinlto>` + in-memory ELF `.llvm.lto` → `.llvmbc` rewrite, deterministic `ar rcsD` `.rlib` member replacement, synchronous-init Linux `inotify` `.rcgu.bc` watcher, hybrid `zstd -1` inline codec), additive proto3 contracts (`ToolchainInfo.{bitcode_sharding_supported, llvm_targets}`, `GetActionResultRequest.bitcode_action_key`, `BitcodeShardSpec` / `BitcodeCguEmit` / `BitcodeCguTask` / `BitcodeCguDone` / `BitcodeCguResult`), `CoordinatorConfig.enable_bitcode_sharding`, `BitcodeShardingAnalysis` + dedicated secondary Action Cache key, and lifting the client nightly-only `allow_cgu_sharding` gate.
- **Depends on:** M7e-0, M7b, M7c-1a.
- **Leaves out:** Coordinator dynamic CGU broker, worker Shard 0 / remote `BitcodeCguTask` execution, and end-to-end bitcode sharding tests (`M7e-1b`).

### Milestone 7e-1b — Coordinator Bitcode CGU Broker, Worker Execution & Cross-Arch E2E Suite
- **Delivers:** Coordinator cross-arch bitcode worker matching keyed strictly by `(rustc_commit_hash, llvm_version, target_arch in llvm_targets)` without host-ABI, glibc, or proc-macro `.so` constraints, dynamic post-frontend CGU broker (`BitcodeCguEmit` → `BitcodeCguTask` → `BitcodeCguDone` → `BitcodeCguResult`) with 1-retry fault tolerance and Shard 0 local fallback, worker Bitcode Shard 0 (`--emit=llvm-bc` + `inotify` + deterministic `.rlib` repack + `*.bc`/stderr cleanup) and cancellable remote `BitcodeCguTask` execution, secondary Action Cache key isolation, and full cross-arch E2E verification.
- **Depends on:** M7e-1a.
- **Leaves out:** Remote-linked `bin`/`test` targets (`M7e-2`) and cross-module ThinLTO.

### Milestone 7e-2 — BwoB `ClientVirtualSysroot` Bitcode Sharding (non-LTO `bin`/`test`)
- **Delivers:** Lifts the `bin`, `--test`, and `LinkMode == None` sharding guards for non-LTO targets using `ClientVirtualSysroot` remote linking on Shard 0 (preserving `no_cache = true` for linked binaries), keeping 100% BwoB with zero local `.rlib` hydration.
- **Depends on:** M7e-1b.
- **Leaves out:** Cross-module `lto = "thin"` and fat-LTO (`cgu=1`) binary links.
