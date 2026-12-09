# Design Doc: WAN Latency, Full-Stack Caching & Critical-Path Optimization (M8)

> **Status:** Approved (2 cold-review rounds complete; user answers recorded in §5)  
> **Baseline:** `main` (`dedcdd9`), after M7 Cold-Build & Cache Performance Optimization (`M7a`–`M7e-2`) and live 48-core GCP `c4d-highcpu-48` (`AMD EPYC 9B45`) + WAN SSH-tunnel benchmarks.

---

## 1. Motivation & Measured Baseline

End-to-end benchmarks after M7 (`dedcdd9`) on a 48-core GCP `c4d-highcpu-48` VM (`AMD EPYC 9B45` Turin, `speed=5.28`, `0.2ms` loopback) and from an Alder Lake 20-thread laptop (`precision-5770-vm`, i7-12800H) to that same VM over an SSH tunnel (`europe-west1-b`, `43–200ms` WAN RTT) established two clear facts:

| Project | Local Laptop (20c) | On-VM 48c Native | On-VM 48c Cold BwoB | On-VM 48c Warm AC | Laptop → C4D Cold BwoB | Laptop → C4D Warm AC |
|---|---:|---:|---:|---:|---:|---:|
| `ripgrep` | `9.8s` | `5.84s` | **`6.40s`** (`+0.56s`) | **`2.44s`** | `18.65s` | `10.35s` |
| `bat` | `65.2s` | `40.92s` | **`42.16s`** (`+1.24s`) | `39.14s` | `64.63s` | `49.65s` |
| `many-rusts` | `33.4s`* | `55.02s` | **`56.02s`** (`+1.00s`) | `36.31s` | `63.73s` | `44.51s` |

*\*Pre-M7 `f3db14d` baseline; `many-rusts` has since grown substantially in LOC across M6–M7.*

1. **The distributed core has near-zero overhead on fast networking:** Cold BwoB on 48c Turin adds only `+0.56s` to `+1.24s` (`+1.8%` to `+9.6%`) over native `cargo`, peak RSS stays bounded (`608 MiB` coordinator / `232 MiB` worker), 30 MiB binary downloads take `25–27ms`, and `crates_io_fetcher` takes only `1.5–2.9%` on GCP internet.
2. **Yet `Laptop → C4D` Cold and Warm AC are far slower than the 3–5× speedup target**, and `MANY_RUSTS_TRACE_FILE` pinpointed five exact, non-overlapping causes:
   - **WAN protocol & sysroot stall (`+12.3s` on `ripgrep`, `+22.5s` on `bat`):**
     - On cold builds with non-inlined inputs, every crate runs a serial WAN RTT waterfall (`GetActionResult` → `FindMissingBlobs` → `UploadBlob` → `Execute` → `DownloadBlob`). Over `43–200ms` RTT across 8–10 Cargo dependency waves, this adds `5–20s` of idle wait.
     - `ClientVirtualSysroot` (`5.6 MiB`) is synthesized and uploaded **lazily on the final `bin` link** (`4.39s` stall on `rg` cold!) rather than pre-uploaded in the background while leaf crates compile.
     - Tunneling 64 concurrent HTTP/2 streams over a single SSH TCP tunnel causes TCP-over-TCP bufferbloat (`43ms → 202ms` RTT, pushing `remote_hit` from `18ms` on-VM to `400–1100ms` on WAN, `other_ms = 54–57%` on Warm AC).
     - Large unstripped debug binaries (`31 MiB` `rg`, `28 MiB` `many_rusts`) are served with adaptive zstd level 1 (`> 8 MiB`), sacrificing compression ratio on bandwidth-constrained WAN/WiFi links (`4.9–6.5s` download).
   - **Uncached `ClientVirtualSysroot` final binaries (50–89% of Warm AC wall time):**
     - `ClientVirtualSysroot` `--crate-type bin` and `--test` invocations force `no_cache = true`, so Warm AC gets 95–98% cache hits on all dependency `.rlib`s and then re-compiles and re-links the final binary from scratch every time (`rg`: `2.06s / 2.31s` on-VM and `7.2s / 9.2s` WAN; `bat`: `27.8s / 39.0s` on-VM and `30.8s / 49.3s` WAN; `many_rusts`: `7.2s / 36.2s` on-VM and `14.2s / 44.2s` WAN).
   - **Uncached local `build.rs` C/C++ compilation (70% of `many-rusts` Warm AC):**
     - On `many-rusts` Warm AC (`36.3s` on-VM, `44.5s` WAN), all 235 Rust dependency crates hit cache, yet **`23–29 seconds`** are spent locally running `build.rs` scripts (`libsqlite3-sys`, `zstd-sys`, `ring`) compiling C translation units (`sqlite3.c`, `libzstd`) via `cc-rs` from scratch on every clean target dir.
   - **Cold-start serial tail limitations:**
     - On a brand-new `MANY_RUSTS_DATA_DIR`, `crate_times.json` is empty (`estimated_duration_ms == 0 < cgu_shard_min_duration_ms = 2000`), so M7e bitcode sharding never activates on cold run #1.
     - Heavy crates with large Rust frontends (`many_rusts` lib `16.6s`, `cetra_server` `100s+`) still run single-threaded typecheck/borrowck/MIR even on nightly toolchains where `-Z threads=N` is available.
     - `worker.job_timeout_secs` defaults to `300s`, causing massive `lto="thin" cgu=1` crates (`cetra_server`, `334 MiB` `.rlib`) to time out on mid-speed workers and fall back locally.

---

## 2. Goals and Non-Goals

### Goals
- **Eliminate WAN round-trip & lazy-sysroot stalls:** Pre-upload the client base `ClientVirtualSysroot` bundle asynchronously with session pinning at build start, collapse serial `GetActionResult` → `FindMissingBlobs` into a single server-short-circuited 1-RTT unary RPC, expose `ac_lookup_ms` in trace telemetry, adapt download zstd compression for WAN links, and raise default `worker.job_timeout_secs` to `600s`.
- **Enable sound, size-bounded Action Cache for `ClientVirtualSysroot` binaries:** Cache remote-linked `ClientVirtualSysroot` `bin`/`--test` outputs (normal and M7e-2 bitcode-sharded) up to a coordinator-enforced byte limit while preserving M7c-2 overlapped cut-through upload for oversized binaries and full mixed-version compatibility with pre-M8b workers.
- **Eliminate redundant C/C++ compilation inside `build.rs` (`cc-rs`):** Add a standalone, single-token `argv[0]` C/C++ compiler shim (`many-rusts-cc` / `many-rusts-cxx`) scoped safely to host C builds, caching preprocessed C/C++ translation units in an isolated server-enforced C Action Cache (M8c-1, cutting `many-rusts` Warm AC `build.rs` C time from `~26–29s → <1s`) and optionally distributing cold C/C++ compiles across matching Linux workers (M8c-2).
- **Shrink cold critical-path tails on multi-worker clusters:** Trigger M7e bitcode sharding on first-ever cold builds via an explicit, non-keyed size/workspace hint on `ExecuteRequest`, and support opt-in nightly `-Z threads=N` parallel frontend with slot-budgeted scheduling and safe ICE retry.
- **Enable direct, non-tunneled WAN connectivity (if selected in §5):** Support native gRPC TLS + bearer-token authentication on Coordinator with fail-closed plaintext guards, stripped child-env token hygiene, and strict separation from M7c-3 direct LAN worker HMAC auth.
- **Preserve all existing invariants:** Zero-config local fallback on any error, Action Cache soundness, BwoB stub safety, and backward compatibility with older coordinators/workers.

### Non-Goals
- **No arbitrary remote execution of Rust `build.rs` binaries:** Arbitrary `build.rs` scripts inspect host tools, probe filesystems, and mutate host state; M8c accelerates C/C++ compilation *inside* `build.rs` safely via standard compiler interception.
- **No caching of `WorkerNativeLibc` non-proc-macro binaries:** `WorkerNativeLibc` links against the worker's host `/usr/lib` rather than an input-hashed virtual sysroot.
- **No `.S`/`.s` assembly caching in M8c:** `-E` does not expand assembler `.include`/`.incbin` directives, so assembly translation units pass through locally.
- **No fat-LTO / `codegen-units=1` distributed sharding (`bat` bin `27.8s` cold):** Under `-C lto=fat` or `cgu=1`, LLVM requires a single serial codegen unit; M8b eliminates it on Warm AC, while cold speed depends on faster single-core hardware (e.g., 5.7 GHz Ryzen 9 9950X / M4).
- **No replacing Cargo or changing `many-rusts-action-key-v2` sharing for `.rlib`/`.rmeta` builds:** Existing BwoB and non-BwoB `.rlib` Action Cache sharing remains bit-for-bit compatible.
- **No custom QUIC/HTTP3 transport rewrite in M8:** Native HTTP/2-over-TLS (`tonic` Rustls) or WireGuard/Tailscale eliminates SSH TCP-over-TCP and supports multi-connection pools natively.

---

## 3. Architecture & Contracts

M8 adds five orthogonal, independently deliverable capabilities on top of M7's streaming CAS, BwoB virtual sysroot, and cross-arch bitcode sharding (keeping M8c's C wrapper and M8e's transport builder in dedicated modules rather than expanding existing >2k-LOC orchestration files):

```
┌───────────────────────────────────────────────────────────────────────────────────┐
│ Client (many-rusts cargo + daemon + rustc wrapper + many-rusts-cc/cxx shims)      │
│  [8a] Async session-pinned sysroot pre-upload + 1-RTT PrepareAction + WAN zstd    │
│  [8b] Opt-in/size-bounded AC caching for ClientVirtualSysroot bin/test links      │
│  [8c] `many-rusts-cc`/`cxx` shims (preprocess → isolated C AC → remote C)         │
│  [8d] Cold-start M7e source-byte/workspace hints + nightly `-Z threads` config    │
│  [8e] Optional native TLS + token-file auth (stripped from cargo child env)       │
└───────────────────────────────────────┬───────────────────────────────────────────┘
                                        │ gRPC (PrepareAction, Execute, CAS, C-AC)
                                        ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ Coordinator                                                                       │
│  [8a] PrepareAction (AC first; miss → find_missing + crates.io + pin); WAN zstd   │
│  [8b] Enforces `max_cached_binary_bytes` on writes & hits; sends cap to workers   │
│  [8c] Dedicated `c_action_cache` table + size-capped/verified C-object RPCs       │
│  [8d] Cold-start bitcode shard trigger + slot-budgeted `-Z threads` injection     │
│  [8e] Optional Rustls TLS + constant-time bearer-token interceptor                │
└───────────────────────────────────────┬───────────────────────────────────────────┘
                                        │ AssignJob / BitcodeShard / CCompileJob
                                        ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ Workers (x86_64 / aarch64)                                                        │
│  [8a] `job_timeout_secs` default raised 300s → 600s                               │
│  [8b] Conditional overlapped upload when output > AssignJob max_cached_binary     │
│  [8c-2] Optional preprocessed `.i`/`.ii → .o` execution matching C compiler ABI   │
│  [8d] Advertises nightly `-Z threads` support; bounded threads + safe ICE retry   │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 WAN Latency Collapse & Async Sysroot Pre-Upload (M8a)
- **Background base-sysroot pre-upload:**
  - Triggered explicitly and asynchronously: when `many-rusts cargo` starts a BwoB build on an eligible native Linux glibc host (or on the daemon's first `ExecuteRemote` for a coordinator that advertises `has_sysroot_lld_worker`), the daemon spawns a single-flight background task that synthesizes the client's base `ClientVirtualSysroot` bundle, ensures a coordinator session lease (`ensure_session_lease`), checks/uploads the base bundle with `session_id` (so Coordinator pins it against CAS eviction for the build session), and records its digest in `known_remote_digests`.
  - When the final `bin`/`--test` invocation arrives, the base sysroot is already resident and pinned in Coordinator CAS (saving `4.4s` on `ripgrep` cold), and non-linking builds (`cargo check`) never block on it. Background failures are logged only; foreground linking falls back to the existing on-demand path.
- **1-RTT `PrepareAction` pre-execution RPC (eliminating the cold 2-RTT waterfall):**
  - *(Note: the daemon's `known_remote_digests` set already skips `GetActionResult` + `FindMissingBlobs` when all inputs fit inline or are already known remote; M8a specifically targets cold misses with non-inlined inputs.)*
  - Add an additive unary `PrepareAction` RPC carrying the `GetActionResult` lookup keys plus the `FindMissingBlobs` digests, `crates_io_hints`, and `session_id`.
  - **Server-side short-circuit semantics:** Coordinator checks Action Cache **first**.
    - On **AC hit:** pins output digests for `session_id` and returns the cached `ActionResult` (+ inline blobs) immediately — **never** invoking `crates_io_fetcher` and **never** pinning unneeded input digests into the session lease.
    - On **AC miss:** runs `find_missing` + `crates_io_fetcher` + input session pinning in the same RPC and returns `missing_digests` plus server-measured `ac_lookup_ms` / `find_missing_ms`.
  - On `UNIMPLEMENTED` from legacy coordinators, the client caches a per-coordinator capability flag and falls back cleanly to the existing serial `GetActionResult` → `FindMissingBlobs` flow.
  - Add `ac_lookup_ms` (with `#[serde(default)]` for backwards compatibility with older traces) to `MANY_RUSTS_TRACE_FILE` and `bench_diagnose.py` so AC lookup latency is cleanly separated from `find_missing_ms` and `other_ms` with zero double-counting.
- **WAN-adaptive download compression:**
  - The client daemon tracks **Client↔Coordinator RTT** via an EWMA of control-channel unary RPCs (e.g., `GetClusterStatus`, `PrepareAction`, `RenewSessionLease`) — strictly distinct from Coordinator↔Worker `min_worker_rtt_ms`.
  - Add an optional `preferred_zstd_level` hint (`0` = default legacy `adaptive_zstd_level`) to `DownloadBlobRequest` (and optionally `BatchDownloadBlobsRequest` / `DirectCasServiceImpl`). When Client↔Coordinator RTT exceeds a configurable WAN threshold (e.g., `> 10ms`) or via explicit client config, the client requests a higher zstd level (e.g., level `4`–`6`) for large downloads.
  - **Coordinator `HotChunkCache` & `Live` interaction:** `HotChunkCache` records the zstd level stored for each cached digest (tagging uploaded blobs conservatively as `adaptive_zstd_level(total_size)` / unknown since `BlobChunk` does not carry a wire level). When a client requests a higher zstd level than the cached entry, Coordinator streams from CAS disk at the requested level (and may replace the cached entry with the smaller higher-level chunks, since zstd decompression speed is level-independent). Active M7c-2 `BlobStreamSource::Live` streams relay worker-compressed chunks verbatim so cut-through latency is preserved.
- **Worker timeout default:**
  - Raise default `worker.job_timeout_secs` from `300` to `600` seconds so large `lto="thin" cgu=1` release crates (`cetra_server`) complete remotely without spurious timeout fallbacks.

### 3.2 Sound, Size-Bounded Action Cache for `ClientVirtualSysroot` Binaries (M8b)
- **Superseding `DESIGN_BWOB.md` for `ClientVirtualSysroot` binaries:**
  - Supersedes `DESIGN_BWOB.md` §2, §3.2, and §4's unconditional `no_cache = true` on linked `bin`/`--test` outputs **strictly** for `LinkMode::ClientVirtualSysroot` non-proc-macro executables. `LinkMode::WorkerNativeLibc` non-proc-macro binaries remain strictly uncached.
- **Client, Coordinator & Worker contract (preserving M7c-2 & mixed-version compatibility):**
  - Client config: `client.cache_linked_binaries` (default `true`). When active and `selected_link_mode == ClientVirtualSysroot` (in **both** the daemon path and the non-daemon direct path, once `selected_link_mode` is known), the client sets `no_cache = false` (unless global `no_cache` is set).
  - Coordinator config: `coordinator.max_cached_binary_bytes` (default `128 MiB`; `0` disables binary caching).
  - **Conditional M7c-2 overlapped upload & pre-M8b worker compatibility:**
    - Workers advertise an additive capability (`supports_conditional_overlapped_upload`) on `WorkerRegister`.
    - When assigning a `ClientVirtualSysroot` binary job (`!req.no_cache`):
      - **M8b-capable worker:** Coordinator passes `max_cached_binary_bytes` on `AssignJob`. After linking finishes, the worker checks `total_output_bytes`:
        - If `total_output_bytes <= max_cached_binary_bytes`: worker commits outputs to CAS before sending `JobCompleted` (`allow_overlapped_upload = false`); Coordinator verifies CAS commit and writes the Action Cache entry.
        - If `total_output_bytes > max_cached_binary_bytes` (e.g., `452 MiB` debug `cetra`): worker uses M7c-2 `UploadBlobLive` (`allow_overlapped_upload = true`) and emits overlapped `JobCompleted`; Coordinator accepts live completion (`verify_and_pin_outputs_or_live` allows live when `total_output_bytes > max_cached_binary_bytes`) and **skips writing the Action Cache entry** (the uploaded blob is streamed to the client and reclaimed by normal CAS LRU eviction, never pinned in AC).
      - **Pre-M8b worker:** Coordinator falls back to pre-M8b semantics for that assignment (accepting `UploadBlobLive` completion and skipping AC write) so mixed-version clusters never fail with `CasError::NotFound`.
    - **Lookup-side cap enforcement across all AC lookup paths:** Enforce `max_cached_binary_bytes` inside the shared AC lookup helper across **`GetActionResult`, `PrepareAction`, and `Execute`** (since `Execute` is the sole lookup path when all inputs are inline or in `known_remote_digests`), gated by an explicit `is_linked_binary` discriminator (additive boolean on `GetActionResultRequest` / `PrepareActionRequest`, derived from `ExecuteRequest` on `Execute` — distinguishing linked executables from large `.rlib`s and executable `proc-macro` `.so`s): any matching linked-binary entry whose `sum(output.size_bytes) > max_cached_binary_bytes` (including when `max_cached_binary_bytes == 0`) is treated as a cache miss.
- **ABI & M7e-2 sharded cache soundness:**
  - Relax `compute_bitcode_sharded_action_key` to accept `LinkMode::ClientVirtualSysroot` non-proc-macro binaries so M7e-2 bitcode-sharded executables participate in the same size-bounded AC.
  - Reuses the existing `action_key` (hashing `link_mode`, the full `sysroot/` ELF stub bundle digest, all `.rlib` and native `.a` digests, toolchain identity, and normalized flags) plus client-side `linked_glibc <= client_glibc` validation on every AC hit.

### 3.3 Cached & Distributed C/C++ Compilation for `build.rs` (`cc-rs`) (M8c)
Split cleanly into two sequential sub-milestones so Warm AC wins ship immediately with zero worker C-toolchain coupling:

- **M8c-1 — Preprocessed Content-Addressed C/C++ Action Cache (`many-rusts-cc` / `many-rusts-cxx`):**
  - **Single-token `argv[0]` shim injection (no spaces in `$CC`, cross-compile safe):**
    - `many-rusts cargo` materializes single-token executable symlinks `many-rusts-cc` and `many-rusts-cxx` (pointing to the `many-rusts` binary, dispatched by `argv[0]` basename like `many-rusts-rustdoc` / `many-rusts-lld-driver`) in the client bin dir.
    - When `client.cache_c_compiles` is enabled (default `true`), `many-rusts cargo` injects **host-scoped** compiler variables (`HOST_CC`, `CC_<host_triple>`) **only when none of `CC`, `HOST_CC`, `CC_<host-triple>`, or `CC_<host_triple_underscores>` is set by the user** (and symmetrically for `CXX` / `HOST_CXX` / `CXX_<host-triple>` / `CXX_<host_triple_underscores>`), never clobbering user `CC`/`CXX` or cross-target compilers. Because each shim is a single-token executable with no spaces, it also works transparently if invoked by `cmake-rs`, `make`, or `configure`, and passes `--version`/`-v`/probe calls straight through to the underlying real compiler (`cc`/`gcc`/`clang` or `c++`/`g++`/`clang++`).
    - `many-rusts-cc` / `many-rusts-cxx` **never** acquires the daemon's Rust local jobserver permit (Cargo and `cc-rs` already bound C concurrency via `CARGO_MAKEFLAGS`).
  - **Strict eligibility classifier & local pass-through:**
    - Accept only single-translation-unit compile-only invocations: `-c`, explicit `-o <obj>`, single C/C++ source input (`.c`, `.cc`, `.cpp`, `.cxx`, `.C`), no `@response` files, no `-save-temps`, no stdin `-`, no PCH, no `-E`/`-M` preprocessor-only calls, and no driver-altering flags (`-B`, `-specs=`, `--sysroot=`, `-isysroot`).
    - **Assembly (`.S`, `.s`) is strictly excluded** and passed straight through locally (since `-E` does not expand `.include`/`.incbin`).
    - **Depfiles (`-MD`/`-MMD` with `-MF <depfile>`):** Handled by generating the depfile locally during the `-E` preprocessing invocation (`-E -MD -MF <depfile>`, appending `-MT <obj>` when neither `-MT` nor `-MQ` is present so the depfile target matches `<obj>`) on both hits and misses so depfiles always contain accurate local host paths (never replaying cached depfiles across checkouts); unusual depfile combinations without `-MF` pass through locally.
  - **Deterministic preprocessing & cache key (`many-rusts-cc-key-v1`):**
    - Run the real local compiler in `-E` mode (preserving `# <line> "<path>" [flags]` markers — **never** `-P`, so DWARF line info, `__LINE__`, and system-header flags stay intact for both M8c-1 and M8c-2) with `-Wdate-time` enabled.
    - **Date/time macro guard:** If `-E -Wdate-time` stderr reports `__DATE__`, `__TIME__`, or `__TIMESTAMP__` expansion, bypass caching and run locally.
    - **Path normalization:** Deterministically normalize known workspace, `CARGO_TARGET_DIR`, `OUT_DIR`, and `CARGO_HOME` prefixes inside `# <line> "<path>"` directives before hashing; inject `-fdebug-prefix-map` / `-ffile-prefix-map` for `OUT_DIR` / workspace / `CARGO_HOME` when supported by the compiler and debuginfo is enabled (or bypass cache if debuginfo is enabled and prefix-mapping is unsupported).
    - **Key components:** Hash `(compiler_identity, target_triple, language_mode, normalized_compile_flags, post_preprocess_env_fingerprint, normalized_preprocessed_blake3)`, where:
      - `compiler_identity` combines `(compiler_family, exact_version_banner, dumpmachine, default_target_spec_summary)` — distinguishing distro default flags (`-fPIE`, stack-protector) while allowing M8c-1↔M8c-2 key sharing across identical toolchain versions on matching OS/distros.
      - `post_preprocess_env_fingerprint` hashes env vars that affect `-c` codegen after `-E` (`MACOSX_DEPLOYMENT_TARGET`, `IPHONEOS_DEPLOYMENT_TARGET`, `SDKROOT`, `SOURCE_DATE_EPOCH`, `COMPILER_PATH`, `GCC_EXEC_PREFIX`).
  - **Server-enforced isolated C Action Cache (Decision D4):**
    - Coordinator stores C-object cache entries in a **dedicated SQLite table (`c_action_cache`)**, completely separate from Rust `action_cache`, accessed exclusively via dedicated `GetCObjectResult` / `PutCObjectResult` RPCs on `ExecutionService` (automatically covered by M8e's Coordinator auth interceptor; Rust `GetActionResult` never reads `c_action_cache`, and `PutCObjectResult` can never touch `action_cache`).
    - On `PutCObjectResult`, Coordinator validates: single non-executable `.o` output digest verified present in CAS with exact byte length, `size_bytes <= max_cached_c_object_bytes` (default `64 MiB`, covering `~33 MiB` debug `sqlite3.o`), bounded `stdout`/`stderr` cap (`64 KiB`), and gated by Coordinator config `allow_client_c_cache_writes` (default `true`; set `false` on untrusted multi-tenant clusters so only M8c-2 workers write C AC entries).
- **M8c-2 — Remote Cold Execution of Preprocessed C/C++ Translation Units:**
  - Workers optionally advertise installed C/C++ compiler identities (same `compiler_identity` tuple) on `WorkerRegister`.
  - On an M8c-1 cache miss when a matching Linux worker has free slots, the client uploads the already-generated self-contained preprocessed `.i`/`.ii` blob (with `#line` markers preserved!) and dispatches a `CCompileJob` (`<compiler> -x cpp-output -c` / `-x c++-cpp-output -c`) to the worker; the worker uploads the verified `.o` to CAS and Coordinator populates `c_action_cache` directly — distributing cold `zstd-sys` / `ring` / `libsqlite3-sys` C compilation across the cluster with zero header-tree syncing.

### 3.4 Cold-Start M7e Bitcode Sharding Heuristic & Nightly `-Z threads` Parallel Frontend (M8d)
- **Explicit cold-start bitcode sharding contract:**
  - Add two additive, **non-keyed** fields on `ExecuteRequest`: `source_bytes: u64` (sum of raw source file bytes in the crate's source tree) and `is_workspace_crate: bool` (true when the crate's source root is inside the local Cargo workspace rather than `~/.cargo/registry/src`).
  - When `estimated_duration_ms == 0` (cold client with no `crate_times.json` entry), `>= 2` eligible bitcode-sharding workers are online, and the request satisfies all existing M7e bitcode eligibility rules (including `opt-level` in `{"1", "2", "3", "s", "z"}`, non-LTO, `cgu > 1`), Coordinator treats the crate as cold-shard-eligible if either:
    1. `is_workspace_crate && source_bytes >= cold_shard_min_workspace_source_bytes` (default `64 KiB`), or
    2. `source_bytes >= cold_shard_min_registry_source_bytes` (default `512 KiB`, catching heavy registry crates such as `tokio`, `rustls`, `syn`, `regex-automata` on run #1 while keeping small leaf crates unsharded).
  - Once `crate_times.json` has a real sample (`estimated_duration_ms > 0`), measured duration always takes precedence over the heuristic.
- **Opt-in nightly parallel frontend (`-Z threads=N`):**
  - Workers probe and advertise per-toolchain `parallel_frontend_supported` on nightly toolchains.
  - Client/Coordinator config: `parallel_frontend_threads` (default `0` = disabled; valid range `0` or `2..=8`). User-supplied `-Z threads` in `RUSTFLAGS` remains `local_only` per existing classifier rules.
  - **Non-keyed AC semantics:** Coordinator-injected `-Z threads=N` is **non-keyed** (sharing `action_key` / `bitcode_action_key` with single-threaded builds).
  - **Slot-budgeted oversubscription guard:** Coordinator injects `parallel_frontend_threads = k` via an additive field on `AssignJob` (without mutating `ExecuteRequest.normalized_args`) on Shard 0 (for M7e jobs) or heavy single-worker nightly crates **only** when the selected worker has spare slots (`free_slots >= 2`), clamping `k = min(parallel_frontend_threads, free_slots)` and holding those `k` reserved slots against `worker_active_load` for the job's duration (optionally releasing `k - 1` slots and waking `wait_queue` once `JobPipelinedMetadata` or the first `BitcodeCguEmit` signals frontend completion), preventing `N×` CPU/RSS oversubscription during wide waves.
  - **Safe ICE (`exit_code == 101`) retry boundary:** If a `-Z threads`-injected job exits with `exit_code == 101` **and** no `PipelinedMetadata` has been forwarded to the client for that invocation:
    - On a single-worker job: Coordinator transparently retries once without `-Z threads`.
    - On a bitcode Shard 0 job: Coordinator cleanly cancels any pending bitcode CGU tasks for that parent and triggers `FallbackUnsharded` without `-Z threads`.
    - If `PipelinedMetadata` was already emitted before exit `101`, return the failure without retrying (preserving Cargo pipelining consistency).

### 3.5 Native gRPC TLS & Bearer-Token Auth for Direct Cloud WAN (M8e — Optional)
- **Eliminating SSH tunnel TCP-over-TCP:**
  - Coordinator supports optional `--tls-cert <pem> --tls-key <pem>` and `--auth-token-file <path>` (`0600`), using `tonic`'s Rustls TLS (reusing the `rustls` crypto provider already pulled in by `reqwest`) plus a constant-time `authorization: Bearer <token>` metadata interceptor on Coordinator gRPC services (`ExecutionService`, `CasService`, `WorkerService`).
  - Client and workers accept `https://` coordinator URLs, optional `--tls-ca-cert <pem>` (for self-signed certs on ephemeral cloud VMs), and `--auth-token-file <path>` (or `MANY_RUSTS_AUTH_TOKEN`, which `many-rusts cargo` **explicitly strips from the `cargo` child environment** after forwarding to the daemon so untrusted `build.rs` scripts and proc-macros cannot read the cluster secret).
  - **Security & compatibility invariants:**
    1. **Strict separation from M7c-3 direct LAN HMAC auth:** Cluster bearer tokens are attached **only** to Coordinator channels, never to `DirectCasPool` worker connections (which continue using per-session HMAC bearer tokens).
    2. **No plaintext downgrade of direct fetch:** When Coordinator uses `https://`, clients reject `http://` `DirectBlobHint`s (falling back cleanly to Coordinator TLS download unless the worker advertises an `https://` direct CAS endpoint).
    3. **Fail-closed token-over-HTTP:** Clients and workers refuse to send a configured bearer token over plaintext `http://` unless an explicit opt-in debug override is set.
    4. **Transport-aware channel cache:** Daemon channel pools key entries by `(coordinator_url, tls_config_fingerprint)` across all gRPC endpoint construction sites via a shared transport-builder module.
  - Plaintext `http://` on trusted LAN / Tailscale / WireGuard remains fully supported with zero extra setup.

### 3.6 Async Fire-and-Forget C-Cache Uploads, 3-Tier Upload Priority & `CARGO_BIN_EXE_*` Forwarding (M8f)
Post-M8 WAN benchmarking on GCP `c4d-highcpu-48` exposed three remaining client-side bottlenecks that are orthogonal to M8e:
- **Synchronous `PutCObject` blocking cold builds over WAN:** On cold builds of C-heavy crates (`libsqlite3-sys`, `zstd-sys`, `ring`), `many-rusts-cc` blocked synchronously on `dc.put_c_object(...)` (`FindMissingBlobs` + `UploadBlob` + `PutCObjectResult`) after local C compilation finished — adding `+33.88s` to Cold WAN `many-rusts --release` (`63.73s → 97.61s`) and stalling Cargo's `build.rs` dependency graph while `.o` files waited on WAN uplink.
  - **Fix:** Add `client.async_c_cache_puts` (default `true`, env `MANY_RUSTS_CLIENT_ASYNC_C_CACHE_PUTS`). When enabled, the daemon snapshots the `.o` file inside `staging_dir` via `std::fs::copy` (kernel `copy_file_range` / CoW reflink on Btrfs/XFS, completely isolated from subsequent in-place `O_TRUNC` overwrites or unlinks, guarded by `UnlinkOnDrop` and `STAGING_FILE_PREFIX` orphan sweeping), bounds queued writes (`128` max, fail-open if saturated), immediately acknowledges `CObjectStored { stored: true }`, and performs hashing + CAS upload + `PutCObjectResult` asynchronously in the background under Tier 2 upload priority. `DaemonRequest::Shutdown` and daemon exit drain in-flight background puts (bounded by a 5s timeout) before releasing session leases, and daemon idle shutdown / session-lease renewal account for active background puts.
- **Flat upload semaphore contention & arbitrary upload order:** `DaemonState.upload_sem` (`16` permits) previously treated foreground Rust crate inputs, `PrewarmSysroot`, and `PutCObject` uploads equally, and uploaded blobs in unordered hash order within each wave.
  - **Fix:** Introduce a 3-tier `UploadScheduler` in `src/client/daemon.rs` (`Tier 0: Foreground` rustc inputs > `Tier 1: Prewarm` base sysroot > `Tier 2: BackgroundCacheWrite` C objects, with Tier 2 capped at `2` concurrent permits so background cache writes can never saturate the 16-slot uplink) and sort missing blobs ascending by estimated byte size within each `upload_missing_blobs_from_paths` call (dispatching small batches before >8 MiB streaming uploads) so small/blocking crates finish uploading first.
- **Integration-test `CARGO_BIN_EXE_*` stripping:** `cargo test --no-run` sets `CARGO_BIN_EXE_<bin>` and `CARGO_TARGET_TMPDIR` when compiling `tests/*.rs`. Because `src/client/env.rs` did not allowlist those variables, remote workers hit `compile_error!("environment variable CARGO_BIN_EXE_... not defined at compile time")` and fell back to local compilation (forcing BwoB stub hydration for every integration test).
  - **Fix:** Allowlist `CARGO_BIN_EXE_*` and `CARGO_TARGET_TMPDIR` verbatim (un-normalized, not in `is_path_cargo_env`) on demand when referenced by the test crate's sources. Remote `rustc` embeds the exact client target binary path (which is where the compiled test binary runs locally), and distinct client target paths hash to distinct `action_key`s, keeping Action Cache 100% sound while preserving cross-target-dir Warm AC hits for integration tests that do not reference them.

### 3.7 Zero-Config Compile-Time Env Auto-Discovery, Self-Learning `# env-dep:` Retry & WAN TLS Connect Timeout (M8g)
To prevent unexpected local fallbacks across diverse real-world Rust repositories without ever leaking developer secrets or polluting Action Cache keys with shell noise, `many-rusts` layers four complementary env discovery mechanisms (gated by `client.auto_env_discovery`, default `true`) plus a secret/host-noise guard:
- **Hard-deny & Secret/Host-noise guard (`src/client/env.rs`):**
  - `is_hard_denied_env`: never forwarded even via `client.forward_env` (`CARGO_MAKEFLAGS`, `MAKEFLAGS`, `MFLAGS`, `LD_LIBRARY_PATH`, `MANY_RUSTS_AUTH_TOKEN`).
  - `is_secret_env`: credential patterns (`*_SECRET*`, `*_TOKEN*`, `*_PASSWORD*`, `*_PASSWD*`, `*_PRIVATE_KEY*`, `*_API_KEY*`, `*_CREDENTIAL*`, `*_AUTH*`, `AWS_*`, `GCP_*`, `AZURE_*`, `GOOGLE_APPLICATION_CREDENTIALS`, `DATABASE_URL`, `SSH_*`, `GPG_*`, excluding Cargo's `CARGO_BIN_EXE_*` / `CARGO_TARGET_TMPDIR`). Blocked from all automatic forwarding layers; if a crate requests one, `many-rusts` emits a warning directing the user to opt in explicitly via `client.forward_env` (or compile locally).
  - `is_host_noise_env`: volatile host/session variables (`PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `PWD`, `OLDPWD`, `SHLVL`, `TMPDIR`, `TEMP`, `TMP`, `XDG_*`, `DBUS_*`, `DISPLAY`, `WAYLAND_DISPLAY`, `LANG`, `LC_*`, `RUSTUP_HOME`, `CARGO_HOME`, `CARGO`, `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `LD_*`, `DYLD_*`, `TMUX*`, `VSCODE_*`, `KITTY_*`, `ANTIGRAVITY_*`). Blocked from automatic forwarding so machine-specific vars never bust cross-machine Action Cache sharing.
- **Layer 1 — Project `.cargo/config.toml` `[env]` auto-discovery:** Walk ancestor directories from `manifest_dir` (strictly skipping `$CARGO_HOME` and `$HOME/.cargo` so user-global credentials are never read), parsing `.cargo/config.toml` (falling back to `.cargo/config`) `[env]` tables and forwarding declared keys that are present in `client_env` and pass the secret/noise guard (normalizing path values when the `[env]` entry specifies `relative = true` and falls under `manifest_dir`/`out_dir`).
- **Layer 2 — Fast `.rs` byte-scanner for `env!("...")` / `option_env!("...")`:** Generalize M8f's on-demand scanner into a single comment-aware byte scanner over the crate's `.rs` files (entry `input_rs`, `tests/<subdir>/**/*.rs` when `input_rs` is directly under `tests/` so sibling `tests/*.rs` never cross-pollute, and `manifest_dir/src/**/*.rs` for non-test crates or shared crate macros, bounded to `128` files / `4 MiB`), extracting literal keys from `env!(...)` and `option_env!(...)` (including `std::`/`core::` prefixes, raw string literals, and `CARGO_BIN_EXE_` prefix fallback) so ~95%+ of compile-time env lookups succeed on attempt #1 with zero wasted RTT.
- **Layer 3 — Self-learning `# env-dep:` / compile-error retry + daemon persistence (`learned_env.json`):** When a remote compile fails during macro expansion with `` `KEY` not defined `` or triggers `EnvDepMismatch` on `# env-dep:KEY` (e.g., macro-generated `env!(concat!(...))` or `option_env!(...)`), extract learnable keys present in `client_env`, persist them per crate in the daemon's `LearnedEnvStore` (`<data_dir>/client/learned_env.json`, flushed alongside `crate_times.json`), and retry remotely (up to `2` reactive env retries per invocation while `pipelined_emitted.is_none()`, requiring strictly new keys each retry). Future builds load learned keys before attempt #1.
- **Layer 4 — Proc-macro-gated ecosystem allowlist:** Forward well-known non-secret proc-macro env vars only when the corresponding proc-macro crate appears in `classified.direct_externs` (`sqlx_macros` / `sqlx_macros_core` → `SQLX_OFFLINE`, `SQLX_OFFLINE_DIR`; `askama_derive` → `ASKAMA_CONFIG`; `rust_embed_impl` → `RUST_EMBED_DEBUG_ASSERTIONS`; `diesel_derives` → `DIESEL_CONFIG_FILE`; `leptos_macro` → `LEPTOS_OUTPUT_NAME`, `LEPTOS_SITE_ROOT`, `LEPTOS_SITE_PKG_DIR`, `LEPTOS_SITE_ADDR`, `LEPTOS_ENV`).
- **WAN TLS Connect Timeout:** Use a `10s` connect/TLS-handshake timeout for `https://` Coordinator URLs (keeping `2s` for LAN `http://`), eliminating transient CAS pool connect timeouts during saturated WAN uplinks observed in live GCP `bat_cold` runs.

---

## 4. Decisions & Trade-Offs

| ID | Decision | Alternatives Rejected | Why |
|---|---|---|---|
| **D1** | **Cache `ClientVirtualSysroot` binaries only (size-capped, default `128 MiB`), passing the cap to M8b workers so oversized binaries keep M7c-2 overlapped upload and pre-M8b workers stay compatible** | (a) Cache all remote-linked binaries; (b) Keep all binaries uncached; (c) Drop M7c-2 overlapped upload for oversized binaries | `ClientVirtualSysroot` hashes the client's exact ELF stub sysroot into `action_key` (ABI-sound); `WorkerNativeLibc` depends on worker host `/usr/lib`. Passing the size cap in `AssignJob` (gated on a worker capability flag) preserves M7c-2 cut-through upload for giant binaries (`452 MiB` `cetra`) and prevents mixed-version breakage while giving `rg`/`bat`/`many_rusts` 50–89% Warm AC speedups. |
| **D2** | **Single-token `argv[0]` shims (`many-rusts-cc`/`cxx`) scoped to `HOST_CC` / `CC_<host_triple>` rather than `CC="many-rusts cc gcc"`** | (a) Two-token `CC="wrapper gcc"`; (b) Global `CC` override; (c) Sandboxing arbitrary `build.rs` binaries | Multi-token `$CC` breaks `cmake-rs`/`configure`/`make` scripts that `execvp` `$CC`; global `CC` breaks cross-target `--target` auto-discovery. Single-token host-scoped shims work with `cc-rs` and non-`cc-rs` tools alike without clobbering user `CC` or cross-compilers. |
| **D3** | **Split `many-rusts-cc` into M8c-1 (local `-E` + isolated Coordinator C AC) and M8c-2 (remote `.i → .o` execution), excluding `.S` assembly** | (a) Build remote C execution and caching together; (b) Strip `#line` with `-E -P`; (c) Cache `.S` assembly | M8c-1 delivers the full Warm AC win (`29s → <1s`) on Linux and macOS with zero worker C-toolchain coupling. Preserving `#line` markers keeps DWARF debuginfo and M8c-2 compatibility intact, `-Wdate-time` catches `__DATE__`/`__TIME__` before expansion, and excluding `.S` avoids missed `.include`/`.incbin` dependencies. |
| **D4** | **Server-enforced isolated `c_action_cache` table + dedicated RPCs (never sharing Rust `action_cache`)** | Let clients write into Rust `action_cache` with a client-chosen key | Enforces a hard server-side trust boundary: a buggy or compromised client can never poison Rust `many-rusts-action-key-v2` entries, and multi-tenant coordinators can disable client writes (`allow_client_c_cache_writes = false`) independently of M8c-2 worker writes. |
| **D5** | **Single additive `PrepareAction` unary RPC (AC first; miss → `find_missing` + `crates.io` + pin) rather than concurrent `GetActionResult` + `FindMissingBlobs`** | Fire `GetActionResult` and `FindMissingBlobs` concurrently from client | Firing both concurrently triggers wasted `crates.io` HTTP downloads and burns session-lease pin quota on Warm AC hits. Server-side short-circuiting achieves 1 RTT on cold misses with zero wasted work on Warm AC hits and clean `ac_lookup_ms` / `find_missing_ms` accounting. |
| **D6** | **Async session-pinned base `ClientVirtualSysroot` pre-upload triggered on BwoB build start** | Synchronously block `many-rusts cargo` startup or upload lazily at final `bin` link | Blocking startup penalizes `cargo check`; lazy upload stalls `rg` cold by `4.4s`. Session-pinned background pre-upload costs `0ms` on `cargo check` and guarantees the base sysroot is resident and un-evicted before final `bin` linking. |
| **D7** | **Explicit non-keyed `source_bytes` / `is_workspace_crate` hints for cold M7e sharding + slot-budgeted opt-in nightly `-Z threads` with safe pre-pipelining ICE retry** | Infer size from `crates_io_hints` or enable `-Z threads` unconditionally without slot reservation | `crates_io_hints` is absent in non-bundle/offline modes; unbudgeted `-Z threads` oversubscribes workers `N×`; retrying after `PipelinedMetadata` corrupts Cargo pipelining. |
| **D8** | **Native gRPC Rustls TLS + stripped token-file auth (M8e) with no-downgrade direct-fetch guard rather than custom QUIC** | Rewrite transport on `quinn`/HTTP3 or expose `MANY_RUSTS_AUTH_TOKEN` to `build.rs` | `tonic` Rustls reuses existing `rustls` deps, removes SSH's TCP-over-TCP single-window bottleneck, and protects cluster secrets from untrusted `build.rs` scripts and plaintext direct-fetch downgrades. |
| **D9** | **`std::fs::copy` snapshot + async fire-and-forget `PutCObject` with 3-tier upload priority & verbatim `CARGO_BIN_EXE_*` forwarding (M8f)** | (a) Synchronous `PutCObject`; (b) Hard-link or live-path background `PutCObject`; (c) Canonicalizing `CARGO_BIN_EXE_*` | Sync `PutCObject` regressed Cold WAN by `+33.88s`; hard-links share an inode so a subsequent `cc -c -o` (`O_TRUNC`) mutates the snapshot in place; `std::fs::copy` uses kernel `copy_file_range` (CoW reflink where supported) with full overwrite/unlink isolation; canonicalizing `CARGO_BIN_EXE_*` would break compiled test binaries that invoke the client's local path. |
| **D10** | **4-layer compile-time env auto-discovery (`.cargo/config.toml` `[env]` + comment-aware `.rs` byte scan + `# env-dep:`/compile-error self-learning + proc-macro-gated allowlist) behind a secret/host-noise guard (M8g)** | (a) Forwarding full client shell env; (b) Full `syn` AST parsing; (c) Manual `forward_env` only | Full shell env leaks credentials, breaks cross-machine Action Cache sharing, and sends broken host paths; `syn` AST parsing is 20–50× slower and still misses macro-generated keys; manual `forward_env` only breaks zero-config onboarding. The 4-layer stack handles ~99.9% of Rust repos in `< 1ms` while keeping Action Cache 100% sound and credentials strictly opt-in. |

---

## 5. User Decisions (Resolved)

1. **M8b (`ClientVirtualSysroot` binary caching) default & size cap:** **Default `true` with `128 MiB` coordinator cap** (`rg`, `bat`, `many-rusts` cached; `452 MiB` debug `cetra` automatically retains M7c-2 live upload and is not persisted in AC).
2. **M8c scope (`many-rusts-cc` C/C++ acceleration):** **Build M8c-1 (Warm AC C/C++ cache) first**, then measure before deciding on M8c-2 (cold remote C/C++ execution).
3. **M8e (Native TLS + bearer token):** **Approved for immediate implementation** after post-M8 GCP WAN benchmarks showed SSH tunnel TCP-over-TCP bufferbloat accounting for `84.7%` of `uv` WAN Warm AC time.
4. **M8f (Async `PutCObject`, 3-tier upload priority & `CARGO_BIN_EXE_*`):** **Approved for immediate implementation** alongside M8e to remove the `+33.88s` Cold WAN C-cache regression and enable remote `cargo test --no-run` integration tests.
5. **Milestone execution order:** **M8b → M8d → M8a → M8c-1 → M8f → M8e → M8g** (all completed).

---

## 6. Milestones (Ordered)

Each milestone is sized to one cohesive 3–6 phase implementation plan:

1. **M8b — Sound, Size-Bounded Action Cache for `ClientVirtualSysroot` Binaries** *(completed)*
   - *Delivers:* Configurable `client.cache_linked_binaries` (default `true`, both daemon and non-daemon direct paths) and `coordinator.max_cached_binary_bytes` (default `128 MiB`), `supports_conditional_overlapped_upload` worker capability + `AssignJob` size cap preserving M7c-2 overlapped upload for oversized binaries and full pre-M8b worker compatibility, lookup-side size-cap enforcement across `GetActionResult`/`Execute` (and later `PrepareAction`) via an explicit `is_linked_binary` discriminator, and `compute_bitcode_sharded_action_key` support for M7e-2 sharded binaries.
   - *Depends on:* M7 (`dedcdd9`).
   - *Leaves out:* `WorkerNativeLibc` binary caching, delta binary downloads.

2. **M8c-1 — `many-rusts-cc` Preprocessed C/C++ Action Cache for `build.rs` (`cc-rs`)** *(completed)*
   - *Delivers:* Dedicated C-wrapper module with single-token `argv[0]` shims (`many-rusts-cc`, `many-rusts-cxx`) injected via host-scoped `HOST_CC`/`CC_<host_triple>` (opt-outtable, cross-compile safe, never clobbering user `CC`/`CXX` or acquiring Rust jobserver permits); strict C/C++ classifier (excluding `.S`/`.s` assembly); `-E -Wdate-time` preprocessing with `#line` path normalization, local `-MD -MF` depfile generation (`-MT <obj>`), and post-`-E` env/compiler-identity hashing; server-enforced isolated `c_action_cache` SQLite table + dedicated size-capped (`64 MiB`) verified RPCs (`allow_client_c_cache_writes` toggle); E2E tests on real `cc-rs` builds.
   - *Depends on:* M7 (`dedcdd9`).
   - *Leaves out:* Remote execution of C/C++ compilation on cold misses (M8c-2), assembly `.S` caching, MSVC `cl.exe`.

3. **M8a — WAN Latency Collapse, Async Sysroot Pre-Upload & Timeout Defaults** *(completed)*
   - *Delivers:* Session-pinned background base `ClientVirtualSysroot` synthesis & CAS pre-upload; 1-RTT server-short-circuited `PrepareAction` RPC (with legacy fallback, honoring M8b's `is_linked_binary` cap check); non-overlapping `ac_lookup_ms` trace field (`#[serde(default)]`) in `MANY_RUSTS_TRACE_FILE` & `bench_diagnose.py`; Client↔Coordinator RTT EWMA + WAN-adaptive download zstd level hint with level-aware `HotChunkCache`; `worker.job_timeout_secs` default raised from `300s → 600s`.
   - *Depends on:* M8b (for `PrepareAction` binary-cap integration).
   - *Leaves out:* C/C++ compilation caching (M8c), cold-start sharding / `-Z threads` (M8d), TLS transport (M8e).

4. **M8d — Cold-Start M7e Bitcode Sharding Heuristic & Nightly `-Z threads` Parallel Frontend** *(completed)*
   - *Delivers:* Explicit non-keyed `source_bytes` & `is_workspace_crate` fields on `ExecuteRequest` driving cold-start M7e bitcode sharding across all M7e-eligible `opt-level`s (`1/2/3/s/z`) when `>= 2` bitcode workers are online; worker nightly `parallel_frontend_supported` capability; opt-in non-keyed `-Z threads=N` injection via `AssignJob` with slot-budgeted oversubscription guard and safe pre-pipelining `exit_code == 101` retry / `FallbackUnsharded`; E2E tests.
   - *Depends on:* M7e-2 (`dedcdd9`).
   - *Leaves out:* Stable `rustc` parallel frontend, `cgu=1`/fat-LTO sharding.

5. **M8f — Async Fire-and-Forget C-Cache Uploads, 3-Tier Upload Priority & `CARGO_BIN_EXE_*` Support** *(completed)*
   - *Delivers:* On-demand verbatim allowlisting of `CARGO_BIN_EXE_*` and `CARGO_TARGET_TMPDIR` for remote `cargo test --no-run` integration tests; 3-tier daemon upload priority scheduler (`Foreground > Prewarm > BackgroundCacheWrite`) with smallest-first ordering inside each upload wave; `std::fs::copy`-snapshotted async fire-and-forget `PutCObject` (default enabled via `client.async_c_cache_puts`) with bounded queue, idle-timeout & lease-renewal protection, and `Shutdown` drain; E2E tests.
   - *Depends on:* M8c-1 (`fcfaf57`).
   - *Leaves out:* Cargo dependency-graph critical-path scheduling across independent `rustc` processes, remote C execution (M8c-2).

6. **M8e — Native gRPC TLS & Bearer-Token Auth for Direct Cloud WAN** *(completed)*
   - *Delivers:* Shared transport-builder module with optional Rustls TLS + constant-time bearer-token auth on Coordinator gRPC services (`https://`, custom CA cert, `0600` token file, `MANY_RUSTS_AUTH_TOKEN` stripped from `cargo` child env), strict separation from M7c-3 direct LAN HMAC tokens, no plaintext downgrade of `DirectBlobHint`s over `https://`, fail-closed token-over-HTTP guard, transport-scoped default daemon sockets, and transport-aware daemon channel pool keys.
   - *Depends on:* M8a, M8f.
   - *Leaves out:* Full mTLS client-certificate rotation, OIDC/SSO identity providers, QUIC/HTTP3 transport.

7. **M8g — Zero-Config Compile-Time Env Auto-Discovery, Self-Learning Retry & WAN TLS Connect Timeout** *(completed)*
   - *Delivers:* 4-layer compile-time env auto-discovery (`client.auto_env_discovery`, default `true`) combining project `.cargo/config.toml` `[env]` parsing (skipping `$CARGO_HOME`/`$HOME/.cargo`), comment-aware `.rs` byte-scanning for `env!("...")`/`option_env!("...")`, persistent daemon `LearnedEnvStore` (`learned_env.json`) with reactive remote retry on `# env-dep:` mismatch or macro-expansion missing-env errors, and proc-macro-gated ecosystem allowlist (`sqlx`, `askama`, `rust-embed`, `diesel`, `leptos`), all guarded by a secret & host-noise denylist with opt-in warnings; plus `10s` connect/TLS timeout for `https://` Coordinator URLs.
   - *Depends on:* M8e, M8f (`e3e6898`).
   - *Leaves out:* Automatic forwarding of secret-named env vars without explicit `client.forward_env`, arbitrary custom proc-macro `std::env::var` static analysis.

8. **M8c-2 — Remote Cold Execution of Preprocessed C/C++ Translation Units** *(deferred)*
   - *Delivers:* Worker C/C++ compiler capability discovery (matching `compiler_identity` tuple), remote execution of self-contained preprocessed `.i`/`.ii` translation units on matching Linux workers on M8c-1 cache misses, and worker-produced `c_action_cache` entries.
   - *Depends on:* M8c-1.
   - *Leaves out:* Cross-arch C compilation, Windows/macOS remote C workers.
