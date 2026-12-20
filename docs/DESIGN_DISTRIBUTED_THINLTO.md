# Design Doc: Distributed & Cloud-Cached ThinLTO (with Transparent `-C lto=thin` Translation)

## 1. Problem & Motivation

On large Rust workspaces using release ThinLTO (`reth`, `meilisearch`, `fuel-core`, `databend`, etc.), `shardc` already distributes dependency compilation and CGU bitcode sharding across hundreds of worker cores, but the final binary's ThinLTO phase still runs on a **single worker** (e.g., 48 cores) and starts **cold from scratch** on every PR edit because remote workers are stateless.

A large release binary typically contains **1,000–5,000+ ThinLTO modules** (one per CGU across all LTO-participating crates). On a 1-line PR edit in clean CI (empty `./target`), single-worker ThinLTO still takes ~45–90s because it re-optimizes hundreds or thousands of unchanged LLVM bitcode modules that were already compiled identically on `main`.

Meanwhile, toolchain-bundled `rust-lld` in LLVM 22+ (covering all pre-baked Rust 1.95–1.103+ toolchains) includes built-in **Distributed ThinLTO (DTLTO)** via `--thinlto-distributor`, which performs the fast serial ThinLink (~1–3s), emits a structured JSON manifest of independent ThinLTO backend compilation jobs, delegates backend execution to an external distributor, and completes the native final link in a single linker invocation.

This design combines:
1. **Distributed + Cloud-Cached ThinLTO** using toolchain-bundled `rust-lld --thinlto-distributor` across all cluster workers with a tenant-scoped Cloud ThinLTO Object Cache, and
2. **Zero-config transparent `-C lto=thin` → `-C linker-plugin-lto` translation** applied strictly at execution time on the final remote binary link (leaving all dependency `.rlib` compilations completely untouched), unlocking Distributed + Cloud-Cached ThinLTO for standard Cargo release profiles with zero `Cargo.toml` changes and zero local-fallback risk.

---

## 2. Goals & Non-Goals

### Goals
- **Cluster-wide ThinLTO parallelism:** Fan out the 100–5,000+ ThinLTO backend codegen modules of a single binary link across the entire worker fleet (e.g., 484 cores) via a deadlock-free queued coordinator scheduler instead of a single worker (48 cores).
- **Cloud-cached ThinLTO across clean CI runs:** Content-address and cache each ThinLTO backend `.o` output in Coordinator CAS + a dedicated tenant-scoped ThinLTO Object Cache so PR edits on ephemeral runners (empty `./target`) reuse ~90–95% of unchanged ThinLTO objects without uploading hit inputs.
- **First-class explicit `-C linker-plugin-lto` remote linking:** Allow Linux binaries explicitly built with `-C linker-plugin-lto` + `rust-lld` (e.g., Databend PR #21529) to link remotely under `ClientVirtualSysroot` with thin `./target` and final-binary Action Caching.
- **Transparent acceleration for standard `-C lto=thin` binaries:** Automatically run Distributed + Cloud-Cached ThinLTO for unmodified Linux `[profile.release] lto = "thin"` binaries without altering any `.rlib` compilation, without fragmenting the shared crates.io Action Cache, and without risking broken local fallback links.
- **Deterministic cross-build cache keys:** Guarantee that `.thinlto.bc` summary indexes generated during ThinLink contain deterministic content-addressed module paths (`/__shardc__/dtlto/<blake3>.bc`) so identical modules hit Cloud cache across builds, CI runners, and workers.
- **Fail-closed safety & sandbox parity:** Enforce strict LLVM major-version + target-arch matching, host-enforced sandbox trust boundaries (`linux-ns` and `kvm-microvm`), CAS provenance verification, bounded memory/CPU/size limits, and automatic clean fallback to single-worker `rust-lld` ThinLTO or standard worker-side `-C lto=thin` on any error or unsupported condition.

### Non-Goals (v1)
- **Fat LTO (`-C lto=fat` / `-C lto=yes`):** Whole-program single-module optimization cannot be sharded across workers.
- **macOS (`ld64.lld`) and Windows MSVC (`lld-link`) Distributed ThinLTO:** v1 targets Linux ELF (`ClientVirtualSysroot` with toolchain-bundled `rust-lld`); Darwin and MSVC retain existing single-worker behavior until follow-up work.
- **Modifying dependency `.rlib` compilations:** We explicitly do not rewrite dependency crates to `-C linker-plugin-lto` or emit bitcode-only `.rlib`s into `./target`.
- **Transparent translation for `cdylib`, `staticlib`, `dylib`, or `proc-macro`:** Transparent `-C lto=thin` → `-C linker-plugin-lto` translation in v1 applies strictly to Linux `bin` and `--test` targets.
- **Cross-tenant sharing of ThinLTO backend object caches:** ThinLTO object cache entries are strictly tenant-scoped in v1 because ThinLTO summary indexes encode cross-module imports that frequently reference private workspace symbols.
- **Unsandboxed (`none` sandbox mode) DTLTO:** Without mount-namespace isolation, canonical `/__shardc__/dtlto` staging paths cannot be mounted safely across concurrent jobs on a shared host; `none` mode still supports single-worker `-C linker-plugin-lto` via bundled `rust-lld`, and degrades cleanly from DTLTO to single-worker `rust-lld` ThinLTO.

---

## 3. Architecture

### 3.1 High-Level Data Flow

A Distributed ThinLTO link involves four cooperating components: the **Client**, the **Link Leader Worker**, the **Coordinator**, and **Peer Workers**.

```
Client
  │  Final binary link request (ClientVirtualSysroot, Linux ELF)
  │  • Explicit -C linker-plugin-lto, OR
  │  • Eligible -C lto=thin (original args kept intact; explicit thinlto_mode field set)
  ▼
Coordinator
  │  Routes link job to a DTLTO-capable Link Leader worker (bundled rust-lld + --thinlto-distributor)
  ▼
Link Leader Worker (trusted host executor + sandboxed rustc/rust-lld)
  │  1. If transparent lto=thin: host executor strips all -C lto[=...] / -C linker-plugin-lto[=...]
  │     flags and appends -C linker-plugin-lto (rustc emits bitcode quickly without in-process ThinLTO)
  │  2. Linker driver parses .rlib archives in pure Rust (excluding compiler_builtins /
  │     profiler_builtins), stages bitcode members into disk-backed /__shardc__/dtlto/<blake3>.bc,
  │     preserves --whole-archive state, and replaces eligible .rlib args with staged members
  │  3. Spawns toolchain-bundled rust-lld --thinlto-distributor=<helper>
  │     └─► ThinLink (~1-3s, boosted CPU slots): computes global import graph, emits per-module
  │         .thinlto.bc indexes + JSON manifest, invokes distributor helper
  │  4. Distributor helper sends manifest over per-job IPC to trusted Host Worker Executor
  │     (Host Worker Executor validates all bounds, flags, and O_NOFOLLOW path confinement;
  │      Link Leader parks at 0 compute slots during peer wait so all cores/quotas stay free)
  │  5. PHASE 1 (Zero blob upload): Link Leader sends ThinLtoBatchSubmit (digests + metadata only)
  ▼
Coordinator (Queued ThinLTO Scheduler + Tenant ThinLTO Object Cache)
  │  6. Batch-checks Tenant ThinLTO Object Cache by canonical backend key:
  │       • Cache HIT (~90-95% on PR edit): verifies .o blob exists in CAS/S3, pins & authorizes
  │         .o digest for Link Leader, immediately returns ThinLtoJobResult
  │       • Cache MISS: pins any already-present inputs under the active DTLTO batch lease
  │         (scoped strictly to tenant_namespace + leader worker provenance), computes deduplicated
  │         missing input digests, and sends ThinLtoRequestBlobs
  │  7. PHASE 2 (Miss inputs only, dedicated ephemeral transient store): Link Leader uploads ONLY
  │     requested missing .bc/.thinlto.bc blobs into Coordinator's dedicated ephemeral DTLTO
  │     transient store (separate from persistent CAS, never spilled to S3, wiped on restart),
  │     then Coordinator enqueues miss tasks in a queued fair-share ThinLTO scheduler (eligible
  │     to use idle slots across all matching workers, including the parked Link Leader's slots)
  ▼
Peer Workers (across full cluster, e.g. 484 cores)
  │  8. Batch-authorized for deduplicated input digests; fetch missing .bc/.thinlto.bc from CAS
  │     (reusing worker-local CAS cache so shared hot imports are fetched at most once per worker)
  │  9. Hardlink task inputs into a single per-task staging dir; mount with ONE read-only bind
  │     at /__shardc__/dtlto inside a fresh bwrap+seccomp sandbox (or tenant Firecracker microVM)
  │ 10. Run version-matched clang-<major> from structured args + validated allowlist
  │ 11. Verify valid ELF relocatable object output, upload to CAS (or inline if small), report done
  ▼
Coordinator → Link Leader Worker
  │ 12. Coordinator verifies output provenance, records Tenant ThinLTO Object Cache entry
  │     (dedicated ThinLTO CAS/AC quota class), authorizes Link Leader for .o digest, streams result
  │ 13. Link Leader materializes all native .o outputs safely inside job dir (re-acquiring slot
  │     with priority for any retry-exhausted per-module host-sandboxed fallback), cleans up
  │     DTLTO intermediates outside final outputs, distributor exits 0
  │ 14. Coordinator drops batch pin lease and eagerly deletes unreferenced transient .bc inputs;
  │     Link Leader re-acquires link-boost CPU slots and rust-lld finishes fast native ELF link (~2-4s)
  │ 15. Existing final-binary Action Caching + thin-binary stubbing apply unchanged
```

### 3.2 Component Contracts

#### A. Client Classification, Normalization & Eligibility
- **Explicit `-C linker-plugin-lto`:**
  - Linux ELF `bin`, `--test`, and `cdylib` targets with boolean `-C linker-plugin-lto` become eligible for `ClientVirtualSysroot` remote linking (instead of local-only).
  - Strictly requires `ClientVirtualSysroot` on a worker advertising **toolchain-bundled `rust-lld`** (`supports_bundled_rust_lld`; never falls back to `WorkerNativeLibc`, host `/usr/bin/ld.lld`, `SelfContained`, Darwin, or MSVC; Coordinator validation rejects `-C linker-plugin-lto` links outside Linux `ClientVirtualSysroot`, and the worker fail-closes if its resolved `lld` binary does not reside inside `rustc_sysroot`).
  - Host-specific ThinLTO driver link-args commonly injected by repo wrappers are safely stripped during client normalization (while preserved intact on the original local fallback command):
    - `-B<rustc-sysroot>/.../gcc-ld` (including two-token `-B <path>`): when `-B` is present, the client lazily pre-probes `rustc`'s sysroot so **only** verified sysroot `gcc-ld` paths are stripped; arbitrary `-B` paths remain rejected.
    - `-Wl,--thinlto-jobs=*`, `-Wl,--thinlto-cache-dir=*`, `-Wl,--thinlto-cache-policy=*` (handling single-token, two-token, and comma-joined `-Wl,...` forms).
    - Versioned Clang driver names `-C linker=clang-<N>` (stripped identically to `-C linker=clang`).
- **Transparent `-C lto=thin` translation:**
  - Applied **only** when ALL of the following hold:
    - Target is Linux ELF `bin` or `--test` under `ClientVirtualSysroot` (never `WorkerNativeLibc`, `proc-macro`, `cdylib`, `staticlib`, `dylib`, or `rlib`).
    - Effective LTO mode (after last-flag-wins resolution) is strictly `-C lto=thin` (never `fat`, `yes`, or `off`) AND effective `-C linker-plugin-lto` is disabled (so an invalid user combination of both active `-C lto=thin` and active `-C linker-plugin-lto` is never silently masked).
    - No disqualifying flags: in addition to flags already globally rejected for remote linking (custom linker scripts `-T`, `-C llvm-args`, PGO `profile-generate`/`profile-use`, `-C save-temps`), transparent ThinLTO explicitly disqualifies `-C instrument-coverage` and `-Z codegen-backend=cranelift`. *(Note: Linux remote link normalization already rewrites `split-debuginfo=unpacked|packed` to `off` before execution, so post-normalization debuginfo is compatible.)*
    - Enabled by default once Milestone 4 lands (with a client config/env kill-switch to opt out for debugging) AND the cluster advertises DTLTO leader support (`supports_dtlto_leader`) plus at least one peer supporting `(llvm_major, target_triple)`.
  - **Single unambiguous ownership & Action Key separation:** The client keeps `-C lto=thin` untouched in the request's normalized compiler arguments and sets an explicit `thinlto_mode` field (hashed into the Action Key so DTLTO-produced binaries and standard single-worker ThinLTO binaries occupy distinct cache entries). At execution time on the Link Leader, transparent translation strips **all** `-C lto[=...]` and `-C linker-plugin-lto[=...]` arguments (before `--`, handling last-flag-wins combinations such as `-C lto=fat -C lto=thin`) and appends `-C linker-plugin-lto`. The client retains its untouched original invocation for any local fallback, so `-C linker-plugin-lto` never leaks into local execution or `./target` `.rlib`s.

#### B. Worker `.rlib` Unpacking & Content-Addressed Staging (Link Leader)
- **Why dependency `.rlib`s stay unmodified:**
  - Standard Cargo builds for `[profile.release] lto = "thin"` compile dependency `.rlib`s with default `-C embed-bitcode=yes` (normal native ELF `.rcgu.o` members containing a `.llvmbc` section with ThinLTO bitcode + summaries; `shardc`'s existing CGU bitcode sharding likewise embeds ThinLTO bitcode into `.llvmbc`).
  - Leaving `.rlib` compilations completely unchanged preserves 100% compatibility with local fallback (`ld`/`mold`/`cc`), `cargo test`, `rustdoc`, thin-target hydration, and the shared crates.io public Action Cache.
- **Pure-Rust archive unpacking contract:**
  - On the Link Leader worker, right before invoking `rust-lld --thinlto-distributor`, the linker driver inspects `.rlib` inputs (standard `!<arch>\n` archives parsed sequentially in pure Rust; GNU thin archives `!<thin>\n` are rejected fail-closed):
    - **Mandatory exclusions (never unpacked, passed as original archive):**
      - `libcompiler_builtins-*.rlib` and `libprofiler_builtins-*.rlib` (empirically verified: prebuilt Rust sysroot `.rlib`s including `libcompiler_builtins` carry `.llvmbc` sections, and feeding `compiler_builtins` into ThinLTO breaks post-ThinLink compiler-synthesized calls such as `memcpy`/`__muloti4`/`__rust_probestack`).
      - Native-only `.rlib`s containing zero bitcode members, and all non-`.rlib` `.a` archives.
    - **Member handling inside unpacked `.rlib`s:**
      - Skip all non-object metadata members (`lib.rmeta`, `lib.rmeta-link`, etc.).
      - Raw LLVM bitcode members (explicit `-C linker-plugin-lto` crates in M2b) → extract directly as standalone `.bc` files.
      - Native ELF `.o` members containing a non-empty `.llvmbc` section with valid LLVM bitcode magic (transparent `-C lto=thin` mode in M4) → extract the `.llvmbc` section bytes as standalone `.bc` files.
      - Native ELF `.o` members without `.llvmbc` (e.g., C/C++ objects inside `*-sys` crates, or `-C embed-bitcode=no` crates in selective-ThinLTO repos) → extract as standalone native `.o` files under a separate content-addressed path (`/__shardc__/dtlto/native/<blake3>[_<n>].o`) so duplicate member names inside `*-sys` archives never collide.
    - **`--whole-archive` correctness:** Track linker state flags `--whole-archive`, `--no-whole-archive`, `--push-state`, and `--pop-state` (including `-Wl,...` forms) across the linker command line:
      - When `--whole-archive` is **inactive**, replace the unpacked `.rlib` with `--start-lib <staged_members...> --end-lib` (preserving standard archive lazy-loading semantics without needing `llvm-ar` repacking).
      - When `--whole-archive` is **active**, emit `<staged_members...>` **directly without `--start-lib ... --end-lib`** (because LLD treats `--start-lib` as lazy even inside `--whole-archive`, which would otherwise silently drop `#[ctor]`, `inventory`, `linkme`, and `+whole-archive` objects).
  - Positional bitcode `.rcgu.o` files emitted by the final binary crate itself are staged into the same content-addressed directory.
- **Deterministic content-addressed staging & disk mount:**
  - Every staged bitcode file is written to a **disk-backed** per-job directory bind-mounted into the sandbox at `/__shardc__/dtlto` (never into bwrap's RAM root tmpfs, preventing 1–3 GiB cgroup OOMs), with canonical path `/__shardc__/dtlto/<blake3_hex>.bc` (plus deterministic `_<n>` suffix only if two distinct inputs in the same link have identical bytes).
  - Because `rust-lld` embeds input file paths into each `.thinlto.bc` `MODULE_PATH` table, content-addressed staging guarantees:
    1. Peer workers mounting imported `.bc` files at `/__shardc__/dtlto/<blake3_hex>.bc` resolve all ThinLTO imports natively with zero IR rewriting.
    2. Across clean CI builds and PR edits, unchanged modules whose imported summaries did not change produce byte-for-byte identical `.thinlto.bc` files, unlocking high Cloud ThinLTO Object Cache hit rates.

#### C. `rust-lld` DTLTO Protocol, Trust Boundary & Zero-Slot Parking Lifecycle
- **Linker invocation:** The Link Leader invokes **toolchain-bundled `rust-lld`** (verified to support `--thinlto-distributor`; never host `/usr/bin/ld.lld`) with `--thinlto-distributor=<helper>` and `--thinlto-remote-compiler=<canonical-clang-marker>`.
- **Host-enforced trust boundary:** Because `rustc`, the linker driver, `rust-lld`, and the distributor helper all execute *inside* the untrusted job sandbox, the helper is treated as an untrusted forwarder over the per-job IPC socket. The **trusted host Worker Executor** enforces every security invariant:
  - Hard caps on jobs per link, imports per job, total staged input bytes, and IPC frame size.
  - Strict `O_NOFOLLOW` confinement of every input read and every `.o` output write strictly inside `<job_dir>/dtlto` and `<job_dir>/emit`.
  - Strict validation of `common.args` and per-job arguments before submitting to the Coordinator (re-validated independently by Coordinator and Peer Worker).
- **Intermediate cleanup & `emit_dir` isolation:** DTLTO intermediates (`dist-file.json`, `.thinlto.bc`, `.native.o`, staged `.bc`/native `.o` files) are written inside `/__shardc__/dtlto` (or cleaned from `emit_dir` before final output collection and before any fallback retry) so they never pollute client outputs or trip `emit_dir` file/byte caps.
- **Deadlock-free Link Leader slot parking:**
  - During ThinLink (~1–3s), the Link Leader uses link-boost CPU slots.
  - The instant the Link Leader enters DTLTO wait (while `rust-lld` sleeps waiting for distributed ThinLTO tasks), it **parks at 0 compute slots**: releasing all extra slots *and* temporarily yielding its 1 resident compute slot across Coordinator tenant-concurrency tracking, Coordinator worker-load accounting, and the worker's local concurrency semaphore (while remaining tracked as a parked DTLTO leader bounded by a per-worker parked-leader count/memory cap).
  - Parking at 0 compute slots guarantees forward progress with **zero deadlock** even when a tenant's concurrency cap is 1 (or when `N` test binaries link concurrently on an `N`-core cluster), and frees 100% of the Link Leader's CPU cores to execute ThinLTO backend tasks.
  - When all ThinLTO tasks finish (or when a retry-exhausted module needs local compilation), the parked Link Leader re-acquires compute slot(s) with priority over queued tasks so active links complete promptly and free RAM, then runs the fast native ELF final link (~2–4s) with link-boost slots.

#### D. Coordinator Two-Phase Brokering, Transient CAS Lifecycle, Queued Scheduler & Cloud ThinLTO Object Cache
- **Two-phase handshake & tenant-scoped provenance (preserving multi-tenant RBAC):**
  - Workers are never granted access to tenant `FindMissingBlobs` (preventing cross-tenant existence oracles).
  - **Phase 1 (Zero input uploads):** Link Leader submits `ThinLtoBatchSubmit` containing only BLAKE3 digests and structured metadata for all ThinLTO jobs in the link.
  - **Cache lookup first:** Coordinator batch-checks the Tenant ThinLTO Object Cache:
    - For **Cache HITs**, Coordinator verifies the cached `.o` blob still exists in CAS/S3 (if evicted, deletes the stale row and treats it as a miss), pins & authorizes the `.o` digest for the Link Leader, and immediately returns `ThinLtoJobResult` — zero `.bc`/`.thinlto.bc` bytes are uploaded for cache hits!
    - For **Cache MISSes**, Coordinator checks input presence scoped strictly to `(tenant_namespace, leader_worker_token_id)` (preventing cross-tenant reuse of another tenant's recent worker upload), **immediately pins** any already-present digests onto an active **DTLTO batch pin lease** (eliminating concurrent-batch eager-deletion races), and replies with `ThinLtoRequestBlobs { missing_digests }`.
  - **Phase 2 (Dedicated ephemeral transient store for miss inputs):**
    - Link Leader uploads only the requested missing `.bc`/`.thinlto.bc` blobs via a **worker-authorized transient batch upload path** bound to the active DTLTO batch ID into a **dedicated ephemeral DTLTO transient store** (a separate directory/store isolated from persistent Coordinator CAS).
    - Transient blobs are pinned to the active DTLTO batch lease, bounded solely by a dedicated transient store byte cap, **never spilled to S3**, **never written to `cas_visibility`**, and **never counted against persistent CAS `total_bytes` or `cas_eviction_seq`** (so uploading 1–2 GiB of transient bitcode never evicts cached `.rlib`s or triggers client thin-target verification sweeps; if the transient cap would be exceeded, Coordinator fails the batch closed so the Link Leader falls back cleanly to single-worker `rust-lld` ThinLTO).
    - Batch-authorized peers download transient inputs transparently via existing CAS download RPCs (which check the transient store for authorized batch digests alongside persistent CAS).
    - On link completion or cancellation, Coordinator drops the batch pin lease and eagerly deletes every unpinned transient blob; on Coordinator startup, the ephemeral transient store directory is wiped cleanly so crashes never leave orphan bitcode.
- **Queued ThinLTO task scheduler:**
  - Unlike existing single-attempt non-blocking CGU bitcode dispatch, Coordinator places all miss tasks into a **queued fair-share ThinLTO scheduler**:
    - Buffers pending tasks and dispatches as worker slots become free, honoring tenant concurrency quotas and fair-share across concurrent builds.
    - Eligible to schedule onto idle slots of all matching workers, including the parked Link Leader's freed slots.
    - Cancels queued and in-flight tasks immediately if the Link Leader job cancels or disconnects.
    - Returns `compile_locally: true` **only** when a task exhausts peer retries or no compatible DTLTO worker exists in the cluster.
- **Cloud ThinLTO Object Cache key & dedicated CAS/AC quota class:**
  - Canonical BLAKE3 key over:
    - Domain separator + schema version (`shardc-dtlto-obj-v1`),
    - Tenant ID (strict tenant isolation in v1),
    - `rustc` LLVM major version (matching peer routing — ELF relocatable object ABI is compatible across `clang-<major>` point releases, preventing cache invalidation or lookup/routing mismatches during rolling AMI upgrades),
    - Target triple,
    - Canonicalized validated backend compiler flags (excluding input/index/output paths),
    - Primary module `.bc` BLAKE3 digest,
    - `.thinlto.bc` summary index BLAKE3 digest (deterministic via `/__shardc__/dtlto/<blake3>.bc`),
    - Sorted `(canonical_path, blake3_digest)` pairs for all imported `.bc` modules declared in the job's inputs.
  - **Dedicated ThinLTO CAS/AC quota & cleanup lifecycle:**
    - Cached ThinLTO `.o` outputs are tracked in a **dedicated per-tenant ThinLTO AC + CAS visibility quota class** with independent entry-count and byte accounting (excluded from standard crate AC caps and `max_private_cas_bytes`, while still participating in global cross-class `is_referenced` checks so neither quota class can delete a shared blob still referenced by the other), backed by existing local CAS + S3 tiering so a 2,000-module binary cannot evict crate `.rlib`s or crate AC entries.
    - When ThinLTO Object Cache LRU evicts entries (by entry count or byte cap), Coordinator reclaims unreferenced/unpinned `.o` blobs from **both** local CAS and S3 (mirroring existing linked-binary eviction reclamation).
    - `PurgeTenantCache` purges both the tenant's ThinLTO Object Cache entries and its dedicated ThinLTO CAS/S3 visibility class.
  - **Batch CAS authorization & provenance:** Coordinator authorizes the deduplicated batch digest set per participating peer worker via a refcounted batch lease (avoiding per-import × per-task mutex churn), and verifies peer output provenance before caching `.o` blobs or authorizing them to the Link Leader.

#### E. Worker Capabilities & Sandboxed Peer Execution (`clang-<major>`)
- **Capability probing & multi-tenant status aggregation:**
  - Per toolchain, workers distinguish two capabilities (both separate from existing `supports_sysroot_lld_linking`, which allows host `/usr/bin/ld.lld` fallback):
    1. **`supports_bundled_rust_lld`:** toolchain-bundled `rust-lld` exists inside `rustc_sysroot`. Gates explicit `-C linker-plugin-lto` remote linking across all sandbox modes (`none`, `linux-ns`, `kvm-microvm`) and Rust versions.
    2. **`supports_dtlto_leader`:** `supports_bundled_rust_lld` AND `rust-lld` supports `--thinlto-distributor` AND the worker runs in a DTLTO-capable mount-namespace sandbox (`linux-ns` in M2b–M4; `kvm-microvm` added in M5). Gates DTLTO brokering and transparent `-C lto=thin` eligibility.
  - Workers probe installed versioned `clang-<major>` binaries (pre-baked `clang-22` and `clang-23` from `apt.llvm.org`, matching all pre-baked Rust 1.95–1.103+ LLVM 22–23 toolchains) and advertise structured `(llvm_major, supported_targets)` backend entries.
  - All three capabilities are preserved through anonymized multi-tenant cluster status grouping so clients make accurate eligibility decisions.
- **Strict flag allowlisting (defense in depth):**
  - Peer Workers construct `-c -x ir /__shardc__/dtlto/<primary>.bc -fthinlto-index=/__shardc__/dtlto/<index>.thinlto.bc -o <out.o>` from structured task fields rather than accepting input/output paths in freeform flags.
  - Remaining backend flags are validated independently by Host Link Leader, Coordinator, and Peer Worker against a strict finite allowlist (exact optimization flags `-O0..-O3`/`-Os`/`-Oz`, `--target=*`, `-mcpu=*`, `-march=*`, `-mattr=*`, `-mcmodel=*`, PIC/PIE, section/codegen flags `-ffunction-sections`, `-fdata-sections`, `-faddrsig`, `-floop-interchange`, `-fmerge-all-constants`, `-fdirect-access-external-data`, `-Wno-unused-command-line-argument`, and an exact finite set of non-sidecar debug flags — no `-g*` wildcard that would allow `-gsplit-dwarf`). `@rsp`, `-Xclang`, `-fplugin`, `-B`, and path-bearing `-mllvm` arguments are unconditionally rejected.
- **Sandbox, single bind-mount staging & memory budget:**
  - `linux-ns`: Peer Worker fetches missing inputs into its local CAS cache, hardlinks the task's primary `.bc`, `.thinlto.bc`, and imported `.bc` files into a single per-task staging directory, and mounts it with **one** `--ro-bind <stage_dir> /__shardc__/dtlto` inside a fresh `bwrap --unshare-all --die-with-parent` + seccomp BPF sandbox (zero network, RO `clang-<major>`, RW output dir). (Avoids thousands of per-file kernel mounts under 48-way concurrency.)
  - Dedicated ThinLTO backend cgroup budget: 1 CPU slot, bounded PIDs/fsize/timeout, and a dedicated memory limit higher than simple CGU bitcode tasks (e.g., 4 GiB default) with an explicit `min_memory_bytes` floor on OOM retry (exit 137) to route heavy modules (e.g., 200+ imports) to a higher-RAM peer.
  - `kvm-microvm` (Milestone 5): Executed inside the tenant's Firecracker microVM via vsock, reusing guest scratch CAS deduplication so shared hot imported `.bc` files are streamed over vsock at most once per microVM, with read-only versioned `clang-<major>` mounted via guest rootfs or EROFS layer.
- **Output validation:** Peer verifies the emitted `.o` is a non-empty valid ELF relocatable object (`ET_REL`, matching target architecture) within the object size cap before uploading to CAS.

#### F. Two-Tier Fail-Closed Fallback Hierarchy
A user build must **never** fail because of Distributed ThinLTO:
1. **Per-module fallback:** If a peer worker fails, OOMs past retry limit, or disconnects on a single module, Coordinator retries on another eligible peer (with higher memory floor on OOM); if exhausted, Coordinator returns `compile_locally: true` and the Link Leader's **host Worker Executor** (after re-acquiring a slot with priority) compiles that single module in a fresh `bwrap` sandbox using its matched `clang-<major>` (not inside `rustc`'s sandbox).
2. **Whole-link fallback (on the Link Leader worker — never forcing a slow local client fallback):**
   - Triggered if archive unpacking hits an unsupported format, `dist-file.json` fails validation/bounds, local transient CAS cap is exceeded, `clang-<major>` rejects a mid-cycle nightly bitcode record, or DTLTO fails for any non-user-code reason.
   - **Explicit `-C linker-plugin-lto`:** Link Leader cleans `/__shardc__/dtlto` and `emit_dir` intermediates and re-runs `rust-lld` in standard single-worker parallel ThinLTO mode (`--threads=<N>`).
   - **Transparent `-C lto=thin` translation:** Link Leader wipes `emit_dir` and `/__shardc__/dtlto`, re-runs `rustc` with the **original untranslated `-C lto=thin`** flags directly on the worker, and sets an explicit `dtlto_fallback = true` flag on `JobCompleted`. When `dtlto_fallback == true`, Coordinator delivers the binary to the client and **skips writing the DTLTO Action Cache entry** (avoiding polluting the DTLTO Action Key while keeping cache lookup semantics simple and deterministic).

---

## 4. Key Decisions & Rejected Alternatives

| # | Decision | Rationale | Alternatives Rejected & Why |
|---|---|---|---|
| **D1** | Use toolchain-bundled `rust-lld`'s built-in `--thinlto-distributor` (DTLTO), gated by separate `supports_bundled_rust_lld` and `supports_dtlto_leader` capabilities | Single linker invocation runs ThinLink, symbol resolution, JSON manifest emission, and final native link cleanly. Separating `supports_bundled_rust_lld` from `supports_dtlto_leader` lets explicit `-C linker-plugin-lto` work across all sandbox modes (`none`, `linux-ns`, `kvm-microvm`) and Rust versions while strictly rejecting version-mismatched host `/usr/bin/ld.lld`. | **Manual 3-step `--thinlto-index-only` + final link:** Fragile `@rsp` / prefix-replace parsing and duplicated link flag translation.<br>**Reusing `supports_sysroot_lld_linking`:** Allows fallback to host `/usr/bin/ld.lld` (LLVM 18/19), which crashes on Rust LLVM 22/23 bitcode. |
| **D2** | Execute ThinLTO backends with official versioned `clang-<major>` (`clang-22`, `clang-23`) matching `rustc`'s LLVM major version | Empirically verified end-to-end on Rust LLVM 22 with `clang 22.1.8` (`160 170`). Zero C++ ABI fragility; consumes `rust-lld`'s exact `dist-file.json` flags; clean fail-closed fallback if a brand-new nightly bumps to LLVM 24+ before AMI updates. | **`opt` + `llc` from `llvm-tools`:** Empirically tested and failed — `opt` does not run ThinLTO symbol promotion/internalization, causing undefined hidden `.llvm.<hash>` link errors.<br>**C++ shim against `libLLVM.so`:** Rustup's `libLLVM.so` exports zero C ThinLTO API symbols, only unstable mangled C++ symbols with no headers.<br>**Pre-baking `clang-21`:** Unnecessary since all pre-baked Rust ≥ 1.95 toolchains use LLVM 22–23. |
| **D3** | Keep all dependency `.rlib` compilations unmodified; unpack `.rlib` bitcode on the Link Leader worker (raw bitcode in M2b; `.llvmbc` ELF sections in M4) | Empirically verified: normal Cargo `.rlib`s already carry `.llvmbc` ThinLTO bitcode. Worker-side unpacking preserves 100% standard `.rlib`s in `./target` and the shared crates.io Action Cache, keeping local fallback (`ld`/`mold`), `cargo test`, `rustdoc`, and thin-target hydration intact, while respecting `--whole-archive` and excluding `libcompiler_builtins`. | **Compiling `.rlib`s with `-C linker-plugin-lto`:** Emits bitcode-only `.rlib`s with no native `.o`, breaking local fallback, non-LTO consumers, existing bitcode-leak guards, and shared crates.io cache.<br>**Unconditional `--start-lib ... --end-lib`:** Silently breaks `--whole-archive` crates (`#[ctor]`, `inventory`, `linkme`). |
| **D4** | Two-phase Coordinator handshake (digest-only AC lookup before requesting missing miss blobs) + dedicated ephemeral transient store (separate from persistent CAS, wiped on restart) + zero-slot Link Leader parking in a queued scheduler | Preserves strict multi-tenant CAS RBAC, eliminates ~95% input uploads on PR edits, guarantees zero S3 leaks, zero mid-link `.rlib` CAS eviction or client eviction-sequence churn, zero crash-orphan accumulation, eliminates deadlocks under low tenant concurrency caps or saturated clusters, and prevents bursting 500–5,000 tasks from bouncing to `compile_locally`. | **Upfront worker `FindMissingBlobs` / standard `UploadBlob` into shared persistent CAS:** Violates RBAC, spills 1–2 GiB/link permanently into S3, immediately evicts 1–2 GiB of cached `.rlib`s mid-link, and increments `cas_eviction_seq`.<br>**Retaining 1 resident slot while sleeping:** Deadlocks whenever `concurrent_leaders == tenant_cap` or `worker_slots`.<br>**Non-blocking dispatch:** Bounces 75–95% of tasks back to Link Leader. |
| **D5** | Stage all bitcode inputs on disk-backed `/__shardc__/dtlto/<blake3>.bc` + single hardlink-dir `--ro-bind` on peers | Deterministic `.thinlto.bc` `MODULE_PATH` tables unlock high Cloud AC hit rates across clean CI builds; disk-backed mount avoids bwrap tmpfs OOM; single `--ro-bind` per peer task avoids ~10k kernel bind mounts per worker. | **Raw per-job temp paths / un-unpacked `.rlib` archives:** PID/offset-stamped paths inside `.thinlto.bc` break peer mounting and produce 0% Cloud AC hits.<br>**Per-file `--ro-bind` mounts:** Hits kernel mount table limits under 48-way concurrency. |
| **D6** | Key Cloud ThinLTO Object Cache by `llvm_major` (tenant-scoped) in a dedicated bounded AC + CAS visibility quota class with full LRU & `PurgeTenantCache` S3 reclamation | Aligns lookup key with peer routing across rolling AMI point-release upgrades, enforces tenant isolation, prevents 2,000 `.o` blobs from evicting crate `.rlib`s or crate AC entries, and guarantees clean S3 reclamation on eviction and tenant purge. | **Keying by `clang` minor version:** Unknown before peer selection and breaks cache during rolling AMI upgrades.<br>**Sharing `max_private_cas_bytes` / crate AC cap:** One large binary flushes crate caches. |
| **D7** | Client keeps `-C lto=thin` + sends explicit `thinlto_mode`; Link Leader strips all `-C lto`/`-C linker-plugin-lto` and appends `-C linker-plugin-lto` at execution time; on fallback, retries original `-C lto=thin` on the worker and sets `dtlto_fallback = true` (skipping DTLTO AC write) | Single unambiguous ownership, handles last-flag-wins (`-C lto=fat -C lto=thin`), zero leakage into local client fallback, keeps fallback on the fast remote worker instead of hydrating onto a slow CI runner, and never pollutes the DTLTO Action Key. | **Client-side flag rewrite + `LinkFallback` to local `rustc`:** Forces slow local hydration on CI runners.<br>**Caching fallback under DTLTO Action Key:** Pollutes DTLTO cache with non-DTLTO outputs. |

---

## 5. Open Questions for the User

1. **Rollout default for transparent `-C lto=thin` → `-C linker-plugin-lto`:** *(Resolved by user)* **Default-on** when Milestone 4 ships, with an opt-out kill-switch config/env flag for debugging.
2. **Default per-tenant ThinLTO Object Cache quota:** *(Resolved by user)* **20,000 entries / 4 GiB per tenant** for the dedicated ThinLTO AC/CAS quota class (independent of standard crate AC and private CAS quotas).
3. **Worker AMI `clang-<major>` pre-bake set:** *(Resolved by user)* Pre-bake **`clang-22` and `clang-23`** (~200–300 MB added to the worker AMI, covering 100% of our pre-baked Rust 1.95–1.103+ toolchains, with clean fallback for any future LLVM 24+).
4. **KVM Firecracker microVM priority:** *(Resolved by user)* Keep as **Milestone 5** (standalone milestone right after M4, completed alongside the full ThinLTO sequence without blocking on interim benchmarks).

---

## 6. Milestones

### Milestone 1 — Remote `-C linker-plugin-lto` Linking, Flag Normalization & Worker DTLTO Capabilities
- **Delivers:**
  - Linux `ClientVirtualSysroot` remote linking accepts explicit `-C linker-plugin-lto` `bin`/`--test`/`cdylib` targets (strictly requiring `supports_bundled_rust_lld`, never `WorkerNativeLibc` or host `/usr/bin/ld.lld`), and safely strips host-specific ThinLTO driver link-args (`-B<rustc-sysroot>/.../gcc-ld` via lazy sysroot pre-probe, `-Wl,--thinlto-jobs=*`, `-Wl,--thinlto-cache-dir=*`, `-Wl,--thinlto-cache-policy=*`, `-C linker=clang-<N>`), running single-worker parallel `rust-lld` ThinLTO remotely with thin `./target` and final-binary Action Caching.
  - Worker AMI and worker discovery probe `supports_bundled_rust_lld`, `supports_dtlto_leader` (`--thinlto-distributor` + mount-namespace sandbox), and installed `clang-22`/`clang-23` `(llvm_major, supported_targets)` entries, propagating them through Coordinator and anonymized multi-tenant cluster status to Clients.
- **Depends on:** Current `main`.
- **Leaves out:** DTLTO task brokering, `.rlib` unpacking, Cloud ThinLTO Object Cache, transparent `-C lto=thin` translation, KVM microVM DTLTO.

### Milestone 2a-1 — DTLTO Wire Protocol, Strict Validator, Config & Sandboxed `clang-<major>` Peer Backend
- **Delivers:**
  - Worker bidirectional stream DTLTO messages, standalone `DtltoService/UploadTransientBlobs` RPC, shared strict backend flag/manifest validator (cross-platform, Windows-safe), and Coordinator/Worker DTLTO config fields.
  - Peer Worker sandboxed `clang-<major>` execution (`linux-ns` single-mount hardlink staging at `/__shardc__/dtlto`, strict finite backend flag allowlist, dedicated 4 GiB ThinLTO cgroup memory budget with `min_memory_bytes` floor, ELF `ET_REL` output validation, OOM reporting, cancellation, and drain rejection).
- **Depends on:** Milestone 1.
- **Leaves out:** Coordinator ephemeral transient store, Link Leader zero-slot parking and queued scheduler (Milestone 2a-2), Link Leader `.rlib` unpacking and `rust-lld --thinlto-distributor` driver integration (Milestone 2b), Cloud ThinLTO Object Cache, transparent `-C lto=thin` translation, KVM microVM DTLTO.

### Milestone 2a-2 — Coordinator DTLTO Ephemeral Transient Store, Zero-Slot Parking, Queued Scheduler & `DtltoService`
- **Delivers:**
  - Deadlock-free Link Leader zero-slot parking (`worker_active_load` exclusion, `active_compile_ms` crediting, strict priority resume queue ahead of regular waiters including on draining workers) and ordered reliable outbound WorkerSession control/result delivery.
  - Dedicated ephemeral Coordinator transient store (isolated from persistent CAS, zero S3 spill / `hot_cache` / `cas_visibility` / `cas_eviction_seq`, startup wipe, fail-closed cap, owner provenance, eager post-batch and post-download cleanup) + `DtltoService/UploadTransientBlobs` + `TransientDisk` worker downloads.
  - Two-phase Coordinator batch brokering (`ThinLtoBatchSubmit` → `ThinLtoRequestBlobs` → transient upload → `ThinLtoBatchInputsReady`), queued fair-share ThinLTO scheduler with OOM retry escalation, zero-compatible-peer fast-fail, lock-safe batch CAS authorization, parent-job-scoped `.o` output pin/auth lifetime, and clean disconnect/cancel cleanup.
- **Depends on:** Milestone 2a-1.
- **Leaves out:** Link Leader `.rlib` unpacking and `rust-lld --thinlto-distributor` driver integration (Milestone 2b), Cloud ThinLTO Object Cache, transparent `-C lto=thin` translation, KVM microVM DTLTO.

### Milestone 2b — Link Leader `.rlib` Unpacking, Content-Addressed Staging & `rust-lld --thinlto-distributor` IPC
- **Delivers:**
  - Pure-Rust sequential `.rlib` archive unpacker (handling raw bitcode members, skipping metadata, excluding `libcompiler_builtins`/`libprofiler_builtins`, preserving `--whole-archive`/`--push-state`/`--pop-state` semantics, isolating duplicate native `.o` member names) and disk-backed `/__shardc__/dtlto/<blake3>.bc` sandbox bind mount.
  - `rust-lld --thinlto-distributor` helper + host-enforced IPC validation (`O_NOFOLLOW` confinement, hard caps, flag validation, `emit_dir` intermediate cleanup), Link Leader zero-slot parking / priority resume / boost lifecycle, and two-tier fail-closed fallback (host-sandboxed per-module local retry + whole-link single-worker `rust-lld` fallback).
  - End-to-end Distributed ThinLTO works across the full 484-core cluster for explicit `-C linker-plugin-lto` Linux binaries!
- **Depends on:** Milestone 2a-2.
- **Leaves out:** Cross-build Cloud ThinLTO Object Cache, transparent `-C lto=thin` translation, KVM microVM DTLTO.

### Milestone 3 — Cloud ThinLTO Object Cache & Telemetry
- **Delivers:**
  - Tenant-scoped Cloud ThinLTO Object Cache in Coordinator (dedicated bounded per-tenant ThinLTO AC + CAS visibility quota class independent of crate AC and private CAS quotas, keyed by schema + tenant + `llvm_major` + target + canonical flags + primary `.bc` digest + deterministic `.thinlto.bc` digest + sorted imported `.bc` digests; stale evicted-blob rows self-healed as misses; LRU eviction and `PurgeTenantCache` reclaim unreferenced `.o` blobs from both local CAS and S3).
  - Phase-1 batch cache lookup before missing-blob upload so PR edits on clean CI runners (empty `./target`) hit Cloud cache for ~90–95% of ThinLTO modules with near-zero input upload.
  - Per-build DTLTO telemetry (`dtlto_jobs`, `dtlto_hits`, `dtlto_misses`, `dtlto_wall_ms`, fallback reasons) exposed in client traces and build summaries.
- **Depends on:** Milestone 2b.
- **Leaves out:** Transparent `-C lto=thin` translation, KVM microVM DTLTO.

### Milestone 4 — Transparent `-C lto=thin` → `-C linker-plugin-lto` Translation (Worker `.llvmbc` Extraction)
- **Delivers:**
  - Extends M2b's `.rlib` unpacker to extract `.llvmbc` ELF sections from unmodified standard Cargo `.rlib`s (preserving native C `.o` members, `libcompiler_builtins`, and `-C embed-bitcode=no` crates untouched).
  - Strict client eligibility gating + `thinlto_mode` Action Key separation (keeping original `-C lto=thin` intact for local fallback); Link Leader execution-time rewrite (stripping all `-C lto`/`-C linker-plugin-lto` and appending `-C linker-plugin-lto`) and automatic worker-side retry with original `-C lto=thin` + `dtlto_fallback` signal (skipping DTLTO AC write) on whole-link fallback.
  - Validated end-to-end on real large release workspaces (`reth`, `meilisearch`, `fuel-core`, `databend`).
- **Depends on:** Milestone 3.
- **Leaves out:** KVM microVM DTLTO, macOS/Windows DTLTO.

### Milestone 5 — KVM Firecracker MicroVM DTLTO Parity
- **Delivers:**
  - Full DTLTO Link Leader and Peer Worker support inside `kvm-microvm` Firecracker guests: vsock DTLTO IPC bridge alongside existing bitcode/slot-boost bridges, guest rootfs or read-only EROFS `clang-22`/`clang-23` layer mounting, guest scratch CAS deduplication for shared imported `.bc` blobs across vsock tasks, and guest scratch/memory limit enforcement.
- **Depends on:** Milestone 4 (or Milestone 3).
- **Leaves out:** macOS (`ld64.lld`) and Windows MSVC (`lld-link`) Distributed ThinLTO (future post-v1 milestones).
