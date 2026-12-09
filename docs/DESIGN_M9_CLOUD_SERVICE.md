# Design Doc M9 — Multi-Tenant Cloud Service, Pre-Warmed Public Cache & Developer Onboarding

## 1. Goals and Non-Goals

### Goals
1. **Production-safe multi-tenant isolation:** Allow multiple untrusted customers/organizations to share one `many-rusts` Coordinator and worker fleet with strict cryptographic auth, role separation (workers vs. tenants vs. admins/pre-warmers), zero cross-tenant cache/CAS leakage or poisoning, and OS-level per-job sandboxing on workers.
2. **First-build "wow" via a read-only public `crates.io` cache tier:** Let any new customer's **very first cold build** on Linux `x86_64` / `aarch64` (standard `dev`/`release` profiles and common feature sets) hit pre-compiled `crates.io` dependencies (`tokio`, `serde`, `syn`, `axum`, `clap`, `reqwest`, `sqlx`, etc.) from a read-only global cache populated exclusively by a trusted pre-warmer, without any possibility of cross-tenant cache poisoning.
3. **Fairness, quotas, and billing-grade metering:** Prevent noisy-neighbor starvation or storage exhaustion via per-tenant concurrency limits, tenant-fair scheduling, storage/lease quotas, and durable per-tenant usage rollups (compile CPU-ms, wall-ms, jobs, private/public cache hits, CAS transfer bytes).
4. **2-minute developer & CI onboarding:** Replace manual TOML/token editing with `many-rusts login`, `many-rusts init`, `many-rusts doctor`, and `many-rusts usage`, plus a drop-in GitHub Actions setup, prebuilt release binaries, install script, and production container images for Coordinator and sandboxed Workers.
5. **100% backwards compatibility for self-hosted LAN clusters:** Existing single-token or unauthenticated LAN deployments (`many-rusts coordinator` / `worker` / `cargo`) must keep working unchanged without requiring multi-tenant config, sandboxing, or forced client/server upgrades when configured for trusted LAN mode.

### Non-Goals
- Hosted web dashboard, Stripe checkout UI, or external OIDC/SSO identity provider integration (M9 provides the Coordinator token registry, metering data, and admin CLI/RPCs that an external billing portal can call).
- Hardware-virtualized microVMs (Firecracker / Kata) per `rustc` invocation (M9 delivers Linux namespace/rlimit/cgroup isolation plus optional dedicated single-tenant worker pools; microVM execution remains a future Enterprise backend behind the same sandbox abstraction).
- Remote cold C/C++ execution (`M8c-2`, still deferred until real customer bottlenecks justify it).
- Cross-tenant sharing of user-compiled artifacts (regular tenants **never** write to the public cache tier).
- Public pre-warming of macOS host-compiled `.dylib` proc-macros or arbitrary custom feature combinations (macOS clients still hit the public tier for pure-Rust / proc-macro-free Linux cross-builds, while macOS-hosted proc-macro dependents build in the tenant's private cache).
- Windows or macOS remote worker execution (M9 cloud workers are Linux `x86_64` / `aarch64`; macOS/Linux remain supported as clients).

---

## 2. Threat Model & Current Gaps

A codebase audit at `HEAD` (`fe4aaf4`) identified six critical gaps that block exposing a shared cloud cluster to untrusted customers today:

1. **No role or tenant identity on auth:** A single static bearer token protects `CasService`, `ExecutionService`, and `WorkerService` alike. Any client with the token can impersonate a worker, disconnect existing workers by re-registering their `worker_id`, inspect global `ClusterStatus`, or access any blob/action result.
2. **Global unpartitioned caches, CAS, live uploads, and leases:** `action_cache`, `c_action_cache`, physical CAS, `LiveUploadRegistry`, and `session_id` leases have no namespace or tenant ownership. Any tenant can:
   - poison global `c_action_cache` via `PutCObjectResult`,
   - probe or exfiltrate another tenant's private blobs via `FindMissingBlobs`, `DownloadBlob`, `BatchDownloadBlobs`, `GetActionResult`, `PrepareAction`, `PutCObjectResult` (referencing an existing digest without `inline_object`), `Execute`/`ExecuteShards` (`input_manifest`), or overwriting an active `UploadBlobLive` stream,
   - collude with a compromised shared-pool worker reporting another pool's CAS digest as a job output without uploading it, or
   - exhaust or release another tenant's session leases.
3. **Zero OS-level isolation on workers:** Workers execute `rustc` directly as a child process under the worker UID with full host filesystem, full host network, `/proc`, shared worker CAS hardlinks, shared jobserver FIFO, host-side reads that follow symlinks out of writable job dirs, and unvalidated `normalized_args` / `normalized_env`. Furthermore, bitcode sharding loads `libLLVM` in-process inside the worker daemon to compile untrusted tenant bitcode. A malicious client can achieve immediate RCE via `LD_PRELOAD`, `--target=evil.json`, `GCC_EXEC_PREFIX`, or `-C linker=...`, crash or compromise the worker daemon via crafted bitcode or proc-macros, exfiltrate host secrets via symlinks in `emit/` or `include_bytes!`, read sibling jobs, or `chmod` and overwrite shared CAS inodes in place.
4. **Plaintext worker direct-fetch:** Worker direct CAS download runs over plaintext TCP without tenant scoping — suitable for trusted LANs, unsafe on multi-tenant cloud networks.
5. **No tenant fairness, quotas, or metering:** Any tenant can submit extreme `estimated_duration_ms` to monopolize the global wait queue, pin up to 50% of Coordinator CAS, spam random session IDs or `crates.io` fetch hints, evict other tenants' or public pre-warmed blobs, or trigger unbounded `InstallToolchain` calls.
6. **Host-varying ActionKey inputs break public cache sharing:** Interactive developer TTYs pass terminal-width and ANSI diagnostic flags that headless CI/pre-warmers omit, and Linux proc-macro builds currently hash the client's exact glibc version into `ActionKey` — causing near-100% misses against a shared pre-warmed cache unless canonicalized.

M9 closes every one of these gaps by design.

---

## 3. Architecture & Component Contracts

```mermaid
flowchart TB
    subgraph Clients["Clients (Dev Laptops & CI)"]
        T1["Tenant A (many-rusts login / cargo)"]
        T2["Tenant B (GitHub Actions)"]
        PW["Trusted Pre-Warmer (many-rusts prewarm)"]
    end

    subgraph Coord["Coordinator (TLS + Role/Tenant Auth)"]
        AUTH["Token Registry & Auth Interceptor\n(Tenant | Worker | Prewarmer | Admin)"]
        VAL["Server-Side Arg/Env Allowlist"]
        SCHED["Tenant-Fair Scheduler & Quotas"]
        METER["Usage Metering & /metrics"]
        subgraph Storage["Namespace-Isolated Storage & Cache"]
            AC_PRIV["Private AC & C-AC\n(per tenant)"]
            AC_PUB["Public Read-Only AC\n(crates.io, prewarmer-only)"]
            CAS_IDX["CAS Visibility & Provenance Index\n(tenant + public + eviction sync)"]
            CAS_DISK["Deduplicated Physical CAS\n(proof-of-possession + public budget)"]
        end
    end

    subgraph Workers["Sandboxed Linux Workers (server-bound Worker token)"]
        W_SHARED["Shared Pool Workers\n(linux-ns + netns + RO CAS + no-symlink boundary + sandboxed bitcode)"]
        W_DED["Optional Enterprise Pool\n(server-bound tenant_pool)"]
    end

    T1 & T2 & PW -->|"HTTPS + Bearer Token"| AUTH
    AUTH --> VAL --> SCHED & Storage
    SCHED -->|"Tenant-scoped Execute\n(all 5 dispatch paths)"| W_SHARED & W_DED
    SCHED --> METER
    Storage --> METER
```

### 3.1 Role-Separated Auth, Token Registry & Identity Contracts (M9a-1)
- **Principal model:** Every authenticated gRPC request resolves to an immutable `AuthPrincipal` attached to request extensions:
  - `Tenant { tenant_id, token_id, allowed_pools, quotas }` — allowed on `ExecutionService` (except admin/prewarmer controls) and tenant `CasService` RPCs (`FindMissingBlobs`, `UploadBlob`, `DownloadBlob`, `BatchUploadBlobs`, `BatchDownloadBlobs`, `RenewSessionLease`, `ReleaseSessionLease`); **forbidden** on `WorkerService`, `UploadBlobLive`, and admin operations.
  - `Prewarmer { token_id, allowed_pools }` — allowed on `ExecutionService` (`Execute`, `PrepareAction`, `GetActionResult`, `GetClusterStatus`, `WhoAmI`) and tenant `CasService` RPCs targeting the `"public"` namespace exclusively; **forbidden** on `WorkerService`, `UploadBlobLive`, `PutCObjectResult` / `GetCObjectResult` (there is no `"public"` C-AC tier), and any tenant private namespace.
  - `Worker { token_id, allowed_pools, worker_id_prefix }` — allowed on `WorkerService` and worker-only CAS transfer RPCs (`DownloadBlob`, `BatchDownloadBlobs`, `UploadBlob`, `UploadBlobLive`); **forbidden** on `ExecutionService`, `FindMissingBlobs`, `BatchUploadBlobs`, `RenewSessionLease`, `ReleaseSessionLease`, and admin operations.
  - `Admin { token_id }` — allowed on management/metering RPCs (`WhoAmI`, tenant/token lifecycle, full `GetClusterStatus`, usage queries).
- **Server-bound worker identity, pool ownership & anti-hijack registration:**
  - `allowed_pools` (and optional `worker_id_prefix`) are bound **server-side on the `Worker` token record**, never self-asserted without verification. `WorkerRegister` is rejected if a worker requests a `tenant_pool` or `worker_id` outside its token's grant.
  - Active worker session ownership is bound to `(token_id, tenant_pool)`: re-registering a `worker_id` currently held by an active session belonging to a different `token_id` or `tenant_pool` is rejected (preventing a compromised shared-pool worker from disconnecting an Enterprise pool worker).
- **Modes of operation:**
  - **Legacy / Trusted-LAN mode (default when multi-tenant auth is unconfigured):** preserves exact M8e single-token or unauthenticated behavior so self-hosted LAN setups do not break.
  - **Multi-tenant cloud mode:** enabled when the Coordinator token store is configured (requiring separate worker credentials). In multi-tenant mode, Coordinator automatically omits direct-fetch HMAC secrets from worker registration responses and disables `DirectBlobHint` minting (keeping plaintext worker direct-CAS inactive unless explicitly opted into for a trusted private network).
- **Token storage & lifecycle:** Tokens are opaque high-entropy secrets prefixed by role (`mr_live_...`, `mr_wrk_...`, `mr_pw_...`, `mr_adm_...`). The Coordinator stores only SHA-256 hashes (constant-time comparison), never plaintext tokens, along with revocation timestamp, optional expiry, `allowed_pools`, and per-tenant quota overrides. Tokens can be created, listed, rotated, and revoked live via admin CLI/RPC without restarting the Coordinator.
- **`WhoAmI` & client-compatible sanitized `ClusterStatus`:**
  - New `WhoAmI` RPC returns the caller's `role`, `tenant_id`, active `quotas`, and server capability summary (including canonical ActionKey support, used by `many-rusts login` and `doctor`).
  - For `Tenant` callers, `ClusterStatus` preserves client compatibility (clients inspect worker summaries for TreeBundles, remote linking, glibc bounds, target/host triples, concurrency slots, and speed scores) without leaking fleet identities, fleet size, or global activity: it returns **anonymized capability-grouped synthetic worker summaries** filtered to the tenant's `allowed_pools` (and sandboxed workers), with redacted IDs, `auto_install_toolchains = false`, `cpu_cores > 0`, `max_concurrent_jobs` and total cluster cores capped to the tenant's concurrency quota, zeroed RTT / cross-tenant active job counts, and tenant-scoped CAS/AC stats (`0` in M9a-1 before storage partitioning lands in M9a-2).

### 3.2 Namespace-Isolated Storage, Proof-of-Possession CAS & Output Provenance (M9a-2)
- **Physical deduplication with zero cross-tenant oracle (Proof-of-Possession):**
  - Physical blobs remain content-addressed once on disk, avoiding `N×` duplication of `crates.io` tarballs and common sysroots across tenants.
  - Logical visibility is tracked in a durable Coordinator visibility index mapping `(namespace, digest)` where `namespace` is either a `tenant_id` or `"public"`.
  - **Complete visibility enforcement across ALL blob-referencing RPCs:**
    - A digest is visible to `caller_namespace` **if and only if** `(caller_namespace, digest)` or `("public", digest)` is indexed **and** the physical blob exists on disk.
    - Enforced uniformly on `FindMissingBlobs`, `PrepareAction`, `DownloadBlob`, `BatchDownloadBlobs`, **`Execute`** (`input_manifest`), **`ExecuteShards`** (`input_manifest`), and **`PutCObjectResult`** (when referencing an existing CAS digest without `inline_object`).
    - Blobs present on disk only for *other* tenants are reported as **missing** (and rejected uniformly on download/reference so neither existence nor byte size leaks). When a tenant uploads the bytes (`UploadBlob`, `BatchUploadBlobs`, `inline_inputs`, or `inline_object`), the Coordinator verifies `BLAKE3(uploaded_bytes) == digest` (Proof-of-Possession), deduplicates the physical write if already on disk, and records `(caller_namespace, digest)`.
    - **Verified `crates.io` exception:** Source bundles fetched directly from `static.crates.io` by the Coordinator with double cryptographic verification (tarball SHA-256 + canonical bundle BLAKE3) are inherently public and are indexed into `"public"` immediately. Crucially, the pre-fetch cache shortcut in `CratesIoFetcher` must check `("public", digest)` visibility plus physical presence — **never** raw physical `CasStore` presence — so a forged `CratesIoHint` naming another tenant's private digest can neither probe existence nor promote a private blob into `"public"`.
- **Worker output provenance & BwoB continuity:**
  - A non-inline output digest `D` reported in `JobCompleted`, `JobPipelinedMetadata`, `ShardCompleted`, `BitcodeCguEmit`, or `BitcodeCguDone` is accepted and indexed into the originating job's `caller_namespace` (`tenant_id` or `"public"` for `Prewarmer`) **only if** `D` was uploaded with verified BLAKE3 Proof-of-Possession (`UploadBlob` / `UploadBlobLive` / inline output) by a worker authenticated with the assigned job's `worker_token_id` (or an active peer shard's `worker_token_id` on the same job; per-worker tokens are recommended on shared pools), or was already visible to `caller_namespace` / `"public"`. Otherwise the Coordinator rejects the completion as unverified — preventing a compromised shared-pool worker from exfiltrating an Enterprise-pool tenant's existing Coordinator CAS blobs by merely naming their digests.
  - Because `"public"` blobs are readable by all tenants, BwoB stubs pointing to `"public"` `.rmeta`/`.rlib` outputs work seamlessly as inputs to downstream private tenant builds.
- **Namespace-safe `UploadBlobLive` & `LiveUploadRegistry`:**
  - `UploadBlobLive` is restricted strictly to `Worker` principals (never `Tenant` or `Prewarmer`).
  - Active live upload entries are deduplicated/reference-counted across concurrent workers producing the same digest (never silently overwritten) and track a set of authorized namespaces.
  - Before sending job completion to a client, the Coordinator binds the job's `caller_namespace` onto each live output entry (authorizing immediate `DownloadBlob` streaming before disk commit) and persists `(namespace, digest)` for all bound namespaces upon commit.
- **Worker-scoped CAS authorization:**
  - Workers are authorized to download only digests referenced by currently active jobs (inputs plus dynamically produced shard/bitcode intermediate blobs) assigned to workers authenticated under that worker token, and to upload output/intermediate blobs back to the Coordinator.
- **Eviction synchronization & `"public"` tier protection:**
  - Physical CAS eviction reports all evicted digests so the Coordinator atomically prunes evicted digests from the visibility index and hot-chunk cache (paired with startup reconciliation between disk blobs and index).
  - Physical CAS reserves a configurable `"public"` tier capacity budget (prioritizing evicting private blobs before `"public"` blobs) so noisy tenant uploads cannot evict pre-warmed `"public"` artifacts.
  - Deleting a tenant's `(tenant_id, digest)` reference during per-tenant LRU eviction only unlinks the physical blob when zero namespaces still reference it.
- **Partitioned Action Caches & bounded session leases:**
  - Rust `action_cache` and C `c_action_cache` are keyed by `(namespace, key)`.
  - Tenant Rust lookups check `(tenant_id, key)` first, then fall through to `("public", key)` on key miss **or** glibc incompatibility; tenant writes go exclusively to `(tenant_id, key)`.
  - `c_action_cache` is strictly tenant-private (no `"public"` tier; untrusted client `PutCObjectResult` writes only to `(tenant_id, key)`).
  - Session leases are scoped to `(namespace, session_id)` (covering both tenants and `"public"` for `Prewarmer`) with per-tenant caps on both active session count and pinned bytes in addition to the global pin cap.

### 3.3 Worker OS-Level Per-Job Sandbox, Host-Boundary Safety & Request Validation (M9b-1 & M9b-2)
- **Defense-in-Depth Layer 1 — Strict Server-Side Request Allowlist (Coordinator + Worker) & Non-Linking Flag Stripping:**
  - Clients strip linker-only `-C`/`--codegen` flags (`linker`, `linker-flavor`, `link-arg`, `link-args`) from `normalized_args` on non-linking (`LinkMode::None`, i.e., `lib`/`rlib`/`metadata`) invocations — ensuring workspaces configured with custom linkers (`clang`, `mold`, `lld`) pass the strict server allowlist and share M9c `"public"` cache hits for `crates.io` dependencies.
  - Mirror client classification invariants on the server/worker before dispatching or spawning any job (covering both `ExecuteRequest` and `ExecuteShardsRequest`, including `base_request` and `remap_overrides`):
    - **Args allowlist:** reject **all** incoming `@` response files (workers generate their own internal response file only after validation), reject `--target` inside `normalized_args` (preventing `.json` custom target smuggling; worker injects validated `req.target_triple` itself), reject `-o`, `--sysroot`, `--emit=*=<path>`, `-C`/`--codegen` variants (normalizing `_`/`-` aliases) for `linker=`, `ar=`, `linker-flavor=`, `profile-use=`, `profile-sample-use=`, `profile-generate`, `incremental=`, `save-temps`, `llvm-args=`, unsafe `link-arg`/`link-args` tokens (`-Wl,--plugin=`, `-fuse-ld=`, `@rsp`, path escapes), and all `-Z` flags except `-Z embed-metadata[=bool]` (worker-injected flags like `-Z threads=N` are added *after* validation); require `--out-dir` to equal `/__many_rusts__/emit`; reject NUL bytes, newlines, and `..` path traversal across all args and `remap_overrides`.
    - **Env denylist/guard:** reject `LD_*`, `DYLD_*`, `PATH`, `TMPDIR`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_HOME`, `RUSTUP_HOME`, `MANY_RUSTS_*`, `GCC_EXEC_PREFIX`, `COMPILER_PATH`, `LIBRARY_PATH`, `C_INCLUDE_PATH`, `GCONV_PATH`, `GLIBC_TUNABLES`, and control characters in env keys/values.
    - **Toolchain installation gating:** disallow client-triggered `auto_install_toolchains` for `Tenant` principals (only `Prewarmer` via `Execute` or pre-provisioned worker toolchains are allowed).
- **Defense-in-Depth Layer 2 — Linux OS-Level Per-Job Sandbox (`linux-ns`):**
  - Every untrusted tenant `rustc` compilation runs inside a dedicated Linux namespace sandbox (`bwrap` with unprivileged user, mount, network, PID, IPC, and UTS namespaces + `PR_SET_NO_NEW_PRIVS` + per-job resource limits):
    - **Network isolation:** isolated empty/loopback-only network namespace — zero egress to internet, cloud metadata (`169.254.169.254`), or internal Coordinator/worker endpoints.
    - **Canonical mount topology (aligned with `/__many_rusts__`):**
      - Minimal read-only root exposing only the selected Rust toolchain sysroot (RO), minimal OS runtime shared libraries + RO host C linker/CRT toolchain (`/usr`, `/lib`, `/lib64` RO so `WorkerNativeLibc` proc-macro linking works inside `bwrap` without exposing host state), and a RO-bound copy of the worker's `many-rusts-lld-driver` binary (not a dangling host symlink).
      - Job inputs (`src`, `out`, `deps`, `native`, `sysroot`, extracted read-only `TreeBundle`s, and compiled bitcode object outputs when linking) mounted **read-only** into `/__many_rusts__/...` via read-only bind mounts rather than owner-writable hardlinks — permanently closing shared worker CAS inode `chmod`/overwrite poisoning.
      - Per-job ephemeral writable `/__many_rusts__/emit`, `/__many_rusts__/tmp`, `/tmp`, and a per-job control/IPC directory mounted for worker-generated response files, linker fallback/error markers, and per-job IPC sockets.
      - Sandbox-to-host path translation preserved cleanly for `PipelinedMetadata` artifact paths, depfile/env-dep scanning, and `LldBitcodeSwapRequest` paths.
      - Private `/proc` (scoped to the job's PID namespace) and minimal `/dev/{null,zero,urandom}`; zero visibility into `/home`, worker config/tokens, host `/tmp`, sibling jobs, or `worker/cas`.
    - **Mandatory host-boundary read invariant (closing host symlink exfiltration):**
      - Every host-side read by the unsandboxed worker daemon from any sandbox-writable directory (`emit`, `tmp`, `ctl`, `shard_dir`, pipelined metadata artifacts, sentinel error files, bitcode object watchers, and `LldBitcodeSwapRequest` paths) **must** reject symlinks at every path component, confine opens strictly beneath that job's writable directory (no-follow component/beneath open + regular-file verification, reading strictly from the verified file descriptor), and enforce bounded read sizes on sentinel error files.
    - **Process tree, jobserver, bitcode & CGU plugin isolation:**
      - `--die-with-parent` inside the job's PID namespace kills the entire process tree on timeout/cancel even if a proc-macro calls `setsid()`.
      - Shared cross-job `EpochJobserver` FIFO is **disabled** in `linux-ns` mode (eliminating a cross-tenant FIFO DoS/corruption channel); CPU/RAM/PID/file-size bounds are enforced per job via `rlimit` and optional cgroups v2.
      - **Nightly CGU plugin sharding** is disabled in `linux-ns` mode (since bitcode sharding covers both stable and nightly without mounting host plugin binaries or cross-dir barriers).
      - **Bitcode sharding (`libLLVM`):** In `linux-ns` mode, untrusted tenant bitcode must **never** be compiled in-process inside the worker daemon. **M9b-1** ships with `bitcode_sharding_supported = false` on `linux-ns` workers so core multi-tenant sandboxing lands cleanly first; **M9b-2** then moves all four bitcode compilation call sites (distributed CGU tasks, local shard-0 fallback, LLD bitcode swap shim fallback, and rlib repacking) into a `bwrap`-sandboxed internal worker helper subprocess with the same network/filesystem/rlimit isolation and RO-mounted bitcode outputs, re-enabling M7e/M8d bitcode sharding on cloud workers.
  - **Startup probe & fail-closed enforcement across all 5 dispatch paths:**
    - Workers run a startup `bwrap` self-test probe (catching restricted Docker seccomp or Ubuntu AppArmor userns restrictions) and fail closed — never advertising `sandbox_mode = "linux-ns"` unless the probe succeeds.
    - In multi-tenant mode, Coordinator defaults to `require_sandboxed_workers = true` and enforces both `allowed_pools` and `sandbox_mode == "linux-ns"` across **all five** dispatch paths (standard `Execute` including wait-queue slot reservation matching, nightly sharded `Execute`, `ExecuteShards`, bitcode shard-0 + peer check, and individual `BitcodeCguTask` dispatch).

### 3.4 Public Pre-Warmed `crates.io` Cache Tier & ActionKey Canonicalization (M9c)
- **ActionKey Canonicalization (D17 — prerequisite for high public hit rates without breaking warnings or LAN compatibility):**
  - Keep raw diagnostic flags untouched in `normalized_args` sent to workers (so cache misses and compile errors format natively for the user's terminal).
  - Inside `compute_action_key`, canonicalize/strip non-semantic diagnostic formatting flags (`--diagnostic-width`, `--color`, `diagnostic-rendered-ansi` inside `--json=`, handling both `=` and 2-arg forms) **strictly when `--cap-lints allow` / `--cap-lints=allow` is present** (true for all Cargo registry dependencies, false for workspace crates — preserving exact warning ANSI/width fidelity for workspace code!). Skip caching under the canonical key if a `--cap-lints allow` build unexpectedly emits non-artifact diagnostic lines.
  - For Linux `proc-macro` crates (`WorkerNativeLibc`), decouple the canonical ActionKey from the requesting client's exact `max_worker_glibc` and rely on the Coordinator's existing lookup-side `ActionResult.linked_glibc <= req.max_worker_glibc` check, retaining the lowest-glibc live entry (verifying CAS liveness before refusing a higher-glibc overwrite) and falling through from private to `"public"` AC if a private entry is glibc-incompatible. Running `many-rusts prewarm` on a lowest-common-denominator glibc worker (e.g., glibc `2.31`/`2.35`) ensures every newer Linux distro hits the exact same pre-warmed proc-macro `.so` and cascades hits across all downstream crates.
  - **Versioned backwards compatibility (Goal 5):** Bump the canonical ActionKey domain tag (`v3`) and advertise `v3` support via `ClusterStatus` / `WhoAmI` so M9c clients talking to existing M8g LAN Coordinators seamlessly keep computing `v2` keys (preserving 1-RTT `PrepareAction` hits with zero forced upgrades).
- **Unpoisonable `"public"` write discipline:**
  - Strictly `Prewarmer` credentials can populate `"public"` AC & CAS entries (never `Tenant`, `Worker`, or `Admin`).
  - `many-rusts prewarm` marks synthetic driver/workspace crates non-cacheable so only clean, verified official `crates.io` dependencies enter `"public"`.
  - Cache lookup responses carry a `cache_tier` attribution (`private` vs. `public`) surfaced in client traces and build summaries so users immediately see how many crates came from the pre-warmed public cache.

### 3.5 Fair Scheduling, Quotas & Usage Metering (M9d)
- **Elastic burst + weighted fair-share wait queue & fetch isolation:**
  - Server-clamp client-supplied `estimated_duration_ms` so no tenant can outrank others with inflated estimates.
  - Enforce per-tenant burst `max_concurrent_jobs`, `fair_share_weight`, `max_queued_jobs`, and per-tenant concurrent `crates.io` fetch caps (preventing one tenant from saturating the global `CratesIoFetcher` concurrency budget with invalid hints).
  - Dispatch waiting jobs using **weighted least-active-share-first** (`active_jobs / fair_share_weight`) across tenants so idle clusters let any tenant burst up to its full `max_concurrent_jobs`, while busy clusters split capacity proportionally by plan weight (breaking ties by longest clamped estimate *within* the chosen tenant so a 500-crate batch cannot starve a 5-crate interactive build).
- **Per-tenant storage & pin quotas:**
  - Track attributed private CAS bytes, active session count & pin bytes, and private AC entries per tenant; evict a tenant's oldest private references (refcount-aware) when approaching quota before rejecting writes.
- **Usage metering & observability:**
  - Persist durable periodic per-tenant usage rollups in Coordinator SQLite (jobs executed/failed, remote compile CPU-ms and wall-ms, private AC hits, public AC hits, misses, C-AC hits, CAS bytes uploaded/downloaded, peak private CAS bytes).
  - Expose an authenticated `GetUsage` RPC (tenants read their own stats; admins query any tenant) and an optional admin-bound Prometheus `/metrics` HTTP endpoint.

### 3.6 Developer Onboarding DX, CI & Release Packaging (M9e-1 & M9e-2)
- **Onboarding CLI:**
  - `many-rusts login` (interactive or `--token-stdin` for CI): verifies TLS + token via `WhoAmI`, writes the token to a `0600` file in the user config dir, atomically updates the client config file, stops any running local client daemon so the next build immediately uses the new token, and prints tenant identity, quota tier, and Coordinator RTT.
  - `many-rusts init`: inspects the current Rust workspace, validates toolchain/target support, checks `auto_env_discovery`, and emits optional CI / Cargo hints.
  - `many-rusts doctor`: end-to-end health check (config/token file permissions, TLS trust, `WhoAmI`, RTT, matching worker toolchain/target availability, daemon health, local linker/sysroot readiness) with actionable fixes.
  - `many-rusts usage`: displays the tenant's recent build time, private vs. public cache hit rate, and quota usage.
- **CI & Release Packaging:**
  - Drop-in GitHub Actions composite action that installs a SHA-256-verified release binary and writes the CI secret token to a `0600` temp file (extending M8e's `build.rs` secret isolation into CI).
  - Automated release packaging producing versioned binaries + SHA-256 checksums for Linux `x86_64`, Linux `aarch64`, and macOS `aarch64`, a curl-able install script, and production container images for the Coordinator and `bwrap`-sandboxed Workers (documenting the required container/VM userns posture).

---

## 4. Decisions and Trade-Offs

| ID | Decision | Alternatives Rejected | Why |
|---|---|---|---|
| **D11** | **Physical CAS deduplication + durable `(namespace, digest)` visibility index with Proof-of-Possession across all blob-referencing RPCs, worker output provenance, eviction sync & `"public"` capacity budget** | (a) Separate physical CAS dir per tenant; (b) Global unindexed CAS; (c) Trusting worker-reported output digests without upload provenance | Separate dirs duplicate `crates.io` tarballs and sysroots `N×`; unindexed CAS leaks blobs and existence/size oracles; unchecked worker output digests let a compromised shared worker exfiltrate another pool's blobs. Proof-of-Possession + provenance gives full tenant isolation with zero physical duplication, while eviction sync + reserved public budget keep quotas accurate and public artifacts protected. |
| **D12** | **Read-only `"public"` cache tier populated strictly by `Prewarmer` role (no tenant writes, no public C-AC, no synthetic workspace crates)** | (a) Auto-promote tenant-built `crates.io` crates; (b) No shared public cache | Auto-promoting tenant artifacts creates a supply-chain poisoning risk if a worker/compiler bug or malicious proc-macro input is exploited. Prewarmer-only writes deliver the "first-build wow" with zero cross-tenant poisoning surface. |
| **D13** | **Strict server-side arg/env allowlist + Linux `bwrap`/namespace sandbox (`linux-ns`) with RO CAS/toolchain/CRT bind mounts, no-symlink host read boundary, isolated net/pid ns, disabled shared jobserver FIFO & nightly CGU plugin sharding, sandboxed bitcode execution, and server-bound `tenant_pool` worker tokens** | (a) Firecracker microVM per `rustc` call; (b) UID-only or denylist-only isolation; (c) In-process `libLLVM` on untrusted bitcode; (d) Host `fs::read` following symlinks from `emit/` | MicroVM per compile adds 100–250ms per crate and needs nested virt; UID-only exposes host net/proc/CAS inodes; in-process `libLLVM` lets malicious bitcode crash/pwn the worker daemon; host symlink reads leak worker tokens straight out of `bwrap`. Full `bwrap` + strict allowlist + no-symlink boundary closes all RCE/exfil/CAS-poisoning vectors in ~3ms while `tenant_pool` lets Enterprise buy dedicated single-tenant VMs on the same Coordinator. |
| **D14** | **Coordinator SQLite hashed bearer token registry with role/pool binding, worker session anti-hijack ownership & live admin CRUD (plus legacy single-token LAN mode)** | (a) Mandatory external OIDC/Postgres; (b) Static TOML-only tokens needing restart | Single-binary deployment stays simple for both LAN and cloud, supports instant token revocation and quota edits, prevents cross-pool worker hijacking, and gives an external billing web app a clean admin API. |
| **D15** | **Elastic burst + weighted fair-share wait queue (`active_jobs / fair_share_weight`) + server-clamped duration estimates + anonymized quota-capped capability-grouped `ClusterStatus`** | (a) Global FIFO; (b) Raw client `estimated_duration_ms`; (c) Strict low hard caps on idle clusters; (d) Emptying `ClusterStatus.workers` | Raw estimates allow starvation via `u64::MAX`; global FIFO stalls small builds behind giant ones; strict low hard caps hurt idle demos; emptying `ClusterStatus.workers` breaks client capability/concurrency detection. Elastic burst + weighted fair-share maximizes idle-cluster speed while protecting multi-tenant fairness and plan differentiation. |
| **D16** | **Separate `0600` token file written by `many-rusts login` (with local daemon restart) and GitHub Actions (never inline in config or exported globally to `build.rs`)** | (a) Plaintext token in `config.toml`; (b) Exporting `MANY_RUSTS_AUTH_TOKEN` globally in CI | Keeps configs safe to share, ensures immediate auth switch without stale daemons, and preserves M8e's `build.rs` secret-scrubbing boundary across laptops and CI runners. |
| **D17** | **Version-negotiated (`v3`) ActionKey canonicalization: strip TTY diagnostic formatting flags strictly when `--cap-lints allow` is set, and decouple Linux `WorkerNativeLibc` keys from caller `max_worker_glibc` (relying on lookup-side `linked_glibc <= max_worker_glibc` with CAS-live lowest-glibc retention)** | (a) Hash raw TTY flags & exact client glibc into ActionKey; (b) Strip diagnostic flags on workspace crates; (c) Break `v2` LAN Coordinators | Stripping flags unconditionally corrupts workspace warning ANSI/width formatting; breaking `v2` violates Goal 5; keeping raw TTY/glibc breaks ~100% of public hits. Gating on `--cap-lints allow` + `v3` negotiation delivers cross-distro interactive+CI public hits with zero warning or LAN regressions. |

---

## 5. User Decisions (Resolved)

1. **Worker sandbox (`bwrap`) & M9b-1 / M9b-2 split:** Confirmed `bubblewrap` (`bwrap`) on multi-tenant cloud workers (fail-closed startup probe; zero dependency for trusted LAN `sandbox_mode = "none"`), splitting M9b into **M9b-1** (core `bwrap` `rustc` sandbox) and **M9b-2** (sandboxed bitcode CGU helper subprocess), parallelizing milestone implementation wherever dependencies allow.
2. **Pre-warmer (`M9c`):** **Deferred / on hold** per user request ("don't build anything yet"). M9a-2 keeps the `(namespace, ...)` storage schema naturally extensible for `"public"` later, while active execution proceeds across `M9a-1 → M9a-2 / M9b-1 → M9b-2 / M9d → M9e-1 → M9e-2`.
3. **Quota model (M9d):** **Option A — Elastic Burst + Weighted Fair-Share** with soft per-tenant LRU eviction on private CAS:
   - Starter (\$50 default): `fair_share_weight = 1`, `max_concurrent_jobs = 32`, `max_private_cas_bytes = 20 GiB`, `max_session_pin_bytes = 4 GiB`
   - Pro (\$200 tier): `fair_share_weight = 4`, `max_concurrent_jobs = 128`, `max_private_cas_bytes = 100 GiB`, `max_session_pin_bytes = 8 GiB`
   - Enterprise: custom weights/caps + dedicated `tenant_pool` (all fields overridable per tenant in the token registry).
4. **Release targets & M9e split:** Split M9e into **M9e-1** (CLI onboarding: `login`/`init`/`doctor`/`usage`) and **M9e-2** (GitHub Actions + release packaging + Docker images), targeting Linux `x86_64`, Linux `aarch64`, and macOS `aarch64` client binaries plus Linux `x86_64`/`aarch64` Coordinator & Worker Docker images.

---

## 6. Milestones (Ordered)

Each milestone is sized to one cohesive 3–6 phase implementation plan:

1. **M9a-1 — Role-Separated Auth, Token Registry & Identity/Admin Contracts**
   - *Delivers:* Coordinator SQLite hashed token registry with `Tenant` / `Worker` / `Prewarmer` / `Admin` roles, server-bound `allowed_pools` / `worker_id_prefix`, anti-hijack worker session ownership (`(token_id, tenant_pool)`), and live token lifecycle management (CLI + admin RPC without restart), preserving legacy single-token/unauthenticated LAN mode; role enforcement across all three gRPC services (restricting `UploadBlobLive` to `Worker` and forbidding `PutCObjectResult` for `Prewarmer`); `WhoAmI` RPC; client-compatible anonymized quota-capped capability-grouped `ClusterStatus` for `Tenant` callers (`0` for CAS/AC stats until M9a-2); automatic suppression of direct-fetch HMAC secrets and `DirectBlobHint` minting in multi-tenant mode; E2E role-enforcement and anti-hijack tests.
   - *Depends on:* M8g (`fe4aaf4`).
   - *Leaves out:* Partitioned AC/CAS storage (M9a-2), worker sandboxing (M9b), pre-warmer CLI (M9c), fair scheduling & metering (M9d).

2. **M9a-2 — Tenant-Partitioned Storage, Proof-of-Possession CAS & Session Isolation**
   - *Delivers:* Namespace-partitioned Rust `action_cache` (private-then-public read; caller-namespace-only write) and strictly tenant-private `c_action_cache`; durable `(namespace, digest)` CAS visibility index enforced across **all** blob-referencing RPCs (`FindMissingBlobs`, `PrepareAction`, `DownloadBlob`, `BatchDownloadBlobs`, `Execute`, `ExecuteShards`, `PutCObjectResult`) with Proof-of-Possession uploads, zero existence/size oracle, and `"public"`-only pre-fetch short-circuiting in `CratesIoFetcher`; worker output provenance verification bound to `worker_token_id` preventing compromised workers from claiming unuploaded digests; namespace-authorized, deduplicated `LiveUploadRegistry` binding live worker outputs to the originating job's namespace before completion; worker-scoped CAS download authorization covering active job inputs and dynamic shard/bitcode intermediates; `CasStore` eviction hook syncing evicted digests to the visibility index and hot cache plus reserved `"public"` capacity protection; `(namespace, session_id)`-scoped session leases (with per-tenant session count & pin caps); E2E cross-tenant isolation, `CratesIoHint` anti-oracle, output-provenance, exfiltration-resistance, and live-upload tests.
   - *Depends on:* M9a-1.
   - *Leaves out:* Worker OS sandboxing (M9b-1/M9b-2), ActionKey canonicalization & pre-warmer CLI (M9c), per-tenant quotas & metering (M9d).

3. **M9b-1 — Server-Side Request Allowlist, `bwrap` `rustc` Sandbox & Pool Enforcement**
   - *Delivers:* Client stripping of linker-only `-C`/`--codegen` flags on non-linking (`LinkMode::None`) invocations; strict server/worker allowlist for `normalized_args` (rejecting incoming `@`, `--target`, unsafe `-C`/`--codegen` forms including `profile-sample-use`/`profile-generate`, `remap_overrides` injections) and forbidden-env guard (including `cc`-hijacking env vars), plus disallowing `auto_install_toolchains` for `Tenant` principals; Linux `bwrap` namespace per-job sandbox (`linux-ns`) aligned to `/__many_rusts__` with isolated network/PID/mount/IPC/UTS namespaces, RO bind-mounted toolchain/runtime/host C linker+CRT/CAS inputs and RO `many-rusts-lld-driver` binary, per-job writable emit/tmp/IPC directory, mandatory no-symlink host-boundary read enforcement for all worker reads from sandbox-writable dirs, sandbox-to-host path translation for pipelined metadata and depfiles, disabled shared jobserver FIFO & nightly CGU plugin sharding, `bitcode_sharding_supported = false` on `linux-ns` workers until M9b-2, per-job rlimits/cgroups, and fail-closed startup `bwrap` self-test probe; worker `sandbox_mode` + server-verified `tenant_pool` enforcement across all 5 Coordinator dispatch paths (including wait-queue slot reservation matching) with `require_sandboxed_workers = true` in multi-tenant mode; E2E adversarial sandbox-escape, host-symlink, network-denial, and CAS-inode-integrity tests.
   - *Depends on:* M9a-1 (for role & server-bound `allowed_pools` enforcement).
   - *Leaves out:* Sandboxed bitcode CGU helper subprocess (M9b-2), Firecracker microVMs, macOS/Windows worker sandboxing.

4. **M9b-2 — Sandboxed Bitcode CGU Helper Subprocess**
   - *Delivers:* Routes all four `compile_bc_to_obj` (`libLLVM`) call sites (distributed CGU tasks, local shard-0 fallback, LLD bitcode swap shim fallback, and rlib repacking) through a `bwrap`-sandboxed internal worker helper subprocess with network/filesystem/rlimit isolation, sandbox-safe no-symlink `LldBitcodeSwapRequest` path translation and RO-mounted compiled bitcode outputs, re-enabling M7e/M8d bitcode sharding on `linux-ns` cloud workers; E2E bitcode-sharded sandbox & adversarial bitcode-crash isolation tests.
   - *Depends on:* M9b-1.
   - *Leaves out:* Nightly CGU plugin sharding in `linux-ns` mode, Firecracker microVMs.

5. **M9c — ActionKey Canonicalization, Public Pre-Warmed `crates.io` Cache Tier & `many-rusts prewarm`** *(deferred — on hold per user request)*
   - *Delivers:* Version-negotiated (`v3`) D17 ActionKey canonicalization (stripping TTY diagnostic formatting flags strictly under `--cap-lints allow`, decoupling Linux `WorkerNativeLibc` keys from caller `max_worker_glibc` via lookup-side `linked_glibc <= max_worker_glibc` with CAS-live lowest-glibc retention and private-to-public fallthrough, while keeping `v2` compatibility with M8g LAN Coordinators); `cache_tier` (`private` vs. `public`) attribution surfaced in cache responses and client traces; `many-rusts prewarm` CLI subcommand + curated starter seed catalog (excluding synthetic workspace driver crates from `"public"`); E2E test proving a brand-new interactive/different-glibc Tenant B (including custom Cargo linker configs) hits `"public"` pre-warmed artifacts on its very first cold build with zero worker execution and cannot poison `"public"`.
   - *Depends on:* M9a-2 (for `"public"` AC/CAS tier and protected public CAS capacity) and M9b-1 (for non-linking linker-flag stripping & safe shared cloud workers).
   - *Leaves out:* Automated continuous `crates.io` firehose mirroring / web UI.

6. **M9d — Multi-Tenant Fair Scheduling, Quotas & Usage Metering**
   - *Delivers:* Elastic burst + weighted fair-share wait-queue scheduler (`active_jobs / fair_share_weight`, server-clamped `estimated_duration_ms`, per-tenant `fair_share_weight`, `max_concurrent_jobs` — Starter `32` / Pro `128`, `max_queued_jobs`, and per-tenant `crates.io` fetch concurrency caps); per-tenant private CAS / session-pin / AC quotas (Starter `20 GiB`/`4 GiB`, Pro `100 GiB`/`8 GiB`, overridable per tenant) with refcount-aware soft per-tenant LRU eviction; durable Coordinator SQLite per-tenant usage rollups; authenticated `GetUsage` RPC + `many-rusts usage` CLI + optional admin-bound Prometheus `/metrics` endpoint; E2E noisy-neighbor fairness, quota enforcement, and metering accuracy tests.
   - *Depends on:* M9a-2.
   - *Leaves out:* External billing/Stripe integration and web portal.

7. **M9e-1 — Developer Onboarding CLI (`login`, `init`, `doctor`, `usage`)**
   - *Delivers:* `many-rusts login` (`WhoAmI` validation, `0600` token file, atomic config update, local daemon stop/restart), `many-rusts init` (workspace/toolchain/`auto_env_discovery` setup helper), `many-rusts doctor` (end-to-end TLS/auth/RTT/worker/daemon/linker diagnostics), and `many-rusts usage` polish integrated into `doctor`; E2E CLI onboarding (`login`/`doctor`) tests.
   - *Depends on:* M9a-1 (`WhoAmI`), M9d (`GetUsage` for `doctor`/`usage` summary).
   - *Leaves out:* GitHub Actions composite action, release tarballs, install script, Dockerfiles (M9e-2).

8. **M9e-2 — GitHub Actions, Prebuilt Release Packaging & Production Docker Images**
   - *Delivers:* Reusable GitHub Actions composite action using `0600` temp token files; automated release workflow producing versioned Linux `x86_64`/`aarch64` and macOS `aarch64` tarballs + SHA-256 checksums; curl-able install script; production Coordinator and `bwrap`-sandboxed Worker Docker images (with userns deployment docs); smoke verification of packaging/container builds.
   - *Depends on:* M9b-1 (sandboxed Worker container posture) and M9e-1 (CLI subcommands included in release binaries).
   - *Leaves out:* Homebrew tap / Debian APT repository hosting.
