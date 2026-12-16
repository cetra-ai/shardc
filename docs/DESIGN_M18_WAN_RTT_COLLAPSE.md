# Design Doc: WAN Round-Trip Collapse — 1-RTT Optimistic Execute & Zero-RTT Local Action Cache (M18)

> **Status:** M18a Approved (Option 1: `512 KiB` / `2 MiB` inline cap); M18b deferred until after M18a benchmarks  
> **Baseline:** `v1.0.0` (`115bed7`), following M8 WAN Latency & Caching and live transatlantic (`~200ms` RTT) `rust-analyzer` benchmarks.

---

## 1. Motivation

Even after M8 introduced `PrepareAction`, `ExecuteRequest.inline_inputs`, and pipelined early `.rmeta` streaming, sequential crate chains over high-RTT WAN links (e.g., Europe to US-East, `~200ms` RTT) still pay avoidable round-trips on every critical-path crate:

1. **Cold builds still pay 2–3 RTTs per sequential crate:**
   - Any crate referencing a remote thin-target stub not yet recorded in the daemon's in-memory remote-digest set, any registry crate with `crates_io_hints`, or any workspace crate whose bundled source tree exceeds the `64 KiB` single-blob inline cap falls off the 1-RTT `Execute` fast path into `PrepareAction` → (`BatchUploadBlobs`) → `Execute`.
   - Yet the coordinator's `Execute` handler already performs Action Cache lookup first, ingests `inline_inputs`, runs `crates.io` server-side fetch and input pinning, and emits `MissingBlobsEvent` if any blob is actually absent.
2. **Clean rebuilds (`cargo clean && cargo build`) and parallel git worktrees still pay 1 RTT per sequential crate level:**
   - Because Cargo drives the dependency graph locally via `RUSTC_WRAPPER`, every sequential level of a cached rebuild blocks on a coordinator `PrepareAction` RPC just to retrieve `ActionResult` metadata and small `.d` dep-info bytes that this machine already saw in a prior build or sibling worktree.
   - Across a 20–30 level workspace DAG like `rust-analyzer`, 1 RTT per level adds seconds of pure network idle time even at 100% cache hit rate.

---

## 2. Goals and Non-Goals

### Goals
- **Collapse cold WAN misses to 1 RTT for the common case:** Go straight to `Execute` without a preceding `PrepareAction` / `FindMissingBlobs` round-trip whenever non-inlined inputs are already expected to exist remotely (remote thin-target stubs, coordinator-fetchable `crates.io` bundles, or known remote digests) and remaining local inputs fit within a negotiated inline budget.
- **Raise the client-to-coordinator inline input budget safely:** Allow medium-to-large workspace source bundles (up to `512 KiB` per blob / `2 MiB` total wire and decoded bytes, zstd-compressed on the wire) to travel inline on `Execute` and `ExecuteShards` against updated coordinators while remaining 100% backward-compatible with older coordinators and older workers.
- **Deliver sound 0-RTT cache hits for repeat builds and parallel worktrees:** Persist a bounded local Action-Cache index on the client daemon (storing verified `ActionResult` metadata and small non-stub outputs such as `.d` dep-info, never `.rlib`/`.rmeta`/`.so` bytes), verified and session-pinned against the coordinator in a single build-start RPC that also creates/renews the session lease so local stubs can never point to evicted or purged CAS blobs.
- **Preserve every existing security, billing, and soundness invariant:**
  - Zero stale stubs or mid-build CAS evictions causing `MissingStubs` build failures.
  - Immediate invalidation on tenant cache purge (`PurgeTenantCache`), session lease loss/expiry, or coordinator DB reset.
  - Enforcement of authentication, suspension, minimum client version, trial limits, `should_skip_action_cache` exclusions (`WorkerNativeLibc` binaries/doctests and `WorkerNativeLibc` proc-macros without `max_worker_glibc`), `linked_glibc` compatibility, LTO/sharding action-key isolation, and `max_cached_binary_bytes` caps on every build.
  - Clean degradation to existing 1-RTT / legacy RPC flows when talking to older coordinators or when local AC is disabled.

### Non-Goals
- **No remote Cargo orchestration:** Cargo continues running locally via `RUSTC_WRAPPER` and `build.rs` continues running locally.
- **No local storage of `.rlib`, `.rmeta`, `.so`, or final binary payloads:** Thin `./target` stays thin; final linked binaries are still fetched from CAS (saving 1 RTT by skipping `PrepareAction`, then downloading directly).
- **No cross-machine proactive AC index push:** The local AC index is populated from builds executed on that client machine (covering `cargo clean`, branch switches, and parallel git worktrees on the same host); first-ever hits from another teammate's or CI's cache still resolve in 1 RTT remotely and then populate the local index.
- **No local Action Cache for `shardc-cc` C/C++ objects:** Scoped to Rust `ActionResult` entries in M18; C/C++ caching remains coordinator-backed.
- **No heuristic local compilation of tiny crates:** Out of scope for M18.

---

## 3. Architecture & Contracts

M18 consists of two orthogonal, independently deliverable capabilities:

```
┌────────────────────────────────────────────────────────────────────────────┐
│ Client (`shardc cargo` + daemon)                                           │
│                                                                            │
│  Build start (async, overlaps Cargo startup):                              │
│    workspace_key (git-common-dir) ──▶ lookup recent local AC digests       │
│      ──▶ VerifyAndPinOutputs (1 RTT once; creates/renews session lease     │
│          and bootstraps cache_epoch + max_cached_binary_bytes even when    │
│          local AC is empty)                                                │
│                                                                            │
│  Per crate invocation:                                                     │
│    1. [M18b] Local AC Index lookup (0 RTT if verified & session-pinned)    │
│         └─ hit: write stubs + cached .d locally (0 RTT)                    │
│                 or download linked binary directly (1 RTT)                 │
│    2. [M18a] Optimistic 1-RTT Execute (when non-inline inputs are stubs,   │
│         coordinator-fetchable crates.io bundles, or known remote digests,  │
│         and local inputs fit negotiated inline cap)                        │
│         └─ on MissingBlobsEvent: fail on missing stubs, else upload & retry│
│    3. Fallback: PrepareAction -> BatchUploadBlobs -> Execute (unchanged)   │
└────────────────────────────────────┬───────────────────────────────────────┘
                                     │ Additive gRPC (PROTOCOL_VERSION = 1)
                                     ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Coordinator                                                                │
│  [M18a] Advertises inline input cap on ClusterStatus; validates & ingests  │
│         up to cap into CAS; strips blobs exceeding legacy worker cap       │
│         (64 KiB / 512 KiB) from all AssignJob dispatch paths so workers    │
│         fetch them over LAN CAS.                                           │
│  [M18b] Maintains durable per-namespace cache_epoch (rotated on purge);    │
│         returns matched_action_key on AC hits/completions; adds            │
│         lease_created to RenewSessionLease; exposes VerifyAndPinOutputs    │
│         (auth + quota + lease + pre/post epoch check + bulk CAS visibility │
│         verification + budget-capped session pinning).                     │
└────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 1-RTT Optimistic `Execute` & Negotiated Inline Cap (M18a)

- **Optimistic remote classification:**
  - Treat an input manifest entry as optimistically resident on the coordinator (not requiring a pre-flight `PrepareAction` / `FindMissingBlobs` round-trip) when any of the following hold:
    1. Its digest is already in the daemon's in-memory known-remote digest set;
    2. It is a local thin-target stub (which can never be uploaded from disk anyway); or
    3. It is covered by `crates_io_hints` **and** the coordinator advertises `crates.io` server-side fetch support (`supports_crates_io_fetch = true`).
  - Only local non-stub, non-hinted inputs that exceed the active inline budget force the `PrepareAction` → upload → `Execute` path.
  - When no input forces `PrepareAction`, the daemon inlines the remaining local inputs into `ExecuteRequest` and calls `Execute` directly in 1 RTT (for both normal and `--no-cache` builds).
- **Safe failure, stale-channel recovery, retry, and `known_remote_digests` soundness:**
  - **1-shot stale-channel reconnect:** When `Execute` is called directly without a preceding `PrepareAction`, a transport/connect error before `AcceptedJobId` or `PipelinedMetadata` evicts the stale HTTP/2 channel, reconnects, and retries `Execute` once (matching `PrepareAction`'s existing stale-channel recovery so idle NAT/VPN reconnects do not trigger spurious local fallbacks). This 1-shot stale-channel reconnect budget is independent from the 1-shot `MissingBlobsEvent` upload-and-retry budget below.
  - If an optimistically assumed stub was evicted from remote CAS, `Execute` emits `MissingBlobsEvent`, and the client immediately detects missing stubs and reports `MissingStubs` (identical to the `PrepareAction` path, never attempting to upload a stub).
  - If a `crates.io` fetch fails or a known-remote digest was evicted, `Execute` emits `MissingBlobsEvent`, the client forgets the missing digests, uploads only the missing blobs, clears already-ingested `inline_inputs`, and retries `Execute` once.
  - **Soundness rule for `known_remote_digests`:** Because the coordinator short-circuits an `Execute` Action Cache hit *before* ingesting `inline_inputs` or verifying/pinning `input_manifest`, the daemon records `input_manifest` digests (and `inline_inputs`) into `known_remote_digests` **only** once the coordinator has actually passed input ingestion and pinning — i.e., upon `AcceptedJobId`, `PipelinedMetadata`, or a non-AC-hit `Completed`, **never** on an `Execute` AC hit.
- **Negotiated inline input cap with mixed-version safety:**
  - Add additive capability fields on `ClusterStatus` advertising the coordinator's maximum accepted client inline input limits (`max_inline_input_file_bytes`, `max_inline_input_total_bytes`; default on updated coordinators: `512 KiB` per blob, `2 MiB` total; `MAX_INLINE_INPUT_BLOBS` remains `256`). Both wire and decoded sizes are bounded by these limits.
  - Older coordinators omit these fields (`0`), causing updated clients to remain at the legacy `64 KiB` / `512 KiB` limits. Clients also clamp coordinator-advertised values to a bounded client ceiling (`<= 512 KiB` per blob, `<= 2 MiB` total, with `file_bytes <= total_bytes`) so a misconfigured or untrusted coordinator cannot induce oversized client inline buffers.
  - Coordinator request validation uses parameterized inline-input limits across both `Execute` and `ExecuteShards`, while worker-side validation and decoding remain strictly at legacy `64 KiB` / `512 KiB`.
  - After ingesting and pinning `inline_inputs` into Coordinator CAS (still subject to zstd decompression-bomb bounds and tenant CAS quotas), the coordinator **strips any inline input that would exceed legacy worker caps (`<= 64 KiB` per blob wire & decoded, `<= 512 KiB` cumulative wire & decoded) across every `AssignJob` dispatch path** (unsharded `Execute`, CGU-sharded, bitcode-sharded, and `ExecuteShards`). Stripped blobs are already committed and pinned in Coordinator CAS and are fetched by workers over sub-millisecond LAN CAS, preserving 100% compatibility with older workers and keeping coordinator-to-worker job messages small.
- **Client configuration:**
  - Optional toggle `client.optimistic_execute` (default `true`), propagated per-request to the daemon (with daemon config as default) so users and benchmarks can A/B-test against an already-running warm daemon without restarting it.

### 3.2 Zero-RTT Local Action-Cache Index with 1-RTT Build-Start Verify & Pin (M18b)

- **Coordinator durable `cache_epoch`:**
  - The Action Cache SQLite database persists an opaque random `cache_epoch` token per namespace (`legacy`, `public`, and each tenant namespace created lazily on first read/write).
  - Any tenant cache purge (`PurgeTenantCache`) atomically rotates that tenant's `cache_epoch` to a new random token. Recreating or wiping the coordinator's Action Cache DB naturally generates fresh random epochs.
  - For any multi-tenant caller, the effective epoch returned to the client combines the tenant's private epoch and the `"public"` namespace epoch so invalidations in either namespace are detected in O(1).
- **Authoritative `matched_action_key` on AC hits and completions:**
  - Add an additive optional `matched_action_key` field on `PrepareActionResponse`, `GetActionResultResponse`, and `ExecuteEvent`, populated by updated coordinators **only** when an Action Cache entry was actually matched or written (omitted whenever coordinator skipped AC write — e.g., `should_write_ac == false` for pre-M8b `UploadBlobLive` binaries, cap exceeded, `linked_glibc == None` proc-macros, AC write failure, or `put_in_preserving_lower_glibc` preserving an existing lower-glibc entry).
  - Because `cache_epoch` is only bootstrapped against M18b+ coordinators, the client **requires** a non-empty `matched_action_key` (validated to equal one of `{primary_key, secondary_key, bitcode_key}` for the request) to write an entry into `local_ac.db`; if omitted, the client skips local AC write. This guarantees both LTO/sharding key isolation (since `allow_cgu_sharding` is not in `primary_key`) and strict alignment with coordinator AC write policy.
- **Additive `lease_created` on `RenewSessionLeaseResponse`:**
  - Add an additive `bool lease_created` field to `RenewSessionLeaseResponse` (set `true` whenever `renew_session_lease` created a brand-new empty server-side lease rather than extending an existing live lease — e.g., after coordinator restart, lease expiry, or `SetTenantSuspended` releasing leases behind a persistent HTTP/2 channel).
  - Because the coordinator has already registered a fresh live lease under that exact `session_id` when returning `lease_created == true`, the daemon **adopts** that server lease under the same `session_id` (updating `ttl_secs` and `last_renewed`), clears `session_pinned_digests`, and marks `verified = false` — catching silent server-side pin loss with zero leaked tenant session slots and zero extra RTTs.
- **Coordinator additive `VerifyAndPinOutputs` RPC (on `ExecutionService`):**
  - Enforces the full client RPC guard stack: principal auth, role check (`Legacy`, `Tenant`, `Prewarmer`), `require_not_suspended`, `require_min_client_version`, and `require_trial_within_limits`.
  - **Request contract:** required non-empty `session_id` (empty `session_id` rejected with `InvalidArgument`), optional `known_cache_epoch`, and a bounded list of unique output `digests` to verify and pin (capped per request, e.g., `4,096` digests; empty `digests` is valid and bootstraps lease + `cache_epoch` + `max_cached_binary_bytes`).
  - **Implicit session lease creation/renewal (1 RTT cold startup):** `VerifyAndPinOutputs` creates or renews the caller's `session_id` lease as part of the same RPC, returning `ttl_secs` and `lease_created: bool`. On `VerifyAndPinOutputs`, `lease_created == true` means *prior* server-side pins under that `session_id` were absent/dropped, while the digests verified and pinned by **this** call ARE now pinned in that new lease — so the client discards any *prior* `session_pinned_digests`, adopts the new lease and the digests pinned by this response, and marks the session **verified** (provided `!epoch_mismatch` and generation has not advanced).
  - **Response contract:** current effective `cache_epoch`, `epoch_mismatch: bool`, `ttl_secs`, `lease_created: bool`, current `max_cached_binary_bytes`, `missing_digests` (absent or invisible in CAS across local SSD and S3), `unpinned_digests` (present and visible in CAS, but skipped because pinning would exceed the speculative pre-pin budget), and `pinned_count`.
  - **Pre- and post-pin epoch check & unified pin-budget accounting:** Coordinator creates or renews the caller's `session_id` lease first (so even pre-pin `epoch_mismatch` responses return a live `ttl_secs` / `lease_created` that the client adopts, avoiding an extra `RenewSessionLease` RTT on subsequent misses) and then reads the effective `cache_epoch` before verifying/pinning; if `known_cache_epoch` is non-empty and differs, it immediately returns `epoch_mismatch = true` with the new epoch without pinning. Otherwise it verifies CAS presence/visibility and pins into `session_id` under unified speculative ceilings: local SSD pre-pins are capped at 50% of `session_lease_max_fraction`, and combined local SSD + S3 speculative pre-pins are capped at 50% of per-tenant `max_session_pin_bytes` (when configured, across both tiered and S3-only zero-local-cap coordinators). Quota-skipped digests are reported in `unpinned_digests` rather than `missing_digests`. Finally, the coordinator re-reads `cache_epoch` after pinning: if a concurrent `PurgeTenantCache` rotated the epoch mid-RPC, it releases the newly added pins and returns `epoch_mismatch = true` with the new epoch.
  - **Backward compatibility:** Legacy coordinators return `Code::Unimplemented`; clients cache that flag per `(coordinator_url, channel_gen)` and bypass local AC cleanly.
- **Client persistent Local Action-Cache Store (dedicated module):**
  - Stored in a bounded SQLite WAL database under the client data directory (default caps: `50,000` entries and `256 MiB`, LRU eviction; configurable and toggleable via `client.local_ac_enabled`, default `true`, propagated per-request on both `StartBuild` and `ExecuteRemote` so warm daemons reflect overrides immediately).
  - **Deterministic 0-RTT `tenant_scope`:** Partitioned by `(coordinator_url, tenant_scope, action_key)` where `tenant_scope` is `"legacy"` when no auth token is configured, or `BLAKE3(auth_token)` hex when an auth token is configured. This is known immediately on a cold daemon without a `WhoAmI` RTT, isolates accounts/tenants on the same coordinator, and never persists raw credentials.
  - **Canonical cross-worktree `workspace_key` (many-to-many association):** Derived from the canonicalized git common directory (`git rev-parse --git-common-dir`, identical across all sibling git worktrees and member subdirectories of a repository), falling back to the nearest ancestor `Cargo.lock` path or lexical workspace root outside git. Passed through build-start and `ExecuteRemote` requests and stored as a many-to-many mapping `(coordinator_url, tenant_scope, workspace_key, action_key)` (pruned alongside entry LRU) so sibling worktrees pre-pin each other's entries and multiple unrelated repositories sharing registry crates (`serde`, `syn`, `tokio`) do not overwrite each other's workspace membership.
  - Tracks per-`(coordinator_url, tenant_scope)` `cache_epoch` and `max_cached_binary_bytes`.
  - **Epoch-first pre-RPC snapshot invariant (no unepoched or pre-purge writes):** The client never writes entries to `local_ac.db` while `cache_epoch` for `(coordinator_url, tenant_scope)` is unknown, and purges any orphaned rows lacking a recorded `cache_epoch` before verifying. Before issuing any remote `PrepareAction`, `GetActionResult`, or `Execute` RPC, the daemon snapshots `expected_epoch = current_known_epoch()` (for a raw `RUSTC_WRAPPER` build with unknown epoch, it either runs the lazy `VerifyAndPinOutputs(digests = [])` bootstrap *before* the remote RPC or skips writing that first un-epoched RPC while bootstrapping for subsequent crates). A local AC write commits **only** if `expected_epoch` was `Some(e)` pre-RPC and the daemon's current recorded `cache_epoch` is still `Some(e)` at write time — closing both the pre-purge adoption hole and concurrent in-flight RPC resurrection across `PurgeTenantCache`. Because `StartBuild` always invokes `VerifyAndPinOutputs` (even with `digests = []` when local AC is empty, unless `local_ac_enabled == false`), both `cache_epoch` and `max_cached_binary_bytes` are bootstrapped cleanly on Build 1 before any entries are stored.
  - Each entry stores serialized `ActionResult` metadata (`exit_code == 0` only, preserving `embeds_canonical_src_path` / `embeds_canonical_out_path`), small non-stub output blobs needed for local materialization (e.g., `.d` dep-info captured from finalized downloaded/preloaded outputs — covering both wire `inline_blobs` and S3-spilled CAS downloads — bounded to the inline output cap), and `last_accessed_ns`. Never stores `.rlib`, `.rmeta`, `.so`, `.dylib`, `.rcgu.o`, or linked executable bytes locally.
  - **Write guards mirroring coordinator AC policy:** Populate local AC only when `!should_skip_action_cache(&req)`, `exit_code == 0`, the pre-RPC `expected_epoch` still matches the current recorded `cache_epoch`, a valid `matched_action_key` was returned by the coordinator, and `!result.embeds_canonical_src_path && !result.embeds_canonical_out_path` (avoiding dead leaked entries that waste pre-pin budget); also skip `WorkerNativeLibc` proc-macros with `linked_glibc == None` and `is_linked_binary` results when `max_cached_binary_bytes == 0` or total output bytes exceed `max_cached_binary_bytes`.
- **Build-start async verify & pin, generation-guarded serialization, and raw `RUSTC_WRAPPER` lifecycle:**
  - `shardc cargo` notifies the daemon at build start with `workspace_key`, `local_ac_enabled: bool`, and `upload_telemetry: bool` whenever the daemon is active, and always exports `SHARDC_BUILD_ID` to the child `cargo` process (even when `upload_telemetry == false`; span recording continues gating independently on `upload_build_telemetry`). `ExecuteRemote` carries `build_id: Option<String>` so explicit `shardc cargo` builds are cleanly distinguished from raw `RUSTC_WRAPPER` invocations. When `upload_telemetry == false`, the daemon skips build-telemetry registration and `ReportBuild` upload; when `local_ac_enabled == false`, the daemon skips `VerifyAndPinOutputs` and speculative pinning.
  - **Shared serialized lease coordination:** `VerifyAndPinOutputs` and `ensure_session_lease` share the same per-coordinator session-lease state and serialization lock, and `ExecuteRemote` / `ExecuteShards` awaits any pending `VerifyAndPinOutputs` generation (bounded timeout) *before* calling `ensure_session_lease`, guaranteeing a cold daemon mints a single `session_id` in 1 RTT without racing to create duplicate leases.
  - **Generation-guarded concurrent multi-workspace queuing:** Each `StartBuild` (when `local_ac_enabled == true`) synchronously increments a per-coordinator monotonic `verify_generation` and sets `verified = false` before acknowledging `StartBuild`, then queues its own `VerifyAndPinOutputs(workspace_digests)` pass (never coalesced away) on the per-coordinator lock. In the completion/finally path of **every** queued pass (including `epoch_mismatch`, `Code::Unimplemented`, and any RPC/auth/timeout error), `completed_verify_generation` advances unconditionally to this pass's generation and wakes all waiters so no subsequent `ExecuteRemote` / `ExecuteShards` stalls on an already-finished pass:
    - When the pass succeeds with `!epoch_mismatch`: if `!lease_created`, newly pinned digests are **merged** into `session_pinned_digests` (so concurrent builds of different repositories on the same daemon do not evict each other's still-pinned digests); if `lease_created`, prior `session_pinned_digests` are replaced by this pass's pinned digests; and `verified` is set to `true` **only if** `verify_generation` has not advanced past this pass's generation.
    - When the pass terminates with `epoch_mismatch`, `Code::Unimplemented`, or any error: `verified` remains `false` (and on `epoch_mismatch`, the returned live lease `ttl_secs` / `lease_created` is still adopted while clearing `session_pinned_digests` and purging `local_ac.db`).
    - `ExecuteRemote` awaits until `completed_verify_generation >= current_verify_generation` (bounded timeout), ensuring a newer build never passes Gate 3 using an earlier build's pre-suspension or pre-purge verification.
  - **Isolated raw `RUSTC_WRAPPER` verification lifecycle:** For raw `RUSTC_WRAPPER` invocations (`build_id == None`), raw verification validity (`raw_verified_until` and `last_raw_crate_at`) is tracked **separately** from explicit `StartBuild`'s `verified` flag so a finished `shardc cargo` build never grants an unverified 0-RTT window to a subsequent raw `RUSTC_WRAPPER` build. The first raw invocation (when raw verification is absent/expired, or when `cache_epoch` is unknown) triggers a lazy generation-incremented `VerifyAndPinOutputs` pass *before* remote execution / local AC lookup; raw verification remains valid only while consecutive raw crate invocations stay within a bounded idle window (e.g., 5s idle gap or 60s max validity without re-verification) so separate raw builds always re-verify suspension, trial limits, `min_client_version`, and `cache_epoch`.
  - **Strict session-pin integrity:** Verified pinned digests are tracked per `(coordinator_url, channel_gen, session_id)` together with `verified`, raw verification timestamps, and generation counters:
    - Channel reconnect, `epoch_mismatch`, or any non-`Unimplemented` error from `VerifyAndPinOutputs` (auth, suspension, trial exhaustion, min client version, transport timeout) clears `session_pinned_digests`, sets `verified = false`, and clears raw verification validity.
    - Local session lease expiry (`elapsed >= ttl_secs`) or `RenewSessionLease` failure/timeout clears `session_pinned_digests`, sets `verified = false`, clears raw verification validity, and removes the local lease entry so the next lease/verify RPC mints a fresh `session_id`.
    - `RenewSessionLease` returning `lease_created == true` adopts the newly created server lease under that same `session_id` (updating `ttl_secs` / `last_renewed`), clears `session_pinned_digests`, sets `verified = false`, and clears raw verification validity.
    - `VerifyAndPinOutputs` returning `lease_created == true` (with `!epoch_mismatch`) discards prior `session_pinned_digests`, adopts the newly created lease and this pass's pinned digests, and marks the appropriate verification state valid (`verified = true` for `StartBuild` if generation matches, or raw verification timestamps for raw-triggered passes).
- **Sound 0-RTT hit contract (all 6 gates must pass):**
  1. `client.local_ac_enabled` is true, `!should_skip_action_cache(&req)`, and the coordinator has not returned `Unimplemented` for `VerifyAndPinOutputs`.
  2. A matching `ActionResult` exists in the local AC store for `(primary_key, secondary_key, bitcode_key)` under `(coordinator_url, tenant_scope)`.
  3. The active non-empty `(coordinator_url, channel_gen, session_id)` has a matching `cache_epoch` and valid verification for this invocation's mode: for explicit `shardc cargo` builds (`build_id.is_some()`), `verified == true` with `completed_verify_generation >= current_verify_generation` (awaiting any queued verify/pin generation with a bounded timeout); for raw `RUSTC_WRAPPER` builds (`build_id.is_none()`), unexpired raw verification validity (triggered lazily before lookup).
  4. `linked_glibc` is compatible for the current request (`linked_glibc_compatible_for_request`).
  5. If the request is a linked binary (`is_linked_binary`), the coordinator's reported `max_cached_binary_bytes > 0` and total output bytes do not exceed it.
  6. Every output digest referenced by the cached `ActionResult` (both stub-eligible outputs and any linked binary / non-thin-target output to be downloaded) is in `session_pinned_digests` for the current active session, **and** every required non-stub small output (such as `.d` dep-info) is present in the local AC store's cached blobs (while linked binaries and `thin_target = false` outputs proceed directly to 1-RTT CAS download without `PrepareAction`).
  - If **any** gate fails, the invocation falls through transparently to the normal remote pipeline (M18a / `PrepareAction`).
  - **Stale-entry cleanup:** On `epoch_mismatch`, the daemon purges all local AC rows for that `(coordinator_url, tenant_scope)`, clears `known_remote_digests` for that `coordinator_url`, and records the new `cache_epoch`. On `missing_digests`, runtime `MissingStubs`, or `OutputDownloadError::NotFound(digest)` during a 1-RTT local AC hit download, the daemon deletes every local AC entry referencing those digests, removes them from `session_pinned_digests`, and forgets them from `known_remote_digests`. On `unpinned_digests`, local AC rows are preserved intact while those digests stay out of `session_pinned_digests`.
- **Observability & usage accounting:**
  - Local AC hits emit the exact same Cargo stdout/stderr/JSON artifact lines, `.d` dep-info, `.rmeta` pairs, and DAG entries as coordinator AC hits.
  - Counted as cache hits in local build summaries, client `ReportBuild.cache_hits`, and `SHARDC_TRACE_FILE` (with `ac_lookup_ms = 0` and an additive `local_ac_hit: bool` trace field). Because 0-RTT hits do not invoke remote AC lookup RPCs, they intentionally do not increment coordinator `GetUsage` AC hit counters or coordinator `action_cache` LRU timestamps (CAS blob pins and mtimes are still refreshed by `VerifyAndPinOutputs`).

---

## 4. Decisions & Trade-Offs

| ID | Decision | Alternatives Rejected | Why |
|---|---|---|---|
| **D1** | **Treat remote stubs and coordinator-fetchable `crates_io_hints` as optimistically resident so `Execute` runs in 1 RTT without `PrepareAction` (with 1-shot pre-accept stale-channel reconnect), and only record `known_remote_digests` on non-AC-hit execution** | (a) Keep forcing `PrepareAction` on stubs/`crates_io_hints`; (b) Mark `input_manifest` known on `Execute` AC-hit `Completed` | Coordinator `Execute` already checks AC first, runs `crates.io` fetch, pins inputs, and emits `MissingBlobsEvent` on any actual absence. Short-circuiting AC hits skips input ingest/pinning, so marking inputs known on AC hits would poison later crates sharing those digests. |
| **D2** | **Negotiate a `512 KiB`/blob (`2 MiB` total) client→coordinator inline cap on `ClusterStatus` for `Execute` & `ExecuteShards` (client-clamped), while stripping >`64 KiB`/>`512 KiB` blobs across all `AssignJob` dispatch paths** | (a) Keep `64 KiB` cap forever; (b) Raise worker `AssignJob` decode cap without negotiation | `TreeBundle` packs a crate's full `.rs` tree into one blob, so almost every workspace crate exceeds `64 KiB` and fell back to 3 RTTs. Negotiating on `ClusterStatus` keeps legacy coordinators safe, and stripping oversized blobs after Coordinator CAS ingest keeps legacy workers 100% compatible with zero LAN overhead. |
| **D3** | **Verify & pin local AC output digests via generation-guarded queued `VerifyAndPinOutputs` sharing serialized session-lease creation, with pre/post-pin epoch checks and `lease_created` on both `VerifyAndPinOutputs` and `RenewSessionLease`** | (a) Trust local AC blindly; (b) Coalesce concurrent workspace verifies; (c) Rotate `session_id` on `RenewSessionLease.lease_created` | Unverified local stubs risk hard `MissingStubs` build failures (`exit 1`) and bypass suspension, trial limits, and `min_client_version`. Generation-guarded queuing prevents concurrent multi-workspace stale checks without losing pins; adopting the server-created lease on `RenewSessionLease.lease_created` avoids leaking server session slots or dropping mid-build pins. |
| **D4** | **Split `VerifyAndPinOutputs` failures into `missing_digests` vs `unpinned_digests`, cap speculative pre-pinning uniformly across local SSD and S3, and require a bootstrapped `cache_epoch` before local AC writes** | (a) Treat pin-quota rejections as `missing_digests`; (b) Populate local AC without a known `cache_epoch` | Conflating quota rejections with CAS absence deletes valid local AC entries and starves mid-build pins; writing unepoched entries lets pre-purge entries survive a `PurgeTenantCache` between Build 1 and Build 2 and drops cold-build linked binaries while `max_cached_binary_bytes` is unknown. |
| **D5** | **Require coordinator-returned `matched_action_key` for local AC writes (no omitted-key fallback) and enforce `!should_skip_action_cache(&req)`, canonical-path-leak, binary-cap, and glibc guards** | Fall back to `primary_key` when `matched_action_key` is omitted, or gate only on `!req.no_cache` | Because `cache_epoch` only bootstraps on M18b+ coordinators, omitted `matched_action_key` means the coordinator intentionally skipped AC write (e.g., pre-M8b `UploadBlobLive` binaries or preserved lower-glibc entries). Requiring `matched_action_key` guarantees exact parity with coordinator AC policy and LTO/sharding key isolation. |
| **D6** | **Use `BLAKE3(auth_token)` (or `"legacy"`) for `tenant_scope` and `git rev-parse --git-common-dir` (with `Cargo.lock`/root fallback) for `workspace_key` in a dedicated SQLite module** | (a) Call `WhoAmI` before pre-pinning; (b) Key by `workspace_root`; (c) Add state directly into the 32k-LOC daemon | Credential-derived `tenant_scope` works at 0 RTT on cold daemons with strict tenant isolation; `git-common-dir` is identical across all sibling git worktrees and subdirectories; a dedicated module keeps the >2k LOC daemon clean. |
| **D7** | **Keep `VerifyAndPinOutputs`, `matched_action_key`, and `lease_created` strictly additive under `PROTOCOL_VERSION = 1` with `Code::Unimplemented` fallback** | Bump `PROTOCOL_VERSION` to `2` | Preserves zero-downtime rolling upgrades between clients and coordinators, matching the established compatibility pattern of `PrepareAction` and `RenewSessionLease`. |

---

## 5. User Decisions & Open Questions

### Resolved (M18a)
1. **Inline input ceiling for M18a:** **Option 1 — `512 KiB` per blob / `2 MiB` total (wire & decoded)**, negotiated via `ClusterStatus` (client-clamped to `<= 512 KiB` / `<= 2 MiB`) with legacy `64 KiB` / `512 KiB` fallback for older coordinators and stripping before `AssignJob` worker dispatch.
2. **Milestone execution:** Ship and benchmark **M18a** first before finalizing M18b.

### Deferred Open Questions (M18b)
1. **Local AC disk cap (`50,000` entries / `256 MiB` SQLite):** Confirm defaults when M18b starts.
2. **Scope of M18b (`shardc cargo` only vs raw `RUSTC_WRAPPER`, and `thin_target = false`):** Revisit after M18a benchmarks (restricting M18b to `shardc cargo` builds can significantly simplify the verification state machine).

---

## 6. Milestones (Ordered)

### Milestone M18a — 1-RTT Optimistic `Execute` & Negotiated Inline Input Cap
- **Delivers:**
  - Optimistic classification of thin-target stubs and coordinator-fetchable `crates_io_hints` digests so cold registry crates and stub-dependent workspace crates bypass `PrepareAction` / `FindMissingBlobs` and run in 1-RTT `Execute` (with 1-shot pre-accept stale-channel reconnect, `MissingBlobsEvent` retry, and `MissingStubs` detection).
  - Sound `known_remote_digests` recording on `AcceptedJobId` / `PipelinedMetadata` / non-AC-hit `Completed` only (never poisoning on short-circuited `Execute` AC hits).
  - Negotiated `512 KiB` / `2 MiB` client-to-coordinator inline input cap advertised via `ClusterStatus` (client-clamped) for `Execute` and `ExecuteShards`, with parameterized coordinator validation and stripping of blobs exceeding legacy worker caps across every `AssignJob` dispatch path so older coordinators and older workers remain 100% compatible.
  - `client.optimistic_execute` config toggle (propagated per-request to warm daemons) and end-to-end tests covering cold 1-RTT paths, stale-channel reconnect, `MissingBlobsEvent` retries, `MissingStubs`, AC-hit non-poisoning, and mixed-version limits.
- **Depends on:** `v1.0.0` (`115bed7`).
- **Leaves out:** Persistent local Action-Cache index and 0-RTT cache hits (M18b), coordinator `cache_epoch`, `VerifyAndPinOutputs`, `matched_action_key`, `lease_created`.

### Milestone M18b — Zero-RTT Local Action-Cache Index with 1-RTT Build-Start Verify & Pin
- **Delivers:**
  - Durable per-namespace `cache_epoch` in the Coordinator Action Cache (rotated atomically on `PurgeTenantCache`), authoritative `matched_action_key` on AC hits/completions, additive `lease_created` on `RenewSessionLeaseResponse`, and additive `VerifyAndPinOutputs` RPC enforcing auth, suspension, minimum client version, trial quotas, implicit session lease creation/renewal (`ttl_secs`, `lease_created`), pre/post-pin epoch checks, CAS visibility (local SSD + S3), and unified budget-capped session pinning distinguishing `missing_digests` from `unpinned_digests`.
  - Dedicated client local Action-Cache SQLite module (bounded LRU, partitioned by `(coordinator_url, tenant_scope)` with credential-derived `tenant_scope`, indexed by `git-common-dir` `workspace_key` across sibling worktrees, epoch-first & `matched_action_key`-required write guards, canonical-path-leak exclusion, storing `ActionResult` metadata and small non-stub outputs including S3-spilled `.d` files).
  - Async build-start verify & pin (always bootstrapping `cache_epoch` + `max_cached_binary_bytes` when `local_ac_enabled`, decoupled from `upload_telemetry`, sharing serialized session-lease creation, generation-guarded queuing & pin merging across concurrent workspaces) overlapping Cargo startup, bounded-recency lazy verify & pin for raw `RUSTC_WRAPPER` usage, session-loss detection & error invalidation, 6-gate sound 0-RTT local hit path mirroring coordinator `should_skip_action_cache` / binary / glibc guards, stale-entry & `known_remote_digests` cleanup on epoch mismatch / `missing_digests` / `MissingStubs` / `OutputDownloadError::NotFound`, per-request `client.local_ac_enabled` propagation on `StartBuild` and `ExecuteRemote`, trace & build-summary telemetry, and full E2E coverage.
- **Depends on:** M18a (so `execute_remote_pipeline` and `ClusterStatus` extensions land linearly without merge conflicts).
- **Leaves out:** Local caching of `.rlib` or binary payloads, `shardc-cc` local AC, remote Cargo orchestration, cross-machine AC index push.
